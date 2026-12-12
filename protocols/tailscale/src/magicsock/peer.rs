//! Per-peer endpoint discovery state and health status snapshot.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use crate::key::{DiscoPublic, NodePublic};

use super::scoring::{better_addr, is_ipv6_link_local, AddrQuality};
use super::{PING_MIN_INTERVAL, PING_TIMEOUT, TRUST_UDP_DURATION};

/// Observable status of one Tailscale peer for telemetry / `zero.endpoint.tailscale.v1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerStatus {
    pub node_key: NodePublic,
    pub home_derp: u16,
    pub effective_derp: Option<u16>,
    pub best_addr: Option<SocketAddr>,
    pub best_addr_latency: Option<Duration>,
    pub trusted_direct: bool,
    pub last_handshake_age: Option<Duration>,
    pub disco_pong_seq: u64,
}

/// Metadata tracked per candidate UDP endpoint of a peer.
#[derive(Debug, Clone, Default)]
pub(crate) struct EndpointCandidate {
    pub from_netmap: bool,
    pub from_cmm: bool,
    pub from_ping: bool,
    pub last_ping_sent: Option<Instant>,
    pub last_pong_latency: Option<Duration>,
}

impl EndpointCandidate {
    fn is_referenced(&self) -> bool {
        self.from_netmap || self.from_cmm || self.from_ping
    }
}

/// An in-flight disco Ping awaiting a Pong reply.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SentPing {
    pub target_addr: SocketAddr,
    pub sent_at: Instant,
}

/// Per-peer Magicsock discovery, path-selection, and SNAT state.
#[derive(Debug, Clone)]
pub(crate) struct PeerEndpointState {
    pub node_key: NodePublic,
    pub disco_key: Option<DiscoPublic>,
    pub home_derp: u16,
    /// Last DERP region through which the peer reached us (`derpRoute`).
    pub derp_route: Option<u16>,
    pub is_wireguard_only: bool,
    pub self_v4_masq: Option<Ipv4Addr>,
    pub self_v6_masq: Option<Ipv6Addr>,

    pub candidates: HashMap<SocketAddr, EndpointCandidate>,
    pub best_addr: Option<SocketAddr>,
    pub best_addr_latency: Option<Duration>,
    pub trust_best_addr_until: Option<Instant>,

    pub pending_pings: HashMap<[u8; 12], SentPing>,
    pub last_send: Option<Instant>,
    pub last_heartbeat: Option<Instant>,
    pub last_full_ping: Option<Instant>,
    pub last_cmm_sent: Option<Instant>,
    pub disco_pong_seq: u64,
}

impl PeerEndpointState {
    pub fn new(node_key: NodePublic) -> Self {
        Self {
            node_key,
            disco_key: None,
            home_derp: 0,
            derp_route: None,
            is_wireguard_only: false,
            self_v4_masq: None,
            self_v6_masq: None,
            candidates: HashMap::new(),
            best_addr: None,
            best_addr_latency: None,
            trust_best_addr_until: None,
            pending_pings: HashMap::new(),
            last_send: None,
            last_heartbeat: None,
            last_full_ping: None,
            last_cmm_sent: None,
            disco_pong_seq: 0,
        }
    }

    /// Reports whether `best_addr` is present and still within `TRUST_UDP_DURATION`.
    pub fn is_trusted(&self, now: Instant) -> bool {
        self.best_addr.is_some() && self.trust_best_addr_until.is_some_and(|until| now < until)
    }

    /// Returns the preferred DERP region for reaching this peer (`home_derp` else `derp_route`).
    pub fn effective_derp(&self) -> Option<u16> {
        if self.home_derp != 0 {
            Some(self.home_derp)
        } else {
            self.derp_route.filter(|&r| r != 0)
        }
    }

    /// Replaces the set of netmap-advertised endpoints while preserving CMM and ping endpoints.
    pub fn update_netmap_endpoints(&mut self, addrs: Vec<SocketAddr>) {
        let new_set: HashSet<SocketAddr> = addrs
            .into_iter()
            .filter(|addr| addr.port() != 0 && !addr.ip().is_unspecified())
            .collect();

        for (addr, cand) in &mut self.candidates {
            cand.from_netmap = new_set.contains(addr);
        }
        for addr in new_set {
            self.candidates.entry(addr).or_default().from_netmap = true;
        }
        self.prune_unreferenced_candidates();
    }

    /// Replaces CallMeMaybe endpoints (ignoring IPv6 link-local per section 5.2) and
    /// resets ping rate-limit timers so all endpoints are probed immediately.
    pub fn apply_call_me_maybe(&mut self, addrs: &[SocketAddr]) {
        let new_set: HashSet<SocketAddr> = addrs
            .iter()
            .copied()
            .filter(|addr| {
                addr.port() != 0 && !addr.ip().is_unspecified() && !is_ipv6_link_local(addr.ip())
            })
            .collect();

        for (addr, cand) in &mut self.candidates {
            cand.from_cmm = new_set.contains(addr);
        }
        for addr in new_set {
            self.candidates.entry(addr).or_default().from_cmm = true;
        }
        self.prune_unreferenced_candidates();

        for cand in self.candidates.values_mut() {
            cand.last_ping_sent = None;
        }
    }

    /// Records a UDP source address observed via disco Ping or authenticated WireGuard traffic.
    pub fn note_observed_endpoint(&mut self, addr: SocketAddr) {
        if addr.port() == 0 || addr.ip().is_unspecified() {
            return;
        }
        self.candidates.entry(addr).or_default().from_ping = true;
    }

    /// Collects candidate endpoints eligible for a disco Ping at `now`.
    pub fn endpoints_due_for_ping(&self, now: Instant) -> Vec<SocketAddr> {
        let mut due: Vec<SocketAddr> = self
            .candidates
            .iter()
            .filter(|(_, cand)| {
                cand.last_ping_sent
                    .is_none_or(|t| now.saturating_duration_since(t) >= PING_MIN_INTERVAL)
            })
            .map(|(&addr, _)| addr)
            .collect();
        due.sort();
        due
    }

    /// Records an outbound disco Ping for `addr` with transaction ID `tx_id`.
    pub fn record_ping_sent(&mut self, addr: SocketAddr, tx_id: [u8; 12], now: Instant) {
        let cand = self.candidates.entry(addr).or_default();
        cand.last_ping_sent = Some(now);
        self.pending_pings.insert(
            tx_id,
            SentPing {
                target_addr: addr,
                sent_at: now,
            },
        );
    }

    /// Handles a disco Pong matching `tx_id` and updates `best_addr` / trust timer.
    ///
    /// Returns the promoted or confirmed endpoint address if `tx_id` matched an in-flight ping.
    pub fn handle_pong(&mut self, tx_id: [u8; 12], now: Instant) -> Option<SocketAddr> {
        let ping = self.pending_pings.remove(&tx_id)?;
        let latency = now.saturating_duration_since(ping.sent_at);
        if latency > PING_TIMEOUT {
            return None;
        }

        let addr = ping.target_addr;
        if let Some(cand) = self.candidates.get_mut(&addr) {
            cand.last_pong_latency = Some(latency);
        }

        let candidate_quality = AddrQuality { addr, latency };
        let should_promote = match (self.best_addr, self.best_addr_latency) {
            (None, _) => true,
            (Some(current), _) if current == addr => true,
            (Some(_), _) if !self.is_trusted(now) => true,
            (Some(current), Some(cur_lat)) => better_addr(
                candidate_quality,
                AddrQuality {
                    addr: current,
                    latency: cur_lat,
                },
            ),
            (Some(_), None) => true,
        };

        if should_promote {
            self.best_addr = Some(addr);
            self.best_addr_latency = Some(latency);
            self.trust_best_addr_until = Some(now + TRUST_UDP_DURATION);
        } else if self.best_addr == Some(addr) {
            self.best_addr_latency = Some(latency);
            self.trust_best_addr_until = Some(now + TRUST_UDP_DURATION);
        }
        self.disco_pong_seq = self.disco_pong_seq.wrapping_add(1);

        Some(addr)
    }

    /// Removes expired in-flight pings older than [`PING_TIMEOUT`].
    pub fn prune_expired_pings(&mut self, now: Instant) {
        self.pending_pings
            .retain(|_, ping| now.saturating_duration_since(ping.sent_at) <= PING_TIMEOUT);
    }

    /// Returns any fallback static UDP endpoint for WireGuard-only peers.
    pub fn first_static_endpoint(&self) -> Option<SocketAddr> {
        let mut addrs: Vec<SocketAddr> = self.candidates.keys().copied().collect();
        addrs.sort();
        addrs.into_iter().next()
    }

    fn prune_unreferenced_candidates(&mut self) {
        self.candidates.retain(|_, cand| cand.is_referenced());
        if let Some(best) = self.best_addr {
            if !self.candidates.contains_key(&best) {
                self.best_addr = None;
                self.best_addr_latency = None;
                self.trust_best_addr_until = None;
            }
        }
    }
}
