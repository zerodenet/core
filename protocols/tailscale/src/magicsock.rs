//! Sans-IO Tailscale Magicsock engine combining WireGuard, Disco, DERP routing, and STUN.
//!
//! All socket I/O and timers are driven externally by the host runtime via
//! [`MagicAction`] emissions and explicit `now: Instant` timestamps.

mod disco_flow;
mod peer;
mod scoring;
mod types;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use wireguard::runtime::{DynamicDevice, PeerConfig, TunnelAction};

use crate::disco::{self, DiscoCodec};
use crate::filter::rewrite_source_ip;
use crate::key::{DiscoPrivate, DiscoPublic, NodePrivate, NodePublic};
use crate::netmap::NetMap;
use crate::routes::RoutePlan;
use crate::stun::{self, TxId};
use crate::tailcfg::{ENDPOINT_TYPE_LOCAL, ENDPOINT_TYPE_PORTMAPPED, ENDPOINT_TYPE_STUN};

pub use peer::PeerStatus;
pub use types::{
    MagicAction, MagicError, DERP_IDLE_TIMEOUT, ENDPOINTS_FRESH_DURATION, GOOD_ENOUGH_LATENCY,
    HEARTBEAT_INTERVAL, PING_MIN_INTERVAL, PING_TIMEOUT, SESSION_ACTIVE_DURATION,
    TRUST_UDP_DURATION, UPGRADE_UDP_INTERVAL,
};

use disco_flow::is_geneve_peer_relay;
use peer::PeerEndpointState;

const STUN_PENDING_TIMEOUT: Duration = Duration::from_secs(10);
const WG_MSG_TRANSPORT_DATA: u8 = 4;

/// NAT and IPv6 reachability facts inferred from multi-server STUN responses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NatTelemetry {
    /// `Some(true)` when distinct IPv4 STUN servers observe different reflexive
    /// endpoints (symmetric / hard NAT); `Some(false)` when they agree.
    pub mapping_varies_by_dest_ip: Option<bool>,
    /// `Some(true)` when at least one IPv6 STUN server responded.
    pub working_ipv6: Option<bool>,
}

/// Sans-IO Magicsock state machine owning WireGuard sessions, disco discovery, and DERP routing.
pub struct Magicsock {
    wg: DynamicDevice,
    disco: DiscoCodec,
    our_node_key: NodePublic,
    peers: HashMap<NodePublic, PeerEndpointState>,
    disco_to_nodes: HashMap<DiscoPublic, Vec<NodePublic>>,
    addr_to_node: HashMap<SocketAddr, NodePublic>,
    home_derp: u16,
    local_endpoints: Vec<SocketAddr>,
    portmap_endpoint: Option<SocketAddr>,
    stun_endpoints: Vec<SocketAddr>,
    stun_observations_v4: HashMap<SocketAddr, SocketAddr>,
    stun_observations_v6: HashMap<SocketAddr, SocketAddr>,
    last_advertised: Vec<(SocketAddr, u32)>,
    last_stun: Option<Instant>,
    last_stun_request: Option<Instant>,
    pending_stun: HashMap<TxId, Instant>,
    active_derp_last_used: HashMap<u16, Instant>,
    blackhole_exit: bool,
    last_now: Option<Instant>,
    snat_scratch: Vec<u8>,
    snapshot_dirty: bool,
}

impl Magicsock {
    /// Creates a new sans-IO [`Magicsock`] for the given local keys and tunnel MTU.
    pub fn new(
        node_priv: &NodePrivate,
        disco_priv: DiscoPrivate,
        mtu: u16,
    ) -> Result<Self, MagicError> {
        let wg = DynamicDevice::new(&node_priv.to_wireguard_key(), mtu)?;
        Ok(Self {
            wg,
            disco: DiscoCodec::new(disco_priv),
            our_node_key: node_priv.public(),
            peers: HashMap::new(),
            disco_to_nodes: HashMap::new(),
            addr_to_node: HashMap::new(),
            home_derp: 0,
            local_endpoints: Vec::new(),
            portmap_endpoint: None,
            stun_endpoints: Vec::new(),
            stun_observations_v4: HashMap::new(),
            stun_observations_v6: HashMap::new(),
            last_advertised: Vec::new(),
            last_stun: None,
            last_stun_request: None,
            pending_stun: HashMap::new(),
            active_derp_last_used: HashMap::new(),
            blackhole_exit: false,
            last_now: None,
            snat_scratch: Vec::new(),
            snapshot_dirty: true,
        })
    }

    /// Returns `true` if any snapshot-visible Magicsock state (endpoints, NAT
    /// telemetry, peer direct/DERP paths, Disco pongs, or WireGuard handshakes)
    /// changed since the last call, clearing the dirty flag.
    pub fn take_snapshot_dirty(&mut self) -> bool {
        std::mem::replace(&mut self.snapshot_dirty, false)
    }

    pub(crate) fn mark_snapshot_dirty(&mut self) {
        self.snapshot_dirty = true;
    }

    /// Returns this node's WireGuard/DERP public key.
    pub fn our_node_key(&self) -> NodePublic {
        self.our_node_key
    }

    /// Returns this node's Disco public key.
    pub fn our_disco_key(&self) -> DiscoPublic {
        self.disco.public_key()
    }

    /// Sets the local node's preferred home DERP region ID.
    pub fn set_home_derp(&mut self, region_id: u16) {
        if self.home_derp != region_id {
            self.home_derp = region_id;
            self.snapshot_dirty = true;
        }
    }

    /// Returns the local node's preferred home DERP region ID.
    pub fn home_derp(&self) -> u16 {
        self.home_derp
    }

    /// Updates local interface UDP endpoints and emits [`MagicAction::EndpointsChanged`]
    /// if the advertised endpoint list changed.
    pub fn set_local_endpoints(&mut self, addrs: Vec<SocketAddr>) -> Option<MagicAction> {
        let mut deduped = Vec::new();
        for addr in addrs {
            if addr.port() != 0 && !addr.ip().is_unspecified() && !deduped.contains(&addr) {
                deduped.push(addr);
            }
        }
        self.local_endpoints = deduped;
        self.refresh_advertised_endpoints()
    }

    /// Sets or clears the router-provisioned port-mapped external UDP endpoint
    /// (PCP / NAT-PMP / UPnP IGD) and emits [`MagicAction::EndpointsChanged`] if
    /// the advertised endpoint list changed.
    pub fn set_portmap_endpoint(&mut self, addr: Option<SocketAddr>) -> Option<MagicAction> {
        let valid = addr.filter(|a| a.port() != 0 && !a.ip().is_unspecified());
        if self.portmap_endpoint == valid {
            return None;
        }
        self.portmap_endpoint = valid;
        self.refresh_advertised_endpoints()
    }

    /// Returns NAT symmetry and IPv6 reachability inferred from STUN responses.
    pub fn nat_telemetry(&self) -> NatTelemetry {
        let mapping_varies_by_dest_ip = if self.stun_observations_v4.len() >= 2 {
            let mut vals = self.stun_observations_v4.values();
            let first = vals.next().copied();
            Some(vals.any(|addr| Some(*addr) != first))
        } else {
            None
        };
        let working_ipv6 = (!self.stun_observations_v6.is_empty()).then_some(true);
        NatTelemetry {
            mapping_varies_by_dest_ip,
            working_ipv6,
        }
    }

    /// Returns the currently advertised endpoints formatted as strings.
    pub fn advertised_endpoints(&self) -> Vec<String> {
        self.compute_advertised_pairs()
            .into_iter()
            .map(|(addr, _)| addr.to_string())
            .collect()
    }

    /// Builds a fresh 40-byte Tailscale STUN Binding Request and tracks its `TxId`.
    pub fn create_stun_probe(&mut self, now: Instant) -> (TxId, [u8; stun::BINDING_REQUEST_LEN]) {
        self.last_now = Some(now);
        self.pending_stun
            .retain(|_, sent| now.saturating_duration_since(*sent) <= STUN_PENDING_TIMEOUT);
        let tx_id = TxId::random();
        self.pending_stun.insert(tx_id, now);
        self.last_stun_request = Some(now);
        (tx_id, stun::build_binding_request(tx_id))
    }

    /// Reconciles WireGuard peers, AllowedIPs, SNAT addresses, and disco/DERP state
    /// against `netmap` and `plan`.
    pub fn apply_netmap(&mut self, netmap: &NetMap, plan: &RoutePlan) -> Result<(), MagicError> {
        self.blackhole_exit = plan.blackhole_exit;

        let active_keys: HashSet<NodePublic> =
            plan.peers.iter().map(|entry| entry.node_key).collect();

        let stale_keys: Vec<NodePublic> = self
            .peers
            .keys()
            .copied()
            .filter(|key| !active_keys.contains(key))
            .collect();
        for stale in stale_keys {
            self.wg.remove_peer(stale.as_bytes());
            self.peers.remove(&stale);
        }

        for entry in &plan.peers {
            let wg_key = entry.node_key.to_wireguard_key();
            let peer_cfg = PeerConfig {
                public_key: &wg_key,
                pre_shared_key: None,
                keepalive_secs: 0,
            };
            self.wg.upsert_peer(peer_cfg, entry.allowed_ips.clone())?;

            let node = netmap
                .peer_by_id(entry.node_id)
                .or_else(|| netmap.peer_by_key(&entry.node_key));

            let state = self
                .peers
                .entry(entry.node_key)
                .or_insert_with(|| PeerEndpointState::new(entry.node_key));
            state.self_v4_masq = entry.self_v4_masq;
            state.self_v6_masq = entry.self_v6_masq;

            if let Some(node) = node {
                state.disco_key = node.disco_key.filter(|k| !k.is_zero());
                state.home_derp = node.home_derp;
                state.is_wireguard_only = node.is_wireguard_only;
                let parsed_eps: Vec<SocketAddr> = node
                    .endpoints
                    .iter()
                    .filter_map(|raw| raw.parse::<SocketAddr>().ok())
                    .collect();
                state.update_netmap_endpoints(parsed_eps);
            }
        }

        self.rebuild_peer_indices();
        self.snapshot_dirty = true;
        Ok(())
    }

    /// Encapsulates an outbound IP packet for `dst`, applying per-peer SNAT if configured,
    /// and selects direct UDP or UDP+DERP fallback with disco discovery.
    pub fn send_ip_packet(
        &mut self,
        now: Instant,
        dst: IpAddr,
        packet: &[u8],
    ) -> Result<Vec<MagicAction>, MagicError> {
        let mut actions = Vec::new();
        self.send_ip_packet_into(now, dst, packet, &mut actions)?;
        Ok(actions)
    }

    /// Encapsulates an outbound IP packet into a caller-provided `out` buffer to avoid
    /// per-packet `Vec<MagicAction>` allocations on the hot data path.
    pub fn send_ip_packet_into(
        &mut self,
        now: Instant,
        dst: IpAddr,
        packet: &[u8],
        out: &mut Vec<MagicAction>,
    ) -> Result<(), MagicError> {
        self.last_now = Some(now);
        let Some(peer_raw) = self.wg.peer_for_destination(dst) else {
            return if self.blackhole_exit {
                Err(MagicError::BlackholeExit)
            } else {
                Err(MagicError::UnknownDestination(dst))
            };
        };

        let peer_key = NodePublic::from_bytes(peer_raw);
        let masq_addr = self.peers.get(&peer_key).and_then(|peer| match dst {
            IpAddr::V4(_) => peer.self_v4_masq.map(IpAddr::V4),
            IpAddr::V6(_) => peer.self_v6_masq.map(IpAddr::V6),
        });

        let payload = if let Some(new_src) = masq_addr {
            self.snat_scratch.clear();
            self.snat_scratch.extend_from_slice(packet);
            let _ = rewrite_source_ip(&mut self.snat_scratch, new_src);
            self.snat_scratch.as_slice()
        } else {
            packet
        };

        let wg_actions = self.wg.send_ip_packet(&peer_raw, payload)?;
        self.emit_peer_wg_actions(now, peer_key, wg_actions, out, true, None);
        Ok(())
    }

    /// Demultiplexes an inbound UDP datagram in section 5.3 order: STUN -> Geneve -> Disco -> WireGuard.
    pub fn receive_udp(
        &mut self,
        now: Instant,
        source: SocketAddr,
        datagram: &[u8],
    ) -> Vec<MagicAction> {
        let mut actions = Vec::new();
        self.receive_udp_into(now, source, datagram, &mut actions);
        actions
    }

    /// Demultiplexes an inbound UDP datagram into a caller-provided `out` buffer.
    pub fn receive_udp_into(
        &mut self,
        now: Instant,
        source: SocketAddr,
        datagram: &[u8],
        out: &mut Vec<MagicAction>,
    ) {
        self.last_now = Some(now);

        if stun::is_stun_packet(datagram) {
            if let Ok((tx_id, reflexive)) = stun::parse_binding_response(datagram) {
                if self.pending_stun.remove(&tx_id).is_some() {
                    self.last_stun = Some(now);
                    let nat_changed = if source.is_ipv4() {
                        self.stun_observations_v4.insert(source, reflexive) != Some(reflexive)
                    } else {
                        self.stun_observations_v6.insert(source, reflexive) != Some(reflexive)
                    };
                    let ep_added = if !self.stun_endpoints.contains(&reflexive) {
                        self.stun_endpoints.push(reflexive);
                        true
                    } else {
                        false
                    };
                    if nat_changed || ep_added {
                        self.snapshot_dirty = true;
                    }
                    if let Some(changed) = self.refresh_advertised_endpoints() {
                        out.push(changed);
                    }
                }
            }
            return;
        }

        if is_geneve_peer_relay(datagram) {
            return;
        }

        if disco::looks_like_disco_prefix(datagram) {
            self.handle_udp_disco(now, source, datagram, out);
            return;
        }

        let is_control_wg = datagram.first().copied() != Some(WG_MSG_TRANSPORT_DATA);
        let Ok(dispatch) = self.wg.receive_datagram(Some(source), datagram) else {
            return;
        };

        let Some(peer_raw) = dispatch.peer_key else {
            for action in dispatch.actions {
                if let TunnelAction::SendNetwork(buf) = action {
                    out.push(MagicAction::SendUdp {
                        dst: source,
                        data: buf.to_vec(),
                    });
                }
            }
            return;
        };

        if is_control_wg {
            self.snapshot_dirty = true;
        }

        let peer_key = NodePublic::from_bytes(peer_raw);
        let mut probe_new_source = None;
        if dispatch.authenticated {
            self.addr_to_node.insert(source, peer_key);
            if let Some(peer) = self.peers.get_mut(&peer_key) {
                peer.note_observed_endpoint(source);
                if !peer.is_wireguard_only && peer.best_addr != Some(source) {
                    if let Some(dk) = peer.disco_key {
                        let due = peer
                            .candidates
                            .get(&source)
                            .and_then(|c| c.last_ping_sent)
                            .is_none_or(|t| now.saturating_duration_since(t) >= PING_MIN_INTERVAL);
                        if due {
                            probe_new_source = Some(dk);
                        }
                    }
                }
            }
        }

        self.emit_peer_wg_actions(now, peer_key, dispatch.actions, out, false, Some(source));

        if let Some(dk) = probe_new_source {
            self.send_single_ping_udp(now, peer_key, dk, source, out);
        }
    }

    /// Processes a packet received over DERP `region_id` from `src_node` (Disco or WireGuard).
    pub fn receive_derp(
        &mut self,
        now: Instant,
        region_id: u16,
        src_node: NodePublic,
        datagram: &[u8],
    ) -> Vec<MagicAction> {
        let mut actions = Vec::new();
        self.receive_derp_into(now, region_id, src_node, datagram, &mut actions);
        actions
    }

    /// Processes a packet received over DERP `region_id` into a caller-provided `out` buffer.
    pub fn receive_derp_into(
        &mut self,
        now: Instant,
        region_id: u16,
        src_node: NodePublic,
        datagram: &[u8],
        out: &mut Vec<MagicAction>,
    ) {
        self.last_now = Some(now);
        if region_id != 0 {
            self.active_derp_last_used.insert(region_id, now);
        }

        if let Some(peer) = self.peers.get_mut(&src_node) {
            if region_id != 0 && peer.derp_route != Some(region_id) {
                peer.derp_route = Some(region_id);
                self.snapshot_dirty = true;
            }
        } else {
            return;
        }

        if disco::looks_like_disco_prefix(datagram) {
            self.handle_derp_disco(now, region_id, src_node, datagram, out);
            return;
        }

        let is_control_wg = datagram.first().copied() != Some(WG_MSG_TRANSPORT_DATA);
        let Ok(dispatch) = self
            .wg
            .receive_datagram_from_peer(src_node.as_bytes(), None, datagram)
        else {
            return;
        };

        if is_control_wg {
            self.snapshot_dirty = true;
        }

        self.emit_peer_wg_actions(now, src_node, dispatch.actions, out, false, None);
    }

    /// Forgets a learned DERP route when the relay reports `PeerGone` (section 4.2).
    pub fn handle_peer_gone(&mut self, region_id: u16, peer: NodePublic) {
        if let Some(state) = self.peers.get_mut(&peer) {
            if state.derp_route == Some(region_id) {
                state.derp_route = None;
                self.snapshot_dirty = true;
            }
        }
    }

    /// Actively initiates a Disco Ping + CallMeMaybe path probe toward `peer_key`,
    /// resetting per-candidate ping rate limits so the probe goes out immediately.
    pub fn trigger_peer_probe(&mut self, now: Instant, peer_key: NodePublic) -> Vec<MagicAction> {
        self.last_now = Some(now);
        let mut actions = Vec::new();
        if let Some(peer) = self.peers.get_mut(&peer_key) {
            if peer.is_wireguard_only || peer.disco_key.is_none() {
                return actions;
            }
            peer.last_cmm_sent = None;
            for cand in peer.candidates.values_mut() {
                cand.last_ping_sent = None;
            }
            self.send_disco_pings_and_cmm(now, peer_key, &mut actions);
        }
        actions
    }

    /// Invalidates stale NAT/direct-UDP path assumptions after a host network
    /// change or sleep/wake transition, triggering fresh STUN and Disco discovery.
    pub fn handle_network_change(&mut self, now: Instant) -> Vec<MagicAction> {
        self.last_now = Some(now);
        let mut actions = Vec::new();
        self.pending_stun.clear();
        self.stun_observations_v4.clear();
        self.stun_observations_v6.clear();
        let had_dynamic = !self.stun_endpoints.is_empty() || self.portmap_endpoint.is_some();
        self.stun_endpoints.clear();
        self.portmap_endpoint = None;
        if had_dynamic {
            if let Some(action) = self.refresh_advertised_endpoints() {
                actions.push(action);
            }
        }

        let mut active_peers = Vec::new();
        for (&peer_key, peer) in &mut self.peers {
            peer.trust_best_addr_until = None;
            peer.pending_pings.clear();
            for cand in peer.candidates.values_mut() {
                cand.last_ping_sent = None;
            }
            if !peer.is_wireguard_only
                && peer.disco_key.is_some()
                && peer
                    .last_send
                    .is_some_and(|t| now.saturating_duration_since(t) < SESSION_ACTIVE_DURATION)
            {
                peer.last_full_ping = Some(now);
                active_peers.push(peer_key);
            }
        }

        for peer_key in active_peers {
            self.send_disco_pings_and_cmm(now, peer_key, &mut actions);
        }
        actions.push(MagicAction::NeedStunProbe);
        self.snapshot_dirty = true;
        actions
    }

    /// Advances WireGuard timers, disco heartbeats, upgrade probes, and idle DERP reaping.
    pub fn tick(&mut self, now: Instant) -> Vec<MagicAction> {
        let mut actions = Vec::new();
        self.tick_into(now, &mut actions);
        actions
    }

    /// Advances timers into a caller-provided `out` buffer.
    pub fn tick_into(&mut self, now: Instant, out: &mut Vec<MagicAction>) {
        self.last_now = Some(now);

        self.pending_stun
            .retain(|_, sent| now.saturating_duration_since(*sent) <= STUN_PENDING_TIMEOUT);

        for (peer_raw, wg_actions) in self.wg.tick_all() {
            let peer_key = NodePublic::from_bytes(peer_raw);
            self.emit_peer_wg_actions(now, peer_key, wg_actions, out, false, None);
        }

        let peer_keys: Vec<NodePublic> = self.peers.keys().copied().collect();
        for peer_key in peer_keys {
            let mut single_ping = None;
            let mut full_reping = false;

            if let Some(peer) = self.peers.get_mut(&peer_key) {
                peer.prune_expired_pings(now);
                if peer.is_wireguard_only || peer.disco_key.is_none() {
                    continue;
                }
                let is_active = peer
                    .last_send
                    .is_some_and(|t| now.saturating_duration_since(t) < SESSION_ACTIVE_DURATION);
                if !is_active {
                    continue;
                }
                let heartbeat_due = peer
                    .last_heartbeat
                    .is_none_or(|t| now.saturating_duration_since(t) >= HEARTBEAT_INTERVAL);
                if !heartbeat_due {
                    continue;
                }
                peer.last_heartbeat = Some(now);

                if peer.is_trusted(now) {
                    if let (Some(best), Some(dk)) = (peer.best_addr, peer.disco_key) {
                        single_ping = Some((dk, best));
                    }
                    let latency_needs_upgrade = peer
                        .best_addr_latency
                        .is_none_or(|lat| lat > GOOD_ENOUGH_LATENCY);
                    let upgrade_due = peer
                        .last_full_ping
                        .is_none_or(|t| now.saturating_duration_since(t) >= UPGRADE_UDP_INTERVAL);
                    if latency_needs_upgrade && upgrade_due {
                        peer.last_full_ping = Some(now);
                        full_reping = true;
                    }
                } else {
                    peer.last_full_ping = Some(now);
                    full_reping = true;
                }
            }

            if let Some((dk, best)) = single_ping {
                self.send_single_ping_udp(now, peer_key, dk, best, out);
            }
            if full_reping {
                self.send_disco_pings_and_cmm(now, peer_key, out);
            }
        }

        let idle_regions: Vec<u16> = self
            .active_derp_last_used
            .iter()
            .filter(|&(&region, &last_used)| {
                region != self.home_derp
                    && now.saturating_duration_since(last_used) >= DERP_IDLE_TIMEOUT
            })
            .map(|(&region, _)| region)
            .collect();
        for region_id in idle_regions {
            self.active_derp_last_used.remove(&region_id);
            out.push(MagicAction::CloseIdleDerp { region_id });
        }
    }

    /// Computes the delay until the next WireGuard, heartbeat, or idle-DERP timer fires.
    pub fn next_timer_delay(&self, now: Instant) -> Option<Duration> {
        let mut next = self.wg.next_timer_delay();

        for peer in self.peers.values() {
            if peer.is_wireguard_only || peer.disco_key.is_none() {
                continue;
            }
            let is_active = peer
                .last_send
                .is_some_and(|t| now.saturating_duration_since(t) < SESSION_ACTIVE_DURATION);
            if !is_active {
                continue;
            }
            let delay = match peer.last_heartbeat {
                None => Duration::ZERO,
                Some(t) => HEARTBEAT_INTERVAL.saturating_sub(now.saturating_duration_since(t)),
            };
            next = Some(next.map_or(delay, |cur| cur.min(delay)));
        }

        for (&region, &last_used) in &self.active_derp_last_used {
            if region == self.home_derp {
                continue;
            }
            let delay = DERP_IDLE_TIMEOUT.saturating_sub(now.saturating_duration_since(last_used));
            next = Some(next.map_or(delay, |cur| cur.min(delay)));
        }

        next
    }

    /// Returns a deterministic status snapshot of all active peers.
    pub fn peer_snapshot(&self) -> Vec<PeerStatus> {
        let now = self.last_now.unwrap_or_else(Instant::now);
        let mut status: Vec<PeerStatus> = self
            .peers
            .values()
            .map(|peer| PeerStatus {
                node_key: peer.node_key,
                home_derp: peer.home_derp,
                effective_derp: peer.effective_derp(),
                best_addr: peer.best_addr,
                best_addr_latency: peer.best_addr_latency,
                trusted_direct: peer.is_trusted(now),
                last_handshake_age: self.wg.time_since_last_handshake(peer.node_key.as_bytes()),
                disco_pong_seq: peer.disco_pong_seq,
            })
            .collect();
        status.sort_by_key(|entry| entry.node_key);
        status
    }

    pub(crate) fn advertised_socket_addrs(&self) -> Vec<SocketAddr> {
        self.compute_advertised_pairs()
            .into_iter()
            .map(|(addr, _)| addr)
            .collect()
    }

    fn compute_advertised_pairs(&self) -> Vec<(SocketAddr, u32)> {
        let mut pairs = Vec::with_capacity(
            self.stun_endpoints.len()
                + self.local_endpoints.len()
                + usize::from(self.portmap_endpoint.is_some()),
        );
        let mut seen = HashSet::new();
        if let Some(addr) = self.portmap_endpoint {
            if seen.insert(addr) {
                pairs.push((addr, ENDPOINT_TYPE_PORTMAPPED));
            }
        }
        for &addr in &self.stun_endpoints {
            if seen.insert(addr) {
                pairs.push((addr, ENDPOINT_TYPE_STUN));
            }
        }
        for &addr in &self.local_endpoints {
            if seen.insert(addr) {
                pairs.push((addr, ENDPOINT_TYPE_LOCAL));
            }
        }
        pairs
    }

    fn refresh_advertised_endpoints(&mut self) -> Option<MagicAction> {
        let pairs = self.compute_advertised_pairs();
        if pairs == self.last_advertised {
            return None;
        }
        self.last_advertised = pairs.clone();
        self.snapshot_dirty = true;
        let (endpoints, endpoint_types): (Vec<String>, Vec<u32>) = pairs
            .into_iter()
            .map(|(addr, ty)| (addr.to_string(), ty))
            .unzip();
        Some(MagicAction::EndpointsChanged {
            endpoints,
            endpoint_types,
        })
    }

    fn rebuild_peer_indices(&mut self) {
        self.disco_to_nodes.clear();
        for (&node_key, peer) in &self.peers {
            if let Some(dk) = peer.disco_key {
                self.disco_to_nodes.entry(dk).or_default().push(node_key);
            }
        }
        for nodes in self.disco_to_nodes.values_mut() {
            nodes.sort();
        }
        self.addr_to_node
            .retain(|_, node_key| self.peers.contains_key(node_key));
        let active_disco = &self.disco_to_nodes;
        self.disco.retain(|dk| active_disco.contains_key(dk));
    }
}
