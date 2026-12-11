use alloc::vec;
use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};
use std::{
    collections::{HashMap, VecDeque},
    time::Duration,
};

use crate::engine::{parse_handshake_anon, Packet, TunnResult, WgKind};
use crate::validation::{IpNetwork, Key, MAX_MTU, MIN_IPV4_MTU};

use super::{
    check_wire_datagram, owned_packet, DeviceIdentity, PeerConfig, PeerTunnel, TunnelAction,
    TunnelError, UnknownSourceHandshakeLimiter,
};

const MAX_TRACKED_INDICES: usize = 4096;

/// Result of dispatching one wire datagram through a [`DynamicDevice`].
pub struct DynamicDispatch {
    /// `None` is a cookie challenge emitted before a peer was authenticated.
    pub peer_key: Option<[u8; 32]>,
    /// The datagram was accepted by the selected peer's Noise state machine.
    pub authenticated: bool,
    pub actions: Vec<TunnelAction>,
    /// Authenticated inner packets rejected by AllowedIPs validation.
    pub source_rejected_packets: usize,
}

struct PeerSlot {
    tunnel: PeerTunnel,
    pre_shared_key: Option<Key>,
    allowed_ips: Vec<IpNetwork>,
}

/// Multi-peer sans-IO WireGuard device with dynamic peer membership keyed by
/// peer public key (`[u8; 32]`).
///
/// Uses O(1) public-key lookup for handshake initiations and O(1) local-index
/// lookup for responses, cookie replies, and transport data packets without
/// falling back to linear per-peer trial decryption.
pub struct DynamicDevice {
    identity: DeviceIdentity,
    mtu: u16,
    peers: HashMap<[u8; 32], PeerSlot>,
    local_indices: HashMap<u32, [u8; 32]>,
    index_order: VecDeque<u32>,
    unknown_source_handshakes: UnknownSourceHandshakeLimiter,
}

impl DynamicDevice {
    pub fn new(private_key: &Key, mtu: u16) -> Result<Self, TunnelError> {
        validate_mtu(mtu)?;
        Ok(Self {
            identity: DeviceIdentity::new(private_key),
            mtu,
            peers: HashMap::new(),
            local_indices: HashMap::new(),
            index_order: VecDeque::new(),
            unknown_source_handshakes: UnknownSourceHandshakeLimiter::new(),
        })
    }

    pub fn set_mtu(&mut self, mtu: u16) -> Result<(), TunnelError> {
        validate_mtu(mtu)?;
        self.mtu = mtu;
        for slot in self.peers.values_mut() {
            slot.tunnel.set_mtu(mtu);
        }
        Ok(())
    }

    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.identity.public_key()
    }

    /// Insert or update a peer.
    ///
    /// Returns `Ok(true)` when an existing peer's active Noise session was
    /// preserved (same public key and pre-shared key, updating keepalive and
    /// `allowed_ips` in place), or `Ok(false)` when a new peer tunnel was
    /// created or replaced.
    pub fn upsert_peer(
        &mut self,
        peer: PeerConfig<'_>,
        allowed_ips: Vec<IpNetwork>,
    ) -> Result<bool, TunnelError> {
        let key = *peer.public_key.as_bytes();
        if key == self.identity.public_key() {
            return Err(TunnelError::SelfPeer);
        }
        if let Some(slot) = self.peers.get_mut(&key) {
            if slot.pre_shared_key.as_ref() == peer.pre_shared_key {
                slot.tunnel.set_persistent_keepalive(peer.keepalive_secs);
                slot.allowed_ips = allowed_ips;
                return Ok(true);
            }
        }
        let tunnel = PeerTunnel::new(&self.identity, self.mtu, peer)?;
        if self.peers.contains_key(&key) {
            self.purge_peer_indices(&key);
        }
        self.peers.insert(
            key,
            PeerSlot {
                tunnel,
                pre_shared_key: peer.pre_shared_key.cloned(),
                allowed_ips,
            },
        );
        Ok(false)
    }

    /// Remove a peer and purge all tracked receiver indices pointing to it.
    pub fn remove_peer(&mut self, public_key: &[u8; 32]) -> bool {
        if self.peers.remove(public_key).is_none() {
            return false;
        }
        self.purge_peer_indices(public_key);
        true
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    pub fn contains_peer(&self, public_key: &[u8; 32]) -> bool {
        self.peers.contains_key(public_key)
    }

    pub fn peer_keys(&self) -> Vec<[u8; 32]> {
        self.peers.keys().copied().collect()
    }

    /// Select the peer owning the longest matching prefix for `destination`.
    pub fn peer_for_destination(&self, destination: IpAddr) -> Option<[u8; 32]> {
        let mut best: Option<(u8, [u8; 32])> = None;
        for (&peer_key, slot) in &self.peers {
            for network in &slot.allowed_ips {
                if !network.contains(destination) {
                    continue;
                }
                let prefix_len = network.prefix_len();
                let replace = match best {
                    None => true,
                    Some((best_len, best_key)) => {
                        prefix_len > best_len || (prefix_len == best_len && peer_key < best_key)
                    }
                };
                if replace {
                    best = Some((prefix_len, peer_key));
                }
            }
        }
        best.map(|(_, peer_key)| peer_key)
    }

    /// Accept an inbound source IP only when `peer_key` owns a matching prefix
    /// and no other peer owns a strictly longer matching prefix.
    pub fn allows_authenticated_source(&self, peer_key: &[u8; 32], source: IpAddr) -> bool {
        let Some(slot) = self.peers.get(peer_key) else {
            return false;
        };
        let Some(peer_best) = slot
            .allowed_ips
            .iter()
            .filter(|network| network.contains(source))
            .map(|network| network.prefix_len())
            .max()
        else {
            return false;
        };
        !self.peers.iter().any(|(other_key, other_slot)| {
            other_key != peer_key
                && other_slot
                    .allowed_ips
                    .iter()
                    .any(|network| network.contains(source) && network.prefix_len() > peer_best)
        })
    }

    pub fn initiate_handshake(
        &mut self,
        peer_key: &[u8; 32],
    ) -> Result<Vec<TunnelAction>, TunnelError> {
        let actions = self
            .peers
            .get_mut(peer_key)
            .ok_or(TunnelError::UnknownPeer)?
            .tunnel
            .initiate_handshake()?;
        self.register_indices(*peer_key, &actions);
        Ok(actions)
    }

    pub fn send_ip_packet(
        &mut self,
        peer_key: &[u8; 32],
        packet: &[u8],
    ) -> Result<Vec<TunnelAction>, TunnelError> {
        let actions = self
            .peers
            .get_mut(peer_key)
            .ok_or(TunnelError::UnknownPeer)?
            .tunnel
            .send_ip_packet(packet)?;
        self.register_indices(*peer_key, &actions);
        Ok(actions)
    }

    pub fn send_ip_packet_for_destination(
        &mut self,
        destination: IpAddr,
        packet: &[u8],
    ) -> Result<([u8; 32], Vec<TunnelAction>), TunnelError> {
        let peer_key = self
            .peer_for_destination(destination)
            .ok_or(TunnelError::UnknownPeer)?;
        let actions = self.send_ip_packet(&peer_key, packet)?;
        Ok((peer_key, actions))
    }

    pub fn receive_datagram(
        &mut self,
        source: Option<SocketAddr>,
        datagram: &[u8],
    ) -> Result<DynamicDispatch, TunnelError> {
        self.receive_datagram_inner(None, source, datagram)
    }

    /// Process a wire datagram delivered by an authenticated carrier (such as
    /// DERP) that already identifies `expected_peer`, rejecting any packet that
    /// resolves to a different or unknown peer.
    pub fn receive_datagram_from_peer(
        &mut self,
        expected_peer: &[u8; 32],
        source: Option<SocketAddr>,
        datagram: &[u8],
    ) -> Result<DynamicDispatch, TunnelError> {
        self.receive_datagram_inner(Some(expected_peer), source, datagram)
    }

    pub fn tick_peer(&mut self, peer_key: &[u8; 32]) -> Result<Vec<TunnelAction>, TunnelError> {
        let actions = self
            .peers
            .get_mut(peer_key)
            .ok_or(TunnelError::UnknownPeer)?
            .tunnel
            .tick()?;
        self.register_indices(*peer_key, &actions);
        Ok(actions)
    }

    pub fn tick_all(&mut self) -> Vec<([u8; 32], Vec<TunnelAction>)> {
        let mut emitted = Vec::new();
        for (&peer_key, slot) in &mut self.peers {
            if let Ok(actions) = slot.tunnel.tick() {
                if !actions.is_empty() {
                    emitted.push((peer_key, actions));
                }
            }
        }
        for (peer_key, actions) in &emitted {
            self.register_indices(*peer_key, actions);
        }
        emitted
    }

    pub fn next_timer_delay(&self) -> Option<Duration> {
        self.peers
            .values()
            .filter_map(|slot| slot.tunnel.next_timer_delay())
            .min()
    }

    pub fn time_since_last_handshake(&self, peer_key: &[u8; 32]) -> Option<Duration> {
        self.peers.get(peer_key)?.tunnel.time_since_last_handshake()
    }

    fn receive_datagram_inner(
        &mut self,
        expected_peer: Option<&[u8; 32]>,
        source: Option<SocketAddr>,
        datagram: &[u8],
    ) -> Result<DynamicDispatch, TunnelError> {
        if let Some(expected) = expected_peer {
            if !self.peers.contains_key(expected) {
                return Err(TunnelError::UnknownPeer);
            }
        }
        check_wire_datagram(datagram)?;
        let observed_source = source.is_some();
        let rate_limit_source = source.unwrap_or(SocketAddr::V4(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::UNSPECIFIED,
            0,
        )));
        let packet = {
            let rate_limiter = self.identity.rate_limiter();
            rate_limiter.try_reset_count();
            match rate_limiter.verify_packet(rate_limit_source, Packet::copy_from(datagram)) {
                Ok(packet) => packet,
                // A source-less carrier cannot validate a cookie against a real
                // IP:port. Reject excess handshakes instead of accepting a
                // challenge response for the shared sentinel address.
                Err(TunnResult::WriteToNetwork(_)) if !observed_source => {
                    return Err(TunnelError::RateLimited);
                }
                Err(TunnResult::WriteToNetwork(cookie)) => {
                    let packet: Packet = cookie.into();
                    return Ok(DynamicDispatch {
                        peer_key: None,
                        authenticated: false,
                        source_rejected_packets: 0,
                        actions: vec![TunnelAction::SendNetwork(owned_packet(packet))],
                    });
                }
                Err(_) => return Err(TunnelError::InvalidWirePacket),
            }
        };
        if !observed_source
            && matches!(&packet, WgKind::HandshakeInit(_) | WgKind::HandshakeResp(_))
            && !self.unknown_source_handshakes.allow()
        {
            return Err(TunnelError::RateLimited);
        }
        let peer_key = match &packet {
            WgKind::HandshakeInit(init) => {
                let handshake = parse_handshake_anon(
                    self.identity.static_private(),
                    self.identity.static_public(),
                    init,
                )
                .map_err(|_| TunnelError::InvalidWirePacket)?;
                if !self.peers.contains_key(&handshake.peer_static_public) {
                    return Err(TunnelError::UnknownPeer);
                }
                handshake.peer_static_public
            }
            WgKind::HandshakeResp(response) => self
                .local_indices
                .get(&response.receiver_idx())
                .copied()
                .ok_or(TunnelError::UnknownPeer)?,
            WgKind::CookieReply(cookie) => self
                .local_indices
                .get(&cookie.receiver_idx())
                .copied()
                .ok_or(TunnelError::UnknownPeer)?,
            WgKind::Data(data) => self
                .local_indices
                .get(&data.receiver_idx())
                .copied()
                .ok_or(TunnelError::UnknownPeer)?,
        };
        if let Some(expected) = expected_peer {
            if &peer_key != expected {
                return Err(TunnelError::UnknownPeer);
            }
        }
        let received = self
            .peers
            .get_mut(&peer_key)
            .ok_or(TunnelError::UnknownPeer)?
            .tunnel
            .handle_verified_packet(packet)?;
        self.register_indices(peer_key, &received.actions);
        let mut checked = Vec::with_capacity(received.actions.len());
        let mut source_rejected_packets = 0_usize;
        for action in received.actions {
            if let TunnelAction::ReceiveIp { source, .. } = &action {
                if !self.allows_authenticated_source(&peer_key, *source) {
                    source_rejected_packets += 1;
                    continue;
                }
            }
            checked.push(action);
        }
        Ok(DynamicDispatch {
            peer_key: Some(peer_key),
            authenticated: received.authenticated,
            actions: checked,
            source_rejected_packets,
        })
    }

    fn register_indices(&mut self, peer_key: [u8; 32], actions: &[TunnelAction]) {
        let cap = MAX_TRACKED_INDICES.max(self.peers.len().saturating_mul(8));
        for action in actions {
            let TunnelAction::SendNetwork(packet) = action else {
                continue;
            };
            if packet.len() < 8 || !matches!(&packet[..4], [1, 0, 0, 0] | [2, 0, 0, 0]) {
                continue;
            }
            let index = u32::from_le_bytes(
                packet[4..8]
                    .try_into()
                    .expect("sender index length checked"),
            );
            if self.local_indices.insert(index, peer_key).is_none() {
                self.index_order.push_back(index);
            }
            while self.index_order.len() > cap {
                if let Some(oldest) = self.index_order.pop_front() {
                    self.local_indices.remove(&oldest);
                }
            }
        }
    }

    fn purge_peer_indices(&mut self, public_key: &[u8; 32]) {
        self.local_indices.retain(|_, peer| peer != public_key);
        self.index_order
            .retain(|index| self.local_indices.contains_key(index));
    }
}

fn validate_mtu(mtu: u16) -> Result<(), TunnelError> {
    if !(MIN_IPV4_MTU..=MAX_MTU).contains(&mtu) {
        return Err(TunnelError::InvalidMtu);
    }
    Ok(())
}
