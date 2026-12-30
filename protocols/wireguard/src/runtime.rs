mod owned;
mod prepared;
pub use prepared::{PreparedData, PreparedReceive};
mod quiescence;
use alloc::vec;
use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};
pub use owned::{OwnedTunnelFailure, OwnedTunnelResult};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use crate::engine::{IndexTable, Packet, RateLimiter, Tunn, TunnResult, WgKind};
use x25519_dalek::{PublicKey, StaticSecret};
use zero_traits::PacketBuffer;
use zeroize::Zeroizing;

use crate::validation::{Key, ValidatedOutbound};

mod buffer;
mod dynamic;
mod inbound;
mod profile;
mod timer;
use buffer::owned_packet;

pub use crate::engine::{PeerTimerObservation, PeerTimerPhase};
pub use dynamic::{DynamicDevice, DynamicDispatch};
pub use inbound::{InboundDevice, InboundDispatch, PeerSourceObservation, PreparedInbound};
pub use profile::{PreparedOutbound, PreparedPeer};

const MAX_WIRE_DATAGRAM: usize = 65_535;
const MAX_DRAIN_RESULTS: usize = 257;
const UNKNOWN_SOURCE_HANDSHAKES_PER_SECOND: u64 = 100;
// A conservative fail-closed ceiling, far below WireGuard's 2^64 message limit.
const MAX_DATA_MESSAGES: u64 = 1 << 32;

pub(super) fn extract_wire_reserved(datagram: &[u8]) -> Result<[u8; 3], TunnelError> {
    if datagram.len() < 4 || datagram.len() > MAX_WIRE_DATAGRAM {
        return Err(TunnelError::InvalidWirePacket);
    }
    Ok([datagram[1], datagram[2], datagram[3]])
}

pub(super) fn reserved_matches(wire: [u8; 3], configured: Option<[u8; 3]>) -> bool {
    wire == [0; 3] || configured == Some(wire)
}

pub(super) fn apply_wire_reserved(buf: &mut [u8], reserved: Option<[u8; 3]>) {
    if let Some(bytes) = reserved {
        if buf.len() >= 4 {
            buf[1..4].copy_from_slice(&bytes);
        }
    }
}

fn check_wire_datagram(datagram: &[u8]) -> Result<(), TunnelError> {
    if datagram.len() < 4 || datagram.len() > MAX_WIRE_DATAGRAM {
        return Err(TunnelError::InvalidWirePacket);
    }
    if datagram.len() >= 16 && datagram[0] == 4 {
        let counter =
            u64::from_le_bytes(datagram[8..16].try_into().expect("counter length checked"));
        if counter >= MAX_DATA_MESSAGES {
            return Err(TunnelError::MessageLimit);
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelError {
    UnknownPeer,
    TooManyPeers,
    SelfPeer,
    UnsupportedReserved,
    EmptyPacket,
    PacketTooLarge,
    InvalidMtu,
    InvalidWirePacket,
    RateLimited,
    PeerBackoff,
    MessageLimit,
    Engine,
    DrainLimit,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TunnelAction {
    SendNetwork(PacketBuffer),
    ReceiveIp {
        packet: PacketBuffer,
        source: IpAddr,
    },
}

pub struct ReceivedDatagram {
    pub actions: Vec<TunnelAction>,
    /// The initial wire datagram was accepted by the peer handshake or data session.
    pub authenticated: bool,
    /// The wire datagram was an authenticated transport Data packet (32 B keepalive
    /// or inner IP payload), distinct from handshake initiation/response messages.
    pub authenticated_data: bool,
}

/// A cookie for an opaque carrier proves possession of only our sentinel
/// address. Independently cap verified handshakes so a valid MAC2 cannot
/// bypass the unknown-source limit.
pub(super) struct UnknownSourceHandshakeLimiter {
    last_reset: Instant,
    count: u64,
}

impl UnknownSourceHandshakeLimiter {
    fn new() -> Self {
        Self {
            last_reset: Instant::now(),
            count: 0,
        }
    }

    fn allow(&mut self) -> bool {
        if self.last_reset.elapsed() >= Duration::from_secs(1) {
            self.last_reset = Instant::now();
            self.count = 0;
        }
        self.count = self.count.saturating_add(1);
        self.count <= UNKNOWN_SOURCE_HANDSHAKES_PER_SECOND
    }
}

/// Shared local WireGuard device identity, receiver-index allocator, and
/// handshake rate limiter shared across peers on the same local key.
pub struct DeviceIdentity {
    static_private: StaticSecret,
    static_public: PublicKey,
    index_table: IndexTable,
    rate_limiter: Arc<RateLimiter>,
}

impl DeviceIdentity {
    pub fn new(private_key: &Key) -> Self {
        let private_bytes = Zeroizing::new(*private_key.as_bytes());
        let static_private = StaticSecret::from(*private_bytes);
        let static_public = PublicKey::from(&static_private);
        let index_table = IndexTable::from_os_rng();
        let rate_limiter = Arc::new(RateLimiter::new(&static_public, 100));
        Self {
            static_private,
            static_public,
            index_table,
            rate_limiter,
        }
    }

    pub fn public_key(&self) -> [u8; 32] {
        *self.static_public.as_bytes()
    }

    pub(crate) fn static_private(&self) -> &StaticSecret {
        &self.static_private
    }

    pub(crate) fn static_public(&self) -> &PublicKey {
        &self.static_public
    }

    pub(crate) fn rate_limiter(&self) -> &Arc<RateLimiter> {
        &self.rate_limiter
    }
}

/// Runtime parameters for constructing or updating a single WireGuard peer.
#[derive(Debug, Clone, Copy)]
pub struct PeerConfig<'a> {
    pub public_key: &'a Key,
    pub pre_shared_key: Option<&'a Key>,
    pub keepalive_secs: u16,
}

/// One authenticated WireGuard peer. The caller owns UDP I/O and periodic ticks.
/// No Tokio socket, task, endpoint, or private configuration string is retained.
pub struct PeerTunnel {
    timer_instance: u64,
    engine: Tunn,
    prepared_data: Option<prepared::PendingData>,
    rate_limiter: Arc<RateLimiter>,
    mtu: usize,
    reserved: Option<[u8; 3]>,
    emitted_data_messages: u64,
    unknown_source_handshakes: UnknownSourceHandshakeLimiter,
}

impl PeerTunnel {
    pub fn new(
        identity: &DeviceIdentity,
        mtu: u16,
        peer: PeerConfig<'_>,
    ) -> Result<Self, TunnelError> {
        let private_key = Key::from_bytes(identity.static_private.to_bytes());
        Self::from_keys(
            &private_key,
            mtu,
            peer.public_key,
            peer.pre_shared_key,
            peer.keepalive_secs,
            None,
            Some((
                identity.index_table.clone(),
                Arc::clone(&identity.rate_limiter),
            )),
        )
    }

    pub fn set_persistent_keepalive(&mut self, keepalive_secs: u16) {
        let keepalive = (keepalive_secs != 0).then_some(keepalive_secs);
        self.engine.set_persistent_keepalive(keepalive);
    }

    fn set_mtu(&mut self, mtu: u16) {
        self.mtu = usize::from(mtu);
    }

    pub(super) fn reserved(&self) -> Option<[u8; 3]> {
        self.reserved
    }

    pub fn from_validated(
        profile: &ValidatedOutbound<'_>,
        peer_index: usize,
    ) -> Result<Self, TunnelError> {
        let peer = profile
            .peers
            .get(peer_index)
            .ok_or(TunnelError::UnknownPeer)?;
        Self::from_keys(
            &profile.private_key,
            profile.mtu,
            &peer.public_key,
            peer.pre_shared_key.as_ref(),
            peer.keepalive_secs,
            peer.reserved,
            None,
        )
    }

    pub fn from_prepared(
        profile: &PreparedOutbound,
        peer_index: usize,
    ) -> Result<Self, TunnelError> {
        let peer = profile.peer(peer_index).ok_or(TunnelError::UnknownPeer)?;
        Self::from_keys(
            profile.private_key(),
            profile.mtu(),
            peer.public_key(),
            peer.pre_shared_key(),
            peer.keepalive_secs(),
            peer.reserved(),
            None,
        )
    }

    fn from_validated_inbound(
        profile: &crate::validation::ValidatedInbound,
        peer_index: usize,
        index_table: IndexTable,
        rate_limiter: Arc<RateLimiter>,
    ) -> Result<Self, TunnelError> {
        let peer = profile
            .peers
            .get(peer_index)
            .ok_or(TunnelError::UnknownPeer)?;
        Self::from_keys(
            &profile.private_key,
            profile.mtu,
            &peer.public_key,
            peer.pre_shared_key.as_ref(),
            peer.keepalive_secs,
            peer.reserved,
            Some((index_table, rate_limiter)),
        )
    }

    fn from_keys(
        private_key: &crate::validation::Key,
        mtu: u16,
        public_key: &crate::validation::Key,
        pre_shared_key: Option<&crate::validation::Key>,
        keepalive_secs: u16,
        reserved: Option<[u8; 3]>,
        context: Option<(IndexTable, Arc<RateLimiter>)>,
    ) -> Result<Self, TunnelError> {
        let reserved = reserved.filter(|bytes| *bytes != [0; 3]);
        if mtu > crate::validation::MAX_MTU {
            return Err(TunnelError::InvalidMtu);
        }

        let private_bytes = Zeroizing::new(*private_key.as_bytes());
        let static_private = StaticSecret::from(*private_bytes);
        let static_public = PublicKey::from(&static_private);
        if static_public.as_bytes() == public_key.as_bytes() {
            return Err(TunnelError::SelfPeer);
        }
        let peer_public = PublicKey::from(*public_key.as_bytes());
        let pre_shared = pre_shared_key.map(|key| Zeroizing::new(*key.as_bytes()));
        let keepalive = (keepalive_secs != 0).then_some(keepalive_secs);
        let (index_table, rate_limiter) = context.unwrap_or_else(|| {
            (
                IndexTable::from_os_rng(),
                Arc::new(RateLimiter::new(&static_public, 100)),
            )
        });

        Ok(Self {
            engine: Tunn::new(
                static_private,
                peer_public,
                pre_shared.as_ref().map(|key| **key),
                keepalive,
                index_table,
                Arc::clone(&rate_limiter),
            )
            .map_err(|_| TunnelError::Engine)?,
            rate_limiter,
            mtu: usize::from(mtu),
            reserved,
            timer_instance: {
                use std::sync::atomic::{AtomicU64, Ordering};
                static NEXT: AtomicU64 = AtomicU64::new(1);
                NEXT.fetch_add(1, Ordering::Relaxed)
            },
            emitted_data_messages: 0,
            prepared_data: None,
            unknown_source_handshakes: UnknownSourceHandshakeLimiter::new(),
        })
    }

    pub fn initiate_handshake(&mut self) -> Result<Vec<TunnelAction>, TunnelError> {
        self.engine
            .format_handshake_initiation(false)
            .map(|packet| self.collect_result(TunnResult::WriteToNetwork(packet.into())))
            .unwrap_or_else(|| Ok(Vec::new()))
    }

    /// Force an immediate handshake initiation (bypassing the 5s rate limit),
    /// used right after an outer UDP socket rebind on physical network roam.
    pub fn reinitiate_handshake(&mut self) -> Result<Vec<TunnelAction>, TunnelError> {
        self.engine
            .format_handshake_initiation(true)
            .map(|packet| self.collect_result(TunnResult::WriteToNetwork(packet.into())))
            .unwrap_or_else(|| Ok(Vec::new()))
    }

    /// Encrypt one complete inner IP packet. Transport packets are padded to a
    /// 16-byte plaintext boundary before the protocol engine encrypts them.
    pub fn send_ip_packet(&mut self, packet: &[u8]) -> Result<Vec<TunnelAction>, TunnelError> {
        if packet.is_empty() {
            return Err(TunnelError::EmptyPacket);
        }
        if packet.len() > self.mtu {
            return Err(TunnelError::PacketTooLarge);
        }
        if self.emitted_data_messages >= MAX_DATA_MESSAGES {
            return Err(TunnelError::MessageLimit);
        }
        if self.engine.defer_outbound() {
            return Err(TunnelError::PeerBackoff);
        }
        let padded_len = packet.len().div_ceil(16) * 16;
        let mut padded = Packet::default();
        padded.buf_mut().reserve(padded_len);
        padded.buf_mut().extend_from_slice(packet);
        padded.buf_mut().resize(padded_len, 0);
        let result = self.engine.handle_outgoing_packet(padded);
        result
            .map(|packet| self.collect_result(TunnResult::WriteToNetwork(packet)))
            .unwrap_or_else(|| Ok(Vec::new()))
    }

    /// Process one UDP datagram from the peer endpoint, then drain packets
    /// queued by a completed handshake.
    pub fn receive_datagram(
        &mut self,
        source: Option<SocketAddr>,
        datagram: &[u8],
    ) -> Result<Vec<TunnelAction>, TunnelError> {
        self.receive_datagram_with_authentication(source, datagram)
            .map(|received| received.actions)
    }

    pub fn receive_datagram_with_authentication(
        &mut self,
        source: Option<SocketAddr>,
        datagram: &[u8],
    ) -> Result<ReceivedDatagram, TunnelError> {
        let wire_reserved = extract_wire_reserved(datagram)?;
        if !reserved_matches(wire_reserved, self.reserved) {
            return Err(TunnelError::InvalidWirePacket);
        }
        check_wire_datagram(datagram)?;
        let mut packet = Packet::copy_from(datagram);
        if wire_reserved != [0; 3] {
            packet.buf_mut()[1..4].copy_from_slice(&[0; 3]);
        }
        self.receive_prepared_packet(source, packet)
    }
    fn receive_prepared_packet(
        &mut self,
        source: Option<SocketAddr>,
        datagram: Packet,
    ) -> Result<ReceivedDatagram, TunnelError> {
        let observed_source = source.is_some();
        let source = source.unwrap_or(SocketAddr::V4(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::UNSPECIFIED,
            0,
        )));
        self.rate_limiter.try_reset_count();
        let verified = self.rate_limiter.verify_packet(source, datagram);
        match verified {
            Ok(packet) => {
                if !observed_source
                    && matches!(&packet, WgKind::HandshakeInit(_) | WgKind::HandshakeResp(_))
                    && !self.unknown_source_handshakes.allow()
                {
                    return Err(TunnelError::RateLimited);
                }
                self.handle_verified_packet(packet)
            }
            // A cookie tied to the sentinel cannot prove possession of a
            // real source address. Opaque carriers fail closed under load.
            Err(TunnResult::WriteToNetwork(_)) if !observed_source => Err(TunnelError::RateLimited),
            Err(TunnResult::WriteToNetwork(cookie)) => Ok(ReceivedDatagram {
                actions: self.collect_result(TunnResult::WriteToNetwork(cookie))?,
                authenticated: false,
                authenticated_data: false,
            }),
            Err(_) => Err(TunnelError::InvalidWirePacket),
        }
    }

    fn handle_verified_packet(&mut self, packet: WgKind) -> Result<ReceivedDatagram, TunnelError> {
        let is_response = matches!(&packet, WgKind::HandshakeResp(_));
        let is_cookie = matches!(&packet, WgKind::CookieReply(_));
        let is_data = matches!(&packet, WgKind::Data(_));
        let result = self.engine.handle_incoming_packet(packet);
        let authenticated = match &result {
            TunnResult::WriteToNetwork(WgKind::HandshakeResp(_) | WgKind::Data(_)) => !is_cookie,
            TunnResult::WriteToTunnel(_) => true,
            _ => false,
        };
        let authenticated_data = is_data && matches!(&result, TunnResult::WriteToTunnel(_));
        let mut actions = self.collect_result(result)?;
        if is_response {
            let queued = self.engine.drain_queued_packets();
            for (count, packet) in queued.into_iter().enumerate() {
                if count >= MAX_DRAIN_RESULTS {
                    return Err(TunnelError::DrainLimit);
                }
                actions.extend(self.collect_result(TunnResult::WriteToNetwork(packet))?);
            }
        }
        Ok(ReceivedDatagram {
            actions,
            authenticated,
            authenticated_data,
        })
    }

    pub fn time_since_last_handshake(&self) -> Option<Duration> {
        self.engine.time_since_last_handshake()
    }

    pub fn time_since_last_authenticated_keepalive(&self) -> Option<Duration> {
        self.engine.time_since_last_authenticated_keepalive()
    }

    pub fn timer_phase(&self) -> (PeerTimerPhase, &'static str) {
        self.engine.timer_phase()
    }

    #[cfg(test)]
    pub(crate) fn advance_clock_for_test(&mut self, delta: Duration) {
        self.engine.advance_clock_for_test(delta);
    }

    fn collect_result(&mut self, result: TunnResult) -> Result<Vec<TunnelAction>, TunnelError> {
        match result {
            TunnResult::Done => Ok(Vec::new()),
            TunnResult::Err(_) => Err(TunnelError::Engine),
            TunnResult::WriteToNetwork(packet) => {
                if matches!(&packet, WgKind::Data(_)) {
                    if self.emitted_data_messages >= MAX_DATA_MESSAGES {
                        return Err(TunnelError::MessageLimit);
                    }
                    self.emitted_data_messages += 1;
                }
                let mut packet: Packet = packet.into();
                apply_wire_reserved(packet.buf_mut(), self.reserved);
                Ok(vec![TunnelAction::SendNetwork(owned_packet(packet))])
            }
            TunnResult::WriteToTunnel(packet) if packet.is_empty() => Ok(Vec::new()),
            TunnResult::WriteToTunnel(packet) => {
                let (packet, source) = packet
                    .try_into_ip()
                    .map_err(|_| TunnelError::InvalidWirePacket)?;
                Ok(vec![TunnelAction::ReceiveIp {
                    packet: owned_packet(packet),
                    source,
                }])
            }
        }
    }
}
