mod owned;
pub(crate) use owned::{OwnedWireFailure, OwnedWireResult, PreparedWireData, PreparedWireReceive};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use zero_engine::EngineError;

pub(crate) enum RawIpAction {
    SendNetwork(zero_traits::PacketBuffer),
    ReceiveIp {
        packet: zero_traits::PacketBuffer,
        source: IpAddr,
    },
}

pub(crate) trait RawIpTunnel: Send {
    fn initiate_handshake_owned(
        &mut self,
        control: zero_traits::PacketBuffer,
        _memory: &zero_tun::packet_memory::PacketDatagramWorkspaces,
    ) -> OwnedWireResult<Vec<RawIpAction>> {
        OwnedWireResult::unsupported(None, control)
    }
    fn reinitiate_handshake_owned(
        &mut self,
        control: zero_traits::PacketBuffer,
        memory: &zero_tun::packet_memory::PacketDatagramWorkspaces,
    ) -> OwnedWireResult<Vec<RawIpAction>> {
        self.initiate_handshake_owned(control, memory)
    }
    fn send_ip_packet_owned(
        &mut self,
        packet: zero_traits::PacketBuffer,
        control: zero_traits::PacketBuffer,
        _memory: &zero_tun::packet_memory::PacketDatagramWorkspaces,
    ) -> OwnedWireResult<Vec<RawIpAction>> {
        OwnedWireResult::unsupported(Some(packet), control)
    }
    fn receive_datagram_owned(
        &mut self,
        _source: Option<SocketAddr>,
        datagram: zero_traits::PacketBuffer,
        _decode: zero_tun::packet_memory::NativeReadBuffer,
        control: zero_traits::PacketBuffer,
        _memory: &zero_tun::packet_memory::PacketDatagramWorkspaces,
    ) -> OwnedWireResult<(Vec<RawIpAction>, bool)> {
        OwnedWireResult::unsupported(Some(datagram), control)
    }
    fn prepare_datagram_owned(
        &mut self,
        source: Option<SocketAddr>,
        datagram: zero_traits::PacketBuffer,
        decode: zero_tun::packet_memory::NativeReadBuffer,
        control: zero_traits::PacketBuffer,
        memory: &zero_tun::packet_memory::PacketDatagramWorkspaces,
    ) -> OwnedWireResult<PreparedWireReceive<(Vec<RawIpAction>, bool)>> {
        self.receive_datagram_owned(source, datagram, decode, control, memory)
            .map(PreparedWireReceive::Complete)
    }
    fn commit_prepared_datagram(&mut self, _data: &PreparedWireData) -> Result<(), EngineError> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "codec has no prepared Data operation",
        )
        .into())
    }
    fn tick_owned(
        &mut self,
        control: zero_traits::PacketBuffer,
        _memory: &zero_tun::packet_memory::PacketDatagramWorkspaces,
    ) -> OwnedWireResult<Vec<RawIpAction>> {
        OwnedWireResult::unsupported(None, control)
    }
    /// The actual protocol queue only; unknown legacy tunnels cannot ACK idle.
    fn quiescent(&self) -> bool {
        false
    }
    fn initiate_handshake(&mut self) -> Result<Vec<RawIpAction>, EngineError>;
    fn send_ip_packet(&mut self, packet: &[u8]) -> Result<Vec<RawIpAction>, EngineError>;
    fn receive_datagram(
        &mut self,
        source: Option<SocketAddr>,
        datagram: &[u8],
    ) -> Result<Vec<RawIpAction>, EngineError>;
    fn receive_datagram_with_authentication(
        &mut self,
        source: Option<SocketAddr>,
        datagram: &[u8],
    ) -> Result<(Vec<RawIpAction>, bool), EngineError> {
        self.receive_datagram(source, datagram)
            .map(|actions| (actions, false))
    }
    fn tick(&mut self) -> Result<Vec<RawIpAction>, EngineError>;
    /// A protocol may park its timer when only I/O can revive its state.
    /// This must not suppress pending keepalive, retry or key-expiry work.
    fn timer_enabled(&self) -> bool {
        true
    }
    /// Parking affects the protocol timer, not I/O or resource maintenance.
    /// Legacy implementations retain their polling cadence until they provide
    /// their own deadline. Recompute after every protocol state transition.
    fn timer_schedule(&self) -> super::timer::TimerSchedule {
        if self.timer_enabled() {
            super::timer::TimerSchedule::Polling
        } else {
            super::timer::TimerSchedule::Parked
        }
    }
    fn allows_source(&self, source: IpAddr) -> bool;
    fn time_since_last_handshake(&self) -> Option<Duration> {
        None
    }
    fn time_since_last_authenticated_keepalive(&self) -> Option<Duration> {
        None
    }
    fn timer_phase(&self) -> Option<(&'static str, &'static str)> {
        None
    }
    fn timer_snapshot(&self) -> Option<super::timer::PeerTimerSnapshot> {
        None
    }
}

pub(crate) struct RawIpPeerPlan {
    pub(crate) peer_index: usize,
    pub(crate) local_ip: IpAddr,
}

pub(crate) trait RawIpOutboundPlan: Send + Sync {
    fn peer_identity(&self, _peer: usize) -> Option<std::sync::Arc<str>> {
        None
    }
    fn is_local_address(&self, _address: IpAddr) -> bool {
        false
    }
    fn peer_for_target(&self, target: IpAddr) -> Result<RawIpPeerPlan, EngineError>;
    fn build_tunnel(&self, peer_index: usize) -> Result<Box<dyn RawIpTunnel>, EngineError>;
}
