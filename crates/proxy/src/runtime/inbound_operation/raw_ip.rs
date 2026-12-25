//! Neutral raw-IP-over-datagram listener. Protocols own authentication and
//! packet codecs; this module owns socket, stack, route, and task lifetime.

mod children;
mod icmp;
#[cfg(feature = "peer-raw-ip-runtime")]
mod lifecycle;
mod limits;
pub(crate) use limits::RawIpSourceLimits;
pub(crate) mod native_obligations;
mod observation;
#[cfg(feature = "peer-raw-ip-runtime")]
mod outer;
mod route;
mod run;
#[cfg(feature = "peer-raw-ip-runtime")]
mod socket;
#[cfg(feature = "peer-raw-ip-runtime")]
pub(crate) mod source;
mod stack_tasks;
mod statistics;
#[cfg(test)]
#[path = "raw_ip/tests/udp_input.rs"]
pub(crate) mod udp_input;
#[cfg(feature = "peer-raw-ip-runtime")]
mod wire;
pub(in crate::runtime) use run::run;
pub(crate) mod tasks;
mod tcp;

#[cfg(feature = "peer-raw-ip-runtime")]
use std::{
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicBool, Ordering},
};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::sync::{mpsc, watch};
use zero_engine::EngineError;

#[cfg(feature = "peer-raw-ip-runtime")]
use crate::runtime::raw_ip::{EndpointPacket, RawIpWireCarrier, SharedRawIpDevice};
use crate::runtime::route_runtime::InboundListenerRuntime;
pub(crate) use icmp::IcmpEchoRelay;

#[cfg(feature = "peer-raw-ip-runtime")]
pub(crate) enum RawIpInboundAction {
    SendNetwork(zero_traits::PacketBuffer),
    ReceiveIp(zero_traits::PacketBuffer),
}

#[cfg(feature = "peer-raw-ip-runtime")]
pub(crate) struct RawIpInboundDispatch {
    pub(crate) peer_index: Option<usize>,
    pub(crate) authenticated: bool,
    pub(crate) authenticated_data: bool,
    pub(crate) actions: Vec<RawIpInboundAction>,
    /// Opaque device fact; runtime does not reimplement protocol source validation.
    pub(crate) source_rejected_packets: u64,
}

#[cfg(feature = "peer-raw-ip-runtime")]
pub(crate) trait RawIpInboundDevice: Send {
    fn packet_memory_layout(
        &self,
    ) -> Option<zero_platform_tokio::contract::packet::PacketMemoryLayout> {
        None
    }

    fn receive_datagram_owned(
        &mut self,
        _source: Option<SocketAddr>,
        packet: zero_traits::PacketBuffer,
        _decode: zero_tun::packet_memory::NativeReadBuffer,
        control: zero_traits::PacketBuffer,
        _memory: &zero_tun::packet_memory::PacketDatagramWorkspaces,
    ) -> crate::runtime::raw_ip::OwnedWireResult<RawIpInboundDispatch> {
        crate::runtime::raw_ip::OwnedWireResult::unsupported(Some(packet), control)
    }
    fn prepare_datagram_owned(
        &mut self,
        source: Option<SocketAddr>,
        packet: zero_traits::PacketBuffer,
        decode: zero_tun::packet_memory::NativeReadBuffer,
        control: zero_traits::PacketBuffer,
        memory: &zero_tun::packet_memory::PacketDatagramWorkspaces,
    ) -> crate::runtime::raw_ip::OwnedWireResult<
        crate::runtime::raw_ip::PreparedWireReceive<RawIpInboundDispatch>,
    > {
        self.receive_datagram_owned(source, packet, decode, control, memory)
            .map(crate::runtime::raw_ip::PreparedWireReceive::Complete)
    }
    fn commit_prepared_datagram(
        &mut self,
        _data: &crate::runtime::raw_ip::PreparedWireData,
        _source: Option<SocketAddr>,
    ) -> Result<(), EngineError> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "codec has no prepared Data operation",
        )
        .into())
    }
    fn send_ip_packet_owned(
        &mut self,
        _peer: usize,
        packet: zero_traits::PacketBuffer,
        control: zero_traits::PacketBuffer,
        _memory: &zero_tun::packet_memory::PacketDatagramWorkspaces,
    ) -> crate::runtime::raw_ip::OwnedWireResult<Vec<RawIpInboundAction>> {
        crate::runtime::raw_ip::OwnedWireResult::unsupported(Some(packet), control)
    }
    fn tick_peer_owned(
        &mut self,
        _peer: usize,
        control: zero_traits::PacketBuffer,
        _memory: &zero_tun::packet_memory::PacketDatagramWorkspaces,
    ) -> crate::runtime::raw_ip::OwnedWireResult<Vec<RawIpInboundAction>> {
        crate::runtime::raw_ip::OwnedWireResult::unsupported(None, control)
    }
    fn initiate_handshake_peer_owned(
        &mut self,
        _peer: usize,
        control: zero_traits::PacketBuffer,
        _memory: &zero_tun::packet_memory::PacketDatagramWorkspaces,
    ) -> crate::runtime::raw_ip::OwnedWireResult<Vec<RawIpInboundAction>> {
        crate::runtime::raw_ip::OwnedWireResult::unsupported(None, control)
    }
    /// Actual protocol-owned pending inner payloads, not timer/key metadata.
    /// An implementation without a complete observation cannot ACK idle.
    fn quiescent(&self) -> bool {
        false
    }

    /// Protocol-owned assigned addresses, distinct from AllowedIPs prefixes.
    fn is_local_address(&self, _address: IpAddr) -> bool {
        false
    }
    fn peer_identity(&self, _peer: usize) -> Option<String> {
        None
    }
    /// Only an authenticated protocol-owned source observation may seed roaming
    /// continuity after the original listener has actually closed.
    fn authenticated_endpoint(&self, _peer: usize) -> Option<SocketAddr> {
        None
    }
    fn generation(&self) -> u64 {
        0
    }
    fn mtu(&self) -> u16;
    fn peer_count(&self) -> usize;
    fn peer_for_destination(&self, destination: IpAddr) -> Option<usize>;
    fn timer_schedule(&self, _peer: usize) -> crate::runtime::raw_ip::timer::TimerSchedule {
        crate::runtime::raw_ip::timer::TimerSchedule::Polling
    }
    fn handshake_age(&self, _peer: usize) -> Option<Duration> {
        None
    }
    fn observe_peer_timer(
        &self,
        _peer: usize,
        _slots: &mut [(u64, crate::runtime::raw_ip::timer::PeerRecovery)],
        _seed: bool,
    ) -> Option<crate::runtime::raw_ip::timer::PeerTransition> {
        None
    }
}

pub(crate) struct PacketSourceContext {
    pub original: PacketSourceOriginal,
    children: children::RawIpChildren,
    pub(super) tun: Option<crate::inbound::tun::TunIngressOptions>,
}
pub(crate) enum PacketSourceOriginal {
    Listener(zero_platform_tokio::controlled_datagram::listener::DatagramListenerIdentity),
    Device(zero_platform_tokio::contract::component::PacketDeviceIdentity),
}
pub(crate) struct PreparedDevicePacketSource {
    instance: zero_core::component::ComponentInstanceId,
    scope: zero_platform_tokio::contract::scope::TaskScopeIdentity,
    children: children::RawIpChildren,
}
impl PreparedDevicePacketSource {
    pub(crate) fn complete_tun(
        self,
        actual: &zero_platform_tokio::controlled_carrier::PacketProviderRegistration,
        options: crate::inbound::tun::TunIngressOptions,
    ) -> Result<PacketSourceContext, EngineError> {
        let mut source = self.complete(actual)?;
        source.tun = Some(options);
        Ok(source)
    }
    /// Complete only from the concrete acquired host provider; cold preparation
    /// cannot mint a PacketDeviceIdentity, native controller or device grant.
    pub(crate) fn complete(
        self,
        actual: &zero_platform_tokio::controlled_carrier::PacketProviderRegistration,
    ) -> Result<PacketSourceContext, EngineError> {
        if actual.instance() != self.instance
            || !actual.device().scope().same_scope(&self.scope)
            || !actual.driver().scope_identity().same_scope(&self.scope)
        {
            return Err(std::io::Error::other(
                "device source differs from its actual cold host instance/Scope",
            )
            .into());
        }
        Ok(PacketSourceContext {
            original: PacketSourceOriginal::Device(actual.device().clone()),
            children: self.children,
            tun: None,
        })
    }
}
impl PacketSourceContext {
    /// Install every child responsibility before the main driver snapshots the
    /// original owner. This acquires no device/native IO and starts no task.
    pub(crate) fn prepare_device_source(
        context: &crate::runtime::inbound_owners::InboundInstallContext,
    ) -> Result<PreparedDevicePacketSource, EngineError> {
        let mut children = children::RawIpChildren::device(context.raw_source_limits()?);
        children.install(context)?;
        Ok(PreparedDevicePacketSource {
            instance: context.owner().identity(),
            scope: context.tasks().peer_registrar().scope_identity(),
            children,
        })
    }

    #[cfg(test)]
    pub(crate) fn device_task_limit() -> usize {
        RawIpSourceLimits::default()
            .task_limit(true)
            .expect("default Source task composition")
    }
    pub(in crate::runtime) fn install(
        context: &crate::runtime::inbound_owners::InboundInstallContext,
        original: zero_platform_tokio::controlled_datagram::listener::DatagramListenerIdentity,
    ) -> Result<Self, EngineError> {
        let mut children = children::RawIpChildren::new(context.raw_source_limits()?);
        children.install(context)?;
        Ok(Self {
            original: PacketSourceOriginal::Listener(original),
            children,
            tun: None,
        })
    }
}
#[cfg(feature = "peer-raw-ip-runtime")]
pub(crate) struct RawIpInboundEndpoint {
    pub(crate) packets: mpsc::Receiver<EndpointPacket>,
    pub(crate) peers: watch::Receiver<Arc<EndpointPeerState>>,
    pub(crate) lease: Arc<AtomicBool>,
}

#[cfg(feature = "peer-raw-ip-runtime")]
type OuterMemoryLimits = Vec<Option<Arc<[Arc<[std::num::NonZeroUsize]>]>>>;
#[cfg(feature = "peer-raw-ip-runtime")]
pub(crate) struct EndpointPeerState {
    pub(crate) revision: u64,
    pub(crate) network_generation: u64,
    pub(crate) devices: Vec<Arc<SharedRawIpDevice>>,
    pub(crate) initial_endpoints: Vec<Option<SocketAddr>>,
    pub(crate) prepared_outer: Vec<Option<crate::adapters::devices::PreparedDevicePacketPath>>,
    pub(crate) outer_memory: OuterMemoryLimits,
}

#[cfg(feature = "peer-raw-ip-runtime")]
impl Drop for RawIpInboundEndpoint {
    fn drop(&mut self) {
        self.lease.store(false, Ordering::Release);
    }
}

#[cfg(all(test, feature = "peer-raw-ip-runtime"))]
pub(crate) use lifecycle::retained_endpoint as retained_endpoint_for_test;

#[cfg(test)]
#[path = "raw_ip/tests/tcp_input.rs"]
pub(crate) mod tcp_input;
