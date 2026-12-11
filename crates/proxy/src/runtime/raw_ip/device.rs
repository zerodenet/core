//! Shared raw-IP peer device for active TCP and UDP stacks.

mod completion;
mod driver;
mod endpoint;
mod health;
mod maintenance;
mod quiescence;
mod returns;
mod session_tcp;
mod session_udp;
mod standard;
pub(crate) use standard::PacketFlowBorrow;
mod standard_packet;
pub(crate) use returns::ReturnSource;
pub(crate) use standard_packet::PacketSubmission;
#[cfg(test)]
mod tests;
mod wire;
pub(crate) use wire::{PendingNativeWire, WireRebindRequest, WireStackRecipe};
mod workers;

use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use tokio::sync::{mpsc, watch};
use zero_api::OutboundDeviceHealthSnapshot;
use zero_engine::EngineError;
#[cfg(test)]
use zero_platform_tokio::TokioDatagramSocket;
#[cfg(test)]
use zero_stack::UserTcpStream;
use zero_stack::{client_udp::ClientUdpStack, ClientTcpStack, FragmentReassembler};

#[cfg(test)]
use super::DirectRawIpWireCarrier;
use super::{RawIpTunnel, RawIpWireCarrier};
use driver::{run_device, Device};
pub(crate) use endpoint::{EndpointPacket, EndpointStackOwner, EndpointStackRecipe};
use health::DeviceHealth;
pub(crate) use returns::{PacketReturnTotals, PacketReturns};

mod forwarded;
use forwarded::ForwardedPacketBatch;
pub(super) struct ForwardedPackets {
    return_channel: zero_stack::packet_output::PacketSender,
    packets: ForwardedPacketBatch,
    observer: Option<Arc<dyn zero_traits::IoObserver>>,
}

pub(crate) struct SharedRawIpDevice {
    pub(crate) incarnation: u64,
    udp: ClientUdpStack,
    tcp: Arc<ClientTcpStack>,
    forwarded_packets: mpsc::Sender<ForwardedPackets>,
    returns: Arc<PacketReturns>,
    closed: Arc<AtomicBool>,
    health: Arc<Mutex<DeviceHealth>>,
    retired: AtomicBool,
    ready: watch::Receiver<Option<Result<(), String>>>,
    rehandshake_tx: Option<watch::Sender<u64>>,
    transition: Option<(String, zero_engine::EndpointTransitionReporter)>,
    task: Arc<workers::DeviceWorkers>,
    carrier: Option<wire::Carrier>,
    packet_wire_memory: Option<zero_stack::packet_output::memory::PacketWireMemory>,
}

impl SharedRawIpDevice {
    #[cfg(test)]
    pub(crate) fn test_original_worker_witnesses(
        &self,
    ) -> Vec<zero_platform_tokio::contract::scope::TaskJoinWitness> {
        self.task.test_original_witnesses()
    }

    #[cfg(test)]
    pub(crate) fn test_original_driver_witness(
        &self,
    ) -> Option<zero_platform_tokio::contract::scope::TaskJoinWitness> {
        self.task.driver_witness()
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(crate) fn is_usable(&self) -> bool {
        !self.retired.load(Ordering::Acquire) && !self.is_closed()
    }

    /// Signals a wire-backed standalone device driver to immediately initiate a fresh handshake.
    pub(crate) fn trigger_rehandshake(&self) -> bool {
        let Some(tx) = &self.rehandshake_tx else {
            return false;
        };
        if !self.is_usable() {
            return false;
        }
        tx.send_modify(|gen| {
            *gen = gen.wrapping_add(1);
        });
        true
    }

    pub(crate) fn report_transition(
        &self,
        state: zero_api::EndpointRuntimeState,
        health: zero_api::EndpointHealthState,
        reason: &str,
        detail: serde_json::Value,
    ) {
        if let Some((endpoint_id, reporter)) = &self.transition {
            reporter.report(endpoint_id, state, health, reason, detail);
        }
    }

    pub(crate) fn set_local_addresses(
        &self,
        local_addresses: Vec<IpAddr>,
    ) -> Result<(), EngineError> {
        self.tcp
            .set_local_addresses(local_addresses.clone())
            .map_err(stack_tcp_error)?;
        self.udp
            .set_local_addresses(local_addresses)
            .map_err(stack_udp_error)?;
        Ok(())
    }

    pub(crate) async fn wait_ready(&self) -> Result<(), EngineError> {
        tokio::time::timeout(Duration::from_secs(5), self.wait_ready_result())
            .await
            .map_err(|_| {
                EngineError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "raw-IP device readiness timed out",
                ))
            })?
    }

    pub(crate) async fn wait_logical_wire_ready(
        &self,
        carrier: &super::RegisteredProxiedRawIpWireCarrier,
    ) -> Result<(), EngineError> {
        // The wire readiness deadline starts after the real carrier setup.
        // A failure or early wire exit is still visible during that setup.
        tokio::select! {
            result = self.wait_ready_result() => result,
            () = carrier.wait_initialized() => self.wait_ready().await,
        }
    }

    async fn wait_ready_result(&self) -> Result<(), EngineError> {
        let mut ready = self.ready.clone();
        loop {
            if let Some(result) = ready.borrow_and_update().clone() {
                return result.map_err(|error| EngineError::Io(std::io::Error::other(error)));
            }
            ready.changed().await.map_err(|_| {
                EngineError::Io(std::io::Error::other("raw-IP device stopped before ready"))
            })?;
        }
    }

    pub(crate) fn close_now(&self) {
        self.retired.store(true, Ordering::Release);
        self.closed.store(true, Ordering::Release);
        if let Some(carrier) = &self.carrier {
            drop(carrier.stop_background());
        }
        self.tcp.revoke();
        self.udp.shutdown();
        self.task.abort();
        self.returns.clear();
    }

    pub(crate) fn health_snapshot(
        &self,
        tag: String,
        peer_index: usize,
    ) -> OutboundDeviceHealthSnapshot {
        let mut snapshot = self
            .health
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .snapshot(tag, peer_index, self.is_closed());
        snapshot.diagnostics = Some(self.diagnostics_snapshot());
        snapshot
    }

    #[cfg(test)]
    pub(crate) fn forward_packets(
        &self,
        packets: &mut Vec<zero_traits::PacketBuffer>,
        source: IpAddr,
        ingress_id: u64,
        replies: zero_stack::packet_output::PacketSender,
        observer: Option<Arc<dyn zero_traits::IoObserver>>,
        conversation: Option<zero_stack::packet::PacketConversationKey>,
    ) -> std::io::Result<()> {
        if !self.is_usable() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "raw-IP device closed",
            ));
        }
        // Raw packet return subscriptions are another transferred-user lane;
        // they do not inherit the PacketTcpOperation's caller/view token.
        if let Some(users) = self.task.flow_users() {
            users.mark_unaccounted();
        }
        let permit = self
            .forwarded_packets
            .try_reserve()
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        let return_channel = replies.clone();
        self.returns.register_observed(
            source,
            ingress_id,
            replies,
            observer.clone(),
            conversation,
        )?;
        permit.send(ForwardedPackets {
            packets: ForwardedPacketBatch::Legacy(std::mem::take(packets)),
            observer,
            return_channel,
        });
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn bind_udp(
        &self,
        local_ip: IpAddr,
    ) -> Result<zero_stack::client_udp::ClientUdpSocket, zero_stack::client_udp::ClientUdpStackError>
    {
        if self.retired.load(Ordering::Acquire) || self.is_closed() {
            return Err(zero_stack::client_udp::ClientUdpStackError::OutboundClosed);
        }
        self.bind_udp_observed(local_ip, None)
    }

    #[cfg(test)]
    pub(crate) fn bind_udp_observed(
        &self,
        local_ip: IpAddr,
        observer: Option<Arc<dyn zero_traits::IoObserver>>,
    ) -> Result<zero_stack::ClientUdpSocket, zero_stack::ClientUdpStackError> {
        if !self.is_usable() {
            return Err(zero_stack::ClientUdpStackError::OutboundClosed);
        }
        if let Some(users) = self.task.flow_users() {
            users.mark_unaccounted();
        }
        self.udp.bind_observed(local_ip, observer)
    }

    #[cfg(test)]
    pub(crate) async fn open_tcp_observed(
        &self,
        local_ip: IpAddr,
        destination: SocketAddr,
        observer: Option<Arc<dyn zero_traits::IoObserver>>,
    ) -> Result<UserTcpStream, zero_stack::ClientTcpStackError> {
        if let Some(users) = self.task.flow_users() {
            users.mark_unaccounted();
        }
        self.open_tcp_for_flow(local_ip, destination, observer, None)
            .await
    }
    #[cfg(test)]
    pub(crate) fn spawn_packet_worker(
        &self,
        worker: std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), EngineError>> + Send + 'static>,
        >,
    ) -> Result<(), EngineError> {
        self.task.spawn_packet_worker(worker)
    }
    #[cfg(test)]
    pub(crate) fn flow_users(&self) -> Option<Arc<crate::runtime::packet_flow::FlowUsers>> {
        self.task.flow_users()
    }
    #[cfg(test)]
    pub(crate) async fn open_tcp_for_flow(
        &self,
        local_ip: IpAddr,
        destination: SocketAddr,
        observer: Option<Arc<dyn zero_traits::IoObserver>>,
        user: Option<&crate::runtime::packet_flow::FlowUser>,
    ) -> Result<UserTcpStream, zero_stack::ClientTcpStackError> {
        if !self.is_usable() {
            return Err(zero_stack::ClientTcpStackError::OutboundClosed);
        }
        match (self.task.flow_users(), user) {
            (Some(users), Some(user)) if !users.validates(user) => {
                return Err(zero_stack::ClientTcpStackError::OutboundClosed)
            }
            (Some(users), None) => users.mark_unaccounted(),
            (None, Some(_)) => return Err(zero_stack::ClientTcpStackError::OutboundClosed),
            _ => {}
        }
        self.tcp
            .connect_observed(local_ip, destination, observer)
            .await
    }
}

impl Drop for SharedRawIpDevice {
    fn drop(&mut self) {
        self.close_now();
    }
}

#[derive(Debug)]
enum StackConstructionError {
    Udp(zero_stack::client_udp::ClientUdpStackError),
    Tcp(zero_stack::ClientTcpStackError),
}
impl std::fmt::Display for StackConstructionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Udp(error) => write!(f, "raw-IP UDP stack: {error:?}"),
            Self::Tcp(error) => write!(f, "raw-IP TCP stack: {error:?}"),
        }
    }
}
impl std::error::Error for StackConstructionError {}
fn stack_udp_error(error: zero_stack::client_udp::ClientUdpStackError) -> EngineError {
    EngineError::Io(std::io::Error::other(StackConstructionError::Udp(error)))
}
fn stack_tcp_error(error: zero_stack::ClientTcpStackError) -> EngineError {
    EngineError::Io(std::io::Error::other(StackConstructionError::Tcp(error)))
}
