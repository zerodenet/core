//! Unified runtime boundary for managed L3 raw-IP endpoints.
//!
//! Owns the protocol-neutral endpoint stack, logical packet workspaces,
//! carrier origin registration, endpoint traffic staging/publication, outbound
//! `EndpointPacket` observer accounting, inner IP single-counting, and outer
//! carrier instrumentation. Protocol adapters compose this boundary instead of
//! re-implementing endpoint meters, packet observers, or workspace ownership.

use std::{
    future::Future,
    io,
    net::IpAddr,
    sync::{atomic::Ordering, Arc, OnceLock},
};

use tokio::sync::{mpsc, watch};
use zero_api::TrafficPlane;
use zero_core::component::ComponentInstanceId;
use zero_platform_tokio::{
    contract::{
        component::{
            GrantedLogicalPacketWorkspaces, PacketDeviceIdentity, ResourceAccess,
            ResourceDeclaration,
        },
        lifecycle::{BuildError, CloseReport},
        scope::{TaskScopeIdentity, WeakTaskRegistrar},
        CancellationToken, ChannelError, Impact, Reason, Stage,
    },
    controlled_carrier::{CarrierOrigin, LogicalPacketProviderRegistration},
};

use super::{
    EndpointPacket, EndpointStackOwner, EndpointStackRecipe, ObservedOuterStream,
    RawIpStackOptions, RawIpTraffic, ResilientEndpointUdpSocket, SharedRawIpDevice,
};
use crate::component::background::BackgroundNetwork;

const ENDPOINT_OUTBOUND_QUEUE_CAP: usize = 256;
const LOGICAL_PACKET_WORKSPACE_BYTES: usize = 65_536;

/// Neutral runtime boundary shared across an L3 endpoint's outbound pump,
/// inbound packet delivery, and outer carrier sockets/streams.
#[derive(Clone)]
pub(crate) struct RawIpEndpointBoundary {
    traffic: RawIpTraffic,
}

impl RawIpEndpointBoundary {
    pub(crate) fn new(traffic: RawIpTraffic) -> Self {
        Self { traffic }
    }

    /// Drives the outbound client-stack IP packet channel into the protocol
    /// tunnel while uniformly enforcing cancellation, `pkt.observer` role
    /// accounting, and single-counted endpoint/global `Inner` TX accounting.
    pub(crate) async fn pump_outbound_packets<F, Fut, E>(
        &self,
        cancel: CancellationToken,
        mut endpoint_rx: mpsc::Receiver<EndpointPacket>,
        mut submit: F,
    ) where
        F: FnMut(Vec<u8>) -> Fut,
        Fut: Future<Output = Result<(), E>>,
    {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                maybe_pkt = endpoint_rx.recv() => {
                    let Some(pkt) = maybe_pkt else { break };
                    if pkt.closed.load(Ordering::Acquire) {
                        if let Some(observer) = pkt.observer {
                            observer.dropped_reason(zero_traits::PacketDropReason::QueueClosed);
                        }
                        continue;
                    }
                    let len = pkt.packet.len();
                    match submit(pkt.packet.to_vec()).await {
                        Ok(()) => {
                            self.traffic.tx(TrafficPlane::Inner, len);
                            if let Some(observer) = pkt.observer {
                                observer.sent(len);
                            }
                        }
                        Err(_) => {
                            if let Some(observer) = pkt.observer {
                                observer.dropped_reason(zero_traits::PacketDropReason::QueueClosed);
                            }
                            break;
                        }
                    }
                }
            }
        }
    }

    /// Submits an inbound-stack response IP packet into the protocol tunnel and
    /// records endpoint/global `Inner` TX once on acceptance.
    pub(crate) async fn submit_inbound_response<F, Fut, E>(
        &self,
        packet: Vec<u8>,
        submit: F,
    ) -> Result<(), E>
    where
        F: FnOnce(Vec<u8>) -> Fut,
        Fut: Future<Output = Result<(), E>>,
    {
        let len = packet.len();
        submit(packet).await?;
        self.traffic.tx(TrafficPlane::Inner, len);
        Ok(())
    }

    /// Records a decrypted, authenticated inner IP packet once on endpoint and
    /// global counters, updates device liveness, delivers it to active outbound
    /// client stacks first, and returns any unconsumed packet for inbound routing.
    pub(crate) async fn deliver_inbound_ip(
        &self,
        device: &SharedRawIpDevice,
        packet: zero_traits::PacketBuffer,
    ) -> Option<zero_traits::PacketBuffer> {
        self.traffic.rx(TrafficPlane::Inner, packet.len(), false);
        device.observe_authenticated_packet();
        device.deliver_decrypted_owned(packet, false).await.err()
    }

    /// Binds a host-managed dual-stack outer UDP socket with built-in transient
    /// error resilience and `TrafficPlane::Outer` accounting.
    pub(crate) async fn bind_outer_udp(
        &self,
        network: Option<&BackgroundNetwork>,
        bind_port: u16,
    ) -> io::Result<ResilientEndpointUdpSocket> {
        ResilientEndpointUdpSocket::bind(network, bind_port, self.traffic.clone()).await
    }

    /// Wraps an outer carrier stream (TCP/TLS) with `TrafficPlane::Outer`
    /// byte accounting.
    pub(crate) fn wrap_outer_stream<S>(&self, stream: S) -> ObservedOuterStream<S> {
        ObservedOuterStream::new(stream, self.traffic.clone())
    }
}

/// Parameters required to start a [`ManagedRawIpEndpoint`].
pub(crate) struct ManagedRawIpEndpointStart<'a> {
    pub(crate) tag: &'a str,
    pub(crate) candidate_config: Option<&'a zero_config::RuntimeConfig>,
    pub(crate) network: Option<&'a BackgroundNetwork>,
    pub(crate) placeholder_addrs: Vec<IpAddr>,
    pub(crate) mtu: u16,
    pub(crate) stack_options: RawIpStackOptions,
    pub(crate) instance: ComponentInstanceId,
    pub(crate) scope: TaskScopeIdentity,
    pub(crate) cancel: CancellationToken,
    pub(crate) resources: &'a dyn ResourceAccess,
    pub(crate) deadline: tokio::time::Instant,
}

/// Live handles returned by [`ManagedRawIpEndpoint::start`].
pub(crate) struct StartedRawIpEndpoint {
    pub(crate) device: Arc<SharedRawIpDevice>,
    pub(crate) carrier_origin: CarrierOrigin,
    pub(crate) endpoint_rx: mpsc::Receiver<EndpointPacket>,
    pub(crate) boundary: RawIpEndpointBoundary,
}

/// Reusable lifecycle owner for a host-managed L3 raw-IP endpoint stack and
/// its logical packet workspace grants.
pub(crate) struct ManagedRawIpEndpoint {
    endpoint_owner: Arc<EndpointStackOwner>,
    endpoint_watch: Option<watch::Sender<mpsc::Sender<EndpointPacket>>>,
    logical_grants: Option<GrantedLogicalPacketWorkspaces>,
    started: bool,
}

impl ManagedRawIpEndpoint {
    pub(crate) fn logical_packet_workspace_declaration() -> ResourceDeclaration {
        let workspace =
            std::num::NonZeroUsize::new(LOGICAL_PACKET_WORKSPACE_BYTES).expect("nonzero workspace");
        ResourceDeclaration::LogicalPacketWorkspaces {
            workspaces: [workspace, workspace],
            control_workspace: None,
            supplemental: Default::default(),
        }
    }

    pub(crate) fn new_bound(enabled: bool, tasks: WeakTaskRegistrar) -> Result<Self, BuildError> {
        let endpoint_owner = EndpointStackOwner::suspended();
        if enabled {
            endpoint_owner
                .bind_scope(tasks)
                .map_err(|source| prepare_error(Reason::Io, source))?;
        }
        Ok(Self {
            endpoint_owner,
            endpoint_watch: None,
            logical_grants: None,
            started: false,
        })
    }

    pub(crate) async fn start(
        &mut self,
        params: ManagedRawIpEndpointStart<'_>,
    ) -> Result<StartedRawIpEndpoint, BuildError> {
        let ManagedRawIpEndpointStart {
            tag,
            candidate_config,
            network,
            placeholder_addrs,
            mtu,
            stack_options,
            instance,
            scope,
            cancel,
            resources,
            deadline,
        } = params;

        let raw_ip_traffic = prepare_endpoint_traffic(tag, candidate_config, network);
        let (endpoint_tx, endpoint_rx) =
            mpsc::channel::<EndpointPacket>(ENDPOINT_OUTBOUND_QUEUE_CAP);
        let (watch_tx, endpoint_watch_rx) = watch::channel(endpoint_tx);
        self.endpoint_watch = Some(watch_tx);

        let memory_cell = Arc::new(OnceLock::new());
        let stack_options = stack_options
            .with_packet_memory_cell(memory_cell.clone())
            .with_traffic(raw_ip_traffic.clone());
        let recipe = EndpointStackRecipe::prepare_checked(
            placeholder_addrs,
            mtu,
            0,
            endpoint_watch_rx,
            stack_options,
        )
        .map_err(|source| prepare_error(Reason::InvalidConfig, source))?;

        let device = self
            .endpoint_owner
            .start(recipe)
            .map_err(|source| prepare_error(Reason::Io, source))?;
        self.started = true;

        let driver = self
            .endpoint_owner
            .driver_witness()
            .ok_or_else(|| ChannelError::new(Stage::Prepare, Reason::Revoked, Impact::Component))?;
        let grants = resources.take_logical_packet_workspaces(0, &driver)?;
        let view = grants.reads[0]
            .memory_view()
            .map_err(|source| prepare_error(Reason::Revoked, source))?;
        memory_cell
            .set(view)
            .map_err(|_| ChannelError::new(Stage::Prepare, Reason::StalePlan, Impact::Component))?;
        self.logical_grants = Some(grants);

        let logical = LogicalPacketProviderRegistration::from_registered_drivers(
            PacketDeviceIdentity::new(instance, scope),
            vec![driver],
            cancel.child_token(),
        )?;
        let carrier_origin = CarrierOrigin::from_logical_packet(logical);

        tokio::time::timeout_at(deadline, device.wait_ready())
            .await
            .map_err(|source| prepare_error(Reason::Timeout, source))?
            .map_err(|source| prepare_error(Reason::Io, source))?;

        Ok(StartedRawIpEndpoint {
            device,
            carrier_origin,
            endpoint_rx,
            boundary: RawIpEndpointBoundary::new(raw_ip_traffic),
        })
    }

    pub(crate) fn is_started(&self) -> bool {
        self.started
    }

    pub(crate) fn revoke(&self) {
        if self.started {
            self.endpoint_owner.revoke();
        }
    }

    pub(crate) fn close_outbound_queue(&mut self) {
        self.endpoint_watch.take();
    }

    pub(crate) async fn stop_stack(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> (CloseReport, Option<BuildError>) {
        let mut report = CloseReport::default();
        let mut first_error = None;
        match self.endpoint_owner.stop_users(deadline).await {
            Ok(users) => report.append(users),
            Err(source) => {
                first_error.get_or_insert_with(|| {
                    ChannelError::new(Stage::Close, Reason::Io, Impact::Component)
                        .with_source(source)
                });
            }
        }
        match self.endpoint_owner.stop(deadline).await {
            Ok(joined) => report.append(joined),
            Err(source) => {
                first_error.get_or_insert_with(|| {
                    ChannelError::new(Stage::Close, Reason::Io, Impact::Component)
                        .with_source(source)
                });
            }
        }
        (report, first_error)
    }

    /// Releases logical packet workspace grants once all device users and
    /// protocol workers have stopped cleanly.
    pub(crate) fn release_grants(&mut self) {
        self.logical_grants.take();
    }
}

fn prepare_endpoint_traffic(
    outbound_tag: &str,
    candidate_config: Option<&zero_config::RuntimeConfig>,
    network: Option<&BackgroundNetwork>,
) -> RawIpTraffic {
    let Some(engine) = network
        .and_then(|net| net.current_services().ok())
        .and_then(|src| src.runtime_services().ok())
        .map(|services| services.engine().clone())
    else {
        return RawIpTraffic::default();
    };
    let live_config;
    let config = match candidate_config {
        Some(cfg) => cfg,
        None => {
            live_config = engine.config();
            live_config.as_ref()
        }
    };
    let meters = RawIpTraffic::prepare_for_outbound(&engine, config, outbound_tag, &[], 0);
    if let Some(prepared) = meters.prepared {
        prepared.publish();
    }
    meters.aggregate
}

fn prepare_error(
    reason: Reason,
    source: impl std::error::Error + Send + Sync + 'static,
) -> ChannelError {
    ChannelError::new(Stage::Prepare, reason, Impact::Component).with_source(source)
}
