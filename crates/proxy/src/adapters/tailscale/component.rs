//! `ComponentFactory` and `ResourceLifecycle` owner for a Tailscale endpoint.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::NonZeroUsize,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, OnceLock, Weak,
    },
};

use ::tailscale::runtime::{
    NodeConfig, NodeEvent, NodeTaskSpawner, TailscaleNode, TailscaleNodeHandle,
    REQUIRED_TASK_BUDGET,
};
use tokio::sync::{mpsc, watch};
use zero_core::component::ComponentInstanceId;
use zero_platform_tokio::{
    contract::{
        admission::SessionOwner,
        component::{
            BuildContext, ComponentFactory, ComponentInstance, ComponentRoles, ComponentSpec,
            GrantedLogicalPacketWorkspaces, PacketDeviceIdentity, ResourceAccess,
            ResourceDeclaration, ResourceOwner, RoleKind,
        },
        lifecycle::{BuildError, CloseReport, ResourceLifecycle, Unfinished},
        scope::TaskScopeIdentity,
        CancellationToken, ChannelError, CloseReason, Impact, Reason, Stage,
    },
    controlled_carrier::{CarrierOrigin, LogicalPacketProviderRegistration},
};
use zero_transport::runner::LifecycleChain;

use super::{
    carrier::TailscaleCarrier,
    inbound::{InboundPump, InboundPumpClose, InboundPumpStart},
    transport::{HostNodeTransport, HostTaskSpawner},
    TailscaleAdapter,
};
use crate::{
    component::background::BackgroundNetwork,
    runtime::raw_ip::{
        EndpointPacket, EndpointStackOwner, EndpointStackRecipe, RawIpStackOptions,
        SharedRawIpDevice,
    },
};

static NEXT_INCARNATION: AtomicU64 = AtomicU64::new(1);

const TAILSCALE_EXTRA_TASKS: usize = 96;

pub(crate) struct Factory;

pub(crate) struct Options {
    pub(super) config: NodeConfig,
    pub(super) tag: String,
    pub(super) static_identity: Arc<[u8]>,
    pub(super) enabled: bool,
    pub(super) inbound_enabled: bool,
    pub(super) adapter: Weak<TailscaleAdapter>,
    pub(super) stack_options: RawIpStackOptions,
    pub(super) mtu: u16,
    pub(super) network: Option<Arc<BackgroundNetwork>>,
}

pub(super) struct LiveTailscaleNode {
    pub(super) tag: String,
    pub(super) incarnation: u64,
    pub(super) node: OnceLock<TailscaleNodeHandle>,
    pub(super) device: OnceLock<Arc<SharedRawIpDevice>>,
    pub(super) carrier_origin: OnceLock<CarrierOrigin>,
    pub(super) cancel: CancellationToken,
    pub(super) inbound_enabled: Arc<AtomicBool>,
}

impl ComponentFactory for Factory {
    type Options = Options;

    fn describe(&self, options: &Self::Options) -> ComponentSpec {
        let (resources, task_limit) = if options.enabled {
            let workspace = NonZeroUsize::new(65_536).expect("nonzero packet workspace");
            (
                vec![ResourceDeclaration::LogicalPacketWorkspaces {
                    workspaces: [workspace, workspace],
                    control_workspace: None,
                    supplemental: Default::default(),
                }],
                NonZeroUsize::new(
                    EndpointStackOwner::TASK_LIMIT + REQUIRED_TASK_BUDGET + TAILSCALE_EXTRA_TASKS,
                ),
            )
        } else {
            (Vec::new(), None)
        };

        ComponentSpec {
            owner: ResourceOwner::Component,
            roles: vec![RoleKind::Stream, RoleKind::Datagram],
            dependencies: Vec::new(),
            static_identity: options.static_identity.clone(),
            resources,
            task_limit,
        }
    }

    fn build(
        &self,
        options: Arc<Self::Options>,
        context: BuildContext,
    ) -> Result<ComponentInstance, BuildError> {
        let (session_owner, admission) = SessionOwner::new(context.component, &context.cancel);
        let endpoint_owner = EndpointStackOwner::suspended();
        let weak_tasks = context.tasks.downgrade();
        if options.enabled {
            endpoint_owner
                .bind_scope(weak_tasks.clone())
                .map_err(|source| prepare_error(Reason::Io, source))?;
        }
        let node_cancel = context.cancel.child_token();
        let live = Arc::new(LiveTailscaleNode {
            tag: options.tag.clone(),
            incarnation: NEXT_INCARNATION.fetch_add(1, Ordering::Relaxed),
            node: OnceLock::new(),
            device: OnceLock::new(),
            carrier_origin: OnceLock::new(),
            cancel: node_cancel,
            inbound_enabled: Arc::new(AtomicBool::new(options.inbound_enabled)),
        });

        let scope = context.tasks.scope_identity();
        let instance = context.instance();
        let carrier = Arc::new(TailscaleCarrier::new(
            Arc::downgrade(&live),
            admission,
            scope.clone(),
        ));

        let spawner = HostTaskSpawner::new(weak_tasks);
        let owner = TailscaleLifecycleOwner {
            options,
            live,
            endpoint_owner,
            spawner,
            resources: context.resources,
            instance,
            scope,
            endpoint_watch: None,
            inbound_close: None,
            logical_grants: None,
            started: false,
        };

        let lifecycle = LifecycleChain::new()
            .push_typed(owner)
            .push_typed(session_owner)
            .into_boxed();

        Ok(ComponentInstance {
            roles: ComponentRoles {
                stream: Some(carrier.clone()),
                datagram: Some(carrier),
                ..Default::default()
            },
            lifecycle,
        })
    }
}

struct TailscaleLifecycleOwner {
    options: Arc<Options>,
    live: Arc<LiveTailscaleNode>,
    endpoint_owner: Arc<EndpointStackOwner>,
    spawner: Arc<HostTaskSpawner>,
    resources: Arc<dyn ResourceAccess>,
    instance: ComponentInstanceId,
    scope: TaskScopeIdentity,
    endpoint_watch: Option<watch::Sender<mpsc::Sender<EndpointPacket>>>,
    inbound_close: Option<InboundPumpClose>,
    logical_grants: Option<GrantedLogicalPacketWorkspaces>,
    started: bool,
}

impl ResourceLifecycle for TailscaleLifecycleOwner {
    async fn start(&mut self, deadline: tokio::time::Instant) -> Result<(), BuildError> {
        if !self.options.enabled {
            return Ok(());
        }
        if self.live.cancel.is_cancelled() {
            return Err(ChannelError::new(
                Stage::Prepare,
                Reason::Revoked,
                Impact::Component,
            ));
        }

        let (endpoint_tx, mut endpoint_rx) = mpsc::channel::<EndpointPacket>(256);
        let (watch_tx, endpoint_watch_rx) = watch::channel(endpoint_tx);
        self.endpoint_watch = Some(watch_tx);

        let memory_cell = Arc::new(OnceLock::new());
        let placeholder_addrs = vec![
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1)),
        ];
        let stack_options = self
            .options
            .stack_options
            .clone()
            .with_packet_memory_cell(memory_cell.clone());
        let recipe = EndpointStackRecipe::prepare_checked(
            placeholder_addrs,
            self.options.mtu,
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
        let grants = self.resources.take_logical_packet_workspaces(0, &driver)?;
        let view = grants.reads[0]
            .memory_view()
            .map_err(|source| prepare_error(Reason::Revoked, source))?;
        memory_cell
            .set(view)
            .map_err(|_| ChannelError::new(Stage::Prepare, Reason::StalePlan, Impact::Component))?;
        self.logical_grants = Some(grants);

        let logical = LogicalPacketProviderRegistration::from_registered_drivers(
            PacketDeviceIdentity::new(self.instance, self.scope.clone()),
            vec![driver],
            self.live.cancel.child_token(),
        )?;
        let _ = self
            .live
            .carrier_origin
            .set(CarrierOrigin::from_logical_packet(logical));

        tokio::time::timeout_at(deadline, device.wait_ready())
            .await
            .map_err(|source| prepare_error(Reason::Timeout, source))?
            .map_err(|source| prepare_error(Reason::Io, source))?;

        let _ = self.live.device.set(device.clone());

        let transport = Arc::new(HostNodeTransport::new(
            self.options.network.clone(),
            self.live.cancel.clone(),
        ));
        let (handle, mut events_rx) = TailscaleNode::start(
            self.options.config.clone(),
            transport,
            self.spawner.clone(),
            self.live.cancel.clone(),
        )
        .map_err(|source| prepare_error(Reason::Io, source))?;
        let _ = self.live.node.set(handle.clone());

        // Pump outbound client-stack IP packets into TailscaleNode.
        let out_handle = handle.clone();
        let out_cancel = self.live.cancel.clone();
        self.spawner
            .spawn(
                "tailscale-outbound-ip",
                Box::pin(async move {
                    loop {
                        tokio::select! {
                            _ = out_cancel.cancelled() => break,
                            maybe_pkt = endpoint_rx.recv() => {
                                let Some(pkt) = maybe_pkt else { break };
                                if pkt.closed.load(Ordering::Acquire) {
                                    continue;
                                }
                                if out_handle
                                    .send_ip_async(pkt.packet.to_vec())
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                }),
            )
            .map_err(|source| prepare_error(Reason::Capacity, source))?;

        let inbound_pump = if self.options.inbound_enabled {
            let (pump, close) = InboundPump::start(InboundPumpStart {
                tag: self.options.tag.clone(),
                network: self.options.network.clone(),
                inbound_enabled: self.live.inbound_enabled.clone(),
                instance: self.instance,
                scope: self.scope.clone(),
                node: handle,
                mtu: self.options.mtu,
                spawner: self.spawner.clone(),
                cancel: self.live.cancel.clone(),
            })
            .map_err(|source| prepare_error(Reason::Capacity, source))?;
            self.inbound_close = Some(close);
            Some(pump)
        } else {
            None
        };

        // Pump inbound TailscaleNode events into the client stack and optional inbound pump.
        let ev_device = device;
        let ev_live = self.live.clone();
        let ev_cancel = self.live.cancel.clone();
        self.spawner
            .spawn(
                "tailscale-events",
                Box::pin(async move {
                    loop {
                        tokio::select! {
                            _ = ev_cancel.cancelled() => break,
                            maybe_ev = events_rx.recv() => {
                                let Some(event) = maybe_ev else { break };
                                match event {
                                    NodeEvent::SelfAddressesChanged(addrs) => {
                                        if !addrs.is_empty() {
                                            if let Err(err) = ev_device.set_local_addresses(addrs) {
                                                tracing::warn!(
                                                    tag = %ev_live.tag,
                                                    %err,
                                                    "failed to update tailscale local addresses"
                                                );
                                            }
                                        }
                                    }
                                    NodeEvent::MagicDnsReply { packet } => {
                                        let _ = ev_device
                                            .deliver_decrypted_owned(packet.into(), false)
                                            .await;
                                    }
                                    NodeEvent::ReceiveIp { peer, packet, .. } => {
                                        ev_device.observe_authenticated_packet();
                                        let unconsumed = ev_device
                                            .deliver_decrypted_owned(packet.into(), false)
                                            .await;
                                        if let Err(remaining) = unconsumed {
                                            if ev_live.inbound_enabled.load(Ordering::Acquire) {
                                                if let Some(pump) = &inbound_pump {
                                                    pump.feed(peer, &remaining).await;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }),
            )
            .map_err(|source| prepare_error(Reason::Capacity, source))?;

        if let Some(adapter) = self.options.adapter.upgrade() {
            adapter.register_node(self.options.tag.clone(), Arc::downgrade(&self.live));
        }
        Ok(())
    }

    fn revoke(&self, reason: CloseReason) {
        self.live.cancel.cancel();
        if let Some(close) = &self.inbound_close {
            close.revoke(reason);
        }
        if self.started {
            self.endpoint_owner.revoke();
        }
    }

    async fn shutdown(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Result<CloseReport, BuildError> {
        self.live.cancel.cancel();
        self.endpoint_watch.take();
        if !self.started {
            if let Some(adapter) = self.options.adapter.upgrade() {
                adapter.unregister_node(&self.options.tag, &self.live);
            }
            return Ok(CloseReport::default());
        }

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

        if let Some(close) = &self.inbound_close {
            close.expire_connections().await;
        }

        for task_name in self.spawner.wait_all_joined(deadline).await {
            report.unfinished.push(Unfinished::Resource(format!(
                "tailscale task `{task_name}`"
            )));
        }

        if let Some(close) = self.inbound_close.take() {
            match close.shutdown(deadline).await {
                Ok(inbound_report) => {
                    let keep_for_retry = !inbound_report.unfinished.is_empty();
                    report.append(inbound_report);
                    if keep_for_retry {
                        self.inbound_close = Some(close);
                    }
                }
                Err(source) => {
                    self.inbound_close = Some(close);
                    first_error.get_or_insert(source);
                }
            }
        }

        // Release logical workspace grants only once every device/stack user and worker has stopped.
        if report.unfinished.is_empty() && first_error.is_none() {
            self.logical_grants.take();
        }

        if let Some(adapter) = self.options.adapter.upgrade() {
            adapter.unregister_node(&self.options.tag, &self.live);
        }

        if let Some(err) = first_error {
            return Err(err);
        }
        Ok(report)
    }
}

fn prepare_error(
    reason: Reason,
    source: impl std::error::Error + Send + Sync + 'static,
) -> ChannelError {
    ChannelError::new(Stage::Prepare, reason, Impact::Component).with_source(source)
}
