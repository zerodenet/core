//! `ComponentFactory` and `ResourceLifecycle` owner for a Tailscale endpoint.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::NonZeroUsize,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, OnceLock, Weak,
    },
};

use ::tailscale::runtime::{
    NodeConfig, NodeEvent, NodeTaskSpawner, TailscaleNode, TailscaleNodeHandle,
    REQUIRED_TASK_BUDGET,
};
use zero_core::component::ComponentInstanceId;
use zero_platform_tokio::{
    contract::{
        admission::SessionOwner,
        component::{
            BuildContext, ComponentFactory, ComponentInstance, ComponentRoles, ComponentSpec,
            ResourceAccess, ResourceOwner, RoleKind,
        },
        lifecycle::{BuildError, CloseReport, ResourceLifecycle, Unfinished},
        scope::TaskScopeIdentity,
        CancellationToken, ChannelError, CloseReason, Impact, Reason, Stage,
    },
    controlled_carrier::CarrierOrigin,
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
        EndpointStackOwner, ManagedRawIpEndpoint, ManagedRawIpEndpointStart, RawIpStackOptions,
        SharedRawIpDevice,
    },
};

static NEXT_INCARNATION: AtomicU64 = AtomicU64::new(1);

const TAILSCALE_EXTRA_TASKS: usize = 176;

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
    pub(super) candidate: Mutex<Option<zero_config::RuntimeConfig>>,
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
            (
                vec![ManagedRawIpEndpoint::logical_packet_workspace_declaration()],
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
        let weak_tasks = context.tasks.downgrade();
        let endpoint = ManagedRawIpEndpoint::new_bound(options.enabled, weak_tasks.clone())?;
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
            endpoint,
            spawner,
            resources: context.resources,
            instance,
            scope,
            inbound_close: None,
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
    endpoint: ManagedRawIpEndpoint,
    spawner: Arc<HostTaskSpawner>,
    resources: Arc<dyn ResourceAccess>,
    instance: ComponentInstanceId,
    scope: TaskScopeIdentity,
    inbound_close: Option<InboundPumpClose>,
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

        let candidate_config = self
            .options
            .candidate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let started = self
            .endpoint
            .start(ManagedRawIpEndpointStart {
                tag: &self.options.tag,
                candidate_config: candidate_config.as_ref(),
                network: self.options.network.as_deref(),
                placeholder_addrs: vec![
                    IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
                    IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1)),
                ],
                mtu: self.options.mtu,
                stack_options: self.options.stack_options.clone(),
                instance: self.instance,
                scope: self.scope.clone(),
                cancel: self.live.cancel.clone(),
                resources: self.resources.as_ref(),
                deadline,
            })
            .await?;

        let _ = self.live.carrier_origin.set(started.carrier_origin);
        let _ = self.live.device.set(started.device.clone());

        let boundary = started.boundary;
        let transport = Arc::new(HostNodeTransport::new(
            self.options.network.clone(),
            self.live.cancel.clone(),
            boundary.clone(),
        ));
        let (handle, mut events_rx) = TailscaleNode::start(
            self.options.config.clone(),
            transport,
            self.spawner.clone(),
            self.live.cancel.clone(),
        )
        .map_err(|source| prepare_error(Reason::Io, source))?;
        let _ = self.live.node.set(handle.clone());

        // Pump outbound client-stack IP packets through the shared L3 endpoint boundary.
        let out_handle = handle.clone();
        let out_cancel = self.live.cancel.clone();
        let out_boundary = boundary.clone();
        let endpoint_rx = started.endpoint_rx;
        self.spawner
            .spawn(
                "tailscale-outbound-ip",
                Box::pin(async move {
                    out_boundary
                        .pump_outbound_packets(out_cancel, endpoint_rx, |packet| {
                            out_handle.send_ip_async(packet)
                        })
                        .await;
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
                node: handle.clone(),
                boundary: boundary.clone(),
                mtu: self.options.mtu,
                spawner: self.spawner.clone(),
                cancel: self.live.cancel.clone(),
                deadline,
            })
            .await
            .map_err(|source| prepare_error(Reason::Capacity, source))?;
            self.inbound_close = Some(close);
            Some(pump)
        } else {
            None
        };

        // Pump inbound TailscaleNode events and host network-generation updates.
        let ev_device = started.device;
        let ev_live = self.live.clone();
        let ev_cancel = self.live.cancel.clone();
        let ev_boundary = boundary;
        let ev_handle = handle;
        let ev_network = self.options.network.clone();
        let mut net_gen = self
            .options
            .network
            .as_ref()
            .map(|net| net.egress.subscribe_generation());
        self.spawner
            .spawn(
                "tailscale-events",
                Box::pin(async move {
                    loop {
                        tokio::select! {
                            _ = ev_cancel.cancelled() => break,
                            changed = async {
                                match net_gen.as_mut() {
                                    Some(rx) => rx.changed().await,
                                    None => std::future::pending().await,
                                }
                            } => {
                                match changed {
                                    Ok(()) => {
                                        let generation = net_gen.as_ref().map(|rx| *rx.borrow());
                                        tracing::debug!(
                                            tag = %ev_live.tag,
                                            generation = ?generation,
                                            "forwarding host network generation change to tailscale node"
                                        );
                                        ev_handle.notify_network_change();
                                    }
                                    Err(_) => {
                                        net_gen = None;
                                    }
                                }
                            }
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
                                    NodeEvent::DiagnosticTransition { reason, detail } => {
                                        if let Some(services) = ev_network
                                            .as_ref()
                                            .and_then(|net| net.current_services().ok())
                                        {
                                            let snap = ev_handle.snapshot();
                                            let (state, health) =
                                                super::observation::classify_snapshot(Some(&snap));
                                            services.engine().record_endpoint_transition(
                                                &format!("endpoint:{}", ev_live.tag),
                                                state,
                                                health,
                                                reason,
                                                serde_json::json!({
                                                    "detail": detail,
                                                    "phase": super::observation::phase_str(snap.phase),
                                                    "home_derp": snap.home_derp,
                                                }),
                                            );
                                        }
                                    }
                                    NodeEvent::ReceiveIp { peer, packet, .. } => {
                                        if let Some(remaining) = ev_boundary
                                            .deliver_inbound_ip(&ev_device, packet.into())
                                            .await
                                        {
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
        self.endpoint.revoke();
    }

    async fn shutdown(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Result<CloseReport, BuildError> {
        self.live.cancel.cancel();
        self.endpoint.close_outbound_queue();
        if !self.endpoint.is_started() {
            if let Some(adapter) = self.options.adapter.upgrade() {
                adapter.unregister_node(&self.options.tag, &self.live);
            }
            return Ok(CloseReport::default());
        }

        let (mut report, mut first_error) = self.endpoint.stop_stack(deadline).await;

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

        if report.unfinished.is_empty() && first_error.is_none() {
            self.endpoint.release_grants();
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
