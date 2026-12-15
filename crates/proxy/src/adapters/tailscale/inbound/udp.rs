//! Inbound tailnet UDP router with per-source association isolation.
//!
//! Each distinct tailnet client `(source_ip, source_port)` owns a dedicated
//! `UdpDispatch` (with its own upstream proxy association and direct socket
//! driver) so concurrent clients talking to the same `(target, port)` through
//! proxy outbounds such as SOCKS5 never collide on reply demux.

use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroUsize,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, Weak,
    },
    time::Duration,
};

use ::tailscale::runtime::NodeTaskSpawner;
use tokio::sync::mpsc;
use zero_core::{
    component::{ComponentInstanceId, InboundId, RoleId, RoleInstanceId},
    Address, InboundUdpDispatch, ProtocolType,
};
use zero_platform_tokio::{
    contract::{
        lifecycle::CloseReport, scope::TaskScopeIdentity, CancellationToken, ChannelError, Impact,
        Reason, Stage,
    },
    controlled_carrier::CarrierOriginalTotals,
    AcceptedTaskFailures,
};
use zero_stack::{udp::UdpStackDatagram, UserUdpStack};
use zero_traits::{IpAddress, SocketAddress, UdpStack};

use super::super::transport::HostTaskSpawner;
use crate::{
    component::{
        background::BackgroundNetwork,
        datagram_retirement::{DatagramReturns, RetiredDatagrams},
    },
    runtime::{
        inbound_operation::raw_ip::native_obligations::{
            ChildKind, NativeObligations, NativeRegistration,
        },
        inbound_owners::{HostPeerBinding, InboundPeerTasks},
        udp_delivery::{
            log_completed_udp_flow, record_chain_udp_response_parts,
            record_direct_udp_response_parts, record_upstream_udp_response_received,
            wait_for_upstream_idle,
        },
        udp_dispatch::{DispatchDirectSockets, UdpDispatch},
        udp_flow::response_join::ResponseSetOwner,
        udp_ingress::UdpIngressRuntime,
        udp_socket::endpoint::peer::{job::run_peer_preserving, DirectPeerDriverSlot},
    },
};

pub(super) const MAX_INBOUND_UDP_SOURCES: usize = 64;
const UDP_SOURCE_QUEUE_CAP: usize = 64;
const UDP_SOURCE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_UDP_SESSION_ROUTES_PER_SOURCE: usize = 256;

pub(super) struct UdpRetainedClose {
    pub(super) direct: DispatchDirectSockets,
    pub(super) responses: Arc<ResponseSetOwner>,
    pub(super) returns: Arc<DatagramReturns>,
    pub(super) retired: Arc<RetiredDatagrams>,
}

impl UdpRetainedClose {
    pub(super) async fn shutdown_until(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Result<CloseReport, ChannelError> {
        let mut report = CloseReport::default();
        let receipt = self.responses.shutdown(deadline).await?;
        if !receipt.matches(&self.responses) {
            return Err(ChannelError::new(
                Stage::Close,
                Reason::StalePlan,
                Impact::Component,
            ));
        }
        let udp_report = self.direct.close_originals_until(deadline).await?;
        report.append(udp_report);
        let returns_report = self.retired.wait_returns(&self.returns, deadline).await?;
        report.append(returns_report);
        Ok(report)
    }
}

pub(super) type RetainedUdpCloses = Arc<Mutex<Vec<UdpRetainedClose>>>;

pub(super) struct InboundUdpParams {
    pub(super) inbound_tag: String,
    pub(super) network: Option<Arc<BackgroundNetwork>>,
    pub(super) inbound_enabled: Arc<AtomicBool>,
    pub(super) instance: ComponentInstanceId,
    pub(super) _scope: TaskScopeIdentity,
    pub(super) udp: Arc<UserUdpStack>,
    pub(super) native: NativeObligations,
    pub(super) spawner: Arc<HostTaskSpawner>,
    pub(super) cancel: CancellationToken,
    pub(super) retained: RetainedUdpCloses,
    pub(super) tracked_bindings: super::TrackedBindings,
    pub(super) client_failures: Option<AcceptedTaskFailures>,
    pub(super) lookup_root: Weak<CarrierOriginalTotals>,
}

pub(super) fn spawn_inbound_udp(params: InboundUdpParams) -> io::Result<()> {
    let InboundUdpParams {
        inbound_tag,
        network,
        inbound_enabled,
        instance,
        udp,
        native,
        spawner,
        cancel,
        retained,
        tracked_bindings,
        client_failures,
        lookup_root,
        ..
    } = params;

    let worker_spawner = spawner.clone();
    spawner.spawn(
        "tailscale-inbound-udp-router",
        Box::pin(async move {
            let mut associations: HashMap<SocketAddress, mpsc::Sender<UdpStackDatagram>> =
                HashMap::new();
            let mut next_client_session_id = 0_u64;

            loop {
                let maybe_dgram = tokio::select! { biased;
                    _ = cancel.cancelled() => break,
                    received = udp.recv_datagram_with_peer() => received,
                };
                let Some(mut dgram) = maybe_dgram else {
                    break;
                };
                if !inbound_enabled.load(Ordering::Acquire) {
                    continue;
                }

                associations.retain(|_, tx| !tx.is_closed());
                super::reap_joined_bindings(&tracked_bindings);

                if let Some(tx) = associations.get(&dgram.source) {
                    match tx.try_send(dgram) {
                        Ok(()) => continue,
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            tracing::debug!(
                                tag = %inbound_tag,
                                "dropping tailscale inbound UDP datagram: source queue full"
                            );
                            continue;
                        }
                        Err(mpsc::error::TrySendError::Closed(returned)) => {
                            associations.remove(&returned.source);
                            dgram = returned;
                        }
                    }
                }

                if associations.len() >= MAX_INBOUND_UDP_SOURCES {
                    tracing::debug!(
                        tag = %inbound_tag,
                        "dropping tailscale inbound UDP datagram: active source cap reached"
                    );
                    continue;
                }

                let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                let Ok(mut udp_permit) = native.reserve_reclaimed(ChildKind::Udp, deadline).await
                else {
                    tracing::debug!(
                        tag = %inbound_tag,
                        "dropping tailscale inbound UDP source: native permit unavailable"
                    );
                    continue;
                };
                let mut task_failure = match client_failures.as_ref() {
                    Some(book) => {
                        let Ok(mut reserved) = book.reserve() else {
                            tracing::debug!(
                                tag = %inbound_tag,
                                "dropping tailscale inbound UDP source: task failure book capacity"
                            );
                            continue;
                        };
                        reserved.begin_registration();
                        Some(reserved)
                    }
                    None => None,
                };

                next_client_session_id = next_client_session_id.wrapping_add(1).max(1);
                let client_session_id = next_client_session_id;
                let source = dgram.source;
                let (src_tx, src_rx) = mpsc::channel(UDP_SOURCE_QUEUE_CAP);
                let _ = src_tx.try_send(dgram);

                let src_cancel = cancel.child_token();
                let binding = Arc::new(HostPeerBinding::for_tracked_task(
                    instance,
                    src_cancel.clone(),
                    worker_spawner.registrar(),
                    lookup_root.clone(),
                ));
                let task_binding = binding.clone();
                let src_tag = inbound_tag.clone();
                let src_network = network.clone();
                let src_enabled = inbound_enabled.clone();
                let src_udp = udp.clone();
                let src_retained = retained.clone();
                let root_cancel = cancel.clone();

                let spawn_res = worker_spawner.spawn_tracked(
                    "tailscale-inbound-udp-src",
                    Box::pin(async move {
                        if task_binding.wait_bound().await.is_err() {
                            return;
                        }
                        if udp_permit.bind_caller(task_binding.clone()).is_err()
                            || udp_permit.enter().is_err()
                        {
                            return;
                        }
                        let registration = udp_permit.registration();
                        let (driver_slot, driver_job) = DirectPeerDriverSlot::channel();
                        let consumer = run_source_udp_association(SourceUdpAssociation {
                            inbound_tag: src_tag,
                            network: src_network,
                            inbound_enabled: src_enabled,
                            instance,
                            udp_stack: src_udp,
                            rx: src_rx,
                            client_session_id,
                            root_cancel,
                            cancel: src_cancel,
                            binding: task_binding,
                            native_registration: registration.clone(),
                            driver_slot,
                            retained: src_retained,
                        });
                        let outcome = run_peer_preserving(consumer, driver_job).await;
                        registration.note_no_gateway_opened();
                        let _ = udp_permit.consume_business_result(outcome);
                    }),
                );
                match spawn_res {
                    Ok((task_id, witness)) => {
                        if let Some(reserved) = task_failure.take() {
                            match reserved.registered(&witness) {
                                Ok(registered) => binding.install_task_failure(registered),
                                Err(err) => {
                                    tracing::debug!(
                                        tag = %inbound_tag,
                                        %err,
                                        "failed to bind tailscale inbound UDP task failure"
                                    );
                                }
                            }
                        }
                        binding.bind_tracked_task(task_id, witness.clone());
                        tracked_bindings
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push((task_id, witness, binding));
                        associations.insert(source, src_tx);
                    }
                    Err(err) => {
                        if let Some(reserved) = task_failure.take() {
                            reserved.known_not_registered();
                        }
                        tracing::debug!(
                            tag = %inbound_tag,
                            %err,
                            "failed to spawn tailscale inbound UDP source worker"
                        );
                    }
                }
            }

            associations.clear();
        }),
    )
}

struct SourceUdpAssociation {
    inbound_tag: String,
    network: Option<Arc<BackgroundNetwork>>,
    inbound_enabled: Arc<AtomicBool>,
    instance: ComponentInstanceId,
    udp_stack: Arc<UserUdpStack>,
    rx: mpsc::Receiver<UdpStackDatagram>,
    client_session_id: u64,
    root_cancel: CancellationToken,
    cancel: CancellationToken,
    binding: Arc<HostPeerBinding>,
    native_registration: NativeRegistration,
    driver_slot: DirectPeerDriverSlot,
    retained: RetainedUdpCloses,
}

async fn run_source_udp_association(
    mut assoc: SourceUdpAssociation,
) -> Result<(), zero_engine::EngineError> {
    let first_dgram = tokio::select! { biased;
        _ = assoc.cancel.cancelled() => return Ok(()),
        received = assoc.rx.recv() => match received {
            Some(dgram) => dgram,
            None => return Ok(()),
        },
    };
    let Some(net) = assoc.network.as_ref() else {
        return Ok(());
    };
    let Ok(source) = net.current_services() else {
        return Ok(());
    };
    let Ok(protocols) = source.protocols() else {
        return Ok(());
    };
    let Ok(services) = source.runtime_services() else {
        return Ok(());
    };
    let retired = services.execution().retired_datagrams();
    let returns = Arc::new(DatagramReturns::default());
    let services = services
        .for_inbound(assoc.inbound_tag.clone())
        .with_inbound_instance(assoc.instance);
    let ingress = RoleInstanceId {
        component: assoc.instance.component,
        generation: assoc.instance.generation,
        role: RoleId::Inbound(InboundId(assoc.instance.component.0)),
    };
    let group = Arc::new(InboundPeerTasks::with_limit(
        assoc.instance,
        assoc.cancel.clone(),
        protocols,
        NonZeroUsize::MIN,
    ));
    let peer_ctx = group.resource_context(assoc.binding.clone(), ingress);
    let udp_runtime = UdpIngressRuntime::new(services)
        .with_datagram_returns(returns.clone())
        .with_peer_resources(peer_ctx)
        .with_native(Some(assoc.native_registration.clone()))
        .with_inline_direct_driver(assoc.driver_slot.clone(), assoc.cancel.clone());
    let mut dispatch = match udp_runtime.new_dispatch(&assoc.inbound_tag).await {
        Ok(dispatch) => dispatch,
        Err(err) => {
            tracing::debug!(
                tag = %assoc.inbound_tag,
                %err,
                "tailscale inbound UDP source dispatch init failed"
            );
            return Ok(());
        }
    };

    let mut session_routes: HashMap<u64, (SocketAddress, SocketAddress)> = HashMap::new();
    let mut session_order: VecDeque<u64> = VecDeque::new();
    dispatch_one(
        &udp_runtime,
        &mut dispatch,
        first_dgram,
        assoc.client_session_id,
        &mut session_routes,
        &mut session_order,
    )
    .await;

    let mut direct_buf = vec![0u8; 65_536];
    let mut upstream_buf = vec![0u8; 65_536];
    let mut last_activity = tokio::time::Instant::now();

    loop {
        let idle_deadline = last_activity + UDP_SOURCE_IDLE_TIMEOUT;
        let (direct, upstream, idle, chains, cancellations) = dispatch.poll_refs();
        tokio::select! { biased;
            _ = assoc.cancel.cancelled() => break,
            _ = tokio::time::sleep_until(idle_deadline) => break,
            maybe_dgram = assoc.rx.recv() => {
                let Some(dgram) = maybe_dgram else { break };
                if !assoc.inbound_enabled.load(Ordering::Acquire) {
                    continue;
                }
                last_activity = tokio::time::Instant::now();
                dispatch_one(
                    &udp_runtime,
                    &mut dispatch,
                    dgram,
                    assoc.client_session_id,
                    &mut session_routes,
                    &mut session_order,
                )
                .await;
            }
            incoming = direct.recv_from_addr(&mut direct_buf) => {
                match incoming {
                    Ok((n, sender)) => {
                        last_activity = tokio::time::Instant::now();
                        let response = record_direct_udp_response_parts(
                            udp_runtime.services(),
                            &dispatch,
                            sender,
                            &direct_buf[..n],
                        );
                        if let Some((client_src, orig_dst)) = response
                            .accounting
                            .session_id()
                            .and_then(|id| session_routes.get(&id).copied())
                        {
                            assoc.udp_stack.send_to(response.payload, orig_dst, client_src).await;
                            response.accounting.record_sent(response.payload.len());
                        }
                    }
                    Err(err) => {
                        tracing::debug!(
                            tag = %assoc.inbound_tag,
                            %err,
                            "tailscale inbound direct UDP recv failed"
                        );
                    }
                }
            }
            incoming = upstream.recv_response(&mut upstream_buf) => {
                match incoming {
                    Ok(pkt) => {
                        last_activity = tokio::time::Instant::now();
                        let response = record_upstream_udp_response_received(
                            udp_runtime.services(),
                            &mut dispatch,
                            udp_runtime.services().udp_upstream_idle_timeout(),
                            pkt,
                        );
                        if let Some((client_src, orig_dst)) = response
                            .accounting
                            .session_id()
                            .and_then(|id| session_routes.get(&id).copied())
                        {
                            assoc.udp_stack.send_to(&response.payload, orig_dst, client_src).await;
                            response.accounting.record_sent(response.payload.len());
                        }
                    }
                    Err(_) => {
                        let _ = dispatch.drop_upstream_association();
                    }
                }
            }
            Some(chain_res) = chains.join_next_with_id() => {
                if let Ok(Ok((target, port, payload, session_id))) = chain_res {
                    last_activity = tokio::time::Instant::now();
                    let response = record_chain_udp_response_parts(
                        udp_runtime.services(),
                        &dispatch,
                        target,
                        port,
                        payload,
                        session_id,
                    );
                    if let Some((client_src, orig_dst)) = session_id
                        .and_then(|id| session_routes.get(&id).copied())
                    {
                        assoc.udp_stack.send_to(&response.payload, orig_dst, client_src).await;
                        response.accounting.record_sent(response.payload.len());
                    }
                }
            }
            _ = wait_for_upstream_idle(idle) => {
                let _ = dispatch.drop_idle_upstream_association();
            }
            Some(cancellation) = cancellations.recv() => {
                let _ = dispatch.finish_cancelled_flow(cancellation);
            }
        }
    }

    let (completed, direct_socket, responses) = dispatch.finish_retaining_io();
    for flow in completed {
        log_completed_udp_flow(flow);
    }
    let mut close = UdpRetainedClose {
        direct: direct_socket,
        responses,
        returns,
        retired,
    };
    if !assoc.root_cancel.is_cancelled() {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        if let Ok(report) = close.shutdown_until(deadline).await {
            if report.unfinished.is_empty() {
                return Ok(());
            }
        }
    }
    assoc
        .retained
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(close);
    Ok(())
}

async fn dispatch_one(
    udp_runtime: &UdpIngressRuntime,
    dispatch: &mut UdpDispatch,
    dgram: UdpStackDatagram,
    client_session_id: u64,
    session_routes: &mut HashMap<u64, (SocketAddress, SocketAddress)>,
    session_order: &mut VecDeque<u64>,
) {
    let source_std = socket_address_to_std(dgram.source);
    let inbound_dispatch = InboundUdpDispatch::new_with_packet(
        ProtocolType::UNKNOWN,
        socket_address_to_address(dgram.destination),
        dgram.destination.port,
        dgram.data,
        Some(client_session_id),
    )
    .with_peer_identity(dgram.peer_identity)
    .with_transparent_target();
    match udp_runtime
        .dispatch_inbound_packet(dispatch, &inbound_dispatch, None, Some(source_std))
        .await
    {
        Ok(session_id) => {
            if session_routes
                .insert(session_id, (dgram.source, dgram.destination))
                .is_none()
            {
                session_order.push_back(session_id);
                while session_routes.len() > MAX_UDP_SESSION_ROUTES_PER_SOURCE {
                    let Some(oldest) = session_order.pop_front() else {
                        break;
                    };
                    session_routes.remove(&oldest);
                }
            }
        }
        Err(err) => {
            tracing::debug!(%err, "tailscale inbound UDP packet dispatch failed");
        }
    }
}

fn socket_address_to_address(address: SocketAddress) -> Address {
    match address.ip {
        IpAddress::V4(ip) => Address::Ipv4(ip),
        IpAddress::V6(ip) => Address::Ipv6(ip),
    }
}

fn socket_address_to_std(address: SocketAddress) -> SocketAddr {
    match address.ip {
        IpAddress::V4(ip) => SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), address.port),
        IpAddress::V6(ip) => SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), address.port),
    }
}
