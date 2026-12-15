//! Inbound tailnet UDP dispatch loop backed by `UdpIngressRuntime` and inline direct driver.

use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroUsize,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, Weak,
    },
};

use zero_core::{
    component::{ComponentInstanceId, InboundId, RoleId, RoleInstanceId},
    Address, InboundUdpDispatch, ProtocolType,
};
use zero_platform_tokio::{
    contract::{scope::TaskScopeIdentity, CancellationToken},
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

const MAX_UDP_SESSION_ROUTES: usize = 4096;

pub(super) struct UdpRetainedClose {
    pub(super) direct: DispatchDirectSockets,
    pub(super) responses: Arc<ResponseSetOwner>,
    pub(super) returns: Arc<DatagramReturns>,
    pub(super) retired: Arc<RetiredDatagrams>,
}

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
    pub(super) retained: Arc<Mutex<Option<UdpRetainedClose>>>,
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

    let mut udp_permit = native
        .reserve(ChildKind::Udp)
        .map_err(|err| io::Error::other(format!("reserve tailscale inbound UDP permit: {err}")))?;
    let mut task_failure = match client_failures.as_ref() {
        Some(book) => {
            let mut reserved = book.reserve().map_err(io::Error::other)?;
            reserved.begin_registration();
            Some(reserved)
        }
        None => None,
    };

    let binding = Arc::new(HostPeerBinding::for_tracked_task(
        instance,
        cancel.clone(),
        spawner.registrar(),
        lookup_root,
    ));
    let task_binding = binding.clone();

    let spawn_res = spawner.spawn_tracked(
        "tailscale-inbound-udp",
        Box::pin(async move {
            if task_binding.wait_bound().await.is_err() {
                return;
            }
            if udp_permit.bind_caller(task_binding.clone()).is_err() || udp_permit.enter().is_err()
            {
                return;
            }
            let registration = udp_permit.registration();
            let (driver_slot, driver_job) = DirectPeerDriverSlot::channel();
            let consumer = run_udp_consumer(
                inbound_tag,
                network,
                inbound_enabled,
                instance,
                udp,
                cancel,
                task_binding,
                registration.clone(),
                driver_slot,
                retained,
            );
            let outcome = run_peer_preserving(consumer, driver_job).await;
            registration.note_no_gateway_opened();
            let _ = udp_permit.consume_business_result(outcome);
        }),
    );
    let (task_id, witness) = match spawn_res {
        Ok(spawned) => spawned,
        Err(err) => {
            if let Some(reserved) = task_failure.take() {
                reserved.known_not_registered();
            }
            return Err(err);
        }
    };

    if let Some(reserved) = task_failure.take() {
        match reserved.registered(&witness) {
            Ok(registered) => binding.install_task_failure(registered),
            Err(err) => {
                tracing::debug!(%err, "failed to bind tailscale inbound UDP task failure");
            }
        }
    }
    binding.bind_tracked_task(task_id, witness.clone());
    tracked_bindings
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push((task_id, witness, binding));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_udp_consumer(
    inbound_tag: String,
    network: Option<Arc<BackgroundNetwork>>,
    inbound_enabled: Arc<AtomicBool>,
    instance: ComponentInstanceId,
    udp_stack: Arc<UserUdpStack>,
    cancel: CancellationToken,
    binding: Arc<HostPeerBinding>,
    native_registration: NativeRegistration,
    driver_slot: DirectPeerDriverSlot,
    retained: Arc<Mutex<Option<UdpRetainedClose>>>,
) -> Result<(), zero_engine::EngineError> {
    let (udp_runtime, mut dispatch, first_dgram, returns, retired) = loop {
        let maybe_dgram = tokio::select! { biased;
            _ = cancel.cancelled() => return Ok(()),
            received = udp_stack.recv_datagram_with_peer() => received,
        };
        let Some(dgram) = maybe_dgram else {
            return Ok(());
        };
        if !inbound_enabled.load(Ordering::Acquire) {
            continue;
        }
        let Some(net) = network.as_ref() else {
            continue;
        };
        let Ok(source) = net.current_services() else {
            continue;
        };
        let Ok(protocols) = source.protocols() else {
            continue;
        };
        let Ok(services) = source.runtime_services() else {
            continue;
        };
        let retired = services.execution().retired_datagrams();
        let returns = Arc::new(DatagramReturns::default());
        let services = services
            .for_inbound(inbound_tag.clone())
            .with_inbound_instance(instance);
        let ingress = RoleInstanceId {
            component: instance.component,
            generation: instance.generation,
            role: RoleId::Inbound(InboundId(instance.component.0)),
        };
        let group = Arc::new(InboundPeerTasks::with_limit(
            instance,
            cancel.clone(),
            protocols,
            NonZeroUsize::MIN,
        ));
        let peer_ctx = group.resource_context(binding.clone(), ingress);
        let runtime = UdpIngressRuntime::new(services)
            .with_datagram_returns(returns.clone())
            .with_peer_resources(peer_ctx)
            .with_native(Some(native_registration.clone()))
            .with_inline_direct_driver(driver_slot.clone(), cancel.clone());
        match runtime.new_dispatch(&inbound_tag).await {
            Ok(dispatch) => break (runtime, dispatch, dgram, returns, retired),
            Err(err) => {
                tracing::debug!(tag = %inbound_tag, %err, "tailscale inbound UDP dispatch init failed");
                return Ok(());
            }
        }
    };

    let mut session_routes: HashMap<u64, (SocketAddress, SocketAddress)> = HashMap::new();
    let mut session_order: VecDeque<u64> = VecDeque::new();
    let mut source_sessions = SourceSessionIds::default();
    dispatch_one(
        &udp_runtime,
        &mut dispatch,
        first_dgram,
        &mut session_routes,
        &mut session_order,
        &mut source_sessions,
    )
    .await;

    let mut direct_buf = vec![0u8; 65_536];
    let mut upstream_buf = vec![0u8; 65_536];

    loop {
        let (direct, upstream, idle, chains, cancellations) = dispatch.poll_refs();
        tokio::select! { biased;
            _ = cancel.cancelled() => break,
            maybe_dgram = udp_stack.recv_datagram_with_peer() => {
                let Some(dgram) = maybe_dgram else { break };
                if !inbound_enabled.load(Ordering::Acquire) {
                    continue;
                }
                dispatch_one(
                    &udp_runtime,
                    &mut dispatch,
                    dgram,
                    &mut session_routes,
                    &mut session_order,
                    &mut source_sessions,
                )
                .await;
            }
            incoming = direct.recv_from_addr(&mut direct_buf) => {
                match incoming {
                    Ok((n, sender)) => {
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
                            udp_stack.send_to(response.payload, orig_dst, client_src).await;
                            response.accounting.record_sent(response.payload.len());
                        }
                    }
                    Err(err) => {
                        tracing::debug!(tag = %inbound_tag, %err, "tailscale inbound direct UDP recv failed");
                    }
                }
            }
            incoming = upstream.recv_response(&mut upstream_buf) => {
                match incoming {
                    Ok(pkt) => {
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
                            udp_stack.send_to(&response.payload, orig_dst, client_src).await;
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
                        udp_stack.send_to(&response.payload, orig_dst, client_src).await;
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
    *retained
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(UdpRetainedClose {
        direct: direct_socket,
        responses,
        returns,
        retired,
    });
    Ok(())
}

#[derive(Default)]
struct SourceSessionIds {
    next_id: u64,
    by_source: HashMap<SocketAddress, u64>,
    order: VecDeque<SocketAddress>,
}

impl SourceSessionIds {
    fn id_for(&mut self, source: SocketAddress) -> u64 {
        if let Some(&id) = self.by_source.get(&source) {
            return id;
        }
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let id = self.next_id;
        self.by_source.insert(source, id);
        self.order.push_back(source);
        while self.by_source.len() > MAX_UDP_SESSION_ROUTES {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.by_source.remove(&oldest);
        }
        id
    }
}

async fn dispatch_one(
    udp_runtime: &UdpIngressRuntime,
    dispatch: &mut UdpDispatch,
    dgram: UdpStackDatagram,
    session_routes: &mut HashMap<u64, (SocketAddress, SocketAddress)>,
    session_order: &mut VecDeque<u64>,
    source_sessions: &mut SourceSessionIds,
) {
    let source_std = socket_address_to_std(dgram.source);
    let client_session_id = source_sessions.id_for(dgram.source);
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
                while session_routes.len() > MAX_UDP_SESSION_ROUTES {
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
