//! Inbound tailnet connection pump using `UserNetworkStack` when `directions.inbound` is enabled.

mod icmp;
mod udp;

use std::{
    io,
    num::NonZeroUsize,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, Weak,
    },
    time::Duration,
};

use ::tailscale::{
    key::NodePublic,
    runtime::{NodeTaskSpawner, TailscaleNodeHandle},
};
use tokio::sync::{mpsc, Semaphore};
use zero_core::{
    component::{ComponentInstanceId, TaskId},
    Address, Network, ProtocolType, Session,
};
use zero_platform_tokio::{
    contract::{
        component::ResourceDeclaration,
        lifecycle::{CloseReport, ResourceLifecycle},
        scope::{TaskClass, TaskJoinWitness, TaskScopeIdentity},
        CancellationToken, ChannelError, CloseReason,
    },
    controlled_carrier::CarrierOriginalTotals,
    AcceptedTaskFailures,
};
use zero_stack::{packet, tcp_mss_for_mtu, UserNetworkStack, UserTcpStack, UserUdpStack};
use zero_traits::{IpAddress, SocketAddress, TcpStack};

use super::transport::HostTaskSpawner;
use crate::{
    component::{background::BackgroundNetwork, instance::HostIcmpProbeOwner},
    runtime::{
        inbound_operation::raw_ip::native_obligations::{ChildKind, NativeObligations},
        inbound_owners::HostPeerBinding,
        raw_ip::RawIpEndpointBoundary,
        tcp_ingress::{NoClientResponseStreamProtocol, TcpIngressRuntime},
    },
    transport::ReplayStream,
};

const INBOUND_OUTBOUND_QUEUE_CAP: usize = 256;
const MAX_INBOUND_TCP_CONNS: usize = 64;
const TAILSCALE_RETAINED_CLIENT_FAILURES: usize = 16;

pub(super) struct InboundPumpStart {
    pub(super) tag: String,
    pub(super) network: Option<Arc<BackgroundNetwork>>,
    pub(super) inbound_enabled: Arc<AtomicBool>,
    pub(super) instance: ComponentInstanceId,
    pub(super) scope: TaskScopeIdentity,
    pub(super) node: TailscaleNodeHandle,
    pub(super) boundary: RawIpEndpointBoundary,
    pub(super) mtu: u16,
    pub(super) spawner: Arc<HostTaskSpawner>,
    pub(super) cancel: CancellationToken,
    pub(super) deadline: tokio::time::Instant,
}

/// Userspace TCP/UDP/ICMP responder and router for unsolicited inbound tailnet IP packets.
///
/// Owned by the event-pump task so dropping it on cancellation releases the
/// `UserTcpStack` / `UserUdpStack` handles and lets their workers exit cleanly.
pub(super) struct InboundPump {
    tcp: Arc<UserTcpStack>,
    udp: Arc<UserUdpStack>,
    icmp: icmp::InboundIcmpRelay,
}

pub(super) type TrackedBindings = Arc<Mutex<Vec<(TaskId, TaskJoinWitness, Arc<HostPeerBinding>)>>>;

/// Post-join cleanup handle retained by `TailscaleLifecycleOwner` without
/// keeping strong references to `UserTcpStack` or `UserUdpStack`.
pub(super) struct InboundPumpClose {
    tcp: Weak<UserTcpStack>,
    native: NativeObligations,
    tracked_bindings: TrackedBindings,
    udp_retained: udp::RetainedUdpCloses,
    icmp_owner: Mutex<Option<HostIcmpProbeOwner>>,
    // Last: drops after tracked bindings, UDP/ICMP originals, and native obligations settle.
    _client_failures: Option<AcceptedTaskFailures>,
}

impl InboundPump {
    pub(super) async fn start(params: InboundPumpStart) -> io::Result<(Self, InboundPumpClose)> {
        let InboundPumpStart {
            tag,
            network,
            inbound_enabled,
            instance,
            scope,
            node,
            boundary,
            mtu,
            spawner,
            cancel,
            deadline,
        } = params;

        let native = NativeObligations::new(MAX_INBOUND_TCP_CONNS, udp::MAX_INBOUND_UDP_SOURCES, 0);
        native.bind_source(scope.clone()).map_err(|err| {
            io::Error::other(format!("bind tailscale inbound obligations: {err}"))
        })?;

        let (client_failures, lookup_root, icmp_owner, icmp_grant) = match network.as_ref() {
            Some(net) => {
                let originals = net
                    .current_services()
                    .and_then(|src| src.protocols().map_err(io::Error::other))
                    .map(|protocols| protocols.runtime_host().original_budgets().clone())?;
                let memory = originals.packet.driver_metadata_view();
                let failures =
                    AcceptedTaskFailures::prepare_weak(instance, &spawner.registrar(), &memory)
                        .map_err(io::Error::other)?;
                failures.set_retained_failure_limit(TAILSCALE_RETAINED_CLIENT_FAILURES);
                let icmp_decl = ResourceDeclaration::NativeIcmp {
                    max_sockets: NonZeroUsize::new(icmp::MAX_INBOUND_ICMP_PROBES)
                        .expect("non-zero ICMP probe limit"),
                };
                let mut owner = HostIcmpProbeOwner::new_with_metadata(
                    instance,
                    &icmp_decl,
                    cancel.clone(),
                    &memory,
                )
                .map_err(io::Error::other)?;
                let retirement = spawner
                    .registrar()
                    .retirement_observation()
                    .ok_or_else(|| {
                        io::Error::other("tailscale task scope retired before ICMP owner bind")
                    })?;
                owner
                    .bind_original_budgets(&originals.carrier, retirement)
                    .map_err(io::Error::other)?;
                owner.start(deadline).await.map_err(io::Error::other)?;
                let grant = owner.grant();
                (
                    Some(failures),
                    Arc::downgrade(&originals.carrier),
                    Some(owner),
                    Some(grant),
                )
            }
            None => (None, Weak::new(), None, None),
        };

        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(INBOUND_OUTBOUND_QUEUE_CAP);
        let stack = UserNetworkStack::new_with_packet_output_and_task_owner(
            outbound_tx.clone().into(),
            tcp_mss_for_mtu(mtu),
            spawner.clone(),
        );
        let (tcp, udp) = stack.into_parts();

        let tracked_bindings = Arc::new(Mutex::new(Vec::new()));
        let udp_retained = Arc::new(Mutex::new(Vec::new()));
        let inbound_tag = format!("endpoint/{tag}");

        // Forward stack response packets (SYN-ACK, ACK, FIN, UDP/ICMP responses) back into TailscaleNode.
        let tx_cancel = cancel.clone();
        spawner.spawn(
            "tailscale-inbound-tx",
            Box::pin(async move {
                loop {
                    tokio::select! {
                        _ = tx_cancel.cancelled() => break,
                        maybe_pkt = outbound_rx.recv() => {
                            let Some(pkt) = maybe_pkt else { break };
                            if boundary
                                .submit_inbound_response(pkt, |pkt| node.send_ip_async(pkt))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            }),
        )?;

        let icmp = icmp::InboundIcmpRelay::new(icmp::InboundIcmpParams {
            inbound_tag: inbound_tag.clone(),
            network: network.clone(),
            inbound_enabled: inbound_enabled.clone(),
            instance,
            mtu,
            outbound_tx,
            grant: icmp_grant,
            spawner: spawner.clone(),
            cancel: cancel.clone(),
        });

        // Accept established inbound tailnet TCP streams and route them through TcpIngressRuntime.
        spawn_inbound_tcp(
            inbound_tag.clone(),
            network.clone(),
            inbound_enabled.clone(),
            instance,
            tcp.clone(),
            native.clone(),
            spawner.clone(),
            cancel.clone(),
            tracked_bindings.clone(),
            client_failures.clone(),
            lookup_root.clone(),
        )?;

        // Route inbound tailnet UDP datagrams through per-source UdpIngressRuntime workers.
        udp::spawn_inbound_udp(udp::InboundUdpParams {
            inbound_tag,
            network,
            inbound_enabled,
            instance,
            _scope: scope,
            udp: udp.clone(),
            native: native.clone(),
            spawner,
            cancel,
            retained: udp_retained.clone(),
            tracked_bindings: tracked_bindings.clone(),
            client_failures: client_failures.clone(),
            lookup_root,
        })?;

        let close = InboundPumpClose {
            tcp: Arc::downgrade(&tcp),
            native,
            tracked_bindings,
            udp_retained,
            icmp_owner: Mutex::new(icmp_owner),
            _client_failures: client_failures,
        };
        Ok((Self { tcp, udp, icmp }, close))
    }

    pub(super) async fn feed(&self, peer: NodePublic, raw_packet: &[u8]) {
        let peer_identity: Option<Arc<str>> = Some(Arc::from(format!("tailscale:{peer}")));
        match packet::ip_protocol(raw_packet) {
            Some(packet::IPPROTO_TCP) => {
                self.tcp.feed_with_peer(raw_packet, peer_identity).await;
            }
            Some(packet::IPPROTO_UDP) => {
                self.udp.feed_with_peer(raw_packet, peer_identity).await;
            }
            Some(packet::IPPROTO_ICMP | packet::IPPROTO_ICMPV6) => {
                self.icmp.dispatch(raw_packet);
            }
            _ => {}
        }
    }
}

impl InboundPumpClose {
    pub(super) fn revoke(&self, reason: CloseReason) {
        self.native.revoke(reason);
        if let Some(owner) = self
            .icmp_owner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            owner.revoke(reason);
        }
    }

    /// Expires active TCP stack connections so retransmission workers exit
    /// immediately before `wait_all_joined`.
    pub(super) async fn expire_connections(&self) {
        if let Some(tcp) = self.tcp.upgrade() {
            tcp.cleanup_idle(Duration::ZERO).await;
        }
    }

    /// Settles tracked bindings, UDP/ICMP originals, and native obligations
    /// after all spawned tasks have joined.
    pub(super) async fn shutdown(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<CloseReport, ChannelError> {
        reap_joined_bindings(&self.tracked_bindings);
        let mut report = CloseReport::default();

        let pending_udp = std::mem::take(
            &mut *self
                .udp_retained
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let mut remaining_udp = Vec::new();
        let mut first_error = None;
        for mut retained in pending_udp {
            match retained.shutdown_until(deadline).await {
                Ok(udp_report) => {
                    let unfinished = !udp_report.unfinished.is_empty();
                    report.append(udp_report);
                    if unfinished {
                        remaining_udp.push(retained);
                    }
                }
                Err(err) => {
                    remaining_udp.push(retained);
                    first_error.get_or_insert(err);
                }
            }
        }
        if !remaining_udp.is_empty() {
            self.udp_retained
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend(remaining_udp);
        }

        let icmp_owner = self
            .icmp_owner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(mut owner) = icmp_owner {
            match owner.shutdown(deadline).await {
                Ok(icmp_report) => {
                    let unfinished = !icmp_report.unfinished.is_empty();
                    report.append(icmp_report);
                    if unfinished {
                        *self
                            .icmp_owner
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(owner);
                    }
                }
                Err(err) => {
                    *self
                        .icmp_owner
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(owner);
                    first_error.get_or_insert(err);
                }
            }
        }

        let mut native = self.native.clone();
        match native.shutdown(deadline).await {
            Ok(native_report) => report.append(native_report),
            Err(err) => {
                first_error.get_or_insert(err);
            }
        }

        if let Some(err) = first_error {
            return Err(err);
        }
        Ok(report)
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_inbound_tcp(
    inbound_tag: String,
    network: Option<Arc<BackgroundNetwork>>,
    inbound_enabled: Arc<AtomicBool>,
    instance: ComponentInstanceId,
    tcp_accept: Arc<UserTcpStack>,
    native: NativeObligations,
    spawner: Arc<HostTaskSpawner>,
    cancel: CancellationToken,
    tracked_bindings: TrackedBindings,
    client_failures: Option<AcceptedTaskFailures>,
    lookup_root: Weak<CarrierOriginalTotals>,
) -> io::Result<()> {
    let conn_spawner = spawner.clone();
    spawner.spawn(
        "tailscale-inbound-tcp",
        Box::pin(async move {
            let semaphore = Arc::new(Semaphore::new(MAX_INBOUND_TCP_CONNS));
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    accepted = tcp_accept.accept() => {
                        let Some((stream, src, dst)) = accepted else { break };
                        if !inbound_enabled.load(Ordering::Acquire) {
                            drop(stream);
                            continue;
                        }
                        reap_joined_bindings(&tracked_bindings);
                        let Ok(sem_permit) = semaphore.clone().try_acquire_owned() else {
                            tracing::debug!(tag = %inbound_tag, "dropping tailscale inbound TCP at concurrency cap");
                            drop(stream);
                            continue;
                        };
                        let Some(services) = network
                            .as_ref()
                            .and_then(|net| net.current_services().ok())
                            .and_then(|src| src.runtime_services().ok())
                        else {
                            drop(stream);
                            continue;
                        };
                        let services = services
                            .for_inbound(inbound_tag.clone())
                            .with_inbound_instance(instance);
                        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                        let Ok(mut permit) = native.reserve_reclaimed(ChildKind::Tcp, deadline).await else {
                            drop(stream);
                            continue;
                        };
                        let mut task_failure = match client_failures.as_ref() {
                            Some(book) => {
                                let Ok(mut reserved) = book.reserve() else {
                                    tracing::debug!(
                                        tag = %inbound_tag,
                                        "dropping tailscale inbound TCP: task failure book capacity"
                                    );
                                    drop(stream);
                                    continue;
                                };
                                reserved.begin_registration();
                                Some(reserved)
                            }
                            None => None,
                        };

                        let mut session = Session::new(
                            0,
                            socket_address_to_address(dst),
                            dst.port,
                            Network::Tcp,
                            ProtocolType::UNKNOWN,
                        );
                        session.source_ip = Some(socket_address_to_address(src));
                        session.source_port = Some(src.port);
                        session.inbound_peer_identity = stream.peer_identity();
                        session.transparent_target = true;

                        let conn_cancel = cancel.child_token();
                        let binding = Arc::new(HostPeerBinding::for_tracked_task(
                            instance,
                            conn_cancel.clone(),
                            conn_spawner.registrar(),
                            lookup_root.clone(),
                        ));
                        let conn_binding = binding.clone();
                        let registration = permit.registration();
                        let conn_tag = inbound_tag.clone();

                        let spawn_res = conn_spawner.spawn_tracked(
                            "tailscale-inbound-tcp-conn",
                            Box::pin(async move {
                                let _sem_permit = sem_permit;
                                if conn_binding.wait_bound().await.is_err() {
                                    return;
                                }
                                if permit.bind_caller(conn_binding).is_err() || permit.enter().is_err() {
                                    return;
                                }
                                let tcp_runtime = TcpIngressRuntime::new(
                                    services,
                                    conn_tag,
                                    None,
                                )
                                .with_caller_native(registration.clone());
                                let protocol = NoClientResponseStreamProtocol::new();
                                let result = tokio::select! { biased;
                                    _ = conn_cancel.cancelled() => Ok(()),
                                    res = tcp_runtime.serve(
                                        session,
                                        ReplayStream::new(stream, Vec::new()),
                                        &protocol,
                                    ) => res,
                                };
                                registration.note_no_gateway_opened();
                                let _ = permit.consume_business_result(result);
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
                                                "failed to bind tailscale inbound TCP task failure"
                                            );
                                        }
                                    }
                                }
                                binding.bind_tracked_task(task_id, witness.clone());
                                tracked_bindings
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .push((task_id, witness, binding));
                            }
                            Err(err) => {
                                if let Some(reserved) = task_failure.take() {
                                    reserved.known_not_registered();
                                }
                                tracing::debug!(tag = %inbound_tag, %err, "failed to spawn tailscale inbound TCP worker");
                            }
                        }
                    }
                }
            }
        }),
    )
}

fn reap_joined_bindings(tracked: &Mutex<Vec<(TaskId, TaskJoinWitness, Arc<HostPeerBinding>)>>) {
    let mut guard = tracked
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.retain(|(task_id, witness, binding)| {
        if witness.try_joined().is_some() {
            let _ = binding.receive_primary_joined(*task_id);
            binding.mark_tracked_joined(*task_id, TaskClass::Auxiliary);
            false
        } else {
            true
        }
    });
}

fn socket_address_to_address(address: SocketAddress) -> Address {
    match address.ip {
        IpAddress::V4(ip) => Address::Ipv4(ip),
        IpAddress::V6(ip) => Address::Ipv6(ip),
    }
}
