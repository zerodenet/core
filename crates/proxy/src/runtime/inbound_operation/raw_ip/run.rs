//! Standard Packet routing owns the stack, policy, accounting and task graphs.
use super::observation::HostObserver;
use super::statistics::IngressTraffic;
use super::*;
use crate::runtime::raw_ip::tasks::scoped::{ScopedSourceTasks, SourceJoinFailure};
use std::time::Instant;
use zero_platform_tokio::contract::{
    context::{HandshakeContext, SessionIdentitySource},
    inbound::{AcceptedRequest, PendingInbound, ReplyOutcome},
    packet::{self},
    ChannelError, Impact, Reason, Stage,
};
use zero_stack::{OwnedFragmentReassembler, UserNetworkStack};
mod send;
#[cfg(test)]
#[path = "tests/driver_retirement.rs"]
mod tests;

fn driver_outcome(
    finished: Option<Result<Result<(), EngineError>, SourceJoinFailure>>,
    source_stopping: bool,
    drivers: &ScopedSourceTasks<Result<(), EngineError>>,
) -> Result<(), EngineError> {
    match finished {
        Some(Ok(result)) => result,
        // Revoking this Source can interrupt the dispatcher's body before it
        // publishes a result. Its successful original join still has to be
        // consumed and its registration acknowledged by the host Scope.
        Some(Err(SourceJoinFailure::Scope { source: None, .. })) if source_stopping => Ok(()),
        Some(Err(error)) => Err(std::io::Error::other(drivers.remember(error)).into()),
        None => Err(std::io::Error::other("packet stack drivers ended").into()),
    }
}

struct NoBusinessIdentity;
impl SessionIdentitySource for NoBusinessIdentity {
    fn allocate(&self) -> Result<zero_core::component::SessionId, ChannelError> {
        Err(ChannelError::new(
            Stage::Handshake,
            Reason::InvalidConfig,
            Impact::Packet,
        ))
    }
}
pub(in crate::runtime) async fn run(
    pending: PendingInbound,
    context: PacketSourceContext,
    runtime: InboundListenerRuntime,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), EngineError> {
    let same_original = match &context.original {
        PacketSourceOriginal::Listener(original) => pending
            .packet_listener()
            .is_some_and(|actual| actual.same_listener(original)),
        PacketSourceOriginal::Device(original) => pending
            .packet_device()
            .is_some_and(|actual| actual.same_provider(original)),
    };
    if !same_original {
        return Err(
            std::io::Error::other("packet source differs from its original listener").into(),
        );
    }
    let children = context.children;
    let tun = context.tun;
    let route = runtime.route_factory();
    let inbound = route.for_connection(None).inbound_instance()?;
    let cancel = runtime
        .host_control()
        .ok_or_else(|| std::io::Error::other("packet source has no actual host"))?
        .cancellation();
    let request = pending
        .complete(HandshakeContext {
            accepted: None,
            connection: None,
            inbound,
            identities: Arc::new(NoBusinessIdentity),
            deadline: tokio::time::Instant::now() + Duration::from_secs(30),
            cancel: cancel.clone(),
        })
        .await
        .map_err(std::io::Error::other)?;
    let AcceptedRequest::Packet(accepted) = request else {
        return Err(std::io::Error::other("endpoint source did not hand off Packet").into());
    };
    let memory = accepted.packet_memory().ok_or_else(|| {
        std::io::Error::other("actual Packet Source omitted its original allocation view/layout")
    })?;
    memory.view.check_open().map_err(std::io::Error::other)?;
    let fragments = OwnedFragmentReassembler::new_with_memory(memory.view.clone())
        .map_err(std::io::Error::other)?;
    // This Source is not Ready and no Raw child has been spawned. Reject a
    // new candidate before it can admit TCP/UDP work, never late in an already
    // running dispatcher. Its real Root view comes from this accepted original.
    let udp_scratch = crate::inbound::tun::udp::UdpScratch::prepare(&memory.view)?;
    let link_mtu = accepted
        .link_mtu()
        .ok_or_else(|| std::io::Error::other("packet source omitted link MTU"))?;
    if let Some(policy) = &tun {
        if policy.mtu != link_mtu
            || policy.addresses.is_empty()
            || policy
                .addresses
                .iter()
                .any(|(address, mask)| address.is_ipv4() != mask.is_ipv4())
        {
            return Err(std::io::Error::other(
                "System TUN policy differs from its original declared source",
            )
            .into());
        }
    }
    let facts = Arc::new(accepted.facts().clone());
    if facts.inbound != inbound
        || facts.endpoint.0 != inbound.component.0
        || facts.subject.is_some()
        || facts.peer.is_some()
    {
        return Err(std::io::Error::other("packet facts differ from actual host endpoint").into());
    }
    let (wire_ready, route_ready) = match runtime.readiness() {
        Some(ready) => {
            let mut parts = ready.split(2)?.into_iter();
            (parts.next(), parts.next())
        }
        None => (None, None),
    };
    let observer = Arc::new(HostObserver {
        traffic: Mutex::new(Arc::new(IngressTraffic::pending())),
        route: route.clone(),
        ready: wire_ready,
        native_io: tun.as_ref().map(|policy| policy.native_io.clone()),
    });
    #[cfg(test)]
    eprintln!(
        "actual Packet Source main before respond: {:?}",
        facts.inbound
    );
    let Some(session) =
        Box::pin(accepted.respond_observed(ReplyOutcome::LocalChannelReady, observer.clone()))
            .await
            .map_err(std::io::Error::other)?
    else {
        return Ok(());
    };
    #[cfg(feature = "datagram-route-runtime")]
    if let PacketSourceOriginal::Listener(original) = &context.original {
        let actual = original
            .provider()
            .and_then(|provider| provider.origin())
            .ok_or_else(|| {
                std::io::Error::other("Packet source wire lacks its original registration")
            })?;
        route.bind_actual_packet_source(actual, memory.clone())?;
    }
    #[cfg(test)]
    eprintln!(
        "actual Packet Source main source projection completed: {:?}",
        facts.inbound
    );
    let (sender, mut packet_rx) = send::Sender::take(session);
    let mut sender = Some(sender);
    let mut sending: Option<send::Pending> = None;
    let telemetry = memory.view.telemetry().clone();
    let (response_tx, mut responses) = mpsc::channel::<zero_traits::PacketBuffer>(256);
    let response_tx: zero_stack::packet_output::PacketSender =
        zero_stack::packet_output::PacketSender::from(response_tx)
            .with_return_mtu(link_mtu)
            .with_packet_memory_view(
                memory.view,
                crate::runtime::raw_ip::memory::wire_layout(memory.layout),
            )
            .map_err(std::io::Error::other)?;
    let (tcp, udp) = UserNetworkStack::new_with_packet_output_and_task_owner(
        response_tx.clone(),
        zero_stack::tcp_mss_for_mtu(link_mtu),
        Arc::new(super::stack_tasks::StackTasks(
            children.stack_workers.clone(),
        )),
    )
    .into_parts();
    #[cfg(test)]
    eprintln!(
        "actual Packet Source main before driver consumer lease: {:?}",
        facts.inbound
    );
    let mut tasks = children
        .drivers
        .lock()
        .await
        .map_err(std::io::Error::other)?;
    #[cfg(test)]
    eprintln!(
        "actual Packet Source main got driver consumer, before original Main witness: {:?}",
        facts.inbound
    );
    tasks
        .spawn(tcp::accept(
            tcp.clone(),
            route.clone(),
            children
                .connections
                .clone()
                .ok_or_else(|| std::io::Error::other("packet child group absent"))?,
            children
                .host
                .clone()
                .ok_or_else(|| std::io::Error::other("packet host absent"))?,
            children.native.clone(),
            tun.clone(),
            tcp::TcpSourceTasks::hosted(
                telemetry,
                children.tcp_dns.clone(),
                children
                    .host
                    .as_ref()
                    .ok_or_else(|| std::io::Error::other("packet host absent"))?
                    .packet_source_admission()
                    .await
                    .map_err(std::io::Error::other)?,
                children.limits,
            ),
        ))
        .map_err(std::io::Error::other)?;
    #[cfg(test)]
    eprintln!(
        "actual Packet Source main original Main witness observed: {:?}",
        facts.inbound
    );
    let udp_runtime = runtime.udp_runtime();
    let udp_stack = udp.clone();
    let udp_tag = route.inbound_tag().to_owned();
    let udp_owners = children.udp.clone();
    let udp_policy = tun.clone();
    tasks
        .spawn(async move {
            match udp_policy {
                Some(policy) => {
                    crate::inbound::tun::udp::run_with_device_tasks(
                        udp_runtime,
                        udp_stack,
                        udp_tag,
                        udp_owners,
                        udp_scratch,
                        policy,
                    )
                    .await
                }
                None => {
                    crate::inbound::tun::udp::run_with_owned_tasks(
                        udp_runtime,
                        udp_stack,
                        udp_tag,
                        udp_owners,
                        udp_scratch,
                    )
                    .await
                }
            }
        })
        .map_err(std::io::Error::other)?;
    let echo = IcmpEchoRelay::new_owned(
        response_tx.clone(),
        route.clone(),
        shutdown.clone(),
        children.echoes.clone(),
        children.icmp.clone(),
        children.limits.icmp,
    );
    let packet_roles = children.packet_roles.clone();
    let mut closing_packet_roles: Option<
        zero_platform_tokio::contract::BoxFuture<
            'static,
            Result<(), zero_platform_tokio::contract::ChannelError>,
        >,
    > = None;
    let source_host = children
        .host
        .as_ref()
        .ok_or_else(|| std::io::Error::other("Packet source main has no actual host"))?;
    #[cfg(test)]
    eprintln!(
        "actual Packet Source main before same Main checkpoint take: {:?}",
        facts.inbound
    );
    let checkpoint = source_host
        .take_packet_main_checkpoint()
        .await
        .map_err(std::io::Error::other)?;
    #[cfg(test)]
    eprintln!(
        "actual Packet Source main initialized before real route-loop poll: {:?}",
        facts.inbound
    );
    let mut pins = route.packet_statistics_pins();
    let mut fragments = fragments;
    let mut device_generation = None;
    let mut maintenance = tokio::time::interval(Duration::from_secs(5));
    maintenance.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut cleanup = tokio::time::interval(Duration::from_secs(30));
    cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Keep the routing state machine and its per-packet continuation out of
    // each other's poll frames on default-stack unoptimized native runtimes.
    // Both still execute in this original Main task with its retained queues.
    let outcome=Box::pin(crate::runtime::inbound_owners::InboundReady::poll_optional(route_ready,async { loop {
        if cancel.is_cancelled() || *shutdown.borrow() { break Ok(()); }
        tokio::select! {
            _=cancel.cancelled()=>break Ok(()),
            request=checkpoint.requested()=>{
                #[cfg(test)] eprintln!("actual Packet Main checkpoint received: source={:?} request={request}", facts.inbound);
                let deadline=checkpoint.request_deadline(request).unwrap_or_else(tokio::time::Instant::now);
                let idle=if pins.packet_routes_quiescent() && sending.is_none() && responses.is_empty() && closing_packet_roles.is_none() {
                    #[cfg(test)] eprintln!("actual Packet Main before native census: source={:?} request={request}", facts.inbound);
                    let native = children.native.quiescent(deadline).await;
                    #[cfg(test)] eprintln!("actual Packet Main after native census: source={:?} request={request} result={native:?}", facts.inbound);
                    match native {
                        Ok(native)=> {
                            let peers = source_host.peer_groups_quiescent();
                            let echoes = children.echoes.quiescent();
                            let associations = children.udp.quiescent();
                            let dns = children.tcp_dns.as_ref().is_none_or(|tasks|tasks.quiescent());
                            let tcp_idle = tcp.quiescent().await;
                            let udp_idle = udp.quiescent().await;
                            tracing::debug!(inbound=?facts.inbound,request,native,peers,echoes,associations,dns,tcp_idle,udp_idle,
                                "actual Packet Main pause census");
                            native && peers && echoes && associations && dns && tcp_idle && udp_idle
                        },
                        Err(source)=>{checkpoint.reject(request,source);false}
                    }
                }else{false};
                // No admitted pin or actual queued/native child work may be
                // evicted to make a policy change fit. Only this same Source
                // main may settle its own now-idle logical session cache.
                #[cfg(test)] eprintln!("actual Packet Main before idle session close: source={:?} request={request} census={idle}", facts.inbound);
                let idle=if idle { match packet_roles.close_idle(deadline).await {
                    Ok(())=>true,
                    Err(source)=>{checkpoint.reject(request,source);false}
                }}else{false};
                #[cfg(test)]
                if !idle { eprintln!("actual Packet Main pause rejected: source={:?} request={} pins={} sending={} responses={} closing_roles={}",
                    facts.inbound,request,pins.packet_routes_quiescent(),sending.is_some(),responses.len(),closing_packet_roles.is_some()); }
                #[cfg(test)] eprintln!("actual Packet Main checkpoint ACK: source={:?} request={request} idle={idle}", facts.inbound);
                if !idle {
                    tracing::debug!(inbound = ?facts.inbound, request,
                        routes_idle = pins.packet_routes_quiescent(), sending = sending.is_some(),
                        responses = responses.len(), closing_roles = closing_packet_roles.is_some(),
                        "Packet Main pause remains charged");
                }
                checkpoint.acknowledge(request,idle);
                tokio::select! {_=cancel.cancelled()=>break Ok(()),_=checkpoint.resumed(request)=>{}}
            },
            changed=shutdown.changed()=>if changed.is_err()||*shutdown.borrow() {break Ok(())},
            received=packet::recv(packet_rx.as_mut())=>{
                let Some(received)=received.map_err(std::io::Error::other)? else { break Ok(()) };
                if received.return_association.endpoint!=facts.endpoint || received.return_association.generation!=facts.inbound.generation {return Err(std::io::Error::other("packet belongs to another endpoint generation").into());}
                if device_generation!=Some(received.return_association.correlation) { fragments.reset();device_generation=Some(received.return_association.correlation); }
                let ingress=received.ingress().ok_or_else(||std::io::Error::other("packet source omitted endpoint facts"))?;
                let peer=received.return_association.peer.as_ref().map(|id|id.0.clone());let traffic=observer.traffic.lock().unwrap().clone();
                Box::pin(super::route::feed_inner_packet(received,facts.clone(),source_host,&packet_roles,ingress.local_destination,&traffic,peer,ingress.mtu,link_mtu,&tcp,&udp,&response_tx,&echo,&route,&mut pins,&mut fragments,tun.as_ref())).await;
            }
            _=packet_roles.retired(), if closing_packet_roles.is_none()=>{
                let same = packet_roles.clone();
                closing_packet_roles=Some(Box::pin(async move { same.close_retired(tokio::time::Instant::now()+Duration::from_secs(5)).await }));
            }
            closed=async { closing_packet_roles.as_mut().expect("same pending Packet controllers").await }, if closing_packet_roles.is_some()=>{
                closing_packet_roles=None;
                closed.map_err(std::io::Error::other)?;
            }
            returned=packet_roles.next(), if sender.is_some()=>{
                match returned {
                    Some(returned) if pins.permits_standard_return(&returned.packet)=>{
                        sending=Some(sender.take().expect("idle original Packet sender").send(returned.into_packet()));
                    }
                    Some(returned)=>returned.discard_policy(),
                    None if closing_packet_roles.is_none()=>{
                        let same = packet_roles.clone();
                        closing_packet_roles=Some(Box::pin(async move { same.close_retired(tokio::time::Instant::now()+Duration::from_secs(5)).await }));
                    }
                    None=>{},
                }
            }
            response=responses.recv(), if sender.is_some()=>{
                let Some(response)=response else {return Err(std::io::Error::other("packet response channel ended").into());};
                let response=zero_core::packet::IpPacket::new(response,zero_core::packet::ReturnAssociation { endpoint:facts.endpoint,generation:facts.inbound.generation,peer:None,correlation:0 }).map_err(|_|std::io::Error::other("invalid routed IP response"))?;
                sending=Some(sender.take().expect("idle original Packet sender").send(response));
            }
            completed=async { sending.as_mut().expect("pending original write").await }, if sending.is_some()=>{
                let (returned,result)=completed;sending=None;sender=Some(returned);
                if let Err(failure)=result {
                    // An explicit host stop can race the original writer's
                    // revocation. Preserve genuine I/O and Unknown failures.
                    if (cancel.is_cancelled() || *shutdown.borrow()) && failure.failure.error.reason==Reason::Revoked && failure.failure.delivery==zero_platform_tokio::contract::DeliveryState::NotSubmitted { break Ok(()); }
                    return Err(std::io::Error::other(failure.failure).into());
                }
            }
            _=pins.management_changed()=>{route.retain_admitted_packet_pins(&mut pins);pins.expire();}
            _=maintenance.tick()=>{fragments.cleanup_expired(Instant::now());route.retain_admitted_packet_pins(&mut pins);}
            _=cleanup.tick()=>tcp.cleanup_idle(Duration::from_secs(300)).await,
            finished=tasks.join_next()=>break driver_outcome(finished, cancel.is_cancelled(), &children.drivers),
        }
    }})).await;
    if let Err(error) = &outcome {
        tracing::debug!(?error, "standard Packet endpoint routing failed");
    }
    drop(sending);
    drop(sender);
    drop(packet_rx);
    children.drivers.finish(&mut tasks).await;
    // The host observer joins the Critical wire task; waiting for its witness
    // here would deadlock that same Scope. Native/joins remain host gates.
    outcome
}
