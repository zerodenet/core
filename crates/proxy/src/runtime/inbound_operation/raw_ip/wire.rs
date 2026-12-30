//! The real wire driver owns encrypted I/O, timers and endpoint returns only.
//! Raw packets cross the standard Packet session before host routing.
mod prepared_outer;
mod proxy_memory;
use super::lifecycle::{peers_changed, receive_endpoint_packet, refresh_device_generation};
use super::observation::WireTraffic;
use super::outer::{peer_carrier, refresh_endpoint_peers, send_network_actions, ProxiedWirePacket};
use super::*;
use crate::runtime::raw_ip::timer::{self, PeerTimers};
use std::time::Instant;
use zero_api::TrafficPlane;
use zero_stack::{packet, OwnedFragmentOutcome, OwnedFragmentReassembler};
mod pause;
mod prepared;
mod receive;
use pause::{evaluate_pause, PauseMetrics, PauseStep};
use receive::{Delivery, ReadMemory};

pub(super) struct Wire {
    pub device: Box<dyn RawIpInboundDevice>,
    pub endpoint: Option<RawIpInboundEndpoint>,
    pub proxies: tasks::RetainedTasks<()>,
    pub carriers: Vec<Option<Arc<dyn RawIpWireCarrier>>>,
    pub outer_owners:
        Arc<std::sync::Mutex<Vec<Arc<crate::runtime::raw_ip::RegisteredProxiedRawIpWireCarrier>>>>,
    pub proxy_reads: Vec<Option<zero_tun::packet_memory::NativeReadGrant>>,
    pub proxy_codecs: Vec<Vec<crate::protocol_registry::packet_memory::PacketCodecReceiveMemory>>,
}
#[expect(
    clippy::too_many_arguments,
    reason = "the existing raw-IP wire driver borrows each original view and scope explicitly"
)]
pub(super) async fn run(
    mut operation: Wire,
    grant: zero_platform_tokio::contract::component::GrantedDatagramListener,
    reads: [zero_tun::packet_memory::NativeReadGrant; 2],
    control: zero_tun::packet_memory::NativeReadGrant,
    egress: zero_platform_tokio::EgressInterfaceControl,
    packets: mpsc::Sender<zero_core::packet::IpPacket>,
    mut responses: mpsc::Receiver<zero_core::packet::IpPacket>,
    facts: zero_core::packet::PacketFacts,
    observer: Arc<dyn zero_platform_tokio::contract::packet::PacketObserver>,
    mut shutdown: watch::Receiver<bool>,
    cancel: zero_platform_tokio::contract::CancellationToken,
    checkpoint: zero_platform_tokio::contract::packet::PacketSourceCheckpoint,
) -> Result<(), EngineError> {
    let (mut socket, mut wire_sender) = super::socket::RawIpReceive::split(grant, egress);
    let mut traffic = WireTraffic::new(observer.clone());
    traffic.refresh(operation.device.as_ref());
    #[cfg(test)]
    eprintln!(
        "actual Packet Source wire before proxy consumer lease: {:?}",
        facts.inbound
    );
    let mut proxied_tasks = operation
        .proxies
        .lock()
        .await
        .map_err(std::io::Error::other)?;
    #[cfg(test)]
    eprintln!(
        "actual Packet Source wire got proxy consumer: {:?}",
        facts.inbound
    );
    #[cfg(test)]
    let first_receive_poll = std::sync::Once::new();
    let initial_endpoints = operation
        .endpoint
        .as_ref()
        .map(|endpoint| endpoint.peers.borrow().initial_endpoints.clone())
        .unwrap_or_default();
    let mut peer_revision = u64::MAX;
    let mut proxy_generation = zero_platform_tokio::contract::CancellationToken::new();
    let mut initial_endpoints = initial_endpoints;
    let mut endpoints = (0..operation.device.peer_count())
        .map(|peer| {
            super::lifecycle::retained_endpoint(operation.device.as_ref(), &initial_endpoints, peer)
        })
        .collect::<Vec<_>>();
    let mut generation = operation.device.generation();
    let (proxied_tx, mut proxied_rx) = mpsc::channel::<ProxiedWirePacket>(256);
    let mut peer_uses_proxy = Vec::new();
    let protocol_memory = zero_tun::packet_memory::PacketDatagramWorkspaces {
        reads: reads.clone(),
        control: Some(control.clone()),
    };
    let read_memory = ReadMemory(reads, control);
    let mut buffer: Option<zero_tun::packet_memory::NativeReadBuffer> = None;
    let mut decode: Option<zero_tun::packet_memory::NativeReadBuffer> = None;
    let mut receiving: Option<
        zero_platform_tokio::contract::BoxFuture<'static, Result<(), EngineError>>,
    > = None;
    let mut pending_deliveries = std::collections::VecDeque::<Delivery>::new();
    let memory = read_memory.0[0]
        .memory_view()
        .map_err(std::io::Error::other)?;
    let mut fragments =
        OwnedFragmentReassembler::new_with_memory(memory.clone()).map_err(std::io::Error::other)?;
    let mut endpoint_fragments =
        OwnedFragmentReassembler::new_with_memory(memory).map_err(std::io::Error::other)?;
    let mut maintenance = tokio::time::interval(Duration::from_secs(5));
    maintenance.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut fragment_id = 1_u32;
    refresh_endpoint_peers(
        operation.endpoint.as_mut(),
        &mut peer_revision,
        &mut initial_endpoints,
        &mut endpoints,
        &mut fragments,
        &mut endpoint_fragments,
        &operation.proxies,
        &mut proxied_tasks,
        &proxied_tx,
        &mut proxied_rx,
        &mut peer_uses_proxy,
        &mut proxy_generation,
        &operation.proxy_reads,
        &operation.carriers,
    )
    .await?;
    let mut peer_changes = operation
        .endpoint
        .as_ref()
        .map(|endpoint| endpoint.peers.clone());
    let mut peer_network_generation = operation
        .endpoint
        .as_ref()
        .map(|endpoint| endpoint.peers.borrow().network_generation)
        .unwrap_or(0);
    let mut timers = PeerTimers::default();
    let mut peer_timer_phases: Vec<(u64, timer::PeerRecovery)> = Vec::new();
    let mut timer_revision = None;
    let mut pause_request = None;
    let mut pause_observed = None;
    let outcome = async { 'wire: loop {
        if receiving.is_none() {
            if let Some(next) = pending_deliveries.pop_front() {
                receiving = Some(Box::pin(next.run()));
            }
        }
        if pause_request.is_none() {
        refresh_endpoint_peers(
            operation.endpoint.as_mut(),
            &mut peer_revision,
            &mut initial_endpoints,
            &mut endpoints,
            &mut fragments,
            &mut endpoint_fragments,
            &operation.proxies,
            &mut proxied_tasks,
            &proxied_tx,
            &mut proxied_rx,
            &mut peer_uses_proxy,
            &mut proxy_generation,&operation.proxy_reads,&operation.carriers,
        ).await?;
        }
        refresh_device_generation(
            operation.device.as_ref(),
            &mut generation,
            &mut endpoints,
            &mut fragments,
            &mut endpoint_fragments,
            &initial_endpoints,
        );
        if pause_request.is_none() {
            if let Some(endpoint) = operation.endpoint.as_ref() {
                let peers = endpoint.peers.borrow().clone();
                if peers.network_generation != peer_network_generation {
                    peer_network_generation = peers.network_generation;
                    for (peer, resolved) in peers.initial_endpoints.iter().enumerate() {
                        if let Some(slot) = initial_endpoints.get_mut(peer) {
                            if *slot != *resolved {
                                *slot = *resolved;
                                if let (Some(target), Some(addr)) =
                                    (endpoints.get_mut(peer), resolved)
                                {
                                    *target = Some(*addr);
                                }
                            }
                        }
                    }
                    for peer in 0..operation.device.peer_count() {
                        if peers.devices.get(peer).is_none() {
                            continue;
                        }
                        let Some(target) = endpoints.get(peer).copied().flatten() else {
                            continue;
                        };
                        let carrier = peer_uses_proxy
                            .get(peer)
                            .copied()
                            .unwrap_or(false)
                            .then(|| peer_carrier(&operation.carriers, peer))
                            .flatten();
                        match owned_result(operation.device.initiate_handshake_peer_owned(
                            peer,
                            control_buffer(&read_memory.1)?,
                            &protocol_memory,
                        )) {
                            Ok(actions) => {
                                timers.update(peer, operation.device.timer_schedule(peer));
                                observe_peer_timer_transition(
                                    facts.endpoint,
                                    operation.device.as_ref(),
                                    peers.devices.get(peer).map(Arc::as_ref),
                                    peer,
                                    endpoints.get(peer).copied().flatten(),
                                    &mut peer_timer_phases,
                                );
                                if !send_network_actions(
                                    &mut wire_sender,
                                    carrier,
                                    target,
                                    &actions,
                                    &traffic.peer(Some(peer)),
                                    peers.devices.get(peer).map(Arc::as_ref),
                                    &mut shutdown,
                                    &cancel,
                                )
                                .await
                                {
                                    break 'wire Ok(());
                                }
                            }
                            Err(error) => {
                                traffic.peer(Some(peer)).error(TrafficPlane::Outer, true);
                                tracing::debug!(
                                    %error,
                                    peer,
                                    "raw-IP inbound network-change handshake initiation failed"
                                );
                            }
                        }
                    }
                }
            }
        }
        if timer_revision != Some((peer_revision, generation)) {
            traffic.refresh(operation.device.as_ref());
            let peer_count = operation.device.peer_count();
            timers.rebuild(peer_count, |peer| {
                operation.device.timer_schedule(peer)
            });
            peer_timer_phases.resize(peer_count, Default::default());
            for peer in 0..peer_count {
                if let Some(sync) =
                    operation
                        .device
                        .observe_peer_timer(peer, &mut peer_timer_phases, true)
                {
                    if let Some(shared) = operation
                        .endpoint
                        .as_ref()
                        .and_then(|ep| ep.peers.borrow().devices.get(peer).cloned())
                    {
                        shared.observe_timer_state(sync.snapshot, sync.degraded);
                    }
                }
            }
            timer_revision = Some((peer_revision, generation));
        }
        if *shutdown.borrow() || cancel.is_cancelled() { break Ok(()); }
        let mut waiting_memory = None;
        if let Some(request) = pause_request {
            let metrics = PauseMetrics {
                receiving_active: receiving.is_some(),
                pending_deliveries: pending_deliveries.len(),
                fragments_pending: fragments.pending_datagrams(),
                endpoint_fragments_pending: endpoint_fragments.pending_datagrams(),
                responses_len: responses.len(),
                packets_used: packets.max_capacity() - packets.capacity(),
                proxied_len: proxied_rx.len(),
                proxy_tasks_len: proxied_tasks.len(),
                protocol_idle: operation.device.quiescent(),
            };
            match evaluate_pause(
                request,
                &mut pause_observed,
                metrics,
                operation.endpoint.as_ref(),
                &operation.proxy_reads,
                &facts,
                &read_memory,
                &mut buffer,
                &mut decode,
                &mut shutdown,
                &cancel,
                &checkpoint,
            )
            .await
            {
                PauseStep::Draining(memory) => waiting_memory = memory,
                PauseStep::Resumed => {
                    pause_request = None;
                    continue;
                }
                PauseStep::Shutdown => break Ok(()),
            }
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break Ok(()),
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() { break Ok(()); }
            }
            request=checkpoint.requested(), if pause_request.is_none()=>{
                proxy_generation.cancel();
                pause_request=Some(request);
            },
            _=async {tokio::time::sleep_until(checkpoint.request_deadline(pause_request.expect("actual pause request")).unwrap_or_else(tokio::time::Instant::now)).await}, if pause_request.is_some()=>{},
            returned=async {waiting_memory.as_ref().expect("same outstanding workspace").wait_workspace_returned().await}, if waiting_memory.is_some()=>{
                if let Err(error) = returned {
                    if *shutdown.borrow() || cancel.is_cancelled() { break Ok(()); }
                    return Err(std::io::Error::other(error).into());
                }
            },
            allocated=read_memory.0[0].buffer(),if buffer.is_none() && waiting_memory.is_none()=>{
                match allocated {
                    Ok(buf) => buffer = Some(buf),
                    Err(_) if *shutdown.borrow() || cancel.is_cancelled() => break Ok(()),
                    Err(error) => return Err(std::io::Error::other(error).into()),
                }
            },
            changed = peers_changed(&mut peer_changes) => {
                if changed.is_err() { peer_changes = None; }
            }
            credit=read_memory.0[1].buffer(), if decode.is_none() && receiving.is_none() && pending_deliveries.is_empty() && waiting_memory.is_none() => {
                match credit {
                    Ok(buf) => decode = Some(buf),
                    Err(_) if *shutdown.borrow() || cancel.is_cancelled() => break Ok(()),
                    Err(error) => return Err(std::io::Error::other(error).into()),
                }
            }
            delivered=async { receiving.as_mut().expect("same original pending native frame").await }, if receiving.is_some()=> {
                receiving=None;
                if let Err(error) = delivered {
                    if *shutdown.borrow() || cancel.is_cancelled() { break Ok(()); }
                    return Err(error);
                }
            }
            received = async {
                tokio::select! {
                    direct = async { let receive=socket.recv_from(buffer.as_mut().expect("same original read allocation").as_mut_bytes());tokio::pin!(receive);std::future::poll_fn(|cx| { use std::future::Future;let polled=receive.as_mut().poll(cx);if polled.is_pending() || matches!(&polled,std::task::Poll::Ready(Ok(_))) { #[cfg(test)] first_receive_poll.call_once(||eprintln!("actual Packet Source wire first native receive polled: {:?}, pending={}",facts.inbound,polled.is_pending())); observer.ready(); }polled }).await } => direct.map(|(size, source)| (size, Some(source), None, peer_revision,None)),
                    proxied = proxied_rx.recv() => match proxied {
                        Some(packet) => {
                            let size = packet.bytes.len();
                            Ok((size, packet.source, Some(packet.peer), packet.revision,Some(packet.bytes)))
                        }
                        None => std::future::pending().await,
                    },
                }
            }, if buffer.is_some() && decode.is_some() && receiving.is_none() && pending_deliveries.is_empty() => {
                let decode = decode.take().expect("actual decode workspace preceded native receive");
                if pause_request.is_none() { refresh_endpoint_peers(operation.endpoint.as_mut(), &mut peer_revision, &mut initial_endpoints, &mut endpoints, &mut fragments, &mut endpoint_fragments, &operation.proxies, &mut proxied_tasks, &proxied_tx, &mut proxied_rx, &mut peer_uses_proxy,&mut proxy_generation,&operation.proxy_reads,&operation.carriers).await?; }
                refresh_device_generation(operation.device.as_ref(), &mut generation, &mut endpoints, &mut fragments, &mut endpoint_fragments, &initial_endpoints);
                traffic.refresh(operation.device.as_ref());
                let (size, source, proxied_peer, received_revision, proxied_original) = match received {
                    Ok(received) => received,
                    Err(_) if *shutdown.borrow() || cancel.is_cancelled() => break Ok(()),
                    Err(error) if zero_platform_tokio::is_transient_datagram_io_error(&error) => {
                        traffic.aggregate.error(TrafficPlane::Outer, false);
                        tracing::debug!(%error, "raw-IP outer UDP receive transient error ignored");
                        continue;
                    }
                    Err(error) => {
                        traffic.aggregate.error(TrafficPlane::Outer, false);
                        return Err(EngineError::Io(error));
                    }
                };
                traffic.aggregate.rx(TrafficPlane::Outer, size, false);
                // Revision stamps belong to queued proxy carriers. A direct
                // socket receive is handled by the current authenticated device;
                // a peer-watch refresh must not discard its first live datagram.
                if size > 65_535 || proxied_peer.is_some() && received_revision != peer_revision { traffic.aggregate.dropped_reason(TrafficPlane::Outer, false, zero_api::TrafficDropReason::InvalidPacket); continue; }
                let original = match proxied_original {
                    Some(original)=>original,
                    None=>buffer.take().expect("same original read allocation").into_packet(size)
                        .map_err(|_original|std::io::Error::new(std::io::ErrorKind::InvalidData,"native read exceeded its allocation"))?,
                };
                let output = operation.device.prepare_datagram_owned(source, original, decode,
                    control_buffer(&read_memory.1)?, &protocol_memory);
                drop(output.unused_control);
                let prepared = match output.result {
                    Ok(dispatch) => dispatch,
                    Err(failure) if matches!(failure.storage,Some(zero_traits::PacketDeriveError::Busy | zero_traits::PacketDeriveError::Capacity)) => {
                        traffic.aggregate.dropped_reason(TrafficPlane::Outer,false,zero_api::TrafficDropReason::QueueFull);
                        tracing::debug!(source=?failure.source,"new wire Data was not submitted: transmit capacity"); continue;
                    }
                    Err(failure) if failure.storage.is_none() => {
                        traffic.aggregate.dropped_reason(TrafficPlane::Outer,false,zero_api::TrafficDropReason::InvalidPacket);
                        tracing::debug!(source=?failure.source,"raw-IP protocol rejected wire datagram"); continue;
                    }
                    Err(failure) => return Err(failure.source),
                };
                let Some(dispatch) = prepared::finish(operation.device.as_mut(),operation.endpoint.as_ref(),prepared,source,proxied_peer,&read_memory.0[0],&traffic).await? else {continue;};
                let received_peer_device = dispatch.peer_index.and_then(|peer| {
                    operation
                        .endpoint
                        .as_ref()
                        .and_then(|ep| ep.peers.borrow().devices.get(peer).cloned())
                });
                if let Some(peer) = dispatch.peer_index {
                    timers.update(peer, operation.device.timer_schedule(peer));
                }
                if dispatch.authenticated { traffic.peer(dispatch.peer_index).peer_rx(TrafficPlane::Outer, size); }
                traffic.peer(dispatch.peer_index).dropped_count(TrafficPlane::Inner, true, zero_api::TrafficDropReason::SourceRejected, dispatch.source_rejected_packets);
                if proxied_peer.is_some_and(|expected| dispatch.peer_index.is_some_and(|actual| expected != actual)) {
                    if let Some(peer) = dispatch.peer_index {
                        observe_peer_timer_transition(
                            facts.endpoint,
                            operation.device.as_ref(),
                            received_peer_device.as_deref(),
                            peer,
                            endpoints.get(peer).copied().flatten(),
                            &mut peer_timer_phases,
                        );
                    }
                    traffic.peer(dispatch.peer_index).dropped_reason(TrafficPlane::Outer, dispatch.authenticated, zero_api::TrafficDropReason::SourceRejected);
                    tracing::debug!(expected_peer = ?proxied_peer, authenticated_peer = ?dispatch.peer_index, "raw-IP outer carrier peer mismatch");
                    continue;
                }
                tracing::trace!(wire_bytes = size, peer = ?dispatch.peer_index, authenticated = dispatch.authenticated, actions = dispatch.actions.len(), "raw-IP inbound datagram processed");
                if dispatch.authenticated {
                    if let Some(peer) = dispatch.peer_index {
                        if let Some(route) = peer_uses_proxy.get_mut(peer) { *route = proxied_peer == Some(peer); }
                        if let (Some(endpoint), Some(source)) = (endpoints.get_mut(peer), source) { *endpoint = Some(source); }
                        if let Some(device) = &received_peer_device {
                            device.observe_authenticated_rx();
                            device.observe_handshake(operation.device.handshake_age(peer));
                            if dispatch.authenticated_data {
                                device.observe_authenticated_packet();
                            }
                        }
                    }
                }
                let carrier = proxied_peer.and_then(|peer| peer_carrier(&operation.carriers, peer));
                let response_target = source.or_else(|| proxied_peer.and_then(|peer| endpoints.get(peer).and_then(|value| *value)));
                if let Some(response_target) = response_target {
                    if !send_network_actions(&mut wire_sender, carrier, response_target, &dispatch.actions, &traffic.peer(dispatch.peer_index), received_peer_device.as_deref(), &mut shutdown, &cancel).await {
                        break Ok(());
                    }
                }
                if let Some(peer) = dispatch.peer_index {
                    observe_peer_timer_transition(
                        facts.endpoint,
                        operation.device.as_ref(),
                        received_peer_device.as_deref(),
                        peer,
                        endpoints.get(peer).copied().flatten(),
                        &mut peer_timer_phases,
                    );
                }
                for action in dispatch.actions {
                    let RawIpInboundAction::ReceiveIp(packet) = action else { continue; };
                    traffic.peer(dispatch.peer_index).rx(TrafficPlane::Inner, packet.len(), true);
                    tracing::trace!(ip_bytes = packet.len(), "raw-IP inbound inner packet");
                    if let Some(peer) = dispatch.peer_index {
                        if let Some(device) = operation.endpoint.as_ref().and_then(|endpoint| endpoint.peers.borrow().devices.get(peer).cloned()) {
                            let (packet, reassembled) = match endpoint_fragments.process((generation,peer),packet, Instant::now()).await {
                                OwnedFragmentOutcome::Packet { packet, reassembled } => (packet, reassembled),
                                OwnedFragmentOutcome::Pending => continue,
                                OwnedFragmentOutcome::Rejected(_) => { traffic.peer(dispatch.peer_index).dropped_reason(TrafficPlane::Inner, true, zero_api::TrafficDropReason::FragmentRejected); continue; },
                            };
                            device.observe_authenticated_packet();
                            let mtu=if reassembled {operation.device.mtu().max(packet.len().min(u16::MAX as usize) as u16)} else {operation.device.mtu()};
                            let local_destination=packet::ip_destination(&packet).is_some_and(|ip|operation.device.is_local_address(ip));
                            let delivery = Delivery { packet, device:Some(device), local_destination, mtu, peer:dispatch.peer_index, traffic:traffic.clone(), facts:facts.clone(), packets:packets.clone() };
                            if receiving.is_none() {
                                receiving = Some(Box::pin(delivery.run()));
                            } else {
                                pending_deliveries.push_back(delivery);
                            }
                            continue;
                        }
                    }
                    let local_destination=packet::ip_destination(&packet).is_some_and(|ip|operation.device.is_local_address(ip));
                    let delivery = Delivery { packet, device:None, local_destination, mtu:operation.device.mtu(), peer:dispatch.peer_index, traffic:traffic.clone(), facts:facts.clone(), packets:packets.clone() };
                    if receiving.is_none() {
                        receiving = Some(Box::pin(delivery.run()));
                    } else {
                        pending_deliveries.push_back(delivery);
                    }
                }
            }
            outgoing = receive_endpoint_packet(&mut operation.endpoint) => {
                if pause_request.is_none() { refresh_endpoint_peers(operation.endpoint.as_mut(), &mut peer_revision, &mut initial_endpoints, &mut endpoints, &mut fragments, &mut endpoint_fragments, &operation.proxies, &mut proxied_tasks, &proxied_tx, &mut proxied_rx, &mut peer_uses_proxy,&mut proxy_generation,&operation.proxy_reads,&operation.carriers).await?; }
                refresh_device_generation(operation.device.as_ref(), &mut generation, &mut endpoints, &mut fragments, &mut endpoint_fragments, &initial_endpoints);
                traffic.refresh(operation.device.as_ref());
                let Some(outgoing) = outgoing else {
                    operation.endpoint = None;
                    peer_changes = None;
                    continue;
                };
                if outgoing.closed.load(std::sync::atomic::Ordering::Acquire) || outgoing.return_channel.as_ref().is_some_and(|channel| channel.is_closed()) { traffic.peer(Some(outgoing.peer)).dropped_reason(TrafficPlane::Inner, true, zero_api::TrafficDropReason::QueueClosed); if let Some(observer) = &outgoing.observer { observer.dropped_reason(zero_traits::PacketDropReason::QueueClosed); } continue; }
                let Some(address) = endpoints.get(outgoing.peer).and_then(|value| *value) else {
                    traffic.peer(Some(outgoing.peer)).dropped_reason(TrafficPlane::Inner, true, zero_api::TrafficDropReason::NoRoute);
                    if let Some(observer) = &outgoing.observer { observer.dropped_reason(zero_traits::PacketDropReason::NoRoute); }
                    continue;
                };
                let carrier = peer_uses_proxy.get(outgoing.peer).copied().unwrap_or(false).then(|| peer_carrier(&operation.carriers, outgoing.peer)).flatten();
                let mtu = usize::from(operation.device.mtu());
                let packets=tokio::select! { biased;
                    _=cancel.cancelled()=>break Ok(()),
                    _=shutdown.changed()=>break Ok(()),
                    result=async move {packet::fragment_ip_packet_batch(outgoing.packet,mtu,fragment_id)}=>result.map_err(receive::fragment_failure)?,
                };
                fragment_id = fragment_id.wrapping_add(1);
                for packet in packets {
                    let bytes = packet.len();
                    let output = operation.device.send_ip_packet_owned(outgoing.peer, packet, control_buffer(&read_memory.1)?, &protocol_memory);
                    drop(output.unused_control);
                    let peer_device = operation
                        .endpoint
                        .as_ref()
                        .and_then(|ep| ep.peers.borrow().devices.get(outgoing.peer).cloned());
                    let actions = match output.result {
                        Ok(actions) => actions,
                        Err(failure) if matches!(&failure.source, EngineError::Io(e) if e.kind() == std::io::ErrorKind::WouldBlock) => {
                            timers.update(outgoing.peer, operation.device.timer_schedule(outgoing.peer));
                            observe_peer_timer_transition(
                                facts.endpoint,
                                operation.device.as_ref(),
                                peer_device.as_deref(),
                                outgoing.peer,
                                endpoints.get(outgoing.peer).copied().flatten(),
                                &mut peer_timer_phases,
                            );
                            traffic.peer(Some(outgoing.peer)).dropped_reason(TrafficPlane::Inner, true, zero_api::TrafficDropReason::NoRoute);
                            if let Some(observer) = &outgoing.observer { observer.dropped_reason(zero_traits::PacketDropReason::NoRoute); }
                            continue;
                        }
                        Err(failure) if matches!(
                            failure.storage,
                            Some(zero_traits::PacketDeriveError::Busy | zero_traits::PacketDeriveError::Capacity)
                        ) => {
                            traffic.peer(Some(outgoing.peer)).dropped_reason(TrafficPlane::Inner, true, zero_api::TrafficDropReason::QueueFull);
                            if let Some(observer) = &outgoing.observer { observer.dropped_reason(zero_traits::PacketDropReason::QueueFull); }
                            tracing::debug!(source = ?failure.source, peer = outgoing.peer, "raw-IP inbound outgoing packet dropped: packet transmit capacity");
                            continue;
                        }
                        Err(failure) => {
                            traffic.peer(Some(outgoing.peer)).error(TrafficPlane::Inner, true);
                            traffic.peer(Some(outgoing.peer)).dropped_reason(TrafficPlane::Inner, true, zero_api::TrafficDropReason::IoFailure);
                            if let Some(observer) = &outgoing.observer { observer.dropped_reason(zero_traits::PacketDropReason::IoFailure); }
                            return Err(failure.source);
                        }
                    };
                    timers.update(outgoing.peer, operation.device.timer_schedule(outgoing.peer));
                    observe_peer_timer_transition(
                        facts.endpoint,
                        operation.device.as_ref(),
                        peer_device.as_deref(),
                        outgoing.peer,
                        endpoints.get(outgoing.peer).copied().flatten(),
                        &mut peer_timer_phases,
                    );
                    traffic.peer(Some(outgoing.peer)).tx(TrafficPlane::Inner, bytes);
                    if let Some(observer) = &outgoing.observer { observer.sent(bytes); }
                    if !send_network_actions(&mut wire_sender, carrier.clone(), address, &actions, &traffic.peer(Some(outgoing.peer)), peer_device.as_deref(), &mut shutdown, &cancel).await {
                        break 'wire Ok(());
                    }
                }
            }
            response = responses.recv() => {
                if pause_request.is_none() { refresh_endpoint_peers(operation.endpoint.as_mut(), &mut peer_revision, &mut initial_endpoints, &mut endpoints, &mut fragments, &mut endpoint_fragments, &operation.proxies, &mut proxied_tasks, &proxied_tx, &mut proxied_rx, &mut peer_uses_proxy,&mut proxy_generation,&operation.proxy_reads,&operation.carriers).await?; }
                refresh_device_generation(operation.device.as_ref(), &mut generation, &mut endpoints, &mut fragments, &mut endpoint_fragments, &initial_endpoints);
                traffic.refresh(operation.device.as_ref());
                let Some(response) = response else { break if *shutdown.borrow() || cancel.is_cancelled() { Ok(()) } else { Err(EngineError::Io(std::io::Error::other("raw-IP response channel closed"))) }; };
                if response.return_association.endpoint!=facts.endpoint || response.return_association.generation!=facts.inbound.generation {return Err(std::io::Error::other("original Packet response belongs to another source endpoint generation").into());}
                let response=response.into_payload();
                tracing::trace!(ip_bytes = response.len(), "raw-IP inbound stack response");
                let Some(destination) = packet::ip_destination(&response) else { continue; };
                let Some(peer) = operation.device.peer_for_destination(destination) else { continue; };
                let Some(endpoint) = endpoints.get(peer).and_then(|value| *value) else { continue; };
                let carrier = peer_uses_proxy.get(peer).copied().unwrap_or(false).then(|| peer_carrier(&operation.carriers, peer)).flatten();
                let mtu = usize::from(operation.device.mtu());
                let packets=tokio::select! { biased;
                    _=cancel.cancelled()=>break Ok(()),
                    _=shutdown.changed()=>break Ok(()),
                    result=async move {packet::fragment_ip_packet_batch(response,mtu,fragment_id)}=>result.map_err(receive::fragment_failure)?,
                };
                tracing::trace!(fragments = packets.len(), "raw-IP inbound response fragments");
                fragment_id = fragment_id.wrapping_add(1);
                for fragment in packets {
                    let bytes=fragment.len();
                    let output=operation.device.send_ip_packet_owned(peer,fragment,control_buffer(&read_memory.1)?, &protocol_memory);
                    drop(output.unused_control);
                    let peer_device = operation
                        .endpoint
                        .as_ref()
                        .and_then(|ep| ep.peers.borrow().devices.get(peer).cloned());
                    match output.result {
                        Ok(actions) => {
                            traffic.respond_packet(bytes);
                            traffic.peer(Some(peer)).tx(TrafficPlane::Inner, bytes);
                            if !send_network_actions(&mut wire_sender, carrier.clone(), endpoint, &actions, &traffic.peer(Some(peer)), peer_device.as_deref(), &mut shutdown, &cancel).await {
                                break 'wire Ok(());
                            }
                        }
                        Err(failure) if matches!(&failure.source, EngineError::Io(e) if e.kind() == std::io::ErrorKind::WouldBlock) => {
                            traffic.peer(Some(peer)).dropped_reason(TrafficPlane::Inner, true, zero_api::TrafficDropReason::NoRoute);
                        }
                        Err(failure) if matches!(
                            failure.storage,
                            Some(zero_traits::PacketDeriveError::Busy | zero_traits::PacketDeriveError::Capacity)
                        ) => {
                            traffic.peer(Some(peer)).dropped_reason(TrafficPlane::Inner, true, zero_api::TrafficDropReason::QueueFull);
                            tracing::debug!(source = ?failure.source, "raw-IP inbound response dropped: packet transmit capacity");
                        }
                        Err(failure) => {
                            traffic.peer(Some(peer)).error(TrafficPlane::Inner, true);
                            traffic.peer(Some(peer)).dropped_reason(TrafficPlane::Inner, true, zero_api::TrafficDropReason::IoFailure);
                            tracing::debug!(error = %failure.source, "raw-IP inbound response encode failed");
                        }
                    }
                    timers.update(peer, operation.device.timer_schedule(peer));
                    observe_peer_timer_transition(
                        facts.endpoint,
                        operation.device.as_ref(),
                        peer_device.as_deref(),
                        peer,
                        endpoints.get(peer).copied().flatten(),
                        &mut peer_timer_phases,
                    );
                }
            }
            _ = timer::wait(timers.deadline()) => {
                // A timer and a replacement notification may become ready in
                // the same select. Refresh the inventory before using old indices.
                if operation.device.generation() != generation || operation.endpoint.as_ref().is_some_and(|endpoint| endpoint.peers.borrow().revision != peer_revision) { continue; }
                // One peer per select turn keeps I/O, control and shutdown fair.
                if let Some(peer) = timers.pop_due() {
                    let result = owned_result(operation.device.tick_peer_owned(peer,control_buffer(&read_memory.1)?, &protocol_memory));
                    let schedule = if result.is_err() {
                        // A failed owner transition must not spin on an overdue
                        // deadline. I/O/config changes can still wake this peer.
                        timer::TimerSchedule::After(Duration::from_millis(250))
                    } else { operation.device.timer_schedule(peer) };
                    timers.update(peer, schedule);
                    let peer_device = operation
                        .endpoint
                        .as_ref()
                        .and_then(|ep| ep.peers.borrow().devices.get(peer).cloned());
                    observe_peer_timer_transition(
                        facts.endpoint,
                        operation.device.as_ref(),
                        peer_device.as_deref(),
                        peer,
                        endpoints.get(peer).copied().flatten(),
                        &mut peer_timer_phases,
                    );
                    match result {
                        Ok(actions) => if let Some(endpoint) = endpoints.get(peer).copied().flatten() {
                            let carrier = peer_uses_proxy.get(peer).copied().unwrap_or(false).then(|| peer_carrier(&operation.carriers, peer)).flatten();
                            if !send_network_actions(&mut wire_sender, carrier, endpoint, &actions, &traffic.peer(Some(peer)), peer_device.as_deref(), &mut shutdown, &cancel).await {
                                break Ok(());
                            }
                        } else {
                            for action in actions { if matches!(action, RawIpInboundAction::SendNetwork(_)) { traffic.peer(Some(peer)).dropped_reason(TrafficPlane::Outer, true, zero_api::TrafficDropReason::NoRoute); } }
                        },
                        Err(error) => { traffic.peer(Some(peer)).error(TrafficPlane::Outer, true); tracing::debug!(%error, peer, "raw-IP inbound timer failed"); },
                    }
                }
            }
            _ = maintenance.tick() => {
                let now = Instant::now();
                fragments.cleanup_expired(now);
                endpoint_fragments.cleanup_expired(now);
                traffic.refresh(operation.device.as_ref());
                // Protocol clocks can include system suspend while the executor's
                // clock may not. Reconcile those clocks without running early ticks.
                for peer in 0..operation.device.peer_count() {
                    timers.update(peer, operation.device.timer_schedule(peer));
                }
            }
            joined = proxied_tasks.join_next(), if !proxied_tasks.is_empty() => {
                if let Some(Err(error)) = joined {
                    if !error.is_cancelled() { break Err(std::io::Error::other(operation.proxies.remember(error)).into()); }
                }
            }
        }
    } }.await;
    proxy_generation.cancel();
    drop(pending_deliveries);
    drop(receiving);
    drop(proxied_rx);
    operation.proxies.finish(&mut proxied_tasks).await;
    outcome
}

fn control_buffer(
    grant: &zero_tun::packet_memory::NativeReadGrant,
) -> Result<zero_traits::PacketBuffer, EngineError> {
    grant
        .try_buffer()
        .map_err(std::io::Error::other)?
        .into_packet(grant.bytes())
        .map_err(|_original| {
            std::io::Error::other("actual control workspace length changed").into()
        })
}
fn owned_result<T>(output: crate::runtime::raw_ip::OwnedWireResult<T>) -> Result<T, EngineError> {
    drop(output.unused_control);
    output.result.map_err(|failure| failure.source)
}

fn observe_peer_timer_transition(
    endpoint: zero_core::component::EndpointId,
    device: &dyn RawIpInboundDevice,
    peer_device: Option<&crate::runtime::raw_ip::SharedRawIpDevice>,
    peer: usize,
    peer_endpoint: Option<SocketAddr>,
    phases: &mut Vec<(u64, timer::PeerRecovery)>,
) {
    if phases.len() <= peer {
        phases.resize(peer + 1, Default::default());
    }
    let Some(sync) = device.observe_peer_timer(peer, phases, false) else {
        return;
    };
    let (last_outer_tx_age_ms, last_authenticated_rx_age_ms) = if let Some(shared) = peer_device {
        shared.observe_timer_state(sync.snapshot, sync.degraded);
        shared.wire_activity_ages()
    } else {
        (None, None)
    };
    let Some(timer::PeerTransition {
        prev,
        next_phase,
        reason,
        newly_degraded,
        recovery_health,
        handshake_age_ms,
        peer_id,
    }) = sync.transition
    else {
        return;
    };
    let consecutive_failed_rounds = sync.snapshot.consecutive_failed_rounds;
    let backoff_active = sync.snapshot.backoff_active;
    let next_probe_in_ms = sync
        .snapshot
        .next_probe_in
        .map(|delay| delay.as_millis() as u64);
    if newly_degraded || matches!(next_phase, "parked_expired" | "keepalive_probing") {
        tracing::warn!(
            endpoint_id = endpoint.0,
            peer,
            peer_id = peer_id.as_deref(),
            peer_endpoint = ?peer_endpoint,
            from_phase = prev.unwrap_or("initial"),
            to_phase = next_phase,
            reason,
            handshake_age_ms = ?handshake_age_ms,
            consecutive_failed_rounds,
            backoff_active,
            next_probe_in_ms = ?next_probe_in_ms,
            last_outer_tx_age_ms = ?last_outer_tx_age_ms,
            last_authenticated_rx_age_ms = ?last_authenticated_rx_age_ms,
            "raw-IP peer timer state transitioned"
        );
        if newly_degraded {
            if let Some(shared) = peer_device {
                shared.report_transition(
                    zero_api::EndpointRuntimeState::Running,
                    zero_api::EndpointHealthState::Degraded,
                    "peer_degraded",
                    serde_json::json!({
                        "peer_index": peer,
                        "peer_id": peer_id,
                        "peer_endpoint": peer_endpoint.map(|a| a.to_string()),
                        "from_phase": prev.unwrap_or("initial"),
                        "to_phase": next_phase,
                        "reason": reason,
                        "handshake_age_ms": handshake_age_ms,
                        "consecutive_failed_rounds": consecutive_failed_rounds,
                        "backoff_active": backoff_active,
                        "next_probe_in_ms": next_probe_in_ms,
                        "last_outer_tx_age_ms": last_outer_tx_age_ms,
                        "last_authenticated_rx_age_ms": last_authenticated_rx_age_ms,
                    }),
                );
            }
        }
    } else {
        tracing::info!(
            endpoint_id = endpoint.0,
            peer,
            peer_id = peer_id.as_deref(),
            peer_endpoint = ?peer_endpoint,
            from_phase = prev.unwrap_or("initial"),
            to_phase = next_phase,
            reason,
            handshake_age_ms = ?handshake_age_ms,
            consecutive_failed_rounds,
            backoff_active,
            next_probe_in_ms = ?next_probe_in_ms,
            last_outer_tx_age_ms = ?last_outer_tx_age_ms,
            last_authenticated_rx_age_ms = ?last_authenticated_rx_age_ms,
            "raw-IP peer timer state transitioned"
        );
        if let Some(health) = recovery_health {
            if let Some(shared) = peer_device {
                shared.report_transition(
                    zero_api::EndpointRuntimeState::Running,
                    health,
                    "peer_recovered",
                    serde_json::json!({
                        "peer_index": peer,
                        "peer_id": peer_id,
                        "peer_endpoint": peer_endpoint.map(|a| a.to_string()),
                        "from_phase": prev.unwrap_or("initial"),
                        "to_phase": next_phase,
                        "reason": reason,
                        "handshake_age_ms": handshake_age_ms,
                        "consecutive_failed_rounds": consecutive_failed_rounds,
                        "backoff_active": backoff_active,
                        "next_probe_in_ms": next_probe_in_ms,
                        "last_outer_tx_age_ms": last_outer_tx_age_ms,
                        "last_authenticated_rx_age_ms": last_authenticated_rx_age_ms,
                    }),
                );
            }
        }
    }
}
