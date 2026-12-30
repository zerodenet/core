use super::super::{RawIpAction, RawIpTunnel};
use super::{DeviceHealth, ForwardedPackets, PacketReturns};
use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, watch};
use zero_api::TrafficPlane;
use zero_engine::EngineError;
use zero_stack::{
    client_udp::ClientUdpStack, packet, ClientTcpStack, FragmentReassembler, OwnedFragmentOutcome,
};
mod native;
mod outer_error;

pub(super) struct Device {
    pub(super) users: Option<Arc<crate::runtime::packet_flow::FlowUsers>>,
    pub(super) input: Option<super::wire::NativeWireInput>,
    pub(super) traffic: super::super::RawIpTraffic,
    pub(super) endpoint: SocketAddr,
    pub(super) carrier: super::wire::Carrier,
    pub(super) tunnel: Box<dyn RawIpTunnel>,
    pub(super) udp: ClientUdpStack,
    pub(super) tcp: Arc<ClientTcpStack>,
    pub(super) returns: Arc<PacketReturns>,
    pub(super) fragments: FragmentReassembler,
    pub(super) raw_packets: mpsc::Receiver<zero_stack::packet_output::ObservedPacket>,
    pub(super) forwarded_packets: mpsc::Receiver<ForwardedPackets>,
    pub(super) rehandshake_rx: watch::Receiver<u64>,
    pub(super) closed: Arc<AtomicBool>,
    pub(super) health: Arc<Mutex<DeviceHealth>>,
    pub(super) stale_send_logged: bool,
    pub(super) last_timer_phase: super::super::timer::PeerRecovery,
}

pub(super) async fn run_device(
    mut device: Device,
    ready: watch::Sender<Option<Result<(), String>>>,
) -> Result<(), EngineError> {
    let result = match run_device_inner(&mut device, &ready).await {
        // The host can revoke this exact carrier before the device's local
        // closed flag is set. Only its typed owner-stop signal ends the wire
        // normally; arbitrary Interrupted/I/O failures remain failures. This
        // says nothing about native close, which the original provider and
        // retained task witnesses must still confirm independently.
        Err(EngineError::Io(error)) if super::super::carrier::is_background_stopped(&error) => {
            Ok(())
        }
        result => result,
    };
    if let Err(error) = &result {
        ready.send_replace(Some(Err(error.to_string())));
        tracing::warn!(error = %error, "raw-IP device stopped");
    }
    device.closed.store(true, Ordering::Release);
    result
}

async fn run_device_inner(
    device: &mut Device,
    ready: &watch::Sender<Option<Result<(), String>>>,
) -> Result<(), EngineError> {
    if let Some(input) = device.input.take() {
        return match input.receive().await? {
            Some((reads, checkpoint, rebind)) => {
                native::run(device, ready, reads, checkpoint, rebind).await
            }
            None => Ok(()),
        };
    }
    let actions = device
        .tunnel
        .initiate_handshake()
        .inspect_err(|_| device.traffic.error(TrafficPlane::Outer, true))?;
    device.apply(actions).await?;
    device.refresh_handshake_health();
    ready.send_replace(Some(Ok(())));
    let mut cleanup = tokio::time::interval(Duration::from_secs(5));
    cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut returns_sweep = super::maintenance::ReturnMaintenance::new(Instant::now());
    let mut next_tcp_sweep = Instant::now() + Duration::from_secs(60);
    let mut wire = vec![0_u8; 65_535];
    let mut deadline = None;
    loop {
        // Re-evaluate the owner's clock after I/O and maintenance. In particular,
        // an authenticated receive can revive a previously parked protocol.
        deadline = device.tunnel.timer_schedule().deadline(deadline);
        tokio::select! {
            packet = device.raw_packets.recv() => {
                let Some(zero_stack::packet_output::ObservedPacket { packet, observer }) = packet else { return Ok(()); };
                tracing::trace!(ip_bytes = packet.len(), "raw-IP outbound stack packet");
                let packets = if packet::ip_protocol(&packet) == Some(packet::IPPROTO_TCP) {
                    device.tcp.fragment_outbound_packet_batch(packet).await.map_err(std::io::Error::other)?
                } else {
                    zero_traits::PacketBatch::one(packet)
                };
                for packet in packets {
                    let actions = device.tunnel.send_ip_packet(&packet).inspect_err(|_| { device.traffic.error(TrafficPlane::Inner, true); device.traffic.dropped_reason(TrafficPlane::Inner, true, zero_api::TrafficDropReason::IoFailure); if let Some(observer) = &observer { observer.dropped_reason(zero_traits::PacketDropReason::IoFailure); } })?;
                    device.traffic.tx(TrafficPlane::Inner, packet.len());
                    if let Some(observer) = &observer { observer.sent(packet.len()); }
                    device.apply(actions).await?;
                    device.refresh_handshake_health();
                }
            }
            packets = device.forwarded_packets.recv() => {
                let Some(ForwardedPackets { packets, observer, return_channel }) = packets else { return Ok(()); };
                for packet in packets {
                    if return_channel.is_closed() { device.traffic.dropped_reason(TrafficPlane::Inner, true, zero_api::TrafficDropReason::QueueClosed); if let Some(observer) = &observer { observer.dropped_reason(zero_traits::PacketDropReason::QueueClosed); } continue; }
                    let actions = device.tunnel.send_ip_packet(&packet).inspect_err(|_| { device.traffic.error(TrafficPlane::Inner, true); device.traffic.dropped_reason(TrafficPlane::Inner, true, zero_api::TrafficDropReason::IoFailure); if let Some(observer) = &observer { observer.dropped_reason(zero_traits::PacketDropReason::IoFailure); } })?;
                    device.traffic.tx(TrafficPlane::Inner, packet.len());
                    if let Some(observer) = &observer { observer.sent(packet.len()); }
                    device.apply(actions).await?;
                    device.refresh_handshake_health();
                }
            }
            received = device.carrier.recv(&mut wire) => {
                let (size, sender) = match received {
                    Ok(received) => received,
                    Err(error)
                        if !super::super::carrier::is_background_stopped(&error)
                            && outer_error::is_transient_outer_network_error(&error) =>
                    {
                        device.traffic.error(TrafficPlane::Outer, false);
                        tracing::debug!(endpoint = %device.endpoint, %error, "raw-IP outer UDP receive transient error ignored");
                        continue;
                    }
                    Err(error) => {
                        device.traffic.error(TrafficPlane::Outer, false);
                        return Err(EngineError::Io(error));
                    }
                };
                device.traffic.rx(TrafficPlane::Outer, size, false);
                let Ok((actions, authenticated)) = device.tunnel
                    .receive_datagram_with_authentication(sender, &wire[..size]) else {
                    device.traffic.dropped_reason(TrafficPlane::Outer, false, zero_api::TrafficDropReason::InvalidPacket);
                    continue;
                };
                if authenticated {
                    device.traffic.peer_rx(TrafficPlane::Outer, size);
                    device
                        .health
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .observe_authenticated_rx(Instant::now());
                }
                if let Some(sender) = sender {
                    if sender != device.endpoint {
                        if !authenticated || sender.is_ipv4() != device.endpoint.is_ipv4() {
                            device.traffic.dropped_reason(TrafficPlane::Outer, authenticated, zero_api::TrafficDropReason::SourceRejected);
                            continue;
                        }
                        tracing::debug!(old_endpoint = %device.endpoint, new_endpoint = %sender, "raw-IP peer endpoint roamed");
                        device.endpoint = sender;
                    }
                }
                tracing::trace!(wire_bytes = size, actions = actions.len(), "raw-IP outbound datagram processed");
                device.apply(actions).await?;
                device.refresh_handshake_health();
            }
            _ = super::super::timer::wait(deadline) => {
                deadline = None;
                let actions = device.tunnel.tick().inspect_err(|_| device.traffic.error(TrafficPlane::Outer, true))?;
                device.apply(actions).await?;
                device.refresh_handshake_health();
            }
            Ok(()) = device.rehandshake_rx.changed() => {
                deadline = None;
                let actions = device.tunnel.initiate_handshake().inspect_err(|_| device.traffic.error(TrafficPlane::Outer, true))?;
                device.apply(actions).await?;
                device.refresh_handshake_health();
            }
            _ = cleanup.tick() => {
                let now = Instant::now();
                device.fragments.cleanup_expired(now);
                device.udp.cleanup_expired(now);
                if returns_sweep.due(Instant::now()) { device.returns.expire(); }
                if Instant::now() >= next_tcp_sweep {
                    device.tcp.cleanup_idle(Duration::from_secs(600)).await;
                    next_tcp_sweep = Instant::now() + Duration::from_secs(60);
                }
            }
        }
    }
}

impl Device {
    fn refresh_handshake_health(&mut self) {
        let now = Instant::now();
        let handshake_age = self.tunnel.time_since_last_handshake();
        let keepalive_age = self.tunnel.time_since_last_authenticated_keepalive();
        let timer_snapshot = self.tunnel.timer_snapshot();
        let phase_pair = timer_snapshot
            .map(|snap| (snap.phase_str(), snap.reason))
            .or_else(|| self.tunnel.timer_phase());
        let transition = phase_pair.map(|(next_phase, reason)| {
            let prev = self.last_timer_phase.phase;
            let failures = timer_snapshot.map_or(0, |snap| snap.consecutive_failed_rounds);
            let outcome = self
                .last_timer_phase
                .observe_with_failures(next_phase, reason, failures);
            let degraded = self.last_timer_phase.is_degraded();
            (prev, next_phase, reason, outcome, degraded)
        });
        let (last_outer_tx_age_ms, last_authenticated_rx_age_ms) = {
            let mut health = self
                .health
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if let Some(age) = handshake_age {
                health.last_handshake = now.checked_sub(age);
            }
            if let Some(age) = keepalive_age {
                if let Some(observed) = now.checked_sub(age) {
                    if health
                        .last_authenticated_packet
                        .is_none_or(|prev| observed > prev)
                    {
                        health.last_authenticated_packet = Some(observed);
                    }
                }
            }
            if let Some(snapshot) = timer_snapshot {
                let degraded = transition.is_some_and(|(_, _, _, _, d)| d);
                health.observe_timer(snapshot, degraded, now);
            }
            health.wire_activity_ages()
        };
        if let Some((prev, next_phase, reason, outcome, _)) = transition {
            let initial_active =
                prev.is_none() && next_phase == "active" && !outcome.newly_degraded;
            if (prev != Some(next_phase) || outcome.newly_degraded || outcome.recovered)
                && !initial_active
            {
                let handshake_age_ms = handshake_age.map(|age| age.as_millis() as u64);
                let consecutive_failed_rounds =
                    timer_snapshot.map(|snap| snap.consecutive_failed_rounds);
                let backoff_active = timer_snapshot.map(|snap| snap.backoff_active);
                let next_probe_in_ms = timer_snapshot
                    .and_then(|snap| snap.next_probe_in)
                    .map(|delay| delay.as_millis() as u64);
                if outcome.newly_degraded
                    || matches!(next_phase, "parked_expired" | "keepalive_probing")
                {
                    tracing::warn!(
                        endpoint = %self.endpoint,
                        from_phase = prev.unwrap_or("initial"),
                        to_phase = next_phase,
                        reason,
                        handshake_age_ms = ?handshake_age_ms,
                        consecutive_failed_rounds = ?consecutive_failed_rounds,
                        backoff_active = ?backoff_active,
                        next_probe_in_ms = ?next_probe_in_ms,
                        last_outer_tx_age_ms = ?last_outer_tx_age_ms,
                        last_authenticated_rx_age_ms = ?last_authenticated_rx_age_ms,
                        "raw-IP standalone peer timer state transitioned"
                    );
                    if outcome.newly_degraded {
                        self.traffic.report_transition(
                            zero_api::EndpointRuntimeState::Running,
                            zero_api::EndpointHealthState::Degraded,
                            "peer_degraded",
                            serde_json::json!({
                                "peer_endpoint": self.endpoint.to_string(),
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
                } else {
                    tracing::info!(
                        endpoint = %self.endpoint,
                        from_phase = prev.unwrap_or("initial"),
                        to_phase = next_phase,
                        reason,
                        handshake_age_ms = ?handshake_age_ms,
                        consecutive_failed_rounds = ?consecutive_failed_rounds,
                        backoff_active = ?backoff_active,
                        next_probe_in_ms = ?next_probe_in_ms,
                        last_outer_tx_age_ms = ?last_outer_tx_age_ms,
                        last_authenticated_rx_age_ms = ?last_authenticated_rx_age_ms,
                        "raw-IP standalone peer timer state transitioned"
                    );
                    if outcome.recovered {
                        self.traffic.report_transition(
                            zero_api::EndpointRuntimeState::Running,
                            zero_api::EndpointHealthState::Healthy,
                            "peer_recovered",
                            serde_json::json!({
                                "peer_endpoint": self.endpoint.to_string(),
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
    }

    pub(super) async fn send_outer_packet(&mut self, packet: &[u8]) -> Result<(), EngineError> {
        match self.carrier.send(packet, self.endpoint).await {
            Ok(()) => {
                tracing::trace!(
                    wire_bytes = packet.len(),
                    direction = "tx",
                    "standalone outer datagram submitted"
                );
                self.health
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .observe_outer_tx(Instant::now());
                self.traffic.tx(TrafficPlane::Outer, packet.len());
                Ok(())
            }
            Err(error) if super::super::carrier::is_background_stopped(&error) => {
                Err(EngineError::Io(error))
            }
            Err(error) if outer_error::is_unsubmitted_stale_wire_error(&error) => {
                self.health
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .observe_outer_tx_error(Instant::now());
                self.traffic.dropped_reason(
                    TrafficPlane::Outer,
                    true,
                    zero_api::TrafficDropReason::IoFailure,
                );
                if !self.stale_send_logged {
                    self.stale_send_logged = true;
                    tracing::warn!(
                        endpoint = %self.endpoint,
                        %error,
                        sources = %crate::logging::sources::Sources(&error),
                        "raw-IP outer UDP binding rejected unsubmitted stale packet; dropping packet"
                    );
                } else {
                    tracing::debug!(
                        endpoint = %self.endpoint,
                        %error,
                        sources = %crate::logging::sources::Sources(&error),
                        "raw-IP outer UDP binding dropped unsubmitted stale packet"
                    );
                }
                Ok(())
            }
            Err(error) if outer_error::is_transient_outer_network_error(&error) => {
                self.health
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .observe_outer_tx_error(Instant::now());
                self.traffic.error(TrafficPlane::Outer, true);
                self.traffic.dropped_reason(
                    TrafficPlane::Outer,
                    true,
                    zero_api::TrafficDropReason::IoFailure,
                );
                tracing::debug!(
                    endpoint = %self.endpoint,
                    %error,
                    sources = %crate::logging::sources::Sources(&error),
                    "raw-IP outer UDP send dropped on transient network error"
                );
                Ok(())
            }
            Err(error) => {
                self.health
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .observe_outer_tx_error(Instant::now());
                self.traffic.error(TrafficPlane::Outer, true);
                self.traffic.dropped_reason(
                    TrafficPlane::Outer,
                    true,
                    zero_api::TrafficDropReason::IoFailure,
                );
                Err(EngineError::Io(error))
            }
        }
    }

    async fn apply(&mut self, actions: Vec<RawIpAction>) -> Result<(), EngineError> {
        for action in actions {
            match action {
                RawIpAction::SendNetwork(packet) => {
                    self.send_outer_packet(&packet).await?;
                }
                RawIpAction::ReceiveIp { packet, source } => {
                    if self.tunnel.allows_source(source) {
                        self.traffic.rx(TrafficPlane::Inner, packet.len(), true);
                        self.health
                            .lock()
                            .unwrap_or_else(|error| error.into_inner())
                            .last_authenticated_packet = Some(Instant::now());
                        let packet = match self.fragments.process_buffer(packet, Instant::now()) {
                            OwnedFragmentOutcome::Packet { packet, .. } => packet,
                            OwnedFragmentOutcome::Pending => continue,
                            OwnedFragmentOutcome::Rejected(_) => {
                                self.traffic.dropped_reason(
                                    TrafficPlane::Inner,
                                    true,
                                    zero_api::TrafficDropReason::FragmentRejected,
                                );
                                continue;
                            }
                        };
                        let packet = match self.returns.deliver_owned(packet) {
                            Ok(()) => continue,
                            Err(packet) => packet,
                        };
                        match packet::ip_protocol(&packet) {
                            Some(6) => self.tcp.feed(&packet).await,
                            Some(17) => {
                                self.udp.feed(&packet);
                            }
                            Some(packet::IPPROTO_ICMP) | Some(packet::IPPROTO_ICMPV6) => {
                                if let Some(error) = packet::parse_icmp_error(&packet) {
                                    match error.quoted_protocol {
                                        packet::IPPROTO_TCP => {
                                            self.tcp
                                                .feed_icmp_error_observed(error, Some(packet.len()))
                                                .await;
                                        }
                                        packet::IPPROTO_UDP => {
                                            self.udp.feed(&packet);
                                        }
                                        _ => {}
                                    }
                                }
                            }
                            _ => {}
                        }
                    } else {
                        self.traffic.dropped_reason(
                            TrafficPlane::Inner,
                            true,
                            zero_api::TrafficDropReason::SourceRejected,
                        );
                    }
                }
            }
        }
        Ok(())
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        // These packets were admitted to Zero but never accepted by the device.
        self.raw_packets.close();
        self.forwarded_packets.close();
        while let Ok(packet) = self.raw_packets.try_recv() {
            self.traffic.dropped_reason(
                TrafficPlane::Inner,
                true,
                zero_api::TrafficDropReason::QueueClosed,
            );
            if let Some(observer) = packet.observer {
                observer.dropped_reason(zero_traits::PacketDropReason::QueueClosed);
            }
        }
        while let Ok(packets) = self.forwarded_packets.try_recv() {
            for _ in packets.packets {
                self.traffic.dropped_reason(
                    TrafficPlane::Inner,
                    true,
                    zero_api::TrafficDropReason::QueueClosed,
                );
                if let Some(observer) = &packets.observer {
                    observer.dropped_reason(zero_traits::PacketDropReason::QueueClosed);
                }
            }
        }
    }
}
