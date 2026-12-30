use std::time::{Duration, Instant};

use zero_api::OutboundDeviceHealthState;

use super::{DeviceHealth, SharedRawIpDevice};

#[tokio::test]
async fn owned_packet_handoff_moves_buffers_and_rejects_full_queue_without_consuming() {
    use tokio::sync::{mpsc, watch};
    use zero_stack::packet;
    let (sender, mut received) = mpsc::channel(128);
    let (_endpoint, endpoint) = watch::channel(sender);
    let device =
        SharedRawIpDevice::start_on_endpoint(vec!["10.0.0.1".parse().unwrap()], 1420, 3, endpoint)
            .unwrap();
    let source = "10.0.0.2".parse().unwrap();
    let (replies, _receiver) = mpsc::channel::<Vec<u8>>(1);
    let replies: zero_stack::packet_output::PacketSender = replies.into();
    let original = packet::build_udp(source, "192.0.2.1".parse().unwrap(), 40000, 443, b"owned");
    let mut outgoing = vec![zero_traits::PacketBuffer::from_owner(original.clone())];
    let pointer = outgoing[0].as_ptr() as usize;
    device
        .forward_packets(
            &mut outgoing,
            source,
            1,
            replies.clone(),
            None,
            packet::packet_conversation_key(&original),
        )
        .unwrap();
    assert!(outgoing.is_empty());
    // No yields until all 128 slots are reserved on this current-thread runtime.
    for _ in 1..128 {
        device
            .forward_packets(
                &mut vec![original.clone().into()],
                source,
                1,
                replies.clone(),
                None,
                None,
            )
            .unwrap();
    }
    let mut refused = vec![zero_traits::PacketBuffer::from_owner(original.clone())];
    let refused_pointer = refused[0].as_ptr();
    assert!(device
        .forward_packets(&mut refused, source, 1, replies.clone(), None, None)
        .is_err());
    assert_eq!(refused[0], original);
    assert_eq!(refused[0].as_ptr(), refused_pointer);
    let received = tokio::time::timeout(Duration::from_secs(1), received.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.peer, 3);
    assert_eq!(received.packet.as_ptr() as usize, pointer);
    assert_eq!(received.packet, original);
    device.close_now();
    assert!(device
        .forward_packets(&mut refused, source, 1, replies, None, None)
        .is_err());
    assert_eq!(refused[0].as_ptr(), refused_pointer);
}

#[tokio::test]
async fn wireguard_opaque_carrier_does_not_invent_a_wire_source() {
    use std::{
        io,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::Arc,
    };
    use tokio::sync::{mpsc, Mutex};
    use zero_engine::EngineError;

    use super::super::{RawIpAction, RawIpTunnel, RawIpWireCarrier};

    struct Carrier {
        incoming: Mutex<mpsc::Receiver<(Vec<u8>, Option<SocketAddr>)>>,
    }

    #[async_trait::async_trait]
    impl RawIpWireCarrier for Carrier {
        async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, Option<SocketAddr>)> {
            let (packet, source) = self.incoming.lock().await.recv().await.unwrap();
            buf[..packet.len()].copy_from_slice(&packet);
            Ok((packet.len(), source))
        }

        async fn send(&self, _: &[u8], _: SocketAddr) -> io::Result<()> {
            Ok(())
        }
    }

    struct Tunnel(mpsc::Sender<Option<SocketAddr>>);

    impl RawIpTunnel for Tunnel {
        fn initiate_handshake(&mut self) -> Result<Vec<RawIpAction>, EngineError> {
            Ok(Vec::new())
        }

        fn send_ip_packet(&mut self, _: &[u8]) -> Result<Vec<RawIpAction>, EngineError> {
            Ok(Vec::new())
        }

        fn receive_datagram(
            &mut self,
            source: Option<SocketAddr>,
            _: &[u8],
        ) -> Result<Vec<RawIpAction>, EngineError> {
            self.0.try_send(source).unwrap();
            Ok(Vec::new())
        }

        fn tick(&mut self) -> Result<Vec<RawIpAction>, EngineError> {
            Ok(Vec::new())
        }

        fn allows_source(&self, _: IpAddr) -> bool {
            true
        }
    }

    let configured_endpoint: SocketAddr = "192.0.2.1:51820".parse().unwrap();
    let (incoming, receiver) = mpsc::channel(2);
    let (seen, mut observed) = mpsc::channel(2);
    let device = SharedRawIpDevice::start_with_carrier(
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
        1_420,
        configured_endpoint,
        Arc::new(Carrier {
            incoming: Mutex::new(receiver),
        }),
        Box::new(Tunnel(seen)),
    )
    .unwrap();
    device.wait_ready().await.unwrap();
    incoming.send((vec![1], None)).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), observed.recv())
            .await
            .unwrap(),
        Some(None)
    );
    let actual_source: SocketAddr = "192.0.2.2:51821".parse().unwrap();
    incoming.send((vec![2], Some(actual_source))).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), observed.recv())
            .await
            .unwrap(),
        Some(Some(actual_source))
    );
    device.close_now();
}

#[tokio::test]
async fn endpoint_stack_reconnects_packet_queue_after_listener_restart() {
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::sync::{mpsc, watch};
    use zero_stack::packet::Endpoint;

    let (sender, mut packets) = mpsc::channel(2);
    let (endpoint, receiver) = watch::channel(sender);
    let device = SharedRawIpDevice::start_on_endpoint(
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
        1_420,
        3,
        receiver,
    )
    .unwrap();
    let socket = device
        .bind_udp(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
        .unwrap();
    let target = Endpoint {
        ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        port: 53,
    };
    socket.send_to(b"first", target).await.unwrap();
    let first = tokio::time::timeout(Duration::from_secs(1), packets.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.peer, 3);
    drop(packets);
    socket.send_to(b"second", target).await.unwrap();
    let (sender, mut packets) = mpsc::channel(2);
    endpoint.send_replace(sender);
    let second = tokio::time::timeout(Duration::from_secs(1), packets.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(second.peer, 3);
    assert!(!device.is_closed());
    device.close_now();
}

#[test]
fn authenticated_data_and_stale_handshake_have_distinct_states() {
    let now = Instant::now();
    let mut health = DeviceHealth {
        last_handshake: now.checked_sub(Duration::from_secs(181)),
        last_authenticated_packet: None,
        ..Default::default()
    };
    assert_eq!(
        health.snapshot("wg".to_owned(), 0, false).state,
        OutboundDeviceHealthState::Degraded
    );

    health.last_authenticated_packet = Some(now);
    assert_eq!(
        health.snapshot("wg".to_owned(), 0, false).state,
        OutboundDeviceHealthState::Reachable
    );

    health.last_handshake = Some(Instant::now());
    assert_eq!(
        health.snapshot("wg".to_owned(), 0, false).state,
        OutboundDeviceHealthState::RecentlyHandshaken
    );
}

#[test]
fn timer_degraded_overrides_awaiting_handshake_and_fresh_session_until_recovery() {
    use super::super::timer::PeerTimerSnapshot;
    use zero_api::{OutboundDeviceDiagnosticsSnapshot, OutboundDeviceTimerPhase};

    let now = Instant::now();
    let mut health = DeviceHealth::default();
    assert_eq!(
        health.snapshot("wg".to_owned(), 0, false).state,
        OutboundDeviceHealthState::AwaitingHandshake
    );

    // First-ever handshake attempt exhausts without ever establishing a session:
    // peer must report Degraded (not AwaitingHandshake) so shared-endpoint health degrades too.
    health.observe_outer_tx(now);
    health.observe_outer_tx_error(now);
    health.observe_timer(
        PeerTimerSnapshot {
            phase: OutboundDeviceTimerPhase::KeepaliveProbing,
            reason: "rekey_attempts_exhausted",
            consecutive_failed_rounds: 2,
            backoff_active: true,
            next_probe_in: Some(Duration::from_secs(10)),
        },
        true,
        now,
    );
    assert_eq!(
        health.snapshot("wg".to_owned(), 0, false).state,
        OutboundDeviceHealthState::Degraded
    );

    // Re-entering Retrying via outbound demand while still degraded must stay Degraded.
    health.observe_timer(
        PeerTimerSnapshot {
            phase: OutboundDeviceTimerPhase::Retrying,
            reason: "outbound_demand_revived",
            consecutive_failed_rounds: 1,
            backoff_active: false,
            next_probe_in: None,
        },
        true,
        now,
    );
    assert_eq!(
        health.snapshot("wg".to_owned(), 0, false).state,
        OutboundDeviceHealthState::Degraded
    );

    // Even when a previous session was established < 180s ago, timer expiration wipes keys
    // and must immediately report Degraded rather than Reachable.
    health.last_handshake = now.checked_sub(Duration::from_secs(105));
    health.last_authenticated_packet = now.checked_sub(Duration::from_secs(100));
    assert_eq!(
        health.snapshot("wg".to_owned(), 0, false).state,
        OutboundDeviceHealthState::Degraded
    );

    let mut diag = OutboundDeviceDiagnosticsSnapshot::default();
    health.observe_authenticated_rx(now);
    health.apply_diagnostics(&mut diag);
    assert_eq!(diag.timer_phase, Some(OutboundDeviceTimerPhase::Retrying));
    assert_eq!(diag.consecutive_failed_rounds, Some(1));
    assert_eq!(diag.backoff_active, Some(false));
    assert_eq!(diag.outer_tx_packets, Some(1));
    assert_eq!(diag.outer_tx_errors, Some(1));
    assert_eq!(diag.authenticated_rx_packets, Some(1));
    assert!(diag.last_outer_tx_age_ms.is_some());
    assert!(diag.last_outer_tx_error_age_ms.is_some());
    assert!(diag.last_authenticated_rx_age_ms.is_some());

    // Authenticated handshake recovery clears timer_degraded and restores health projection.
    health.last_handshake = Some(Instant::now());
    health.observe_timer(
        PeerTimerSnapshot {
            phase: OutboundDeviceTimerPhase::Active,
            reason: "authenticated_handshake_response_revived",
            consecutive_failed_rounds: 0,
            backoff_active: false,
            next_probe_in: None,
        },
        false,
        Instant::now(),
    );
    assert_eq!(
        health.snapshot("wg".to_owned(), 0, false).state,
        OutboundDeviceHealthState::RecentlyHandshaken
    );
    health.last_authenticated_packet = Some(Instant::now());
    assert_eq!(
        health.snapshot("wg".to_owned(), 0, false).state,
        OutboundDeviceHealthState::Reachable
    );
}
mod timer;

#[path = "tests/udp_queue.rs"]
mod udp_queue;

#[path = "tests/configuration.rs"]
mod configuration;

mod recipe;

#[path = "tests/production.rs"]
mod production;

#[path = "tests/diagnostics.rs"]
mod diagnostics;
