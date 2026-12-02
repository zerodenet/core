use std::time::Duration;

use tokio::sync::{mpsc, watch};
use zero_api::OutboundDeviceCarrierKind;
use zero_stack::packet;

use super::SharedRawIpDevice;

#[tokio::test]
async fn diagnostics_snapshot_tracks_forwarded_queue_return_budget_and_udp_state() {
    let (sender, mut received) = mpsc::channel(128);
    let (_endpoint, endpoint) = watch::channel(sender);
    let device =
        SharedRawIpDevice::start_on_endpoint(vec!["10.0.0.1".parse().unwrap()], 1420, 3, endpoint)
            .unwrap();

    let initial = device.diagnostics_snapshot();
    assert_eq!(
        initial.carrier_kind,
        OutboundDeviceCarrierKind::EndpointShared
    );
    assert!(!initial.closed);
    assert!(!initial.retired);
    assert_eq!(initial.forwarded_queue_capacity, 128);
    assert_eq!(initial.forwarded_queue_used, 0);
    assert_eq!(initial.return_frames_used, 0);
    assert_eq!(initial.return_bytes_used, 0);
    assert!(initial.return_frames_limit > 0);
    assert!(initial.return_bytes_limit > 0);
    assert!(initial.packet_returns_quiescent);
    assert!(initial.udp_quiescent);
    assert_eq!(initial.tcp_active_connections, Some(0));
    assert_eq!(initial.tcp_control_packets_pending, 0);

    let source = "10.0.0.2".parse().unwrap();
    let remote = "192.0.2.1".parse().unwrap();
    let (replies, mut reply_rx) = mpsc::channel::<zero_traits::PacketBuffer>(2);
    let replies: zero_stack::packet_output::PacketSender = replies.into();
    let outgoing_packet = packet::build_udp(source, remote, 40000, 443, b"probe");
    let mut batch = vec![zero_traits::PacketBuffer::from_owner(
        outgoing_packet.clone(),
    )];
    device
        .forward_packets(
            &mut batch,
            source,
            1,
            replies,
            None,
            packet::packet_conversation_key(&outgoing_packet),
        )
        .unwrap();

    let after_forward = device.diagnostics_snapshot();
    assert_eq!(after_forward.forwarded_queue_used, 1);

    let reply_packet = packet::build_udp(remote, source, 443, 40000, b"reply");
    assert!(device
        .deliver_decrypted_owned(reply_packet.into(), true)
        .await
        .is_ok());

    let after_return = device.diagnostics_snapshot();
    assert_eq!(after_return.return_frames_used, 1);
    assert!(after_return.return_bytes_used > 0);
    assert!(!after_return.packet_returns_quiescent);

    let udp_socket = device.bind_udp("10.0.0.1".parse().unwrap()).unwrap();
    let with_udp = device.diagnostics_snapshot();
    assert!(!with_udp.udp_quiescent);

    let forwarded = tokio::time::timeout(Duration::from_secs(1), received.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(forwarded.peer, 3);
    let delivered_reply = tokio::time::timeout(Duration::from_secs(1), reply_rx.recv())
        .await
        .unwrap()
        .unwrap();
    drop(delivered_reply);
    drop(udp_socket);

    let drained = device.diagnostics_snapshot();
    assert_eq!(drained.forwarded_queue_used, 0);
    assert_eq!(drained.return_frames_used, 0);
    assert_eq!(drained.return_bytes_used, 0);
    assert!(drained.packet_returns_quiescent);
    assert!(drained.udp_quiescent);

    device.close_now();
    device.wait_workers_stopped().await.unwrap();
    let closed = device.diagnostics_snapshot();
    assert!(closed.closed);
}

#[tokio::test]
async fn endpoint_stack_switches_to_replacement_sender_even_when_old_channel_is_full() {
    let (old_tx, _old_rx) = mpsc::channel(1);
    let (endpoint, endpoint_rx) = watch::channel(old_tx);
    let device = SharedRawIpDevice::start_on_endpoint(
        vec!["10.0.0.1".parse().unwrap()],
        1420,
        3,
        endpoint_rx,
    )
    .unwrap();
    let source = "10.0.0.2".parse().unwrap();
    let remote = "192.0.2.1".parse().unwrap();
    let (replies, _reply_rx) = mpsc::channel::<zero_traits::PacketBuffer>(2);
    let replies: zero_stack::packet_output::PacketSender = replies.into();

    let first = packet::build_udp(source, remote, 40001, 443, b"first");
    let second = packet::build_udp(source, remote, 40002, 443, b"second");
    device
        .forward_packets(
            &mut vec![zero_traits::PacketBuffer::from_owner(first)],
            source,
            1,
            replies.clone(),
            None,
            None,
        )
        .unwrap();
    device
        .forward_packets(
            &mut vec![zero_traits::PacketBuffer::from_owner(second.clone())],
            source,
            1,
            replies,
            None,
            None,
        )
        .unwrap();

    // Yield until the driver has dequeued both packets (first occupies old_tx,
    // second is parked awaiting reserve() on the full old_tx).
    tokio::time::timeout(Duration::from_secs(1), async {
        while device.diagnostics_snapshot().forwarded_queue_used > 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // Replace the endpoint sender while _old_rx is STILL alive and full.
    let (new_tx, mut new_rx) = mpsc::channel(2);
    endpoint.send_replace(new_tx);

    let delivered = tokio::time::timeout(Duration::from_secs(1), new_rx.recv())
        .await
        .expect("replacement sender must unblock full stale channel immediately")
        .unwrap();
    assert_eq!(delivered.peer, 3);
    assert_eq!(delivered.packet, second);

    device.close_now();
    device.wait_workers_stopped().await.unwrap();
}

#[tokio::test]
async fn endpoint_stack_exits_and_drains_queued_packets_when_endpoint_closes() {
    let (old_tx, old_rx) = mpsc::channel(1);
    let (endpoint, endpoint_rx) = watch::channel(old_tx);
    let device = SharedRawIpDevice::start_on_endpoint(
        vec!["10.0.0.1".parse().unwrap()],
        1420,
        3,
        endpoint_rx,
    )
    .unwrap();
    let source = "10.0.0.2".parse().unwrap();
    let remote = "192.0.2.1".parse().unwrap();
    let (replies, _reply_rx) = mpsc::channel::<zero_traits::PacketBuffer>(2);
    let replies: zero_stack::packet_output::PacketSender = replies.into();

    for port in 40010..40013 {
        let pkt = packet::build_udp(source, remote, port, 443, b"queued");
        device
            .forward_packets(
                &mut vec![zero_traits::PacketBuffer::from_owner(pkt)],
                source,
                1,
                replies.clone(),
                None,
                None,
            )
            .unwrap();
    }

    // Let the driver consume the first two packets so it parks on full old_tx
    // with the third packet still queued in forwarded_packets.
    tokio::time::timeout(Duration::from_secs(1), async {
        while device.diagnostics_snapshot().forwarded_queue_used > 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // Dropping the endpoint receiver and watch sender must exit the driver
    // cleanly and drain the remaining queued packet immediately.
    drop(old_rx);
    drop(endpoint);
    tokio::time::timeout(Duration::from_secs(1), async {
        while !device.diagnostics_snapshot().closed {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("endpoint closure must terminate endpoint stack driver");

    let closed = device.diagnostics_snapshot();
    assert!(closed.closed);
    assert_eq!(closed.forwarded_queue_used, 0);
    device.wait_workers_stopped().await.unwrap();
}
