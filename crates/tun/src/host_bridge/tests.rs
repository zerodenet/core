use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{register_host_packet_bridge, HostBridgeOwner, HostPacketBridge, HostPacketError};
use crate::OwnedTunDevice;

#[tokio::test]
async fn host_packet_bridge_transfers_packets_and_enforces_bounds() {
    let (mut device, endpoint) = HostPacketBridge::pair("ios-utun0", 1400, 2, 2);

    assert_eq!(endpoint.push_inbound(&[]), Err(HostPacketError::Empty));
    endpoint.push_inbound(b"pkt-1").expect("slot 1");
    endpoint.push_inbound(b"pkt-2").expect("slot 2");
    assert_eq!(
        endpoint.push_inbound(b"pkt-3"),
        Err(HostPacketError::QueueFull)
    );

    let mut buf = [0u8; 64];
    let n = device.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"pkt-1");
    let n = device.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"pkt-2");

    device.write_all(b"reply-1").await.unwrap();
    device.write_all(b"reply-2").await.unwrap();
    device.write_all(b"reply-3-dropped").await.unwrap();

    assert_eq!(
        endpoint.try_pop_outbound().as_deref(),
        Some(b"reply-1".as_slice())
    );
    assert_eq!(
        endpoint
            .pop_outbound_timeout(Duration::from_millis(50))
            .as_deref(),
        Some(b"reply-2".as_slice())
    );
    assert_eq!(endpoint.try_pop_outbound(), None);

    let stats = endpoint.stats();
    assert_eq!(stats.rx_packets, 2);
    assert_eq!(stats.rx_dropped, 1);
    assert_eq!(stats.tx_packets, 2);
    assert_eq!(stats.tx_dropped, 1);

    let id = device.owned_identity();
    let receipt = device.close_owned().expect("clean close receipt");
    assert!(receipt.identity().same_owner(&id));
    assert!(endpoint.is_closed());
}

#[tokio::test]
async fn host_packet_bridge_supports_push_callback_and_owner_receipt() {
    let (device, endpoint) = HostPacketBridge::pair("ios-cb0", 1400, 4, 4);
    let captured = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let captured_cb = captured.clone();
    endpoint.set_outbound_callback(Some(Arc::new(move |packet: &[u8]| {
        captured_cb.lock().unwrap().push(packet.to_vec());
    })));

    let bridge_id = register_host_packet_bridge(device);
    let owner = HostBridgeOwner::new();
    let mut io = owner.acquire(bridge_id).expect("consume registered bridge");
    let identity = io.owned_identity().clone();

    io.write_all(b"outbound-via-cb").await.unwrap();
    assert_eq!(*captured.lock().unwrap(), vec![b"outbound-via-cb".to_vec()]);

    let receipt = owner.close().expect("close issues receipt");
    assert!(receipt.identity().same_owner(&identity));
    assert_eq!(receipt.interface(), "ios-cb0");
}
