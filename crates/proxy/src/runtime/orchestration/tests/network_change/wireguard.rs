#[tokio::test]
async fn wireguard_stale_outer_binding_does_not_stop_the_kernel_during_network_cutover() {
    use crate::runtime::Proxy;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use std::time::Duration;
    use tokio::{net::UdpSocket, time::timeout};
    use wireguard::x25519::{PublicKey, StaticSecret};
    use zero_api::{TrafficDropReason, TrafficGetQuery, TrafficPlane, TrafficScope};

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let config = zero_config::RuntimeConfig::parse(
        &serde_json::json!({
            "endpoints":[{"tag":"wg", "directions":{"inbound":false,"outbound":true},
                "protocol":{"type":"wireguard", "private_key":STANDARD.encode([101; 32]),
                    "addresses":["10.222.0.1/32"], "peers":[{
                        "public_key":STANDARD.encode(PublicKey::from(&StaticSecret::from([102; 32])).as_bytes()),
                        "endpoint":socket.local_addr().unwrap().to_string(),
                        "allowed_ips":["10.222.0.2/32"],"keepalive_secs":1}]}}],
            "route":{"final":{"type":"direct"}}
        }).to_string(),
    ).unwrap();
    let proxy = Proxy::new(config).unwrap();
    let running = proxy.spawn();
    running
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    let mut datagram = [0; 2048];
    timeout(Duration::from_secs(3), socket.recv_from(&mut datagram))
        .await
        .unwrap()
        .unwrap();
    let config = proxy.engine().config();
    let original = proxy
        .protocols
        .test_packet_source_origins(&config)
        .remove(0);
    let device = proxy.protocols.test_outbound_devices(&config).remove(0);
    let driver = device.test_original_driver_witness().unwrap();
    assert!(original.closed().is_none() && !driver.is_joined());
    let drops = || {
        proxy
            .engine()
            .traffic_snapshot(&TrafficGetQuery {
                scope: TrafficScope::Endpoint {
                    endpoint_id: "endpoint:wg".into(),
                },
            })
            .unwrap()
            .planes
            .into_iter()
            .find(|plane| plane.plane == TrafficPlane::Outer)
            .unwrap()
            .drop_reasons
            .into_iter()
            .find(|counter| counter.reason == TrafficDropReason::IoFailure)
            .map_or(0, |counter| counter.packets)
    };
    let before = drops();
    let before_snapshot = proxy.engine().runtime_snapshot();
    let gate = proxy.host.apply_lock().lock().await;
    let mut reconciled = proxy.reconciled_device_generations();
    proxy.egress_interface.invalidate_network();
    let generation = proxy.egress_interface.generation();
    // Exercise the original wire's real timer and socket while replacement
    // is held at the same serial gate used by ordinary configuration apply.
    timeout(Duration::from_secs(10), async {
        while drops() == before {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the old bound socket must reject an actual send");
    assert!(!running.task.is_finished());
    assert!(!driver.is_joined());
    assert_ne!(*reconciled.borrow(), generation);
    drop(gate);

    timeout(
        Duration::from_secs(5),
        reconciled.wait_for(|done| *done == generation),
    )
    .await
    .unwrap()
    .unwrap();
    let joined = driver.try_joined().unwrap();
    assert!(driver.matches_joined(&joined) && joined.registration_released());
    joined.result().unwrap();
    assert!(original.closed().unwrap().matches(&original));
    assert!(!original.same_original(&proxy.protocols.test_packet_source_origins(&config)[0]));
    timeout(Duration::from_secs(3), socket.recv_from(&mut datagram))
        .await
        .unwrap()
        .unwrap();
    assert!(proxy
        .engine()
        .runtime_snapshot()
        .same_committed_baseline(&before_snapshot));
    running.shutdown().await.unwrap();
}
