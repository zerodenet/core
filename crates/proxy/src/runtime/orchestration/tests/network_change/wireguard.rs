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
    assert!(
        !driver.is_joined(),
        "in-place network rebind keeps the wire driver and virtual stacks alive"
    );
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

#[tokio::test]
async fn rapid_network_change_burst_rebinds_wireguard_in_place_without_stack_teardown() {
    use crate::runtime::Proxy;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use std::time::Duration;
    use tokio::{net::UdpSocket, time::timeout};
    use wireguard::x25519::{PublicKey, StaticSecret};

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let config = zero_config::RuntimeConfig::parse(
        &serde_json::json!({
            "endpoints":[{"tag":"wg", "directions":{"inbound":false,"outbound":true},
                "protocol":{"type":"wireguard", "private_key":STANDARD.encode([103; 32]),
                    "addresses":["10.223.0.1/32"], "peers":[{
                        "public_key":STANDARD.encode(PublicKey::from(&StaticSecret::from([104; 32])).as_bytes()),
                        "endpoint":socket.local_addr().unwrap().to_string(),
                        "allowed_ips":["10.223.0.2/32"],"keepalive_secs":1}]}}],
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

    let cfg = proxy.engine().config();
    let initial_device = proxy.protocols.test_outbound_devices(&cfg).remove(0);
    let initial_driver = initial_device.test_original_driver_witness().unwrap();
    let initial_generation = proxy
        .engine()
        .endpoint_snapshot(&zero_api::EndpointGetQuery {
            endpoint_id: "endpoint:wg".into(),
        })
        .unwrap()
        .generation;
    let mut previous_origin = proxy.protocols.test_packet_source_origins(&cfg).remove(0);

    // 10 consecutive physical network invalidations, verifying deterministic
    // close of every replaced outer UDP descriptor with zero virtual-stack
    // teardown or component generation churn.
    for _ in 0..10 {
        let mut reconciled = proxy.reconciled_device_generations();
        proxy.egress_interface.invalidate_network();
        let target = proxy.egress_interface.generation();
        timeout(
            Duration::from_secs(5),
            reconciled.wait_for(|done| *done >= target),
        )
        .await
        .expect("in-place burst rebind must converge promptly")
        .unwrap();

        let closed = previous_origin
            .closed()
            .expect("replaced outer UDP descriptor must be deterministically closed");
        assert!(closed.matches(&previous_origin));
        assert!(closed.had_native_acquisition());

        let current_origin = proxy.protocols.test_packet_source_origins(&cfg).remove(0);
        assert!(!current_origin.same_original(&previous_origin));
        assert!(current_origin.closed().is_none());
        previous_origin = current_origin;
    }

    let current_device = proxy.protocols.test_outbound_devices(&cfg).remove(0);
    assert_eq!(current_device.incarnation, initial_device.incarnation);
    assert!(!initial_driver.is_joined());

    let snapshot = proxy
        .engine()
        .endpoint_snapshot(&zero_api::EndpointGetQuery {
            endpoint_id: "endpoint:wg".into(),
        })
        .unwrap();
    assert_eq!(snapshot.generation, initial_generation);
    let recovery = snapshot.recovery.as_ref().unwrap();
    assert_eq!(recovery.phase, zero_api::EndpointRecoveryPhase::Recovered);
    assert_eq!(
        recovery.reconciled_network_generation,
        Some(proxy.egress_interface.generation())
    );

    // Fresh handshake datagram arrives over the final rebound outer UDP socket.
    timeout(Duration::from_secs(3), socket.recv_from(&mut datagram))
        .await
        .unwrap()
        .unwrap();

    running.shutdown().await.unwrap();
    let final_closed = previous_origin
        .closed()
        .expect("final outer UDP descriptor must close on shutdown");
    assert!(final_closed.matches(&previous_origin));
    assert!(initial_driver.try_joined().unwrap().registration_released());
}
