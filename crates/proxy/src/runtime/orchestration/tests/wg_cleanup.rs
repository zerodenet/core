//! A real linked peer cleanup failure must not kill an independent TCP Source.
use crate::{Proxy, WgCleanupFence};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{timeout, Instant},
};
use zero_api::CommandService;

#[tokio::test]
async fn actual_wg_original_cleanup_timeout_is_isolated_while_independent_tcp_remains_live() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    // Port zero binds the actual native sockets once, with no reservation/rebind gap.
    let config = WgCleanupFence::config(0, 0, target_port);
    let proxy = Proxy::new(config.clone()).unwrap();
    let handle = crate::ProxyHandle::new(
        zero_engine::EngineHandle::new(proxy.engine().clone()),
        proxy.clone(),
    );
    let echo = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut stream, _) = target.accept().await.unwrap();
            let byte = stream.read_u8().await.unwrap();
            stream.write_u8(byte).await.unwrap();
        }
    });
    let running = proxy.clone().spawn();
    running
        .wait_ready(Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    let direct_port = WgCleanupFence::direct_address(&proxy).port();
    round_trip(direct_port).await;
    let original = WgCleanupFence::arm(&proxy);
    let restart_task = tokio::spawn({
        let handle = handle.clone();
        async move {
            handle
                .execute_acknowledged(zero_api::CommandRequest::EndpointRestart(
                    zero_api::EndpointOperationCommand {
                        endpoint_id: "endpoint:ipc-test".into(),
                        expected_core_instance_id: None,
                    },
                ))
                .await
        }
    });
    timeout(
        Duration::from_secs(10),
        original.wait_original_return_pending(),
    )
    .await
    .unwrap();
    let fault = timeout(Duration::from_secs(20), original.wait_isolated(&proxy))
        .await
        .unwrap();
    assert!(
        timeout(Duration::from_secs(15), restart_task)
            .await
            .unwrap()
            .unwrap()
            .is_err(),
        "stalled WG cleanup must fail the conflicting endpoint restart"
    );
    round_trip(direct_port).await;
    let _same_root_admission = proxy
        .application_control_budget()
        .reserve(zero_runtime::configuration::ControlCharge::Connection)
        .expect("WG component debt must not close the Host control root");
    original.assert_replacement_fenced(&proxy);
    original.finish().await;
    proxy.egress_interface_control().invalidate_network();
    timeout(Duration::from_secs(20), original.wait_replaced(&proxy))
        .await
        .expect("new actual WG graph must build after original ACK");
    echo.await.unwrap();
    running
        .shutdown()
        .await
        .expect("clean shutdown after actual acknowledged WG recovery");
    // Retain the exact original fault Arc, not a fabricated historical string.
    // Completed original ACKs retire debt; recovery does not alter its cause.
    WgCleanupFence::assert_cleanup_timeout(&fault);
    crate::runtime::raw_ip::EndpointStackOwner::assert_worker_join_timeout_contains(
        fault.as_ref(),
        Some("endpoint_driver:"),
    );
}

use zero_traits::{DnsResolver, IpAddress};

#[tokio::test]
async fn stalled_wg_endpoint_cleanup_keeps_dns_normal_outbound_and_sibling_wg_operational() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let dns_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_addr = dns_socket.local_addr().unwrap();
    let dns_server = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let Ok((size, peer)) = dns_socket.recv_from(&mut buf).await else {
                break;
            };
            let reply = zero_dns::udp::build_dns_response(
                &buf[..size],
                &[IpAddress::V4([198, 51, 100, 77])],
            );
            let _ = dns_socket.send_to(&reply, peer).await;
        }
    });
    let config = zero_config::RuntimeConfig::parse(
        &serde_json::json!({
            "runtime": {
                "dns": {
                    "servers": {
                        "local-dns": { "type": "udp", "host": "127.0.0.1", "port": dns_addr.port() },
                        "wg-dns": { "type": "udp", "host": "10.0.0.2", "port": 53, "detour": "wg-a" }
                    },
                    "default_server": "local-dns",
                    "dispatch": [
                        { "condition": { "type": "domain", "values": ["wg-only.test"] }, "server": "wg-dns" }
                    ],
                    "policy": {
                        "node_server": "local-dns",
                        "address_family": "ipv4_only",
                        "timeout_ms": 200
                    }
                }
            },
            "endpoints": [{
                "tag": "wg-a",
                "directions": {"inbound": true, "outbound": true},
                "listen": {"address": "127.0.0.1", "port": 0},
                "protocol": {
                    "type": "wireguard",
                    "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "addresses": ["10.0.0.1/32"],
                    "peers": [{
                        "public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                        "endpoint": "127.0.0.1:9",
                        "allowed_ips": ["10.0.0.0/24"]
                    }]
                }
            }],
            "outbounds": [{
                "tag": "wg-b",
                "protocol": {
                    "type": "wireguard",
                    "private_key": "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
                    "addresses": ["10.200.0.1/32"],
                    "peers": [{
                        "public_key": "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=",
                        "endpoint": "127.0.0.1:9",
                        "allowed_ips": ["10.200.0.0/24"]
                    }]
                }
            }],
            "inbounds": [{
                "tag": "independent-direct",
                "listen": {"address": "127.0.0.1", "port": 0},
                "protocol": {"type": "direct", "target": "127.0.0.1", "port": target_port}
            }],
            "route": {"rules": [], "final": {"type": "direct"}}
        })
        .to_string(),
    )
    .unwrap();
    let proxy = Proxy::new(config.clone()).unwrap();
    let handle = crate::ProxyHandle::new(
        zero_engine::EngineHandle::new(proxy.engine().clone()),
        proxy.clone(),
    );
    let echo = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut stream, _) = target.accept().await.unwrap();
            let byte = stream.read_u8().await.unwrap();
            stream.write_u8(byte).await.unwrap();
        }
    });
    let running = proxy.clone().spawn();
    running
        .wait_ready(Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    let direct_port = WgCleanupFence::direct_address(&proxy).port();
    round_trip(direct_port).await;

    // Warm direct DNS AND record a real (proxy.dns_queries -> wg-a)
    // background loan via wg-dns before triggering wg-a cleanup stall.
    let before_dns = proxy
        .resolver
        .resolve("before-stall.direct.test")
        .await
        .unwrap();
    assert_eq!(before_dns, vec![IpAddress::V4([198, 51, 100, 77])]);
    let _ = proxy.resolver.resolve("wg-only.test").await;
    {
        let host = proxy.protocols.runtime_host();
        let plan = proxy
            .protocols
            .current_components(&proxy.engine().config())
            .unwrap();
        let wg_a_instances =
            plan.deferred_cluster_instances(&std::collections::BTreeSet::from(["wg-a".to_owned()]));
        assert!(
            !host
                .components()
                .loan_consumers_of(&wg_a_instances)
                .is_empty(),
            "wg-dns query must have recorded a real background loan on wg-a"
        );
    }

    let original = WgCleanupFence::arm(&proxy);
    let restart_task = tokio::spawn({
        let handle = handle.clone();
        async move {
            handle
                .execute_acknowledged(zero_api::CommandRequest::EndpointRestart(
                    zero_api::EndpointOperationCommand {
                        endpoint_id: "endpoint:wg-a".into(),
                        expected_core_instance_id: None,
                    },
                ))
                .await
        }
    });
    timeout(
        Duration::from_secs(10),
        original.wait_original_return_pending(),
    )
    .await
    .unwrap();
    let fault = timeout(Duration::from_secs(20), original.wait_isolated(&proxy))
        .await
        .unwrap();
    WgCleanupFence::assert_cleanup_timeout(&fault);
    crate::runtime::raw_ip::EndpointStackOwner::assert_worker_join_timeout_contains(
        fault.as_ref(),
        Some("endpoint_driver:"),
    );
    assert!(
        timeout(Duration::from_secs(15), restart_task)
            .await
            .unwrap()
            .unwrap()
            .is_err(),
        "stalled wg-a cleanup must fail the conflicting endpoint restart"
    );

    // Now trigger a physical network switch while wg-a is STILL stalled inside
    // WgCleanupFence: sibling standalone wg-b must rebind in-place, while DNS
    // and direct TCP remain operational.
    let old_gen = proxy.egress_interface.generation();
    let target_gen = old_gen + 1;
    proxy.egress_interface_control().invalidate_network();

    // Sibling standalone WG endpoint B MUST recover in-place even while WG
    // endpoint A is still stalled inside WgCleanupFence.
    let wg_b = timeout(Duration::from_secs(10), async {
        loop {
            let snap = proxy
                .engine()
                .endpoint_snapshot(&zero_api::EndpointGetQuery {
                    endpoint_id: "legacy:outbound:wg-b".into(),
                })
                .unwrap();
            if snap.recovery.as_ref().is_some_and(|r| {
                r.phase == zero_api::EndpointRecoveryPhase::Recovered
                    && r.network_generation == target_gen
            }) {
                break snap;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("sibling WG endpoint must record independent in-place recovery");
    let wg_b_rec = wg_b.recovery.as_ref().unwrap();
    assert_eq!(wg_b_rec.phase, zero_api::EndpointRecoveryPhase::Recovered);
    assert_eq!(wg_b_rec.network_generation, target_gen);
    assert_eq!(wg_b_rec.reconciled_network_generation, Some(target_gen));

    // Native DNS and independent TCP outbounds MUST remain live — never
    // `native DNS owner is not admitted by the host` or `component was stopped`.
    let during_dns = timeout(
        Duration::from_secs(3),
        proxy.resolver.resolve("during-stall.direct.test"),
    )
    .await
    .expect("native DNS must not stall during WG endpoint A retry")
    .expect("native DNS must stay admitted while WG endpoint A is isolated");
    assert_eq!(during_dns, vec![IpAddress::V4([198, 51, 100, 77])]);
    let during_node_dns = timeout(
        Duration::from_secs(3),
        proxy.resolver.resolve_node("during-stall.node.test"),
    )
    .await
    .expect("node DNS must not stall during WG endpoint A retry")
    .expect("node DNS must stay admitted while WG endpoint A is isolated");
    assert_eq!(during_node_dns, vec![IpAddress::V4([198, 51, 100, 77])]);
    round_trip(direct_port).await;

    // Release WG endpoint A and verify immediate recovery without a 30s stall.
    let mut reconciled = proxy.reconciled_device_generations();
    original.finish().await;
    timeout(Duration::from_secs(10), original.wait_replaced(&proxy))
        .await
        .expect("WG endpoint A must rebuild promptly after original ACK");
    timeout(
        Duration::from_secs(10),
        reconciled.wait_for(|g| *g >= target_gen),
    )
    .await
    .expect("reconciled device generation must advance once WG endpoint A recovers")
    .unwrap();
    let wg_a_after = proxy
        .engine()
        .endpoint_snapshot(&zero_api::EndpointGetQuery {
            endpoint_id: "endpoint:wg-a".into(),
        })
        .unwrap();
    assert_eq!(wg_a_after.state, zero_api::EndpointRuntimeState::Running);

    echo.await.unwrap();
    dns_server.abort();
    running
        .shutdown()
        .await
        .expect("clean shutdown after isolated multi-endpoint recovery");
}

async fn round_trip(port: u16) {
    timeout(Duration::from_secs(3), async {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        stream.write_u8(73).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), 73);
    })
    .await
    .expect("actual independent TCP Source stopped after WG cleanup fault");
}

#[cfg(feature = "socks5")]
#[tokio::test]
async fn disabling_standalone_wireguard_endpoint_with_idle_socks5_udp_association_retires_without_close_timeout(
) {
    // Reproduces toggling an outbound-only WireGuard endpoint off while a
    // multiplexed ingress UDP association (e.g. TUN/SOCKS5) stays open & idle
    // after sending a datagram through that WireGuard outbound.
    let config = zero_config::RuntimeConfig::parse(
        &serde_json::json!({
            "endpoints": [{
                "tag": "starters",
                "directions": {"inbound": false, "outbound": true},
                "protocol": {
                    "type": "wireguard",
                    "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "addresses": ["10.10.0.11/32"],
                    "peers": [{
                        "public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                        "endpoint": "127.0.0.1:9",
                        "allowed_ips": ["10.10.0.0/24"]
                    }]
                }
            }],
            "inbounds": [{
                "tag": "socks-in",
                "listen": {"address": "127.0.0.1", "port": 0},
                "protocol": {"type": "socks5"}
            }],
            "route": {
                "rules": [{
                    "condition": {"type": "ip", "values": ["10.10.0.0/24"]},
                    "action": {"type": "route", "outbound": "starters"}
                }],
                "final": {"type": "direct"}
            }
        })
        .to_string(),
    )
    .unwrap();
    let proxy = Proxy::new(config).unwrap();
    let handle = crate::ProxyHandle::new(
        zero_engine::EngineHandle::new(proxy.engine().clone()),
        proxy.clone(),
    );
    let running = proxy.clone().spawn();
    running
        .wait_ready(Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();

    let socks_addr = proxy.test_original_listener_address("socks-in");

    // Open a SOCKS5 UDP ASSOCIATE session and keep the TCP control channel open
    // so the ingress UDP association task remains live & idle during endpoint stop.
    let mut control = TcpStream::connect(socks_addr).await.unwrap();
    control.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method = [0u8; 2];
    control.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [0x05, 0x00]);
    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0u8; 10];
    control.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0..4], [0x05, 0x00, 0x00, 0x01]);
    let relay_addr = std::net::SocketAddr::from((
        [reply[4], reply[5], reply[6], reply[7]],
        u16::from_be_bytes([reply[8], reply[9]]),
    ));

    // Send one UDP datagram routed through `starters`, creating a live
    // WireGuard DatagramSession adopted into `proxy.retired_datagrams`.
    let udp_client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut packet = vec![0x00, 0x00, 0x00, 0x01, 10, 10, 0, 2, 0x00, 0x35];
    packet.extend_from_slice(b"wg-udp-probe");
    udp_client.send_to(&packet, relay_addr).await.unwrap();

    // Wait until the UDP flow through `starters` is actually established.
    timeout(Duration::from_secs(3), async {
        loop {
            let active = proxy.engine().active_sessions();
            if active
                .iter()
                .any(|s| s.outbound_tag.as_deref() == Some("starters"))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("UDP flow must establish over starters before toggling endpoint");

    // Toggle the WireGuard endpoint OFF while the SOCKS5 UDP association is
    // still open and idle. Must retire cleanly without `Close: Timeout`.
    let started = Instant::now();
    let disabled = timeout(
        Duration::from_secs(4),
        handle.execute_acknowledged(zero_api::CommandRequest::EndpointSetState(
            zero_api::EndpointSetStateCommand {
                endpoint_id: "endpoint:starters".into(),
                enabled: false,
                persistence: zero_api::EndpointPersistence::RuntimeOnly,
                expected_core_instance_id: None,
            },
        )),
    )
    .await
    .expect("disabling endpoint must not stall until StopOld timeout");
    assert!(
        disabled.is_ok(),
        "disabling WireGuard endpoint with live idle UDP association failed in {:?}: {:?}",
        started.elapsed(),
        disabled
    );
    let snap = proxy
        .engine()
        .endpoint_snapshot(&zero_api::EndpointGetQuery {
            endpoint_id: "endpoint:starters".into(),
        })
        .unwrap();
    assert_eq!(snap.state, zero_api::EndpointRuntimeState::Stopped);

    // Re-enable the endpoint while the same idle SOCKS5 control channel exists.
    let reenabled = timeout(
        Duration::from_secs(4),
        handle.execute_acknowledged(zero_api::CommandRequest::EndpointSetState(
            zero_api::EndpointSetStateCommand {
                endpoint_id: "endpoint:starters".into(),
                enabled: true,
                persistence: zero_api::EndpointPersistence::RuntimeOnly,
                expected_core_instance_id: None,
            },
        )),
    )
    .await
    .expect("re-enabling endpoint must not time out");
    assert!(
        reenabled.is_ok(),
        "re-enabling endpoint failed: {reenabled:?}"
    );

    drop(udp_client);
    drop(control);
    running
        .shutdown()
        .await
        .expect("clean shutdown after disabling and re-enabling WireGuard endpoint");
}
