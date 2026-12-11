use crate::runtime::Proxy;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use wireguard::x25519::{PublicKey, StaticSecret};

async fn spawn_tcp_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, task)
}

async fn spawn_udp_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buf = [0_u8; 2048];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], peer).await;
        }
    });
    (addr, task)
}

async fn socks5_connect(socks_addr: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(socks_addr).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greeting = [0_u8; 2];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [0x05, 0x00]);
    let std::net::IpAddr::V4(ip) = target.ip() else {
        panic!("expected IPv4 loopback target");
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&ip.octets());
    req.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut reply = [0_u8; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0x00, "SOCKS5 CONNECT failed: {reply:?}");
    stream
}

async fn socks5_udp_associate(socks_addr: SocketAddr) -> (TcpStream, SocketAddr) {
    let mut control = TcpStream::connect(socks_addr).await.unwrap();
    control.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greeting = [0_u8; 2];
    control.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [0x05, 0x00]);
    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0_u8; 10];
    control.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0x00, "SOCKS5 UDP ASSOCIATE failed: {reply:?}");
    let ip = std::net::Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
    let ip = if ip.is_unspecified() {
        std::net::Ipv4Addr::LOCALHOST
    } else {
        ip
    };
    let port = u16::from_be_bytes([reply[8], reply[9]]);
    (control, SocketAddr::from((ip, port)))
}

async fn socks5_udp_echo_on(
    client: &UdpSocket,
    relay: SocketAddr,
    target: SocketAddr,
    payload: &[u8],
) {
    let std::net::IpAddr::V4(ip) = target.ip() else {
        panic!("expected IPv4 loopback target");
    };
    let mut packet = vec![0x00, 0x00, 0x00, 0x01];
    packet.extend_from_slice(&ip.octets());
    packet.extend_from_slice(&target.port().to_be_bytes());
    packet.extend_from_slice(payload);
    client.send_to(&packet, relay).await.unwrap();
    let mut buf = [0_u8; 2048];
    let (n, _) = timeout(Duration::from_secs(5), client.recv_from(&mut buf))
        .await
        .expect("SOCKS5 UDP echo timed out")
        .unwrap();
    assert_eq!(&buf[10..n], payload);
}

async fn socks5_udp_echo(relay: SocketAddr, target: SocketAddr, payload: &[u8]) {
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socks5_udp_echo_on(&client, relay, target, payload).await;
}

async fn start_ss_upstream() -> (crate::runtime::RunningProxy, SocketAddr, SocketAddr) {
    let cfg = zero_config::RuntimeConfig::parse(
        &serde_json::json!({
            "inbounds": [
                {
                    "tag": "ss0-in",
                    "listen": { "address": "127.0.0.1", "port": 0 },
                    "protocol": {
                        "type": "shadowsocks",
                        "cipher": "aes-128-gcm",
                        "password": "ss0-test-password"
                    }
                },
                {
                    "tag": "ss1-in",
                    "listen": { "address": "127.0.0.1", "port": 0 },
                    "protocol": {
                        "type": "shadowsocks",
                        "cipher": "aes-128-gcm",
                        "password": "ss1-test-password"
                    }
                }
            ],
            "route": { "final": { "type": "direct" } }
        })
        .to_string(),
    )
    .unwrap();
    let proxy = Proxy::new(cfg).unwrap();
    let running = proxy.spawn();
    running
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    let ss0_addr = proxy.test_original_listener_address("ss0-in");
    let ss1_addr = proxy.test_original_listener_address("ss1-in");
    (running, ss0_addr, ss1_addr)
}

#[tokio::test]
async fn ordinary_shadowsocks_tcp_survives_network_generation_change_while_sibling_udp_rotates() {
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo().await;
    let (udp_echo_addr, udp_echo_task) = spawn_udp_echo().await;
    let (upstream, ss0_addr, ss1_addr) = start_ss_upstream().await;
    let wg_peer_sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let cfg = zero_config::RuntimeConfig::parse(
        &serde_json::json!({
            "inbounds": [{
                "tag": "socks-in",
                "listen": { "address": "127.0.0.1", "port": 0 },
                "protocol": { "type": "socks5" }
            }],
            "outbounds": [
                {
                    "tag": "ss0",
                    "protocol": {
                        "type": "shadowsocks",
                        "server": "127.0.0.1",
                        "port": ss0_addr.port(),
                        "cipher": "aes-128-gcm",
                        "password": "ss0-test-password"
                    }
                },
                {
                    "tag": "ss1",
                    "protocol": {
                        "type": "shadowsocks",
                        "server": "127.0.0.1",
                        "port": ss1_addr.port(),
                        "cipher": "aes-128-gcm",
                        "password": "ss1-test-password"
                    }
                }
            ],
            "endpoints": [{
                "tag": "branch",
                "directions": { "inbound": false, "outbound": true },
                "protocol": {
                    "type": "wireguard",
                    "private_key": STANDARD.encode([41_u8; 32]),
                    "addresses": ["10.224.0.1/32"],
                    "outer_udp_proxy": "ss1",
                    "peers": [{
                        "public_key": STANDARD.encode(PublicKey::from(&StaticSecret::from([42_u8; 32])).as_bytes()),
                        "endpoint": wg_peer_sink.local_addr().unwrap().to_string(),
                        "allowed_ips": ["10.224.0.2/32"],
                        "keepalive_secs": 1
                    }]
                }
            }],
            "route": {
                "rules": [{
                    "condition": { "type": "network", "values": ["udp"] },
                    "action": { "type": "route", "outbound": "ss1" }
                }],
                "final": { "type": "route", "outbound": "ss0" }
            }
        })
        .to_string(),
    )
    .unwrap();

    let proxy = Proxy::new(cfg).unwrap();
    let running = proxy.spawn();
    running
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    let socks_addr = proxy.test_original_listener_address("socks-in");

    // Establish 10 concurrent live TCP connections through ss0.
    let mut tcp_streams = Vec::with_capacity(10);
    for idx in 0..10 {
        let mut stream = socks5_connect(socks_addr, tcp_echo_addr).await;
        let msg = format!("before-{idx:02}");
        stream.write_all(msg.as_bytes()).await.unwrap();
        let mut reply = vec![0_u8; msg.len()];
        timeout(Duration::from_secs(5), stream.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, msg.as_bytes());
        tcp_streams.push(stream);
    }

    // Hold a live UDP association on ss1 before the network generation change.
    let (udp_ctrl_before, udp_relay_before) = socks5_udp_associate(socks_addr).await;
    socks5_udp_echo(udp_relay_before, udp_echo_addr, b"udp-gen0").await;

    let before_plan = proxy
        .protocols
        .current_components(&proxy.engine().config())
        .unwrap();
    let ss0_before = before_plan.configured("ss0").unwrap().instance_id();

    // Trigger physical network generation change 0 -> 1. Because `branch` uses
    // `outer_udp_proxy: "ss1"`, Phase 2 ComponentCatalog replacement runs.
    let mut reconciled = proxy.reconciled_device_generations();
    proxy.egress_interface.invalidate_network();
    let target = proxy.egress_interface.generation();
    timeout(
        Duration::from_secs(10),
        reconciled.wait_for(|done| *done >= target),
    )
    .await
    .expect("network generation change must reconcile promptly")
    .unwrap();

    let after_plan = proxy
        .protocols
        .current_components(&proxy.engine().config())
        .unwrap();
    let ss0_after = after_plan.configured("ss0").unwrap().instance_id();
    assert_eq!(
        ss0_before, ss0_after,
        "ordinary Shadowsocks TCP outbound ss0 must not be replaced on network generation change"
    );

    // All 10 existing TCP streams on ss0 must remain alive and continue echoing.
    for (idx, stream) in tcp_streams.iter_mut().enumerate() {
        let msg = format!("after-{idx:02}");
        stream.write_all(msg.as_bytes()).await.unwrap();
        let mut reply = vec![0_u8; msg.len()];
        timeout(Duration::from_secs(5), stream.read_exact(&mut reply))
            .await
            .expect("existing ss0 TCP stream broke across network generation change")
            .unwrap();
        assert_eq!(reply, msg.as_bytes());
    }
    drop(tcp_streams);

    // New TCP connection on ss0 succeeds cleanly on generation 1.
    let mut fresh_tcp = socks5_connect(socks_addr, tcp_echo_addr).await;
    fresh_tcp.write_all(b"fresh-gen1").await.unwrap();
    let mut reply = [0_u8; 10];
    timeout(Duration::from_secs(5), fresh_tcp.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"fresh-gen1");
    drop(fresh_tcp);

    // Release gen-0 UDP association and verify new UDP on ss1 rotates cleanly to gen 1.
    drop(udp_ctrl_before);
    let (udp_ctrl_after, udp_relay_after) = socks5_udp_associate(socks_addr).await;
    socks5_udp_echo(udp_relay_after, udp_echo_addr, b"udp-gen1").await;
    drop(udp_ctrl_after);

    running.shutdown().await.unwrap();
    upstream.shutdown().await.unwrap();
    tcp_echo_task.abort();
    udp_echo_task.abort();
}

#[tokio::test]
async fn retired_bidirectional_wg_after_cleanup_timeout_recovers_with_sibling_branch_and_ss0_tcp() {
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo().await;
    let (udp_echo_addr, udp_echo_task) = spawn_udp_echo().await;
    let (upstream, ss0_addr, ss1_addr) = start_ss_upstream().await;
    let wg_peer_sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let branch_peer_sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // Bidirectional WireGuard `wg` (outer_udp_proxy = ss1) and independent
    // outbound WireGuard `branch` (outer_udp_proxy = ss1) form two separate
    // network reconcile clusters, while `ss0` carries TCP and `ss1` carries UDP.
    let cfg = zero_config::RuntimeConfig::parse(
        &serde_json::json!({
            "inbounds": [{
                "tag": "socks-in",
                "listen": { "address": "127.0.0.1", "port": 0 },
                "protocol": { "type": "socks5" }
            }],
            "outbounds": [
                {
                    "tag": "ss0",
                    "protocol": {
                        "type": "shadowsocks",
                        "server": "127.0.0.1",
                        "port": ss0_addr.port(),
                        "cipher": "aes-128-gcm",
                        "password": "ss0-test-password"
                    }
                },
                {
                    "tag": "ss1",
                    "protocol": {
                        "type": "shadowsocks",
                        "server": "127.0.0.1",
                        "port": ss1_addr.port(),
                        "cipher": "aes-128-gcm",
                        "password": "ss1-test-password"
                    }
                }
            ],
            "endpoints": [
                {
                    "tag": "wg",
                    "directions": { "inbound": true, "outbound": true },
                    "listen": { "address": "127.0.0.1", "port": 0 },
                    "protocol": {
                        "type": "wireguard",
                        "private_key": STANDARD.encode([51_u8; 32]),
                        "addresses": ["10.225.0.1/32"],
                        "outer_udp_proxy": "ss1",
                        "peers": [{
                            "public_key": STANDARD.encode(PublicKey::from(&StaticSecret::from([52_u8; 32])).as_bytes()),
                            "endpoint": wg_peer_sink.local_addr().unwrap().to_string(),
                            "allowed_ips": ["10.225.0.2/32"],
                            "keepalive_secs": 1
                        }]
                    }
                },
                {
                    "tag": "branch",
                    "directions": { "inbound": false, "outbound": true },
                    "protocol": {
                        "type": "wireguard",
                        "private_key": STANDARD.encode([53_u8; 32]),
                        "addresses": ["10.226.0.1/32"],
                        "outer_udp_proxy": "ss1",
                        "peers": [{
                            "public_key": STANDARD.encode(PublicKey::from(&StaticSecret::from([54_u8; 32])).as_bytes()),
                            "endpoint": branch_peer_sink.local_addr().unwrap().to_string(),
                            "allowed_ips": ["10.226.0.2/32"],
                            "keepalive_secs": 1
                        }]
                    }
                }
            ],
            "route": {
                "rules": [{
                    "condition": { "type": "network", "values": ["udp"] },
                    "action": { "type": "route", "outbound": "ss1" }
                }],
                "final": { "type": "route", "outbound": "ss0" }
            }
        })
        .to_string(),
    )
    .unwrap();

    let proxy = Proxy::new(cfg).unwrap();
    let running = proxy.spawn();
    running
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    let socks_addr = proxy.test_original_listener_address("socks-in");

    // Hold a live UDP association on ss1 AND 10 concurrent heartbeat TCP
    // streams on ss0 before triggering the network switch and WG timeout.
    let (udp_ctrl, udp_relay) = socks5_udp_associate(socks_addr).await;
    socks5_udp_echo(udp_relay, udp_echo_addr, b"udp-before-timeout").await;
    let mut tcp_streams = Vec::with_capacity(10);
    for idx in 0..10 {
        let mut stream = socks5_connect(socks_addr, tcp_echo_addr).await;
        let msg = format!("hb0-{idx:02}");
        stream.write_all(msg.as_bytes()).await.unwrap();
        let mut reply = vec![0_u8; msg.len()];
        timeout(Duration::from_secs(5), stream.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, msg.as_bytes());
        tcp_streams.push(stream);
    }

    let before_plan = proxy
        .protocols
        .current_components(&proxy.engine().config())
        .unwrap();
    let ss0_before = before_plan.configured("ss0").unwrap().instance_id();

    // Arm the cleanup fence on bidirectional `wg` so round 1 StopOld times out
    // and faults `wg`'s slot, causing round 2 to prioritize `branch` while `wg`
    // is NOT in `target_tags` yet its prior slot is already retired.
    let fence = crate::WgCleanupFence::arm(&proxy);
    let mut reconciled = proxy.reconciled_device_generations();
    proxy.egress_interface.invalidate_network();
    let target = proxy.egress_interface.generation();

    timeout(
        Duration::from_secs(10),
        fence.wait_original_return_pending(),
    )
    .await
    .expect("wg must enter StopOld cleanup fence on network change");
    timeout(Duration::from_secs(15), fence.wait_isolated(&proxy))
        .await
        .expect("wg must isolate after StopOld cleanup timeout");

    // Even while `wg` is stalled past its first StopOld deadline and UDP on
    // `ss1` has NOT yet been released, all 10 existing `ss0` TCP streams must
    // remain operational.
    for (idx, stream) in tcp_streams.iter_mut().enumerate() {
        let msg = format!("hb1-{idx:02}");
        stream.write_all(msg.as_bytes()).await.unwrap();
        let mut reply = vec![0_u8; msg.len()];
        timeout(Duration::from_secs(5), stream.read_exact(&mut reply))
            .await
            .expect("existing ss0 TCP stream must stay alive while wg is stalled")
            .unwrap();
        assert_eq!(reply, msg.as_bytes());
    }

    // Release the cleanup fence and UDP association; subsequent retry rounds
    // must reconcile both `branch` and `wg` without any recipe/demand
    // network_generation mismatch and without breaking existing or new `ss0` TCP.
    drop(udp_ctrl);
    fence.finish().await;

    timeout(
        Duration::from_secs(15),
        reconciled.wait_for(|done| *done >= target),
    )
    .await
    .expect("candidate graph must recover and publish after wg cleanup release")
    .unwrap();

    let after_plan = proxy
        .protocols
        .current_components(&proxy.engine().config())
        .unwrap();
    assert_eq!(
        ss0_before,
        after_plan.configured("ss0").unwrap().instance_id(),
        "independent ss0 TCP component must survive multi-endpoint WG timeout and recovery"
    );

    // All 10 existing ss0 TCP streams must still be alive after full recovery.
    for (idx, stream) in tcp_streams.iter_mut().enumerate() {
        let msg = format!("hb2-{idx:02}");
        stream.write_all(msg.as_bytes()).await.unwrap();
        let mut reply = vec![0_u8; msg.len()];
        timeout(Duration::from_secs(5), stream.read_exact(&mut reply))
            .await
            .expect("existing ss0 TCP stream must survive full wg recovery")
            .unwrap();
        assert_eq!(reply, msg.as_bytes());
    }
    drop(tcp_streams);

    // Verify both endpoints report Recovered at the target network generation.
    for endpoint_id in ["endpoint:wg", "endpoint:branch"] {
        let snap = proxy
            .engine()
            .endpoint_snapshot(&zero_api::EndpointGetQuery {
                endpoint_id: endpoint_id.into(),
            })
            .unwrap();
        assert_eq!(snap.state, zero_api::EndpointRuntimeState::Running);
        let rec = snap.recovery.as_ref().expect("recovery recorded");
        assert_eq!(rec.phase, zero_api::EndpointRecoveryPhase::Recovered);
        assert_eq!(rec.reconciled_network_generation, Some(target));
    }

    // Verify new ss0 TCP connections succeed repeatedly after recovery (never
    // stuck on a revoked/unsubmitted gen-1 component).
    for idx in 0..5 {
        let mut stream = socks5_connect(socks_addr, tcp_echo_addr).await;
        let msg = format!("recovered-{idx}");
        stream.write_all(msg.as_bytes()).await.unwrap();
        let mut reply = vec![0_u8; msg.len()];
        timeout(Duration::from_secs(5), stream.read_exact(&mut reply))
            .await
            .expect("new ss0 TCP connection failed after wg recovery")
            .unwrap();
        assert_eq!(reply, msg.as_bytes());
    }

    // Verify new UDP on ss1 also works after recovery.
    let (udp_ctrl_after, udp_relay_after) = socks5_udp_associate(socks_addr).await;
    socks5_udp_echo(udp_relay_after, udp_echo_addr, b"udp-after-recovery").await;
    drop(udp_ctrl_after);

    running.shutdown().await.unwrap();
    upstream.shutdown().await.unwrap();
    tcp_echo_task.abort();
    udp_echo_task.abort();
}

#[tokio::test]
async fn revoked_shadowsocks_udp_logical_session_releases_promptly_while_ingress_remains_open() {
    let (udp_echo_addr, udp_echo_task) = spawn_udp_echo().await;
    let (upstream, ss0_addr, ss1_addr) = start_ss_upstream().await;

    let initial_cfg = zero_config::RuntimeConfig::parse(
        &serde_json::json!({
            "inbounds": [{
                "tag": "socks-in",
                "listen": { "address": "127.0.0.1", "port": 0 },
                "protocol": { "type": "socks5" }
            }],
            "outbounds": [
                {
                    "tag": "ss1",
                    "protocol": {
                        "type": "shadowsocks",
                        "server": "127.0.0.1",
                        "port": ss1_addr.port(),
                        "cipher": "aes-128-gcm",
                        "password": "ss1-test-password"
                    }
                }
            ],
            "route": {
                "final": { "type": "route", "outbound": "ss1" }
            }
        })
        .to_string(),
    )
    .unwrap();

    let proxy = Proxy::new(initial_cfg).unwrap();
    let running = proxy.spawn();
    running
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    let socks_addr = proxy.test_original_listener_address("socks-in");

    // Open a live SOCKS5 UDP association and keep its TCP control connection
    // OPEN while reloading config to replace `ss1` with `ss0` (triggering
    // StopOld on `ss1` and its `shadowsocks.udp.cache`).
    let (_keep_ingress_open, udp_relay) = socks5_udp_associate(socks_addr).await;
    let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socks5_udp_echo_on(&udp_client, udp_relay, udp_echo_addr, b"before-revoke").await;

    let replacement_cfg = zero_config::RuntimeConfig::parse(
        &serde_json::json!({
            "inbounds": [{
                "tag": "socks-in",
                "listen": { "address": "127.0.0.1", "port": 0 },
                "protocol": { "type": "socks5" }
            }],
            "outbounds": [
                {
                    "tag": "ss0",
                    "protocol": {
                        "type": "shadowsocks",
                        "server": "127.0.0.1",
                        "port": ss0_addr.port(),
                        "cipher": "aes-128-gcm",
                        "password": "ss0-test-password"
                    }
                }
            ],
            "route": {
                "final": { "type": "route", "outbound": "ss0" }
            }
        })
        .to_string(),
    )
    .unwrap();

    let handle = crate::ProxyHandle::new(
        zero_engine::EngineHandle::new(proxy.engine().clone()),
        proxy.clone(),
    );
    let started = tokio::time::Instant::now();
    handle
        .apply_runtime_config_and_wait(replacement_cfg, Duration::from_secs(5))
        .await
        .expect(
            "revoked ss1 UDP logical session must release immediately even while ingress stays open",
        );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "ss1 shutdown must not stall waiting on revoked logical UDP views (elapsed={:?})",
        started.elapsed()
    );

    // Next datagram over the STILL-OPEN SOCKS5 UDP association routes cleanly
    // through the replacement outbound `ss0`.
    assert_eq!(
        proxy.test_original_listener_address("socks-in"),
        socks_addr,
        "socks-in listener must stay live without restart across ss1 -> ss0 reload"
    );
    socks5_udp_echo_on(
        &udp_client,
        udp_relay,
        udp_echo_addr,
        b"after-revoke-reopen",
    )
    .await;
    drop(_keep_ingress_open);

    running.shutdown().await.unwrap();
    upstream.shutdown().await.unwrap();
    udp_echo_task.abort();
}
