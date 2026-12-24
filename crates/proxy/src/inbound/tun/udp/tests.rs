use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use zero_config::RuntimeConfig;
use zero_core::Address;
use zero_stack::{packet, UserNetworkStack};

#[path = "tests/fixtures.rs"]
pub(crate) mod fixtures;
use fixtures::run;

#[path = "tests/failed_association.rs"]
mod failed_association;

#[tokio::test]
async fn tun_udp_uses_kernel_direct_dispatch_and_writes_raw_response() {
    direct_loopback().await;
}

#[test]
fn tun_udp_direct_loopback_runs_on_a_default_tokio_worker_stack() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        // The full suite uses RUST_MIN_STACK; this regression must still run
        // the actual TUN worker on Tokio's ordinary two-MiB stack.
        .thread_stack_size(2 * 1024 * 1024)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        tokio::spawn(direct_loopback()).await.unwrap();
    });
}

async fn direct_loopback() {
    let config = RuntimeConfig::parse(
        r#"{
            "route": {"rules": [], "final": {"type": "direct"}}
        }"#,
    )
    .expect("parse direct config");
    let proxy = crate::runtime::Proxy::new(config).expect("create proxy");
    let echo = UdpSocket::bind("127.0.0.1:0").await.expect("bind echo");
    let echo_addr = echo.local_addr().expect("echo address");
    let reserved = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("reserve source port");
    let source_port = reserved.local_addr().unwrap().port();
    drop(reserved);
    let (peer_tx, peer_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let mut buffer = [0_u8; 64];
        let (size, peer) = echo.recv_from(&mut buffer).await.expect("receive echo");
        let _ = peer_tx.send(peer);
        echo.send_to(&buffer[..size], peer)
            .await
            .expect("send echo");
    });

    let (outbound, mut packets) = mpsc::channel(8);
    let stack = UserNetworkStack::new(outbound, 1440);
    let (_tcp, udp) = stack.into_parts();
    let task = run(
        proxy,
        Arc::clone(&udp),
        "tun-test".to_owned(),
        false,
        Arc::new(AtomicU64::new(0)),
    )
    .await;

    let source_ip = Ipv4Addr::new(10, 0, 0, 2);
    let request = packet::build_udp(
        IpAddr::V4(source_ip),
        echo_addr.ip(),
        source_port,
        echo_addr.port(),
        b"through-kernel",
    );
    task.feed(&request).await;

    let response = tokio::time::timeout(std::time::Duration::from_secs(2), packets.recv())
        .await
        .expect("TUN UDP response timed out")
        .expect("raw response channel closed");
    let response = packet::parse_udp(&response).expect("parse raw UDP response");
    assert_eq!(response.src.ip, echo_addr.ip());
    assert_eq!(response.src.port, echo_addr.port());
    assert_eq!(response.dst.ip, IpAddr::V4(source_ip));
    assert_eq!(response.dst.port, source_port);
    assert_eq!(response.payload, b"through-kernel");
    assert_eq!(
        peer_rx.await.expect("observe direct peer").port(),
        source_port,
        "endpoint-independent direct mapping should preserve the source port when available"
    );

    task.shutdown().await;
}

#[tokio::test]
async fn tun_udp_port_conflict_falls_back_without_accepting_an_unregistered_sender() {
    let config = RuntimeConfig::parse(r#"{"route": {"rules": [], "final": {"type": "direct"}}}"#)
        .expect("parse direct config");
    let proxy = crate::runtime::Proxy::new(config).expect("create proxy");
    let echo = UdpSocket::bind("127.0.0.1:0").await.expect("bind echo");
    let echo_addr = echo.local_addr().expect("echo address");
    let reservation = UdpSocket::bind("0.0.0.0:0")
        .await
        .expect("reserve conflicting port");
    let source_port = reservation.local_addr().unwrap().port();
    let (peer_tx, peer_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let mut buffer = [0_u8; 64];
        let (size, peer) = echo.recv_from(&mut buffer).await.expect("receive echo");
        let _ = peer_tx.send(peer);
        echo.send_to(&buffer[..size], peer)
            .await
            .expect("send echo");
    });

    let (outbound, mut packets) = mpsc::channel(8);
    let stack = UserNetworkStack::new(outbound, 1440);
    let (_tcp, udp) = stack.into_parts();
    let task = run(
        proxy,
        Arc::clone(&udp),
        "tun-test".to_owned(),
        false,
        Arc::new(AtomicU64::new(0)),
    )
    .await;
    let source_ip = Ipv4Addr::new(10, 0, 0, 2);
    task.feed(&packet::build_udp(
        IpAddr::V4(source_ip),
        echo_addr.ip(),
        source_port,
        echo_addr.port(),
        b"establish",
    ))
    .await;

    tokio::time::timeout(std::time::Duration::from_secs(2), packets.recv())
        .await
        .expect("TUN UDP response timed out")
        .expect("raw response channel closed");
    let mapped_peer = peer_rx.await.expect("observe mapped peer");
    assert_ne!(mapped_peer.port(), source_port);

    let attacker = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind unexpected sender");
    attacker
        .send_to(b"unsolicited", mapped_peer)
        .await
        .expect("send unsolicited response");
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), packets.recv())
            .await
            .is_err()
    );

    task.shutdown().await;
}

#[tokio::test]
async fn tun_udp_direct_dispatch_supports_ipv6_targets_and_responses() {
    let config = RuntimeConfig::parse(r#"{"route": {"rules": [], "final": {"type": "direct"}}}"#)
        .expect("parse direct config");
    let proxy = crate::runtime::Proxy::new(config).expect("create proxy");
    let echo = UdpSocket::bind("[::1]:0").await.expect("bind IPv6 echo");
    let echo_addr = echo.local_addr().expect("echo address");
    tokio::spawn(async move {
        let mut buffer = [0_u8; 64];
        let (size, peer) = echo.recv_from(&mut buffer).await.expect("receive echo");
        echo.send_to(&buffer[..size], peer)
            .await
            .expect("send echo");
    });

    let (outbound, mut packets) = mpsc::channel(8);
    let stack = UserNetworkStack::new(outbound, 1440);
    let (_tcp, udp) = stack.into_parts();
    let task = run(
        proxy,
        Arc::clone(&udp),
        "tun-test".to_owned(),
        false,
        Arc::new(AtomicU64::new(0)),
    )
    .await;
    let source_ip = "fd00::2".parse().expect("source IPv6");
    task.feed(&packet::build_udp(
        IpAddr::V6(source_ip),
        echo_addr.ip(),
        53001,
        echo_addr.port(),
        b"through-kernel-v6",
    ))
    .await;

    let response = tokio::time::timeout(std::time::Duration::from_secs(2), packets.recv())
        .await
        .expect("TUN IPv6 UDP response timed out")
        .expect("raw response channel closed");
    let response = packet::parse_udp(&response).expect("parse raw IPv6 UDP response");
    assert_eq!(response.src.ip, echo_addr.ip());
    assert_eq!(response.dst.ip, IpAddr::V6(source_ip));
    assert_eq!(response.payload, b"through-kernel-v6");

    task.shutdown().await;
}

#[tokio::test]
async fn repeated_tun_udp_destination_reuses_flow_and_records_real_source() {
    let config = RuntimeConfig::parse(
        r#"{
            "route": {"rules": [], "final": {"type": "direct"}}
        }"#,
    )
    .expect("parse direct config");
    let proxy = crate::runtime::Proxy::new(config).expect("create proxy");
    let engine = proxy.engine().clone();
    let echo = UdpSocket::bind("127.0.0.1:0").await.expect("bind echo");
    let echo_addr = echo.local_addr().expect("echo address");
    tokio::spawn(async move {
        let mut buffer = [0_u8; 64];
        for _ in 0..2 {
            let (size, peer) = echo.recv_from(&mut buffer).await.expect("receive echo");
            echo.send_to(&buffer[..size], peer)
                .await
                .expect("send echo");
        }
    });

    let (outbound, mut packets) = mpsc::channel(8);
    let stack = UserNetworkStack::new(outbound, 1440);
    let (_tcp, udp) = stack.into_parts();
    let task = run(
        proxy,
        Arc::clone(&udp),
        "tun-test".to_owned(),
        false,
        Arc::new(AtomicU64::new(0)),
    )
    .await;
    let source_ip = Ipv4Addr::new(10, 0, 0, 2);
    let source_port = 53_002;

    for payload in [b"first".as_slice(), b"second".as_slice()] {
        task.feed(&packet::build_udp(
            IpAddr::V4(source_ip),
            echo_addr.ip(),
            source_port,
            echo_addr.port(),
            payload,
        ))
        .await;
        let response = tokio::time::timeout(std::time::Duration::from_secs(2), packets.recv())
            .await
            .expect("TUN UDP response timed out")
            .expect("raw response channel closed");
        assert_eq!(
            packet::parse_udp(&response)
                .expect("parse raw UDP response")
                .payload,
            payload
        );
    }

    let sessions = engine.active_sessions();
    assert_eq!(sessions.len(), 1, "same UDP tuple created duplicate flows");
    assert_eq!(
        sessions[0].source_ip,
        Some(Address::Ipv4(source_ip.octets()))
    );
    assert_eq!(sessions[0].source_port, Some(source_port));

    task.shutdown().await;
}

#[tokio::test]
async fn tun_udp_block_route_prevents_stun_network_leak() {
    let config = RuntimeConfig::parse(
        r#"{
            "outbounds": [
                {"tag": "blocked", "protocol": {"type": "block"}}
            ],
            "route": {"rules": [], "final": {"type": "route", "outbound": "blocked"}}
        }"#,
    )
    .expect("parse blocked config");
    let proxy = crate::runtime::Proxy::new(config).expect("create proxy");
    let engine = proxy.engine().clone();
    let sink = UdpSocket::bind("127.0.0.1:0").await.expect("bind sink");
    let sink_addr = sink.local_addr().expect("sink address");
    let (outbound, mut packets) = mpsc::channel(8);
    let stack = UserNetworkStack::new(outbound, 1440);
    let (_tcp, udp) = stack.into_parts();
    let task = run(
        proxy,
        Arc::clone(&udp),
        "tun-test".to_owned(),
        false,
        Arc::new(AtomicU64::new(0)),
    )
    .await;

    let request = packet::build_udp(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        sink_addr.ip(),
        54000,
        sink_addr.port(),
        &stun_binding_request(),
    );
    task.feed(&request).await;

    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            if let Some(session) = engine.completed_sessions().first() {
                assert_eq!(session.outcome, zero_engine::SessionOutcome::Blocked);
                assert!(engine.active_sessions().is_empty());
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the real TUN caller must reach the blocking route");

    let mut buffer = [0_u8; 64];
    assert!(tokio::time::timeout(
        std::time::Duration::from_millis(200),
        sink.recv_from(&mut buffer)
    )
    .await
    .is_err());
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(20), packets.recv())
            .await
            .is_err()
    );

    task.shutdown().await;
}

fn stun_binding_request() -> [u8; 20] {
    [
        0x00, 0x01, 0x00, 0x00, // Binding request, no attributes
        0x21, 0x12, 0xa4, 0x42, // STUN magic cookie
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
    ]
}

#[tokio::test]
async fn tun_dns_hijack_answers_with_fake_ip_without_reaching_destination() {
    let config = RuntimeConfig::parse(
        r#"{
            "runtime": {
                "dns": {
                    "servers": {"local": {"type": "system"}},
                    "default_server": "local",
                    "answer": {
                        "type": "fake_ip",
                        "cidr": "198.18.0.0/15",
                        "ttl_seconds": 60
                    }
                }
            },
            "route": {"rules": [], "final": {"type": "direct"}}
        }"#,
    )
    .expect("parse DNS config");
    let proxy = crate::runtime::Proxy::new(config).expect("create proxy");
    let (outbound, mut packets) = mpsc::channel(8);
    let stack = UserNetworkStack::new(outbound, 1440);
    let (_tcp, udp) = stack.into_parts();
    let dns_hijacked_queries = Arc::new(AtomicU64::new(0));
    let task = run(
        proxy,
        Arc::clone(&udp),
        "tun-test".to_owned(),
        true,
        Arc::clone(&dns_hijacked_queries),
    )
    .await;

    let source_ip = Ipv4Addr::new(10, 0, 0, 2);
    let dns_ip = Ipv4Addr::new(203, 0, 113, 53);
    let request = packet::build_udp(
        IpAddr::V4(source_ip),
        IpAddr::V4(dns_ip),
        55000,
        53,
        &dns_query("webrtc.example"),
    );
    task.feed(&request).await;

    let response = tokio::time::timeout(std::time::Duration::from_secs(1), packets.recv())
        .await
        .expect("DNS response timed out")
        .expect("raw response channel closed");
    let response = packet::parse_udp(&response).expect("parse raw UDP response");
    assert_eq!(response.src.ip, IpAddr::V4(dns_ip));
    assert_eq!(response.src.port, 53);
    assert_eq!(response.dst.ip, IpAddr::V4(source_ip));
    assert_eq!(response.dst.port, 55000);
    assert_eq!(
        u16::from_be_bytes([response.payload[6], response.payload[7]]),
        1
    );
    assert_eq!(
        &response.payload[response.payload.len() - 4..],
        &[198, 18, 0, 1]
    );
    assert_eq!(
        dns_hijacked_queries.load(std::sync::atomic::Ordering::Relaxed),
        1
    );

    task.shutdown().await;
}

#[tokio::test]
async fn failed_tun_udp_dispatch_triggers_backoff_instead_of_tight_recreate_loop() {
    let config = RuntimeConfig::parse(
        r#"{
            "route": {"rules": [], "final": {"type": "direct"}}
        }"#,
    )
    .expect("parse direct config");
    let proxy = crate::runtime::Proxy::new(config).expect("create proxy");
    let engine = proxy.engine().clone();
    let egress = proxy.egress_interface_control();
    // Simulate an active TUN whose IPv4 physical underlay is unavailable so
    // non-loopback direct UDP dispatch fails closed on the first packet.
    egress.replace_tunnel_addresses(["10.0.0.1".parse().unwrap()]);
    egress.mark_unavailable_for(false, "physical_link_lost");

    let (outbound, mut packets) = mpsc::channel(32);
    let stack = UserNetworkStack::new(outbound, 1440);
    let (_tcp, udp) = stack.into_parts();
    let task = run(
        proxy,
        Arc::clone(&udp),
        "tun-test".to_owned(),
        false,
        Arc::new(AtomicU64::new(0)),
    )
    .await;

    let source_ip = Ipv4Addr::new(10, 0, 0, 2);
    let source_port = 54_123;
    let healthy_source_port = 54_124;
    let public_dns = Ipv4Addr::new(203, 0, 113, 53);

    // Establish an unrelated healthy loopback association before triggering
    // per-source failure backoff so we can assert established flows stay alive.
    let healthy_echo = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind healthy echo");
    let healthy_echo_addr = healthy_echo.local_addr().expect("healthy echo address");
    tokio::spawn(async move {
        let mut buffer = [0_u8; 64];
        for _ in 0..2 {
            if let Ok((size, peer)) = healthy_echo.recv_from(&mut buffer).await {
                let _ = healthy_echo.send_to(&buffer[..size], peer).await;
            }
        }
    });
    task.feed(&packet::build_udp(
        IpAddr::V4(source_ip),
        healthy_echo_addr.ip(),
        healthy_source_port,
        healthy_echo_addr.port(),
        b"healthy-1",
    ))
    .await;
    let healthy_first = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let raw = packets.recv().await.expect("raw response channel closed");
            if let Some(udp_pkt) = packet::parse_udp(&raw) {
                if udp_pkt.dst.port == healthy_source_port {
                    break udp_pkt.payload.to_vec();
                }
            }
        }
    })
    .await
    .expect("initial healthy TUN UDP response timed out");
    assert_eq!(healthy_first, b"healthy-1");

    // Send the first failing packet and wait for its failed session to finish
    // so the association exits and records per-source backoff.
    task.feed(&packet::build_udp(
        IpAddr::V4(source_ip),
        IpAddr::V4(public_dns),
        source_port,
        53,
        b"probe-1",
    ))
    .await;
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            if !engine.completed_sessions().is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("first failed TUN UDP dispatch should complete");
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    // A burst of subsequent packets within the 250ms backoff window must be
    // suppressed instead of spinning up a fresh failed association per packet.
    let baseline_completed = engine.completed_sessions().len();
    for seq in 2_u8..=12 {
        task.feed(&packet::build_udp(
            IpAddr::V4(source_ip),
            IpAddr::V4(public_dns),
            source_port,
            53,
            &[seq; 8],
        ))
        .await;
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(
        engine.completed_sessions().len(),
        baseline_completed,
        "failed TUN UDP source must stay in backoff instead of recreating associations in a tight loop"
    );

    // The already-established healthy association continues forwarding packets
    // while the failing source is suppressed in backoff.
    task.feed(&packet::build_udp(
        IpAddr::V4(source_ip),
        healthy_echo_addr.ip(),
        healthy_source_port,
        healthy_echo_addr.port(),
        b"healthy-2",
    ))
    .await;
    let healthy_second = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let raw = packets.recv().await.expect("raw response channel closed");
            if let Some(udp_pkt) = packet::parse_udp(&raw) {
                if udp_pkt.dst.port == healthy_source_port {
                    break udp_pkt.payload.to_vec();
                }
            }
        }
    })
    .await
    .expect("established healthy TUN UDP flow must keep receiving replies during another source's backoff");
    assert_eq!(healthy_second, b"healthy-2");

    // After egress recovers and the initial 250ms backoff window elapses, the
    // same source port can establish a new association and receive responses.
    egress.clear();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let echo = UdpSocket::bind("127.0.0.1:0").await.expect("bind echo");
    let echo_addr = echo.local_addr().expect("echo address");
    tokio::spawn(async move {
        let mut buffer = [0_u8; 64];
        if let Ok((size, peer)) = echo.recv_from(&mut buffer).await {
            let _ = echo.send_to(&buffer[..size], peer).await;
        }
    });
    // Drain any ICMP unreachable notifications emitted during pressure drops.
    while packets.try_recv().is_ok() {}
    task.feed(&packet::build_udp(
        IpAddr::V4(source_ip),
        echo_addr.ip(),
        source_port,
        echo_addr.port(),
        b"recovered",
    ))
    .await;
    let response = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let raw = packets.recv().await.expect("raw response channel closed");
            if let Some(udp_pkt) = packet::parse_udp(&raw) {
                if udp_pkt.dst.port == source_port {
                    break udp_pkt.payload.to_vec();
                }
            }
        }
    })
    .await
    .expect("recovered TUN UDP response timed out");
    assert_eq!(response, b"recovered");

    task.shutdown().await;
}

async fn recv_udp_payload_for_port(
    packets: &mut mpsc::Receiver<Vec<u8>>,
    dst_port: u16,
    timeout: std::time::Duration,
) -> Option<Vec<u8>> {
    tokio::time::timeout(timeout, async {
        loop {
            let raw = packets.recv().await?;
            if let Some(udp_pkt) = packet::parse_udp(&raw) {
                if udp_pkt.dst.port == dst_port {
                    return Some(udp_pkt.payload.to_vec());
                }
            }
        }
    })
    .await
    .ok()
    .flatten()
}

async fn run_enobufs_global_backoff_scenario(
    trigger_from_established_source: bool,
    base_port: u16,
) {
    let config = RuntimeConfig::parse(
        r#"{
            "route": {"rules": [], "final": {"type": "direct"}}
        }"#,
    )
    .expect("parse direct config");
    let proxy = crate::runtime::Proxy::new(config).expect("create proxy");
    let engine = proxy.engine().clone();

    let peer_a = UdpSocket::bind("127.0.0.1:0").await.expect("bind peer A");
    let peer_a_addr = peer_a.local_addr().expect("peer A address");
    let peer_b = UdpSocket::bind("127.0.0.1:0").await.expect("bind peer B");
    let peer_b_addr = peer_b.local_addr().expect("peer B address");

    let observed_a = Arc::new(std::sync::Mutex::new(
        Vec::<(std::net::SocketAddr, Vec<u8>)>::new(),
    ));
    let observed_a_task = Arc::clone(&observed_a);
    let peer_a_task = tokio::spawn(async move {
        let mut buffer = [0_u8; 256];
        while let Ok((size, from)) = peer_a.recv_from(&mut buffer).await {
            let data = buffer[..size].to_vec();
            observed_a_task.lock().unwrap().push((from, data.clone()));
            let _ = peer_a.send_to(&data, from).await;
        }
    });

    let _enobufs_guard =
        crate::runtime::udp_socket::test_fault::inject_buffer_exhausted(peer_b_addr, b"enobufs-");

    let (outbound, mut packets) = mpsc::channel(64);
    let stack = UserNetworkStack::new(outbound, 1440);
    let (_tcp, udp) = stack.into_parts();
    let task = run(
        proxy,
        Arc::clone(&udp),
        "tun-test".to_owned(),
        false,
        Arc::new(AtomicU64::new(0)),
    )
    .await;

    let source_ip = Ipv4Addr::new(10, 0, 0, 2);
    let established_port = base_port;
    let fresh_fail_port = base_port + 1;
    let probe_ports = [base_port + 2, base_port + 3, base_port + 4, base_port + 5];

    // 1. Establish healthy association `established_port -> peer_a` and record
    //    its mapped direct socket address.
    task.feed(&packet::build_udp(
        IpAddr::V4(source_ip),
        peer_a_addr.ip(),
        established_port,
        peer_a_addr.port(),
        b"healthy-init",
    ))
    .await;
    assert_eq!(
        recv_udp_payload_for_port(
            &mut packets,
            established_port,
            std::time::Duration::from_secs(2)
        )
        .await
        .as_deref(),
        Some(b"healthy-init".as_slice()),
        "established source must receive initial echo from peer A"
    );
    let mapped_peer = observed_a
        .lock()
        .unwrap()
        .iter()
        .find(|(_, payload)| payload == b"healthy-init")
        .map(|(addr, _)| *addr)
        .expect("peer A must observe initial packet from established source");

    // 2. Trigger real OS buffer exhaustion (`ENOBUFS` / `WSAENOBUFS`) through
    //    the hosted Direct UDP send path: either from a brand-new source
    //    (control) or from the already-established source sending to peer B
    //    while keeping its existing mapping and queued datagrams alive.
    let trigger_port = if trigger_from_established_source {
        established_port
    } else {
        fresh_fail_port
    };
    task.feed(&packet::build_udp(
        IpAddr::V4(source_ip),
        peer_b_addr.ip(),
        trigger_port,
        peer_b_addr.port(),
        b"enobufs-trigger",
    ))
    .await;
    if trigger_from_established_source {
        // Queue a healthy packet right behind the failing packet on the same
        // live association to verify queued datagrams are preserved.
        task.feed(&packet::build_udp(
            IpAddr::V4(source_ip),
            peer_a_addr.ip(),
            established_port,
            peer_a_addr.port(),
            b"queued-after-enobufs",
        ))
        .await;
    }

    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            if !engine.completed_sessions().is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("ENOBUFS dispatch session must complete");

    if trigger_from_established_source {
        assert_eq!(
            recv_udp_payload_for_port(
                &mut packets,
                established_port,
                std::time::Duration::from_secs(2)
            )
            .await
            .as_deref(),
            Some(b"queued-after-enobufs".as_slice()),
            "queued healthy datagrams on the live association must be preserved"
        );
    }

    // 3. Within the 250ms global backoff window, send 4 fresh sources to peer A
    //    and one more packet on the established association. Fresh sources must
    //    be suppressed (0/4 reaching peer A), while the healthy flow continues
    //    using its original mapping.
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    for port in probe_ports {
        let marker = format!("probe-{port}");
        task.feed(&packet::build_udp(
            IpAddr::V4(source_ip),
            peer_a_addr.ip(),
            port,
            peer_a_addr.port(),
            marker.as_bytes(),
        ))
        .await;
    }
    task.feed(&packet::build_udp(
        IpAddr::V4(source_ip),
        peer_a_addr.ip(),
        established_port,
        peer_a_addr.port(),
        b"healthy-during-backoff",
    ))
    .await;

    assert_eq!(
        recv_udp_payload_for_port(
            &mut packets,
            established_port,
            std::time::Duration::from_secs(2)
        )
        .await
        .as_deref(),
        Some(b"healthy-during-backoff".as_slice()),
        "healthy established association must keep forwarding during global backoff"
    );
    // Give any mis-admitted fresh source time to reach peer A if global backoff failed.
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    {
        let observed = observed_a.lock().unwrap();
        let leaked_probes: Vec<_> = observed
            .iter()
            .filter(|(_, payload)| payload.starts_with(b"probe-"))
            .collect();
        assert!(
            leaked_probes.is_empty(),
            "0/4 fresh sources may reach peer A during the 250ms global backoff window, observed: {leaked_probes:?}"
        );
        let healthy_during_addr = observed
            .iter()
            .find(|(_, payload)| payload == b"healthy-during-backoff")
            .map(|(addr, _)| *addr)
            .expect("peer A must observe healthy-during-backoff");
        assert_eq!(
            healthy_during_addr, mapped_peer,
            "established source must keep its original direct socket mapping"
        );
        if trigger_from_established_source {
            let queued_addr = observed
                .iter()
                .find(|(_, payload)| payload == b"queued-after-enobufs")
                .map(|(addr, _)| *addr)
                .expect("peer A must observe queued-after-enobufs");
            assert_eq!(queued_addr, mapped_peer);
        }
    }

    // 4. After the 250ms global backoff window elapses, fresh sources recover
    //    and can establish new associations and exchange datagrams cleanly.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    while packets.try_recv().is_ok() {}
    let recovery_port = probe_ports[0];
    task.feed(&packet::build_udp(
        IpAddr::V4(source_ip),
        peer_a_addr.ip(),
        recovery_port,
        peer_a_addr.port(),
        b"recovered-after-window",
    ))
    .await;
    assert_eq!(
        recv_udp_payload_for_port(
            &mut packets,
            recovery_port,
            std::time::Duration::from_secs(2)
        )
        .await
        .as_deref(),
        Some(b"recovered-after-window".as_slice()),
        "fresh source must recover once the 250ms global backoff window expires"
    );

    // Ensure the ENOBUFS fault injector actually intercepted sends to peer B.
    let mut b_buf = [0_u8; 64];
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(20),
            peer_b.recv_from(&mut b_buf)
        )
        .await
        .is_err(),
        "ENOBUFS-injected send must not reach peer B"
    );

    task.shutdown().await;
    peer_a_task.abort();
}

#[tokio::test]
async fn tun_udp_new_association_first_packet_enobufs_triggers_global_backoff_and_recovers() {
    run_enobufs_global_backoff_scenario(false, 56_100).await;
}

#[tokio::test]
async fn tun_udp_active_association_second_target_enobufs_triggers_immediate_global_backoff_and_recovers(
) {
    run_enobufs_global_backoff_scenario(true, 56_200).await;
}

#[path = "tests/dns_modes.rs"]
mod dns_modes;

fn dns_query(domain: &str) -> Vec<u8> {
    let mut query = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label in domain.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&1_u16.to_be_bytes());
    query.extend_from_slice(&1_u16.to_be_bytes());
    query
}
