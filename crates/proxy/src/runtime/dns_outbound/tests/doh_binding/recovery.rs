//! Non-TUN recovery on actual TLS, H2, direct HTTP and SOCKS5 sockets.
use super::*;
use crate::dns_fixture::TlsDns;
use tokio::{net::TcpListener, time::timeout};

#[tokio::test]
async fn non_tun_doh_rebuild_restores_direct_and_repeated_node_probes_without_global_reset() {
    timeout(Duration::from_secs(20), exercise_recovery())
        .await
        .unwrap();
}

async fn exercise_recovery() {
    let mut dns = TlsDns::new(true).await;
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = http.local_addr().unwrap();
    let socks = fixture::SocksPeer::start(target).await;
    let config = zero_config::RuntimeConfig::parse(&serde_json::json!({
            "runtime":{"dns":{"servers":{"wire":dns.server(true)},"default_server":"wire",
                "policy":{"node_server":"wire","direct_server":"wire","address_family":"ipv4_only"}}},
            "outbounds":[
                {"tag":"direct","protocol":{"type":"direct"}},
                {"tag":"node","protocol":{"type":"socks5","server":"node.recovery.test","port":socks.endpoint.port()}}
            ],
            "route":{"final":{"type":"direct"}}
        }).to_string()).unwrap();
    let proxy = Proxy::new(config).unwrap();
    let running = proxy.spawn();
    running.wait_ready(until()).await.unwrap();
    zero_dns::test_support::install_doh_ca(&proxy.resolver, "wire", dns.certificate.clone())
        .unwrap();
    let generation = proxy.egress_interface_control().generation();
    let expected = IpAddress::V4([127, 0, 0, 1]);
    let work = async {
        for name in ["warm.recovery.test", "reset.recovery.test"] {
            assert_eq!(
                proxy.resolver.resolve_real_type(name, 1).await.unwrap(),
                vec![expected]
            );
        }
        let direct = format!("http://direct.recovery.test:{}/direct", target.port());
        proxy
            .probe_outbound_single("direct", &direct)
            .await
            .unwrap();
        for round in 0..3 {
            proxy
                .probe_outbound_single("node", &format!("http://{target}/node-{round}"))
                .await
                .unwrap();
        }
    };
    let server = async {
        for path in ["direct", "node-0", "node-1", "node-2"] {
            let (mut stream, _) = http.accept().await.unwrap();
            let mut bytes = Vec::new();
            while !bytes.ends_with(b"\r\n\r\n") {
                assert!(bytes.len() < 8192);
                bytes.push(stream.read_u8().await.unwrap());
            }
            assert!(bytes.starts_with(format!("HEAD /{path} HTTP/").as_bytes()));
            stream
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
        }
    };
    let mut names = Vec::new();
    let mut reset = false;
    let complete = async {
        tokio::join!(work, server);
    };
    tokio::pin!(complete);
    loop {
        tokio::select! {
            _=&mut complete=>break,
            request=dns.requests.recv()=>{
                let (bytes, reply) = request.unwrap();
                let q = zero_dns::udp::parse_dns_question(&bytes).unwrap();
                if !reset && q.domain == "reset.recovery.test" {
                    // Drop the H2 responder for the one reused request.
                    reset = true;
                    drop(reply);
                    continue;
                }
                if q.query_type == 1 { names.push(q.domain); }
                let _ = reply.send(zero_dns::udp::build_dns_response(&bytes, &[expected]));
            }
        }
    }
    assert!(reset);
    assert!((4..=6).contains(&names.len()), "{names:?}");
    names.dedup();
    assert_eq!(
        names,
        [
            "warm.recovery.test",
            "reset.recovery.test",
            "direct.recovery.test",
            "node.recovery.test"
        ]
    );
    assert_eq!(dns.connections.load(Ordering::Acquire), 2);
    assert_eq!(socks.counts.accepted.load(Ordering::Acquire), 3);
    assert_eq!(proxy.egress_interface_control().generation(), generation);
    running.shutdown().await.unwrap();
    socks.task.finish().await;
    dns.close().await;
}

/// Live control for the same non-TUN resolver. No synthetic failure here:
/// keep upstream reachability separate from the deterministic reset test.
#[tokio::test]
#[ignore = "set ZERO_TEST_TCP_PEER and ZERO_TEST_DOH_NAME for a reachable /dns-query endpoint"]
async fn non_tun_live_doh_upstream() {
    let peer: std::net::SocketAddr = std::env::var("ZERO_TEST_TCP_PEER")
        .unwrap()
        .parse()
        .unwrap();
    let server = zero_config::DnsServerConfig::Doh {
        host: peer.ip().to_string(),
        port: peer.port(),
        path: "/dns-query".into(),
        bootstrap: vec![],
        server_name: Some(std::env::var("ZERO_TEST_DOH_NAME").unwrap()),
        detour: None,
    };
    let cfg = zero_config::RuntimeConfig::parse(
        &serde_json::json!({
            "runtime":{"dns":{"servers":{"wire":server},"default_server":"wire"}},
            "route":{"final":{"type":"direct"}}
        })
        .to_string(),
    )
    .unwrap();
    let proxy = Proxy::new(cfg).unwrap();
    let running = proxy.spawn();
    running.wait_ready(until()).await.unwrap();
    for name in ["example.com", "example.org", "example.net"] {
        let start = std::time::Instant::now();
        let answers = proxy.resolver.resolve_real_type(name, 1).await.unwrap();
        assert!(!answers.is_empty());
        eprintln!(
            "live DoH {name}: {} answers, {:?}",
            answers.len(),
            start.elapsed()
        );
    }
    let stats = proxy.resolver.doh_pool_stats();
    eprintln!("DoH stats {stats:?}");
    assert!(stats.connections_opened >= 1);
    running.shutdown().await.unwrap();
}
