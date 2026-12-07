use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
#[cfg(feature = "dns")]
use tokio::net::UdpSocket;
use zero_config::RuntimeConfig;
use zero_proxy::{Proxy, ProxyHandle, RawSocketDescriptor, SocketProtector};

#[derive(Default)]
struct MockProtector {
    fail: AtomicBool,
    calls: AtomicUsize,
}

impl MockProtector {
    fn new(fail: bool) -> Arc<Self> {
        Arc::new(Self {
            fail: AtomicBool::new(fail),
            calls: AtomicUsize::new(0),
        })
    }

    fn set_fail(&self, fail: bool) {
        self.fail.store(fail, Ordering::SeqCst);
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl SocketProtector for MockProtector {
    fn protect_fd(&self, _fd: RawSocketDescriptor) -> io::Result<()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "mock protect_fd denied",
            ));
        }
        Ok(())
    }
}

#[cfg(feature = "dns")]
fn build_a_response(query: &[u8], ip: [u8; 4]) -> Vec<u8> {
    let mut resp = Vec::with_capacity(query.len() + 16);
    resp.extend_from_slice(&query[..2]);
    resp.extend_from_slice(&[0x81, 0x80]);
    resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
    let mut pos = 12;
    while pos < query.len() && query[pos] != 0 {
        pos += 1 + usize::from(query[pos]);
    }
    let question_end = (pos + 5).min(query.len());
    resp.extend_from_slice(&query[12..question_end]);
    resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
    resp.extend_from_slice(&60_u32.to_be_bytes());
    resp.extend_from_slice(&4_u16.to_be_bytes());
    resp.extend_from_slice(&ip);
    resp
}

fn error_chain_text(error: &(dyn std::error::Error + 'static)) -> String {
    let mut out = error.to_string();
    let mut current = error.source();
    while let Some(source) = current {
        out.push_str(" | ");
        out.push_str(&source.to_string());
        current = source.source();
    }
    out
}

#[tokio::test]
async fn proxy_notify_network_changed_and_socket_protector_enforce_fail_closed_for_probe_and_dns() {
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let http_hits = Arc::new(AtomicUsize::new(0));
    let http_hits_bg = http_hits.clone();
    let http_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = http_listener.accept().await else {
                break;
            };
            http_hits_bg.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0_u8; 512];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await;
            let _ = stream.shutdown().await;
        }
    });

    #[cfg(feature = "dns")]
    let (dns_addr, dns_hits, dns_task) = {
        let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = dns_sock.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = hits.clone();
        let task = tokio::spawn(async move {
            let mut buf = [0_u8; 1500];
            loop {
                let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await else {
                    break;
                };
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let resp = build_a_response(&buf[..n], [127, 0, 0, 1]);
                let _ = dns_sock.send_to(&resp, peer).await;
            }
        });
        (addr, hits, task)
    };

    #[cfg(feature = "dns")]
    let config_json = format!(
        r#"{{
            "outbounds": [
                {{ "tag": "direct", "protocol": {{ "type": "direct" }} }}
            ],
            "route": {{ "final": {{ "type": "direct" }} }},
            "runtime": {{
                "dns": {{
                    "servers": {{
                        "mock-udp": {{ "type": "udp", "host": "127.0.0.1", "port": {} }}
                    }},
                    "default_server": "mock-udp",
                    "cache": {{ "max_entries": 64 }},
                    "policy": {{ "address_family": "ipv4_only", "timeout_ms": 2000 }}
                }}
            }}
        }}"#,
        dns_addr.port()
    );
    #[cfg(not(feature = "dns"))]
    let config_json = r#"{
        "outbounds": [{ "tag": "direct", "protocol": { "type": "direct" } }],
        "route": { "final": { "type": "direct" } }
    }"#
    .to_owned();

    let config = RuntimeConfig::parse(&config_json).expect("parse config");
    let proxy = Proxy::new(config).expect("create proxy");
    let protector = MockProtector::new(false);
    let handle = ProxyHandle::new(
        zero_engine::EngineHandle::new(proxy.engine().clone()),
        proxy.clone(),
    );
    let running = proxy.spawn();
    running
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .expect("proxy ready");

    let gen_before_protector = handle.network_generation();
    handle.set_socket_protector(Some(protector.clone()));
    let gen_after_protector = handle.network_generation();
    assert!(gen_after_protector > gen_before_protector);

    // 1. IP-literal outbound probe succeeds and invokes protect_fd.
    let ip_probe_url = format!("http://{http_addr}/generate_204");
    tokio::time::timeout(
        Duration::from_secs(5),
        proxy.probe_outbound_single("direct", &ip_probe_url),
    )
    .await
    .unwrap()
    .expect("protected IP probe succeeds");
    assert_eq!(http_hits.load(Ordering::SeqCst), 1);
    assert!(protector.calls() >= 1);

    // 2. Domain probe exercises DNS UDP resolution + direct TCP connect through protect_fd.
    #[cfg(feature = "dns")]
    {
        let domain_probe_url = format!(
            "http://mobile-test.example:{}/generate_204",
            http_addr.port()
        );
        tokio::time::timeout(
            Duration::from_secs(5),
            proxy.probe_outbound_single("direct", &domain_probe_url),
        )
        .await
        .unwrap()
        .expect("protected domain probe resolves DNS and connects");
        assert!(dns_hits.load(Ordering::SeqCst) >= 1);
        let hits_after_first = dns_hits.load(Ordering::SeqCst);

        // Second domain probe on same generation hits DNS cache (no new DNS UDP packets).
        tokio::time::timeout(
            Duration::from_secs(5),
            proxy.probe_outbound_single("direct", &domain_probe_url),
        )
        .await
        .unwrap()
        .expect("cached domain probe succeeds");
        assert_eq!(dns_hits.load(Ordering::SeqCst), hits_after_first);
    }

    // 3. Simulate Android network switch: notify_network_changed advances generation & invalidates caches.
    let mut gen_watch = proxy.egress_interface_control().subscribe_generation();
    let gen_before_switch = handle.network_generation();
    let gen_after_switch = handle.notify_network_changed();
    assert!(gen_after_switch > gen_before_switch);
    assert_eq!(handle.network_generation(), gen_after_switch);
    assert_eq!(*gen_watch.borrow_and_update(), gen_after_switch);

    // 4. Switch protector to fail-closed: 0 TCP connections and 0 DNS UDP packets may reach servers.
    protector.set_fail(true);
    let calls_before_ip_fail = protector.calls();
    let http_hits_before_fail = http_hits.load(Ordering::SeqCst);
    let err = tokio::time::timeout(
        Duration::from_secs(5),
        proxy.probe_outbound_single("direct", &ip_probe_url),
    )
    .await
    .unwrap()
    .expect_err("fail-closed protector must reject IP probe");
    let chain = error_chain_text(&err);
    assert!(
        protector.calls() > calls_before_ip_fail,
        "fail-closed IP probe must invoke protect_fd; error chain: {chain}"
    );
    assert!(
        chain.contains("mock protect_fd denied") || chain.contains("protect"),
        "unexpected IP probe fail-closed error chain: {chain}"
    );
    assert_eq!(
        http_hits.load(Ordering::SeqCst),
        http_hits_before_fail,
        "fail-closed outbound probe must send 0 connections to target"
    );

    #[cfg(feature = "dns")]
    {
        let calls_before_dns_fail = protector.calls();
        let dns_hits_before_fail = dns_hits.load(Ordering::SeqCst);
        let domain_probe_url = format!(
            "http://mobile-test.example:{}/generate_204",
            http_addr.port()
        );
        let err = tokio::time::timeout(
            Duration::from_secs(5),
            proxy.probe_outbound_single("direct", &domain_probe_url),
        )
        .await
        .unwrap()
        .expect_err(
            "network change invalidated DNS cache and fail-closed protector must block DNS",
        );
        let chain = error_chain_text(&err);
        assert!(
            protector.calls() > calls_before_dns_fail,
            "fail-closed DNS lookup must invoke protect_fd; error chain: {chain}"
        );
        assert!(
            chain.contains("resolve_direct_target")
                || chain.contains("mock protect_fd denied")
                || chain.contains("protect"),
            "unexpected domain probe fail-closed error chain: {chain}"
        );
        assert_eq!(
            dns_hits.load(Ordering::SeqCst),
            dns_hits_before_fail,
            "fail-closed DNS must send 0 bytes to upstream DNS server"
        );

        // 5. Recovery: re-enabling protect_fd immediately restores IP probes (no carrier poisoning)
        // and calling notify_network_changed() restores DNS resolution immediately.
        protector.set_fail(false);
        tokio::time::timeout(
            Duration::from_secs(5),
            proxy.probe_outbound_single("direct", &ip_probe_url),
        )
        .await
        .unwrap()
        .expect("IP probe recovers immediately once protect_fd succeeds again");
        let gen_recovered = handle.notify_network_changed();
        assert!(gen_recovered > gen_after_switch);
        tokio::time::timeout(
            Duration::from_secs(5),
            proxy.probe_outbound_single("direct", &domain_probe_url),
        )
        .await
        .unwrap()
        .expect("domain probe recovers immediately after network change and protect_fd recovery");
        assert!(dns_hits.load(Ordering::SeqCst) > dns_hits_before_fail);
        dns_task.abort();
    }

    http_task.abort();
    tokio::time::timeout(Duration::from_secs(5), running.shutdown())
        .await
        .unwrap()
        .unwrap();
}

#[cfg(all(
    unix,
    any(target_os = "linux", target_os = "android"),
    feature = "udp-runtime"
))]
#[tokio::test]
async fn proxy_start_tun_with_fd_adopts_external_fd_and_closes_cleanly_on_stop() {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixDatagram;

    let (tun_sock, peer_sock) = UnixDatagram::pair().expect("create unix dgram socketpair");
    let tun_fd: OwnedFd = tun_sock.into();

    let config = RuntimeConfig::parse(r#"{ "route": { "final": { "type": "direct" } } }"#).unwrap();
    let proxy = Proxy::new(config).unwrap();
    let protector = MockProtector::new(false);
    let handle = ProxyHandle::new(
        zero_engine::EngineHandle::new(proxy.engine().clone()),
        proxy.clone(),
    );
    let running = proxy.spawn();
    running
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .expect("proxy ready");
    handle.set_socket_protector(Some(protector.clone()));

    // Reject auto_route=true for external FD and confirm rejected FD is closed without leak.
    let (bad_sock, bad_peer) = UnixDatagram::pair().expect("create second socketpair");
    let bad = handle
        .start_tun_with_fd(
            bad_sock.into(),
            zero_proxy::TunInterfaceOptions {
                name: Some("tun0"),
                addr: "10.88.0.1/24",
                mask: "",
                secondary_addr: None,
            },
            1500,
            "mobile-tun",
            zero_proxy::TunRuntimeOptions {
                auto_route: true,
                include_cidrs: vec![],
                exclude_cidrs: vec![],
                dual_stack: false,
                strict_route: false,
                dns_hijack: false,
            },
        )
        .await
        .expect_err("external TUN FD must reject auto_route=true");
    assert!(bad.to_string().contains("auto_route"));
    assert!(
        bad_peer.send(&[0x45; 20]).is_err(),
        "rejected OwnedFd must be closed immediately"
    );

    // Start TUN with valid external OwnedFd.
    handle
        .start_tun_with_fd(
            tun_fd,
            zero_proxy::TunInterfaceOptions {
                name: Some("tun0"),
                addr: "10.88.0.1/24",
                mask: "",
                secondary_addr: None,
            },
            1500,
            "mobile-tun",
            zero_proxy::TunRuntimeOptions {
                auto_route: false,
                include_cidrs: vec![],
                exclude_cidrs: vec![],
                dual_stack: false,
                strict_route: false,
                dns_hijack: false,
            },
        )
        .await
        .expect("start_tun_with_fd succeeds");

    // Peer can still deliver raw packets into Zero's duplicated TUN fd.
    peer_sock
        .send(&[0x45; 20])
        .expect("Zero's duplicated TUN fd is open and receiving");

    // Confirm TUN is active and outbound selection remains connectable via SocketProtector.
    let selection = proxy
        .egress_interface_control()
        .select_for_peer(SocketAddr::from(([1, 1, 1, 1], 443)));
    assert!(selection.tun_active());
    assert!(selection.ensure_connectable().is_ok());

    // Clean stop closes Zero's duplicated TUN fd (and caller's original fd was already dropped).
    handle.stop_tun().await.expect("stop_tun succeeds cleanly");
    assert!(
        peer_sock.send(&[0x45; 20]).is_err(),
        "after stop_tun, both caller and duplicated TUN fds must be closed"
    );

    tokio::time::timeout(Duration::from_secs(5), running.shutdown())
        .await
        .unwrap()
        .unwrap();
}
