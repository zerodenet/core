#[cfg(unix)]
use std::io;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    feature = "udp-runtime"
))]
use std::net::SocketAddr;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::TcpListener;
#[cfg(all(unix, feature = "dns"))]
use tokio::net::UdpSocket;
#[cfg(unix)]
use zero_config::RuntimeConfig;
#[cfg(unix)]
use zero_proxy::{Proxy, ProxyHandle, RawSocketDescriptor, SocketProtector};

#[cfg(unix)]
#[derive(Default)]
struct MockProtector {
    fail: AtomicBool,
    calls: AtomicUsize,
}

#[cfg(unix)]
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

#[cfg(unix)]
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

#[cfg(all(unix, feature = "dns"))]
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

#[cfg(unix)]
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

#[cfg(unix)]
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
    handle
        .set_socket_protector(Some(protector.clone()))
        .expect("install protector");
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

    // 1. Without a SocketProtector installed, start_tun_with_fd must fail closed
    //    and immediately close the supplied OwnedFd (zero leak).
    let (no_prot_sock, no_prot_peer) = UnixDatagram::pair().expect("create socketpair");
    let no_prot_err = handle
        .start_tun_with_fd(
            no_prot_sock.into(),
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
        .expect_err("start_tun_with_fd must reject when SocketProtector is absent");
    assert!(
        no_prot_err.to_string().contains("SocketProtector"),
        "unexpected error without protector: {no_prot_err}"
    );
    assert!(
        no_prot_peer.send(&[0x45; 20]).is_err(),
        "rejected OwnedFd without protector must be closed immediately"
    );

    handle
        .set_socket_protector(Some(protector.clone()))
        .expect("install protector");

    // 2. Reject auto_route=true for external FD and confirm rejected FD is closed without leak.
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

    // 3. Failed start after passing initial guards (e.g. invalid MTU) must close OwnedFd
    //    and release the protector pin cleanly.
    let (bad_mtu_sock, bad_mtu_peer) = UnixDatagram::pair().expect("create third socketpair");
    let bad_mtu = handle
        .start_tun_with_fd(
            bad_mtu_sock.into(),
            zero_proxy::TunInterfaceOptions {
                name: Some("tun0"),
                addr: "10.88.0.1/24",
                mask: "",
                secondary_addr: None,
            },
            100,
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
        .expect_err("invalid MTU must fail start_tun_with_fd");
    assert!(bad_mtu.to_string().contains("MTU"));
    assert!(
        bad_mtu_peer.send(&[0x45; 20]).is_err(),
        "OwnedFd from failed start_tun_with_fd must be closed immediately"
    );

    // 4a. Cancelling start_tun_with_fd before poll must drop OwnedFd and release pin.
    let (cancel_sock, cancel_peer) = UnixDatagram::pair().expect("create cancel socketpair");
    {
        let start_fut = handle.start_tun_with_fd(
            cancel_sock.into(),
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
        );
        drop(start_fut);
    }
    assert!(
        cancel_peer.send(&[0x45; 20]).is_err(),
        "unpolled cancelled start_tun_with_fd must close its OwnedFd immediately"
    );

    // 4b. Cancelling start_tun_with_fd mid-flight (after entering start_managed_tun and
    //     suspending at its first I/O await) MUST self-clean via StartCancelGuard without
    //     any extra stop_tun() call: the worker stops, both caller and duplicated FDs close,
    //     and the SocketProtector pin is released automatically.
    let (inflight_sock, inflight_peer) =
        UnixDatagram::pair().expect("create inflight cancel socketpair");
    {
        use std::future::Future;
        let start_fut = handle.start_tun_with_fd(
            inflight_sock.into(),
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
        );
        tokio::pin!(start_fut);
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let polled = start_fut.as_mut().poll(&mut cx);
        assert!(
            polled.is_pending(),
            "start_tun_with_fd should suspend at its async readiness boundary on first poll"
        );
        // Drop the suspended future mid-flight WITHOUT calling stop_tun().
    }
    let cleanup_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let fd_closed = inflight_peer.send(&[0x45; 20]).is_err();
        let pin_released = handle.set_socket_protector(None).is_ok();
        if fd_closed && pin_released {
            break;
        }
        assert!(
            tokio::time::Instant::now() < cleanup_deadline,
            "dropped mid-flight start_tun_with_fd failed to self-clean without stop_tun() (fd_closed={fd_closed}, pin_released={pin_released})"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let stop_after_cancel = handle
        .stop_tun()
        .await
        .expect_err("self-cleaned cancelled TUN should no longer be running");
    assert!(
        stop_after_cancel.to_string().contains("not running"),
        "expected TUN not running after self-cleanup, got: {stop_after_cancel}"
    );
    handle
        .set_socket_protector(Some(protector.clone()))
        .expect("reinstall protector");

    // 5. Start TUN with valid external OwnedFd.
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

    // 6. While external TUN is active, clearing SocketProtector to None must be refused,
    //    while replacing with a new protector remains allowed.
    let clear_err = handle
        .set_socket_protector(None)
        .expect_err("cannot clear SocketProtector while external TUN is active");
    assert!(
        clear_err.to_string().contains("SocketProtector"),
        "unexpected error clearing active protector: {clear_err}"
    );
    let replacement_protector = MockProtector::new(false);
    handle
        .set_socket_protector(Some(replacement_protector))
        .expect("replacing active protector succeeds while external TUN runs");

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

    // 7. Clean stop closes Zero's duplicated TUN fd and releases protector pin.
    handle.stop_tun().await.expect("stop_tun succeeds cleanly");
    assert!(
        peer_sock.send(&[0x45; 20]).is_err(),
        "after stop_tun, both caller and duplicated TUN fds must be closed"
    );
    handle
        .set_socket_protector(None)
        .expect("clearing protector succeeds after stop_tun");

    tokio::time::timeout(Duration::from_secs(5), running.shutdown())
        .await
        .unwrap()
        .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn proxy_protected_mode_rejects_unprotected_system_dns_fail_closed() {
    let config = RuntimeConfig::parse(
        r#"{
            "outbounds": [{ "tag": "direct", "protocol": { "type": "direct" } }],
            "route": { "final": { "type": "direct" } }
        }"#,
    )
    .expect("parse default-system-dns config");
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

    handle
        .set_socket_protector(Some(protector.clone()))
        .expect("install protector");

    let err = tokio::time::timeout(
        Duration::from_secs(5),
        proxy.probe_outbound_single("direct", "http://system-dns-blocked.example:80/"),
    )
    .await
    .unwrap()
    .expect_err("system DNS must fail closed when SocketProtector is active");
    let chain = error_chain_text(&err);
    assert!(
        chain.contains("resolve_direct_target"),
        "expected direct target resolution failure, got: {chain}"
    );
    assert_eq!(
        protector.calls(),
        0,
        "protected-mode system DNS rejection must fail before dialing any socket"
    );
    let queries = proxy
        .engine()
        .recent_dns_queries(&zero_api::DnsQueryFilter::default());
    assert!(
        queries.iter().any(|record| {
            record.qname == "system-dns-blocked.example"
                && record.outcome == zero_api::DnsQueryOutcome::Error
                && record
                    .error
                    .as_deref()
                    .is_some_and(|msg| msg.contains("SocketProtector"))
        }),
        "expected DNS query observation with SocketProtector fail-closed error, got: {queries:?}"
    );

    tokio::time::timeout(Duration::from_secs(5), running.shutdown())
        .await
        .unwrap()
        .unwrap();
}

#[cfg(all(unix, feature = "socks5"))]
#[tokio::test]
async fn proxy_protected_mode_rejects_hostname_listener_os_dns_but_allows_localhost() {
    let base_config = RuntimeConfig::parse(
        r#"{
            "outbounds": [{ "tag": "direct", "protocol": { "type": "direct" } }],
            "route": { "final": { "type": "direct" } }
        }"#,
    )
    .expect("parse base config");
    let proxy = Proxy::new(base_config).expect("create proxy");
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

    handle
        .set_socket_protector(Some(protector))
        .expect("install protector");

    // Non-localhost hostname listener must fail closed instead of invoking OS DNS.
    let hostname_config = RuntimeConfig::parse(
        r#"{
            "inbounds": [
                {
                    "tag": "bad-host",
                    "listen": { "address": "unprotected-listener.example", "port": 0 },
                    "protocol": { "type": "socks5" }
                }
            ],
            "outbounds": [{ "tag": "direct", "protocol": { "type": "direct" } }],
            "route": { "final": { "type": "direct" } }
        }"#,
    )
    .expect("parse hostname listener config");
    let err = handle
        .apply_config_and_wait(hostname_config, Duration::from_secs(5))
        .await
        .expect_err("non-localhost hostname listener must fail closed under SocketProtector");
    assert!(
        err.contains("Prepare") || err.contains("SocketProtector") || err.contains("OS DNS"),
        "expected listener prepare fail-closed error, got: {err}"
    );

    // `localhost` listener resolves via static local mapping without OS DNS.
    let localhost_config = RuntimeConfig::parse(
        r#"{
            "inbounds": [
                {
                    "tag": "ok-localhost",
                    "listen": { "address": "localhost", "port": 0 },
                    "protocol": { "type": "socks5" }
                }
            ],
            "outbounds": [{ "tag": "direct", "protocol": { "type": "direct" } }],
            "route": { "final": { "type": "direct" } }
        }"#,
    )
    .expect("parse localhost listener config");
    handle
        .apply_config_and_wait(localhost_config, Duration::from_secs(5))
        .await
        .expect("localhost listener resolves statically without OS DNS");

    tokio::time::timeout(Duration::from_secs(5), running.shutdown())
        .await
        .unwrap()
        .unwrap();
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    feature = "udp-runtime"
))]
#[tokio::test]
async fn external_tun_fd_drop_on_non_tokio_thread_self_cleans_and_preserves_next_tun_egress() {
    use std::future::Future;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixDatagram;

    let config = RuntimeConfig::parse(
        r#"{
            "outbounds": [{ "tag": "direct", "protocol": { "type": "direct" } }],
            "route": { "final": { "type": "direct" } }
        }"#,
    )
    .expect("parse config");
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

    handle
        .set_socket_protector(Some(protector.clone()))
        .expect("install protector");

    let (cancel_tun_sock, cancel_peer_sock) = UnixDatagram::pair().expect("create cancel sockpair");
    cancel_peer_sock
        .set_nonblocking(true)
        .expect("nonblocking peer");
    let cancel_fd: OwnedFd = cancel_tun_sock.into();

    // Poll start_tun_with_fd once on the Tokio thread so it suspends mid-flight,
    // then move the suspended future onto a plain non-Tokio OS thread and Drop it there.
    let handle_for_cancel = handle.clone();
    let mut suspended = Box::pin(async move {
        handle_for_cancel
            .start_tun_with_fd(
                cancel_fd,
                zero_proxy::TunInterfaceOptions {
                    name: Some("tun-xthread"),
                    addr: "10.89.0.1/24",
                    mask: "",
                    secondary_addr: None,
                },
                1500,
                "mobile-tun-xthread",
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
    });
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    assert!(
        suspended.as_mut().poll(&mut cx).is_pending(),
        "start_tun_with_fd must suspend at its async readiness boundary on first poll"
    );

    // Drop on a plain non-Tokio thread where Handle::try_current() returns Err!
    std::thread::spawn(move || {
        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "drop must occur outside any Tokio runtime context"
        );
        drop(suspended);
    })
    .join()
    .expect("non-Tokio drop thread finished cleanly");

    // Verify self-cleanup closes the FD and releases the protector pin automatically.
    let cleanup_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let fd_closed = cancel_peer_sock.send(&[0x45; 20]).is_err();
        let pin_released = handle.set_socket_protector(None).is_ok();
        if fd_closed && pin_released {
            break;
        }
        assert!(
            tokio::time::Instant::now() < cleanup_deadline,
            "cross-thread dropped start_tun_with_fd failed to self-clean (fd_closed={fd_closed}, pin_released={pin_released})"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Reinstall protector and immediately race a second cross-thread cancel followed
    // directly by a fresh start_tun_with_fd to verify old cancel cleanup never wipes
    // the new TUN's published egress addresses.
    handle
        .set_socket_protector(Some(protector.clone()))
        .expect("reinstall protector");

    let (race_tun_sock, race_peer_sock) = UnixDatagram::pair().expect("create race sockpair");
    race_peer_sock
        .set_nonblocking(true)
        .expect("nonblocking race peer");
    let race_fd: OwnedFd = race_tun_sock.into();
    let handle_for_race = handle.clone();
    let mut race_fut = Box::pin(async move {
        handle_for_race
            .start_tun_with_fd(
                race_fd,
                zero_proxy::TunInterfaceOptions {
                    name: Some("tun-race-old"),
                    addr: "10.90.0.1/24",
                    mask: "",
                    secondary_addr: None,
                },
                1500,
                "mobile-tun-race-old",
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
    });
    assert!(race_fut.as_mut().poll(&mut cx).is_pending());
    std::thread::spawn(move || drop(race_fut))
        .join()
        .expect("race drop thread finished");

    let (fresh_tun_sock, fresh_peer_sock) = UnixDatagram::pair().expect("create fresh sockpair");
    fresh_peer_sock
        .set_nonblocking(true)
        .expect("nonblocking fresh peer");
    let fresh_fd: OwnedFd = fresh_tun_sock.into();
    handle
        .start_tun_with_fd(
            fresh_fd,
            zero_proxy::TunInterfaceOptions {
                name: Some("tun-fresh"),
                addr: "10.91.0.1/24",
                mask: "",
                secondary_addr: None,
            },
            1500,
            "mobile-tun-fresh",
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
        .expect("fresh start_tun_with_fd succeeds after cross-thread cancel");

    // Allow any lingering background cancel task to settle, then confirm the new TUN's
    // egress state and FD remain completely intact.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        race_peer_sock.send(&[0x45; 20]).is_err(),
        "cancelled old TUN FD must be closed"
    );
    fresh_peer_sock
        .send(&[0x45; 20])
        .expect("fresh TUN FD must remain live");
    let selection = proxy
        .egress_interface_control()
        .select_for_peer(SocketAddr::from(([1, 1, 1, 1], 443)));
    assert!(
        selection.tun_active(),
        "old cancel cleanup must never clear the newly started TUN's egress addresses"
    );
    assert!(selection.ensure_connectable().is_ok());

    handle.stop_tun().await.expect("stop fresh TUN cleanly");
    handle
        .set_socket_protector(None)
        .expect("protector pin released after fresh TUN stop");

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
async fn config_reconcile_serializes_with_cancelled_external_tun_cleanup_and_preserves_new_tun_egress(
) {
    use std::future::Future;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixDatagram;

    let base_config = RuntimeConfig::parse(
        r#"{
            "outbounds": [{ "tag": "direct", "protocol": { "type": "direct" } }],
            "route": { "final": { "type": "direct" } }
        }"#,
    )
    .expect("parse base config");
    let proxy = Proxy::new(base_config).expect("create proxy");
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

    handle
        .set_socket_protector(Some(protector.clone()))
        .expect("install protector");

    let (cancel_tun_sock, cancel_peer_sock) = UnixDatagram::pair().expect("create cancel sockpair");
    cancel_peer_sock
        .set_nonblocking(true)
        .expect("nonblocking cancel peer");
    let cancel_fd: OwnedFd = cancel_tun_sock.into();

    let handle_for_cancel = handle.clone();
    let mut suspended = Box::pin(async move {
        handle_for_cancel
            .start_tun_with_fd(
                cancel_fd,
                zero_proxy::TunInterfaceOptions {
                    name: Some("tun-reconcile-old"),
                    addr: "10.92.0.1/24",
                    mask: "",
                    secondary_addr: None,
                },
                1500,
                "mobile-tun-reconcile-old",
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
    });
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    assert!(
        suspended.as_mut().poll(&mut cx).is_pending(),
        "start_tun_with_fd must suspend mid-flight before cancellation"
    );
    // Drop the suspended start future to trigger StartCancelGuard cleanup, then
    // immediately invoke config-driven TUN reconciliation via apply_config_and_wait.
    drop(suspended);

    let reloaded_config = RuntimeConfig::parse(
        r#"{
            "outbounds": [{ "tag": "direct", "protocol": { "type": "direct" } }],
            "route": { "final": { "type": "direct" } },
            "runtime": { "network": { "mtu": 1400 } }
        }"#,
    )
    .expect("parse reloaded config");
    handle
        .apply_config_and_wait(reloaded_config, Duration::from_secs(5))
        .await
        .expect("config-driven reconcile must serialize cleanly with cancelled TUN cleanup");

    assert!(
        cancel_peer_sock.send(&[0x45; 20]).is_err(),
        "cancelled old TUN FD must be closed after serialized config reconcile"
    );

    let (fresh_tun_sock, fresh_peer_sock) = UnixDatagram::pair().expect("create fresh sockpair");
    fresh_peer_sock
        .set_nonblocking(true)
        .expect("nonblocking fresh peer");
    let fresh_fd: OwnedFd = fresh_tun_sock.into();
    handle
        .start_tun_with_fd(
            fresh_fd,
            zero_proxy::TunInterfaceOptions {
                name: Some("tun-reconcile-fresh"),
                addr: "10.93.0.1/24",
                mask: "",
                secondary_addr: None,
            },
            1500,
            "mobile-tun-reconcile-fresh",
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
        .expect("fresh start_tun_with_fd succeeds after serialized config reconcile");

    tokio::time::sleep(Duration::from_millis(80)).await;
    fresh_peer_sock
        .send(&[0x45; 20])
        .expect("fresh TUN FD must remain live");
    let selection = proxy
        .egress_interface_control()
        .select_for_peer(SocketAddr::from(([1, 1, 1, 1], 443)));
    assert!(
        selection.tun_active(),
        "serialized cancel/reconcile must preserve newly started TUN egress state"
    );

    handle.stop_tun().await.expect("stop fresh TUN cleanly");
    handle
        .set_socket_protector(None)
        .expect("protector pin released after stop");

    tokio::time::timeout(Duration::from_secs(5), running.shutdown())
        .await
        .unwrap()
        .unwrap();
}
