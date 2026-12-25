use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use zero_api::{
    event_type, CommandRequest, CommandService, ConfigApplyCommand, EventFilter,
    PolicySelectCommand,
};
use zero_config::RuntimeConfig;
use zero_engine::{Engine, EngineHandle};
use zero_proxy::{Proxy, ProxyHandle};

use super::ApplicationServices;

/// Minimal RFC 1928 no-auth SOCKS5 TCP CONNECT server that counts accepted
/// tunnels and forwards bytes to the requested target.
async fn spawn_socks5_proxy() -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connects = Arc::new(AtomicUsize::new(0));
    let connects_clone = connects.clone();
    let task = tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let connects = connects_clone.clone();
            tokio::spawn(async move {
                let mut greeting = [0u8; 2];
                if client.read_exact(&mut greeting).await.is_err() || greeting[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; greeting[1] as usize];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if client.write_all(&[0x05, 0x00]).await.is_err() {
                    return;
                }

                let mut header = [0u8; 4];
                if client.read_exact(&mut header).await.is_err() || header[..2] != [0x05, 0x01] {
                    return;
                }
                let target = match header[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        let mut port = [0u8; 2];
                        if client.read_exact(&mut ip).await.is_err()
                            || client.read_exact(&mut port).await.is_err()
                        {
                            return;
                        }
                        format!(
                            "{}.{}.{}.{}:{}",
                            ip[0],
                            ip[1],
                            ip[2],
                            ip[3],
                            u16::from_be_bytes(port)
                        )
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        if client.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut domain = vec![0u8; len[0] as usize];
                        let mut port = [0u8; 2];
                        if client.read_exact(&mut domain).await.is_err()
                            || client.read_exact(&mut port).await.is_err()
                        {
                            return;
                        }
                        let Ok(host) = String::from_utf8(domain) else {
                            return;
                        };
                        format!("{host}:{}", u16::from_be_bytes(port))
                    }
                    _ => return,
                };
                let Ok(mut upstream) = tokio::net::TcpStream::connect(&target).await else {
                    let _ = client
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return;
                };
                connects.fetch_add(1, Ordering::AcqRel);
                if client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    (addr, connects, task)
}

async fn read_https_request<S>(stream: &mut S) -> Option<String>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut received = Vec::new();
    let mut buf = [0u8; 1024];
    let header_end = loop {
        let read = stream.read(&mut buf).await.ok()?;
        if read == 0 {
            return None;
        }
        received.extend_from_slice(&buf[..read]);
        if let Some(pos) = received.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let headers = String::from_utf8_lossy(&received[..header_end]);
    let content_length = headers
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, val)| val.trim().parse::<usize>().ok())?;
    while received.len() < header_end + content_length {
        let read = stream.read(&mut buf).await.ok()?;
        if read == 0 {
            return None;
        }
        received.extend_from_slice(&buf[..read]);
    }
    String::from_utf8(received).ok()
}

async fn spawn_https_webhook_receiver(
    expected_requests: usize,
) -> (SocketAddr, tokio::task::JoinHandle<Vec<String>>) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .unwrap();
    let cert = certified.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
    let server_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key.into())
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut collected = Vec::new();
        while collected.len() < expected_requests {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                continue;
            };
            if let Some(req) = read_https_request(&mut tls).await {
                collected.push(req);
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        }
        collected
    });
    (addr, task)
}

async fn wait_for_sink_status(
    services: &Arc<ApplicationServices>,
    sink: &str,
    predicate: impl Fn(&zero_api::SinkStatus) -> bool,
) -> zero_api::SinkStatus {
    let mut last_seen = None;
    let found = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let status = {
                let state = services.state.lock().await;
                state
                    .dispatcher
                    .as_ref()
                    .map(|d| d.sink_status())
                    .unwrap_or_default()
            };
            if let Some(found) = status.into_iter().find(|s| s.name == sink) {
                if predicate(&found) {
                    return found;
                }
                last_seen = Some(found);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    found.unwrap_or_else(|_| {
        panic!(
            "timed out waiting for expected webhook sink status `{sink}`; last_seen={last_seen:?}"
        )
    })
}

#[tokio::test]
async fn webhook_detour_routes_real_https_post_through_socks5_selector_reload_and_zero_metering() {
    let (socks_a_addr, socks_a_count, socks_a_task) = spawn_socks5_proxy().await;
    let (socks_b_addr, socks_b_count, socks_b_task) = spawn_socks5_proxy().await;
    let (socks_c_addr, socks_c_count, socks_c_task) = spawn_socks5_proxy().await;
    let (receiver_addr, receiver_task) = spawn_https_webhook_receiver(3).await;

    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("config.json");
    let outbox_path = directory.path().join("outbox.jsonl");

    let build_cfg = |port_a: u16, port_b: u16| {
        serde_json::json!({
            "outbounds": [
                {
                    "tag": "socks-a",
                    "protocol": { "type": "socks5", "server": "127.0.0.1", "port": port_a }
                },
                {
                    "tag": "socks-b",
                    "protocol": { "type": "socks5", "server": "127.0.0.1", "port": port_b }
                }
            ],
            "outbound_groups": [{
                "tag": "management-pool",
                "type": "selector",
                "outbounds": ["socks-a", "socks-b"],
                "default": "socks-a"
            }],
            "route": { "rules": [], "final": { "type": "direct" } },
            "api": {
                "outbox_path": outbox_path.display().to_string(),
                "dispatcher": {
                    "outbox_min_free_bytes": 1,
                    "outbox_min_free_percent": 1,
                    "retry_initial_delay_ms": 50,
                    "retry_max_delay_ms": 200
                },
                "event_sinks": [{
                    "type": "webhook",
                    "tag": "telemetry",
                    "url": format!("https://127.0.0.1:{}/events", receiver_addr.port()),
                    "events": ["engine.warning"],
                    "source_id": "node-e2e",
                    "allow_insecure": true,
                    "detour": "management-pool",
                    "fallback_direct": false
                }]
            }
        })
    };

    std::fs::write(
        &config_path,
        serde_json::to_vec_pretty(&build_cfg(socks_a_addr.port(), socks_b_addr.port())).unwrap(),
    )
    .unwrap();
    let initial =
        zero_runtime::configuration::ConfigurationSource::load_document(&config_path).unwrap();
    let engine = Engine::new_with_config_path(initial, &config_path).unwrap();
    let proxy = Proxy::from_engine(engine.clone()).unwrap();
    let services = ApplicationServices::start_with_proxy_isolated(&proxy, None)
        .await
        .unwrap();
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy.clone())
        .with_config_apply_reconciler(services.clone());
    let running = proxy.spawn();
    running
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();

    // 1. First real HTTPS POST routes through `socks-a`.
    engine.emit_warning("detour-1", "first via socks-a");
    let st1 = wait_for_sink_status(&services, "telemetry", |s| s.total_delivered == 1).await;
    assert_eq!(socks_a_count.load(Ordering::Acquire), 1);
    assert_eq!(socks_b_count.load(Ordering::Acquire), 0);
    let eg1 = st1.egress.as_ref().expect("egress 1");
    assert_eq!(eg1.configured_target.as_deref(), Some("management-pool"));
    assert_eq!(eg1.actual_egress.as_deref(), Some("socks-a"));
    assert_eq!(eg1.fallback_active, Some(false));
    assert!(st1.last_delivery_duration_ms.is_some());

    // 2. Switch selector group live to `socks-b`: old pooled conn is dropped and next POST uses `socks-b`.
    handle
        .execute_acknowledged(CommandRequest::PolicySelect(PolicySelectCommand {
            policy_tag: "management-pool".to_owned(),
            target_tag: "socks-b".to_owned(),
        }))
        .await
        .expect("selector switch to socks-b");
    engine.emit_warning("detour-2", "second via socks-b");
    let st2 = wait_for_sink_status(&services, "telemetry", |s| s.total_delivered == 2).await;
    assert_eq!(socks_a_count.load(Ordering::Acquire), 1);
    assert_eq!(socks_b_count.load(Ordering::Acquire), 1);
    assert_eq!(
        st2.egress.as_ref().and_then(|e| e.actual_egress.as_deref()),
        Some("socks-b")
    );

    // 3. Hot reload replaces the active outbound `socks-b` with `socks-c`:
    //    old dispatcher retires cleanly before StopOld, then delivers POST #3 through `socks-c`.
    let reloaded = build_cfg(socks_a_addr.port(), socks_c_addr.port());
    let apply_resp = handle
        .execute_acknowledged(CommandRequest::ConfigApply(ConfigApplyCommand {
            config: reloaded,
        }))
        .await
        .expect("hot reload replacing webhook detour outbound");
    assert!(
        apply_resp.result.as_ref().unwrap()["application_components"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "event-dispatcher"),
        "reloading webhook detour outbound must retire and rebuild event-dispatcher"
    );

    engine.emit_warning("detour-3", "third via reloaded socks-c");
    let st3 = wait_for_sink_status(&services, "telemetry", |s| s.total_delivered == 1).await;
    assert_eq!(socks_c_count.load(Ordering::Acquire), 1);
    assert_eq!(
        st3.egress.as_ref().and_then(|e| e.actual_egress.as_deref()),
        Some("socks-b")
    );

    // 4. Verify zero recursive flow events and zero business traffic metering.
    let stats = engine.stats_snapshot();
    assert_eq!(stats.active_sessions, 0);
    assert_eq!(stats.completed_sessions, 0);
    assert_eq!(stats.bytes_up, 0);
    assert_eq!(stats.bytes_down, 0);
    let flow_events = engine.events_snapshot(&EventFilter {
        event_types: vec![
            event_type::FLOW_STARTED.to_owned(),
            event_type::FLOW_COMPLETED.to_owned(),
        ],
        ..Default::default()
    });
    assert!(
        flow_events.is_empty(),
        "webhook management traffic must not recursively emit flow events: {flow_events:?}"
    );

    let received = tokio::time::timeout(Duration::from_secs(5), receiver_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.len(), 3);
    assert!(received[0].contains("first via socks-a"));
    assert!(received[1].contains("second via socks-b"));
    assert!(received[2].contains("third via reloaded socks-c"));

    running.shutdown().await.unwrap();
    services.shutdown_status_monitor().await.unwrap();
    services.shutdown_dispatcher().await.unwrap();
    assert!(services.service_retirement_complete().await);
    socks_a_task.abort();
    socks_b_task.abort();
    socks_c_task.abort();
}

#[tokio::test]
async fn webhook_detour_fallback_respects_tun_underlay_anti_loop_fail_closed() {
    // Bind and immediately release an ephemeral port so the fixed SOCKS5 proxy
    // fails fast with ECONNREFUSED, triggering the explicit direct fallback path.
    let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);

    let raw = serde_json::json!({
        "outbounds": [{
            "tag": "dead-socks",
            "protocol": { "type": "socks5", "server": "127.0.0.1", "port": dead_port }
        }],
        "route": { "rules": [], "final": { "type": "direct" } },
        "api": {
            "dispatcher": {
                "webhook_timeout_ms": 1500,
                "retry_initial_delay_ms": 500,
                "retry_max_delay_ms": 500
            },
            "event_sinks": [{
                "type": "webhook",
                "tag": "tun-guarded",
                "url": "https://203.0.113.10:443/events",
                "events": ["engine.warning"],
                "detour": "dead-socks",
                "fallback_direct": true
            }]
        }
    })
    .to_string();

    let config = RuntimeConfig::parse(&raw).unwrap();
    let engine = Engine::new(config).unwrap();
    let proxy = Proxy::from_engine(engine.clone()).unwrap();
    // Simulate active TUN with unavailable IPv4 physical underlay (anti-loop fail-closed).
    let egress = proxy.egress_interface_control();
    egress.replace_tunnel_addresses([std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 66, 0, 1))]);
    egress.mark_unavailable_for(false, "tun-underlay-unavailable");

    let services = ApplicationServices::start_with_proxy_isolated(&proxy, None)
        .await
        .unwrap();
    let running = proxy.spawn();
    running
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();

    engine.emit_warning("tun-loop-check", "must fail closed");
    let st = wait_for_sink_status(&services, "tun-guarded", |s| s.total_failed >= 1).await;
    let err = st.last_error.as_deref().unwrap_or_default();
    assert!(
        err.contains("physical egress interface") || err.contains("TUN capture route"),
        "direct fallback under TUN without underlay must fail closed: {err}"
    );
    assert_eq!(st.total_delivered, 0);

    running.shutdown().await.unwrap();
    services.shutdown_status_monitor().await.unwrap();
    services.shutdown_dispatcher().await.unwrap();
    assert!(services.service_retirement_complete().await);
}

struct TunnelCounters {
    connects: Arc<AtomicUsize>,
    active: Arc<AtomicUsize>,
}

struct ActiveGuard(Arc<AtomicUsize>);
impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Minimal RFC 1928 no-auth SOCKS5 server tracking both total tunnels and
/// currently open (active) tunnels to assert keep-alive connection release.
async fn spawn_tracked_socks5_proxy() -> (SocketAddr, TunnelCounters, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connects = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let connects_clone = connects.clone();
    let active_clone = active.clone();
    let task = tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let connects = connects_clone.clone();
            let active = active_clone.clone();
            tokio::spawn(async move {
                let mut greeting = [0u8; 2];
                if client.read_exact(&mut greeting).await.is_err() || greeting[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; greeting[1] as usize];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if client.write_all(&[0x05, 0x00]).await.is_err() {
                    return;
                }
                let mut header = [0u8; 4];
                if client.read_exact(&mut header).await.is_err() || header[..2] != [0x05, 0x01] {
                    return;
                }
                let target = match header[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        let mut port = [0u8; 2];
                        if client.read_exact(&mut ip).await.is_err()
                            || client.read_exact(&mut port).await.is_err()
                        {
                            return;
                        }
                        format!(
                            "{}.{}.{}.{}:{}",
                            ip[0],
                            ip[1],
                            ip[2],
                            ip[3],
                            u16::from_be_bytes(port)
                        )
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        if client.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut domain = vec![0u8; len[0] as usize];
                        let mut port = [0u8; 2];
                        if client.read_exact(&mut domain).await.is_err()
                            || client.read_exact(&mut port).await.is_err()
                        {
                            return;
                        }
                        let Ok(host) = String::from_utf8(domain) else {
                            return;
                        };
                        format!("{host}:{}", u16::from_be_bytes(port))
                    }
                    _ => return,
                };
                let Ok(mut upstream) = tokio::net::TcpStream::connect(&target).await else {
                    let _ = client
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return;
                };
                connects.fetch_add(1, Ordering::AcqRel);
                active.fetch_add(1, Ordering::AcqRel);
                let _guard = ActiveGuard(active);
                if client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    (addr, TunnelCounters { connects, active }, task)
}

/// Real SOCKS5 server that negotiates RFC 1929 username/password auth and
/// rejects every credential with `0x01 0x01`.
async fn spawn_rejecting_auth_socks5_proxy(
) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_clone = attempts.clone();
    let task = tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let attempts = attempts_clone.clone();
            tokio::spawn(async move {
                let mut greeting = [0u8; 2];
                if client.read_exact(&mut greeting).await.is_err() || greeting[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; greeting[1] as usize];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                // Select username/password auth (0x02).
                if client.write_all(&[0x05, 0x02]).await.is_err() {
                    return;
                }
                let mut ver_ulen = [0u8; 2];
                if client.read_exact(&mut ver_ulen).await.is_err() {
                    return;
                }
                let mut user = vec![0u8; ver_ulen[1] as usize];
                if client.read_exact(&mut user).await.is_err() {
                    return;
                }
                let mut plen = [0u8; 1];
                if client.read_exact(&mut plen).await.is_err() {
                    return;
                }
                let mut pass = vec![0u8; plen[0] as usize];
                if client.read_exact(&mut pass).await.is_err() {
                    return;
                }
                attempts.fetch_add(1, Ordering::AcqRel);
                // RFC 1929 authentication failure: version 0x01, status 0x01.
                let _ = client.write_all(&[0x01, 0x01]).await;
            });
        }
    });
    (addr, attempts, task)
}

/// Real SOCKS5 server that accepts no-auth greeting but rejects CONNECT with
/// `REP_CONNECTION_NOT_ALLOWED` (0x02, policy denial).
async fn spawn_policy_rejecting_socks5_proxy(
) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_clone = attempts.clone();
    let task = tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let attempts = attempts_clone.clone();
            tokio::spawn(async move {
                let mut greeting = [0u8; 2];
                if client.read_exact(&mut greeting).await.is_err() || greeting[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; greeting[1] as usize];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if client.write_all(&[0x05, 0x00]).await.is_err() {
                    return;
                }
                let mut header = [0u8; 4];
                if client.read_exact(&mut header).await.is_err() {
                    return;
                }
                match header[3] {
                    0x01 => {
                        let mut skip = [0u8; 6];
                        let _ = client.read_exact(&mut skip).await;
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        if client.read_exact(&mut len).await.is_ok() {
                            let mut skip = vec![0u8; len[0] as usize + 2];
                            let _ = client.read_exact(&mut skip).await;
                        }
                    }
                    _ => return,
                }
                attempts.fetch_add(1, Ordering::AcqRel);
                // REP_CONNECTION_NOT_ALLOWED = 0x02.
                let _ = client
                    .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
            });
        }
    });
    (addr, attempts, task)
}

async fn spawn_keep_alive_https_webhook_receiver(
) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .unwrap();
    let cert = certified.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
    let server_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key.into())
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let received_clone = received.clone();
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let received = received_clone.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                while read_https_request(&mut tls).await.is_some() {
                    received.fetch_add(1, Ordering::AcqRel);
                    if tls
                        .write_all(
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                        )
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    (addr, received, task)
}

#[tokio::test]
async fn webhook_detour_socks5_auth_and_policy_rejections_never_fall_back_direct() {
    let (socks_auth_addr, socks_auth_attempts, socks_auth_task) =
        spawn_rejecting_auth_socks5_proxy().await;
    let (socks_policy_addr, socks_policy_attempts, socks_policy_task) =
        spawn_policy_rejecting_socks5_proxy().await;

    // Loopback HTTPS receiver: MUST receive ZERO direct POSTs from any sink!
    let (receiver_addr, receiver_posts, receiver_task) =
        spawn_keep_alive_https_webhook_receiver().await;

    let raw = serde_json::json!({
        "outbounds": [
            {
                "tag": "socks-bad-auth",
                "protocol": {
                    "type": "socks5",
                    "server": "127.0.0.1",
                    "port": socks_auth_addr.port(),
                    "username": "alice",
                    "password": "wrong-password"
                }
            },
            {
                "tag": "socks-policy-deny",
                "protocol": {
                    "type": "socks5",
                    "server": "127.0.0.1",
                    "port": socks_policy_addr.port()
                }
            }
        ],
        "route": { "rules": [], "final": { "type": "direct" } },
        "api": {
            "dispatcher": {
                "webhook_timeout_ms": 1500,
                "max_retry_attempts": 1,
                "retry_initial_delay_ms": 200,
                "retry_max_delay_ms": 200
            },
            "event_sinks": [
                {
                    "type": "webhook",
                    "tag": "sink-socks-auth",
                    "url": format!("https://127.0.0.1:{}/events", receiver_addr.port()),
                    "events": ["engine.warning"],
                    "allow_insecure": true,
                    "detour": "socks-bad-auth",
                    "fallback_direct": true
                },
                {
                    "type": "webhook",
                    "tag": "sink-socks-policy",
                    "url": format!("https://127.0.0.1:{}/events", receiver_addr.port()),
                    "events": ["engine.warning"],
                    "allow_insecure": true,
                    "detour": "socks-policy-deny",
                    "fallback_direct": true
                }
            ]
        }
    })
    .to_string();

    let config = RuntimeConfig::parse(&raw).unwrap();
    let engine = Engine::new(config).unwrap();
    let proxy = Proxy::from_engine(engine.clone()).unwrap();
    let services = ApplicationServices::start_with_proxy_isolated(&proxy, None)
        .await
        .unwrap();
    let running = proxy.spawn();
    running
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();

    engine.emit_warning("reject-no-bypass", "must never bypass socks5 proxy");

    for sink_tag in ["sink-socks-auth", "sink-socks-policy"] {
        let st = wait_for_sink_status(&services, sink_tag, |s| s.total_failed >= 1).await;
        assert_eq!(
            st.total_delivered, 0,
            "{sink_tag} must not deliver via direct fallback"
        );
        let eg = st.egress.as_ref().expect("egress status");
        assert_eq!(eg.actual_egress, None, "{sink_tag} actual_egress");
        assert_eq!(
            eg.fallback_active,
            Some(false),
            "{sink_tag} fallback_active"
        );
    }

    assert!(socks_auth_attempts.load(Ordering::Acquire) >= 1);
    assert!(socks_policy_attempts.load(Ordering::Acquire) >= 1);
    assert_eq!(
        receiver_posts.load(Ordering::Acquire),
        0,
        "SOCKS5 auth and policy rejections must produce ZERO direct POSTs"
    );

    running.shutdown().await.unwrap();
    services.shutdown_status_monitor().await.unwrap();
    services.shutdown_dispatcher().await.unwrap();
    assert!(services.service_retirement_complete().await);
    socks_auth_task.abort();
    socks_policy_task.abort();
    receiver_task.abort();
}

#[cfg(feature = "http")]
#[tokio::test]
async fn webhook_detour_http_proxy_auth_and_cert_rejections_never_fall_back_direct() {
    // Real HTTP proxy rejecting CONNECT with 407 Proxy Authentication Required.
    let http_407_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_407_addr = http_407_listener.local_addr().unwrap();
    let http_407_attempts = Arc::new(AtomicUsize::new(0));
    let http_407_attempts_clone = http_407_attempts.clone();
    let http_407_task = tokio::spawn(async move {
        while let Ok((mut client, _)) = http_407_listener.accept().await {
            let attempts = http_407_attempts_clone.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = client.read(&mut buf).await;
                attempts.fetch_add(1, Ordering::AcqRel);
                let _ = client
                    .write_all(
                        b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            });
        }
    });

    // Real TLS-enabled proxy server presenting an untrusted self-signed cert.
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert = certified.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
    let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key.into())
    .unwrap();
    let tls_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg));
    let tls_proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_proxy_addr = tls_proxy_listener.local_addr().unwrap();
    let tls_proxy_attempts = Arc::new(AtomicUsize::new(0));
    let tls_proxy_attempts_clone = tls_proxy_attempts.clone();
    let tls_proxy_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = tls_proxy_listener.accept().await {
            let acceptor = tls_acceptor.clone();
            let attempts = tls_proxy_attempts_clone.clone();
            tokio::spawn(async move {
                attempts.fetch_add(1, Ordering::AcqRel);
                let _ = acceptor.accept(tcp).await;
            });
        }
    });

    // Loopback HTTPS receiver: MUST receive ZERO direct POSTs from any sink!
    let (receiver_addr, receiver_posts, receiver_task) =
        spawn_keep_alive_https_webhook_receiver().await;

    let raw = serde_json::json!({
        "outbounds": [
            {
                "tag": "http-407-proxy",
                "protocol": {
                    "type": "http",
                    "server": "127.0.0.1",
                    "port": http_407_addr.port(),
                    "username": "alice",
                    "password": "wrong-password"
                }
            },
            {
                "tag": "https-bad-cert-proxy",
                "protocol": {
                    "type": "http",
                    "server": "127.0.0.1",
                    "port": tls_proxy_addr.port(),
                    "tls": {
                        "server_name": "localhost",
                        "insecure": false
                    }
                }
            }
        ],
        "route": { "rules": [], "final": { "type": "direct" } },
        "api": {
            "dispatcher": {
                "webhook_timeout_ms": 1500,
                "max_retry_attempts": 1,
                "retry_initial_delay_ms": 200,
                "retry_max_delay_ms": 200
            },
            "event_sinks": [
                {
                    "type": "webhook",
                    "tag": "sink-http-407",
                    "url": format!("https://127.0.0.1:{}/events", receiver_addr.port()),
                    "events": ["engine.warning"],
                    "allow_insecure": true,
                    "detour": "http-407-proxy",
                    "fallback_direct": true
                },
                {
                    "type": "webhook",
                    "tag": "sink-proxy-cert",
                    "url": format!("https://127.0.0.1:{}/events", receiver_addr.port()),
                    "events": ["engine.warning"],
                    "allow_insecure": true,
                    "detour": "https-bad-cert-proxy",
                    "fallback_direct": true
                }
            ]
        }
    })
    .to_string();

    let config = RuntimeConfig::parse(&raw).unwrap();
    let engine = Engine::new(config).unwrap();
    let proxy = Proxy::from_engine(engine.clone()).unwrap();
    let services = ApplicationServices::start_with_proxy_isolated(&proxy, None)
        .await
        .unwrap();
    let running = proxy.spawn();
    running
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();

    engine.emit_warning("reject-no-bypass", "must never bypass http proxy");

    for sink_tag in ["sink-http-407", "sink-proxy-cert"] {
        let st = wait_for_sink_status(&services, sink_tag, |s| s.total_failed >= 1).await;
        assert_eq!(
            st.total_delivered, 0,
            "{sink_tag} must not deliver via direct fallback"
        );
        let eg = st.egress.as_ref().expect("egress status");
        assert_eq!(eg.actual_egress, None, "{sink_tag} actual_egress");
        assert_eq!(
            eg.fallback_active,
            Some(false),
            "{sink_tag} fallback_active"
        );
    }

    assert!(http_407_attempts.load(Ordering::Acquire) >= 1);
    assert!(tls_proxy_attempts.load(Ordering::Acquire) >= 1);
    assert_eq!(
        receiver_posts.load(Ordering::Acquire),
        0,
        "HTTP proxy 407 and bad TLS certificate rejections must produce ZERO direct POSTs"
    );

    running.shutdown().await.unwrap();
    services.shutdown_status_monitor().await.unwrap();
    services.shutdown_dispatcher().await.unwrap();
    assert!(services.service_retirement_complete().await);
    http_407_task.abort();
    tls_proxy_task.abort();
    receiver_task.abort();
}

#[tokio::test]
async fn webhook_detour_nested_relay_selector_switch_breaks_keep_alive_and_releases_old_tunnel() {
    let (socks_a_addr, socks_a, socks_a_task) = spawn_tracked_socks5_proxy().await;
    let (socks_b_addr, socks_b, socks_b_task) = spawn_tracked_socks5_proxy().await;
    let (socks_c_addr, socks_c, socks_c_task) = spawn_tracked_socks5_proxy().await;
    let (receiver_addr, receiver_posts, receiver_task) =
        spawn_keep_alive_https_webhook_receiver().await;

    let raw = serde_json::json!({
        "outbounds": [
            {
                "tag": "socks-a",
                "protocol": { "type": "socks5", "server": "127.0.0.1", "port": socks_a_addr.port() }
            },
            {
                "tag": "socks-b",
                "protocol": { "type": "socks5", "server": "127.0.0.1", "port": socks_b_addr.port() }
            },
            {
                "tag": "socks-c",
                "protocol": { "type": "socks5", "server": "127.0.0.1", "port": socks_c_addr.port() }
            }
        ],
        "outbound_groups": [
            {
                "tag": "choice",
                "type": "selector",
                "outbounds": ["socks-a", "socks-b"],
                "default": "socks-a"
            },
            {
                "tag": "relay-chain",
                "type": "relay",
                "proxies": ["choice", "socks-c"]
            },
            {
                "tag": "fb-pool",
                "type": "fallback",
                "outbounds": ["socks-a", "socks-b"]
            },
            {
                "tag": "lb-pool",
                "type": "load_balance",
                "outbounds": ["socks-a", "socks-b"],
                "strategy": "round_robin"
            }
        ],
        "route": { "rules": [], "final": { "type": "direct" } },
        "api": {
            "dispatcher": {
                "webhook_timeout_ms": 3000,
                "retry_initial_delay_ms": 100,
                "retry_max_delay_ms": 200
            },
            "event_sinks": [{
                "type": "webhook",
                "tag": "relay-sink",
                "url": format!("https://127.0.0.1:{}/events", receiver_addr.port()),
                "events": ["engine.warning"],
                "allow_insecure": true,
                "detour": "relay-chain",
                "fallback_direct": false
            }]
        }
    })
    .to_string();

    let config = RuntimeConfig::parse(&raw).unwrap();
    let engine = Engine::new(config).unwrap();
    let proxy = Proxy::from_engine(engine.clone()).unwrap();
    let services = ApplicationServices::start_with_proxy_isolated(&proxy, None)
        .await
        .unwrap();
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy.clone())
        .with_config_apply_reconciler(services.clone());
    let running = proxy.spawn();
    running
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();

    // Non-deterministic groups disable pooling by returning None.
    assert_eq!(handle.detour_route_key("fb-pool"), None);
    assert_eq!(handle.detour_route_key("lb-pool"), None);
    let key_before = handle
        .detour_route_key("relay-chain")
        .expect("deterministic relay key before switch");
    assert!(
        key_before.ends_with(";len=4;11:relay-chain;6:choice;7:socks-a;7:socks-c"),
        "unexpected route key before switch: {key_before}"
    );

    // First two POSTs reuse one HTTPS keep-alive tunnel through A -> C.
    engine.emit_warning("relay-1", "first over A->C");
    wait_for_sink_status(&services, "relay-sink", |s| s.total_delivered == 1).await;
    engine.emit_warning("relay-2", "second keep-alive over A->C");
    wait_for_sink_status(&services, "relay-sink", |s| s.total_delivered == 2).await;
    assert_eq!(socks_a.connects.load(Ordering::Acquire), 1);
    assert_eq!(socks_b.connects.load(Ordering::Acquire), 0);
    assert_eq!(socks_c.connects.load(Ordering::Acquire), 1);
    assert_eq!(
        socks_a.active.load(Ordering::Acquire),
        1,
        "keep-alive tunnel through A should still be open before switch"
    );

    // Switch nested selector `choice` from `socks-a` to `socks-b`.
    handle
        .execute_acknowledged(CommandRequest::PolicySelect(PolicySelectCommand {
            policy_tag: "choice".to_owned(),
            target_tag: "socks-b".to_owned(),
        }))
        .await
        .expect("switch nested selector to socks-b");
    let key_after = handle
        .detour_route_key("relay-chain")
        .expect("deterministic relay key after switch");
    assert_ne!(key_before, key_after);
    assert!(
        key_after.ends_with(";len=4;11:relay-chain;6:choice;7:socks-b;7:socks-c"),
        "unexpected route key after switch: {key_after}"
    );

    // Third POST must drop the old A->C keep-alive client and dial B->C.
    engine.emit_warning("relay-3", "third over B->C");
    wait_for_sink_status(&services, "relay-sink", |s| s.total_delivered == 3).await;
    assert_eq!(socks_a.connects.load(Ordering::Acquire), 1);
    assert_eq!(
        socks_b.connects.load(Ordering::Acquire),
        1,
        "nested relay switch must open a new tunnel through B"
    );
    assert_eq!(socks_c.connects.load(Ordering::Acquire), 2);
    assert_eq!(receiver_posts.load(Ordering::Acquire), 3);

    // Verify the old A->C keep-alive connection was actually closed and released.
    tokio::time::timeout(Duration::from_secs(3), async {
        while socks_a.active.load(Ordering::Acquire) != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("old keep-alive tunnel through socks-a must close after nested selector switch");
    assert_eq!(socks_b.active.load(Ordering::Acquire), 1);

    running.shutdown().await.unwrap();
    services.shutdown_status_monitor().await.unwrap();
    services.shutdown_dispatcher().await.unwrap();
    assert!(services.service_retirement_complete().await);
    socks_a_task.abort();
    socks_b_task.abort();
    socks_c_task.abort();
    receiver_task.abort();
}

#[tokio::test]
async fn webhook_detour_stalled_proxy_falls_back_direct_within_timeout_budget() {
    // Accept TCP and stall forever without sending a byte (blackholed proxy).
    let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_addr = stall_listener.local_addr().unwrap();
    let stall_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = stall_listener.accept().await {
            held.push(stream);
        }
    });

    let (receiver_addr, receiver_posts, receiver_task) =
        spawn_keep_alive_https_webhook_receiver().await;

    let raw = serde_json::json!({
        "outbounds": [{
            "tag": "stalled-socks",
            "protocol": { "type": "socks5", "server": "127.0.0.1", "port": stall_addr.port() }
        }],
        "route": { "rules": [], "final": { "type": "direct" } },
        "api": {
            "dispatcher": {
                "webhook_timeout_ms": 1200,
                "retry_initial_delay_ms": 500,
                "retry_max_delay_ms": 500
            },
            "event_sinks": [{
                "type": "webhook",
                "tag": "stall-fallback",
                "url": format!("https://127.0.0.1:{}/events", receiver_addr.port()),
                "events": ["engine.warning"],
                "allow_insecure": true,
                "detour": "stalled-socks",
                "fallback_direct": true
            }]
        }
    })
    .to_string();

    let config = RuntimeConfig::parse(&raw).unwrap();
    let engine = Engine::new(config).unwrap();
    let proxy = Proxy::from_engine(engine.clone()).unwrap();
    let services = ApplicationServices::start_with_proxy_isolated(&proxy, None)
        .await
        .unwrap();
    let running = proxy.spawn();
    running
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();

    let started = tokio::time::Instant::now();
    engine.emit_warning("stall-1", "fallback on stalled proxy");
    let st = wait_for_sink_status(&services, "stall-fallback", |s| s.total_delivered == 1).await;
    let elapsed = started.elapsed();

    let eg = st.egress.as_ref().expect("egress status");
    assert_eq!(eg.actual_egress.as_deref(), Some("direct"));
    assert_eq!(eg.fallback_active, Some(true));
    assert_eq!(receiver_posts.load(Ordering::Acquire), 1);
    assert!(
        elapsed < Duration::from_millis(1200),
        "stalled proxy fallback should complete within original 1200ms budget, took {elapsed:?}"
    );

    running.shutdown().await.unwrap();
    services.shutdown_status_monitor().await.unwrap();
    services.shutdown_dispatcher().await.unwrap();
    assert!(services.service_retirement_complete().await);
    stall_task.abort();
    receiver_task.abort();
}

#[tokio::test]
async fn webhook_detour_mixed_fallback_auth_refusal_then_stall_never_falls_back_direct() {
    let (auth_addr, auth_attempts, auth_task) = spawn_rejecting_auth_socks5_proxy().await;
    let (receiver_addr, receiver_posts, receiver_task) =
        spawn_keep_alive_https_webhook_receiver().await;

    let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_addr = stall_listener.local_addr().unwrap();
    let stall_accepts = Arc::new(AtomicUsize::new(0));
    let stall_accepts_clone = stall_accepts.clone();
    let stall_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = stall_listener.accept().await {
            stall_accepts_clone.fetch_add(1, Ordering::AcqRel);
            held.push(stream);
        }
    });

    let raw = serde_json::json!({
        "outbounds": [
            {
                "tag": "auth",
                "protocol": {
                    "type": "socks5",
                    "server": "127.0.0.1",
                    "port": auth_addr.port(),
                    "username": "alice",
                    "password": "wrong-password"
                }
            },
            {
                "tag": "stall",
                "protocol": { "type": "socks5", "server": "127.0.0.1", "port": stall_addr.port() }
            }
        ],
        "outbound_groups": [
            { "tag": "pool", "type": "fallback", "outbounds": ["auth", "stall"] }
        ],
        "route": { "rules": [], "final": { "type": "direct" } },
        "api": {
            "dispatcher": {
                "webhook_timeout_ms": 1500,
                "max_retry_attempts": 1,
                "retry_initial_delay_ms": 200,
                "retry_max_delay_ms": 200
            },
            "event_sinks": [{
                "type": "webhook",
                "tag": "audit",
                "url": format!("https://127.0.0.1:{}/events", receiver_addr.port()),
                "events": ["engine.warning"],
                "allow_insecure": true,
                "detour": "pool",
                "fallback_direct": true
            }]
        }
    })
    .to_string();

    let config = RuntimeConfig::parse(&raw).unwrap();
    let engine = Engine::new(config).unwrap();
    let proxy = Proxy::from_engine(engine.clone()).unwrap();
    let services = ApplicationServices::start_with_proxy_isolated(&proxy, None)
        .await
        .unwrap();
    let running = proxy.spawn();
    running
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();

    engine.emit_warning("mixed-stall", "reject then stall");
    let st = wait_for_sink_status(&services, "audit", |s| {
        s.total_failed + s.total_delivered > 0
    })
    .await;

    let auth_hits = auth_attempts.load(Ordering::Acquire);
    let stall_hits = stall_accepts.load(Ordering::Acquire);
    let direct_posts = receiver_posts.load(Ordering::Acquire);

    running.shutdown().await.unwrap();
    services.shutdown_status_monitor().await.unwrap();
    services.shutdown_dispatcher().await.unwrap();
    assert!(services.service_retirement_complete().await);
    auth_task.abort();
    stall_task.abort();
    receiver_task.abort();

    assert!(auth_hits >= 1, "expected auth proxy attempt");
    assert!(stall_hits >= 1, "expected stalled candidate attempt");
    assert_eq!(
        direct_posts, 0,
        "auth refusal followed by stalled candidate must not permit direct POST"
    );
    assert_eq!(st.total_delivered, 0);
    assert!(st.total_failed >= 1);
    let eg = st.egress.as_ref().expect("egress status");
    assert_eq!(eg.actual_egress, None);
    assert_eq!(eg.fallback_active, Some(false));
}

#[tokio::test]
async fn webhook_detour_candidate_group_mixed_failures_never_bypass_while_healthy_and_all_network_work(
) {
    let (auth_addr, auth_attempts, auth_task) = spawn_rejecting_auth_socks5_proxy().await;
    let (good_addr, good_connects, good_task) = spawn_socks5_proxy().await;

    // Two closed loopback ports that fail with TCP connection refused.
    // Use a timeout budget large enough that Windows loopback SYN retries (~2s)
    // finish before the detour attempt deadline so `[down, auth]` reaches `auth`.
    let dead1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead1_port = dead1.local_addr().unwrap().port();
    drop(dead1);
    let dead2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead2_port = dead2.local_addr().unwrap().port();
    drop(dead2);

    let (receiver_addr, receiver_posts, receiver_task) =
        spawn_keep_alive_https_webhook_receiver().await;

    let raw = serde_json::json!({
        "outbounds": [
            {
                "tag": "auth",
                "protocol": {
                    "type": "socks5",
                    "server": "127.0.0.1",
                    "port": auth_addr.port(),
                    "username": "alice",
                    "password": "wrong-password"
                }
            },
            {
                "tag": "down",
                "protocol": { "type": "socks5", "server": "127.0.0.1", "port": dead1_port }
            },
            {
                "tag": "down2",
                "protocol": { "type": "socks5", "server": "127.0.0.1", "port": dead2_port }
            },
            {
                "tag": "good",
                "protocol": { "type": "socks5", "server": "127.0.0.1", "port": good_addr.port() }
            }
        ],
        "outbound_groups": [
            { "tag": "fb-mixed", "type": "fallback", "outbounds": ["auth", "down"] },
            { "tag": "fb-auth-good", "type": "fallback", "outbounds": ["auth", "good"] },
            { "tag": "fb-all-net", "type": "fallback", "outbounds": ["down", "down2"] },
            {
                "tag": "lb-mixed",
                "type": "load_balance",
                "outbounds": ["auth", "down"],
                "strategy": "round_robin"
            },
            {
                "tag": "lb-all-net",
                "type": "load_balance",
                "outbounds": ["down", "down2"],
                "strategy": "round_robin"
            }
        ],
        "route": { "rules": [], "final": { "type": "direct" } },
        "api": {
            "dispatcher": {
                "webhook_timeout_ms": 6000,
                "max_retry_attempts": 1,
                "retry_initial_delay_ms": 100,
                "retry_max_delay_ms": 100
            },
            "event_sinks": [
                {
                    "type": "webhook",
                    "tag": "sink-fb-mixed",
                    "url": format!("https://127.0.0.1:{}/events", receiver_addr.port()),
                    "events": ["engine.warning"],
                    "allow_insecure": true,
                    "detour": "fb-mixed",
                    "fallback_direct": true
                },
                {
                    "type": "webhook",
                    "tag": "sink-lb-mixed",
                    "url": format!("https://127.0.0.1:{}/events", receiver_addr.port()),
                    "events": ["engine.warning"],
                    "allow_insecure": true,
                    "detour": "lb-mixed",
                    "fallback_direct": true
                },
                {
                    "type": "webhook",
                    "tag": "sink-fb-auth-good",
                    "url": format!("https://127.0.0.1:{}/events", receiver_addr.port()),
                    "events": ["engine.warning"],
                    "allow_insecure": true,
                    "detour": "fb-auth-good",
                    "fallback_direct": true
                },
                {
                    "type": "webhook",
                    "tag": "sink-fb-all-net",
                    "url": format!("https://127.0.0.1:{}/events", receiver_addr.port()),
                    "events": ["engine.warning"],
                    "allow_insecure": true,
                    "detour": "fb-all-net",
                    "fallback_direct": true
                },
                {
                    "type": "webhook",
                    "tag": "sink-lb-all-net",
                    "url": format!("https://127.0.0.1:{}/events", receiver_addr.port()),
                    "events": ["engine.warning"],
                    "allow_insecure": true,
                    "detour": "lb-all-net",
                    "fallback_direct": true
                }
            ]
        }
    })
    .to_string();

    let config = RuntimeConfig::parse(&raw).unwrap();
    let engine = Engine::new(config).unwrap();
    let proxy = Proxy::from_engine(engine.clone()).unwrap();
    let services = ApplicationServices::start_with_proxy_isolated(&proxy, None)
        .await
        .unwrap();
    let running = proxy.spawn();
    running
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();

    // Emit two events so round_robin `lb-mixed` exercises both [auth, down] and [down, auth] orders.
    engine.emit_warning("group-check-1", "first event");
    engine.emit_warning("group-check-2", "second event");

    let mut mixed_statuses = Vec::new();
    for sink_tag in ["sink-fb-mixed", "sink-lb-mixed"] {
        let st = wait_for_sink_status(&services, sink_tag, |s| {
            s.total_failed + s.total_delivered >= 2
        })
        .await;
        mixed_statuses.push((sink_tag, st));
    }
    let st_good =
        wait_for_sink_status(&services, "sink-fb-auth-good", |s| s.total_delivered == 2).await;
    let mut all_net_statuses = Vec::new();
    for sink_tag in ["sink-fb-all-net", "sink-lb-all-net"] {
        let st = wait_for_sink_status(&services, sink_tag, |s| s.total_delivered == 2).await;
        all_net_statuses.push((sink_tag, st));
    }

    let posts = receiver_posts.load(Ordering::Acquire);
    let auth_hits = auth_attempts.load(Ordering::Acquire);
    let good_hits = good_connects.load(Ordering::Acquire);

    running.shutdown().await.unwrap();
    services.shutdown_status_monitor().await.unwrap();
    services.shutdown_dispatcher().await.unwrap();
    assert!(services.service_retirement_complete().await);
    auth_task.abort();
    good_task.abort();
    receiver_task.abort();

    // 1. Mixed auth + network failure groups MUST fail closed with ZERO direct deliveries.
    for (sink_tag, st) in mixed_statuses {
        assert_eq!(
            st.total_delivered, 0,
            "{sink_tag} must not bypass auth rejection via direct fallback: {st:?}"
        );
        assert!(st.total_failed >= 2, "{sink_tag} total_failed: {st:?}");
        let eg = st.egress.as_ref().expect("egress status");
        assert_eq!(eg.actual_egress, None, "{sink_tag} actual_egress");
        assert_eq!(
            eg.fallback_active,
            Some(false),
            "{sink_tag} fallback_active"
        );
    }

    // 2. Group with auth rejection followed by a legitimate proxy MUST still succeed via `good`.
    assert_eq!(st_good.total_failed, 0);
    let eg_good = st_good.egress.as_ref().expect("good egress");
    assert_eq!(eg_good.actual_egress.as_deref(), Some("good"));
    assert_eq!(eg_good.fallback_active, Some(false));
    assert!(good_hits >= 1);

    // 3. Pure network-failure control groups (`fallback` & `load_balance`) MUST fall back direct.
    for (sink_tag, st) in all_net_statuses {
        assert_eq!(st.total_failed, 0, "{sink_tag} should deliver via fallback");
        let eg = st.egress.as_ref().expect("all-net egress");
        assert_eq!(eg.actual_egress.as_deref(), Some("direct"));
        assert_eq!(eg.fallback_active, Some(true));
    }

    // Receiver MUST see exactly 6 POSTs (2 from fb-auth-good + 2 from fb-all-net + 2 from lb-all-net).
    assert_eq!(
        posts, 6,
        "mixed-auth candidate groups must contribute ZERO direct POSTs"
    );
    assert!(
        auth_hits >= 6,
        "expected auth proxy to be attempted across all 3 auth-containing groups, got {auth_hits}"
    );
}

#[tokio::test]
async fn webhook_detour_route_key_handles_delimiter_tags_without_collision_and_releases_old_tunnel()
{
    let (socks_a_addr, socks_a, socks_a_task) = spawn_tracked_socks5_proxy().await;
    let (socks_b_addr, socks_b, socks_b_task) = spawn_tracked_socks5_proxy().await;
    let (receiver_addr, receiver_posts, receiver_task) =
        spawn_keep_alive_https_webhook_receiver().await;

    let raw = serde_json::json!({
        "outbounds": [
            {
                "tag": "east->b",
                "protocol": { "type": "socks5", "server": "127.0.0.1", "port": socks_a_addr.port() }
            },
            {
                "tag": "b",
                "protocol": { "type": "socks5", "server": "127.0.0.1", "port": socks_b_addr.port() }
            }
        ],
        "outbound_groups": [
            {
                "tag": "east",
                "type": "selector",
                "outbounds": ["b"],
                "default": "b"
            },
            {
                "tag": "root",
                "type": "selector",
                "outbounds": ["east->b", "east"],
                "default": "east->b"
            }
        ],
        "route": { "rules": [], "final": { "type": "direct" } },
        "api": {
            "dispatcher": {
                "webhook_timeout_ms": 3000,
                "retry_initial_delay_ms": 100,
                "retry_max_delay_ms": 200
            },
            "event_sinks": [{
                "type": "webhook",
                "tag": "delimiter-sink",
                "url": format!("https://127.0.0.1:{}/events", receiver_addr.port()),
                "events": ["engine.warning"],
                "allow_insecure": true,
                "detour": "root",
                "fallback_direct": false
            }]
        }
    })
    .to_string();

    let config = RuntimeConfig::parse(&raw).unwrap();
    let engine = Engine::new(config).unwrap();
    let proxy = Proxy::from_engine(engine.clone()).unwrap();
    let services = ApplicationServices::start_with_proxy_isolated(&proxy, None)
        .await
        .unwrap();
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy.clone())
        .with_config_apply_reconciler(services.clone());
    let running = proxy.spawn();
    running
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();

    let key_before = handle
        .detour_route_key("root")
        .expect("route key before switch");

    // 1. First POST uses outbound `east->b` (proxy A) over keep-alive.
    engine.emit_warning("delim-1", "first over east->b");
    let st1 = wait_for_sink_status(&services, "delimiter-sink", |s| s.total_delivered == 1).await;
    assert_eq!(socks_a.connects.load(Ordering::Acquire), 1);
    assert_eq!(socks_b.connects.load(Ordering::Acquire), 0);
    assert_eq!(socks_a.active.load(Ordering::Acquire), 1);
    assert_eq!(
        st1.egress.as_ref().and_then(|e| e.actual_egress.as_deref()),
        Some("east->b")
    );

    // 2. Switch selector `root` to `east` (which resolves to outbound `b`, proxy B).
    handle
        .execute_acknowledged(CommandRequest::PolicySelect(PolicySelectCommand {
            policy_tag: "root".to_owned(),
            target_tag: "east".to_owned(),
        }))
        .await
        .expect("switch root selector from east->b to east");

    let key_after = handle
        .detour_route_key("root")
        .expect("route key after switch");
    assert_ne!(
        key_before, key_after,
        "route key must not collide between [root, east->b] and [root, east, b]"
    );

    // 3. Second POST must drop the old `east->b` tunnel and dial `b` (proxy B).
    engine.emit_warning("delim-2", "second over east -> b");
    let st2 = wait_for_sink_status(&services, "delimiter-sink", |s| s.total_delivered == 2).await;
    assert_eq!(socks_a.connects.load(Ordering::Acquire), 1);
    assert_eq!(
        socks_b.connects.load(Ordering::Acquire),
        1,
        "switched selector must dial proxy B instead of reusing proxy A"
    );
    assert_eq!(
        st2.egress.as_ref().and_then(|e| e.actual_egress.as_deref()),
        Some("b")
    );
    assert_eq!(receiver_posts.load(Ordering::Acquire), 2);

    // 4. Verify the old keep-alive tunnel on proxy A is actually closed and released.
    tokio::time::timeout(Duration::from_secs(3), async {
        while socks_a.active.load(Ordering::Acquire) != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("old keep-alive tunnel through east->b must close after switching to east");
    assert_eq!(socks_b.active.load(Ordering::Acquire), 1);

    running.shutdown().await.unwrap();
    services.shutdown_status_monitor().await.unwrap();
    services.shutdown_dispatcher().await.unwrap();
    assert!(services.service_retirement_complete().await);
    socks_a_task.abort();
    socks_b_task.abort();
    receiver_task.abort();
}

#[tokio::test]
async fn webhook_detour_nested_relay_delimiter_tags_switch_without_collision_and_release_old_tunnel(
) {
    let (socks_a_addr, socks_a, socks_a_task) = spawn_tracked_socks5_proxy().await;
    let (socks_b_addr, socks_b, socks_b_task) = spawn_tracked_socks5_proxy().await;
    let (socks_c_addr, socks_c, socks_c_task) = spawn_tracked_socks5_proxy().await;
    let (receiver_addr, receiver_posts, receiver_task) =
        spawn_keep_alive_https_webhook_receiver().await;

    let raw = serde_json::json!({
        "outbounds": [
            {
                "tag": "region->b",
                "protocol": { "type": "socks5", "server": "127.0.0.1", "port": socks_a_addr.port() }
            },
            {
                "tag": "b",
                "protocol": { "type": "socks5", "server": "127.0.0.1", "port": socks_b_addr.port() }
            },
            {
                "tag": "socks-c",
                "protocol": { "type": "socks5", "server": "127.0.0.1", "port": socks_c_addr.port() }
            }
        ],
        "outbound_groups": [
            {
                "tag": "choice",
                "type": "selector",
                "outbounds": ["region->b", "region"],
                "default": "region->b"
            },
            {
                "tag": "region",
                "type": "selector",
                "outbounds": ["b", "socks-c"],
                "default": "b"
            },
            {
                "tag": "relay-chain",
                "type": "relay",
                "proxies": ["choice", "socks-c"]
            }
        ],
        "route": { "rules": [], "final": { "type": "direct" } },
        "api": {
            "dispatcher": {
                "webhook_timeout_ms": 3000,
                "retry_initial_delay_ms": 100,
                "retry_max_delay_ms": 200
            },
            "event_sinks": [{
                "type": "webhook",
                "tag": "relay-delim-sink",
                "url": format!("https://127.0.0.1:{}/events", receiver_addr.port()),
                "events": ["engine.warning"],
                "allow_insecure": true,
                "detour": "relay-chain",
                "fallback_direct": false
            }]
        }
    })
    .to_string();

    let config = RuntimeConfig::parse(&raw).unwrap();
    let engine = Engine::new(config).unwrap();
    let proxy = Proxy::from_engine(engine.clone()).unwrap();
    let services = ApplicationServices::start_with_proxy_isolated(&proxy, None)
        .await
        .unwrap();
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy.clone())
        .with_config_apply_reconciler(services.clone());
    let running = proxy.spawn();
    running
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();

    let key_before = handle
        .detour_route_key("relay-chain")
        .expect("relay route key before switch");

    engine.emit_warning("relay-delim-1", "first over region->b -> socks-c");
    wait_for_sink_status(&services, "relay-delim-sink", |s| s.total_delivered == 1).await;
    engine.emit_warning(
        "relay-delim-2",
        "second keep-alive over region->b -> socks-c",
    );
    wait_for_sink_status(&services, "relay-delim-sink", |s| s.total_delivered == 2).await;
    assert_eq!(socks_a.connects.load(Ordering::Acquire), 1);
    assert_eq!(socks_b.connects.load(Ordering::Acquire), 0);
    assert_eq!(socks_c.connects.load(Ordering::Acquire), 1);
    assert_eq!(socks_a.active.load(Ordering::Acquire), 1);

    handle
        .execute_acknowledged(CommandRequest::PolicySelect(PolicySelectCommand {
            policy_tag: "choice".to_owned(),
            target_tag: "region".to_owned(),
        }))
        .await
        .expect("switch choice from region->b to region");

    let key_after = handle
        .detour_route_key("relay-chain")
        .expect("relay route key after switch");
    assert_ne!(
        key_before, key_after,
        "relay route key must not collide between [relay-chain, choice, region->b, socks-c] and [relay-chain, choice, region, b, socks-c]"
    );

    engine.emit_warning("relay-delim-3", "third over region -> b -> socks-c");
    wait_for_sink_status(&services, "relay-delim-sink", |s| s.total_delivered == 3).await;
    assert_eq!(socks_a.connects.load(Ordering::Acquire), 1);
    assert_eq!(socks_b.connects.load(Ordering::Acquire), 1);
    assert_eq!(socks_c.connects.load(Ordering::Acquire), 2);
    assert_eq!(receiver_posts.load(Ordering::Acquire), 3);

    tokio::time::timeout(Duration::from_secs(3), async {
        while socks_a.active.load(Ordering::Acquire) != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect(
        "old relay keep-alive tunnel through region->b must close on next delivery after switch",
    );
    assert_eq!(socks_b.active.load(Ordering::Acquire), 1);

    running.shutdown().await.unwrap();
    services.shutdown_status_monitor().await.unwrap();
    services.shutdown_dispatcher().await.unwrap();
    assert!(services.service_retirement_complete().await);
    socks_a_task.abort();
    socks_b_task.abort();
    socks_c_task.abort();
    receiver_task.abort();
}

#[tokio::test]
async fn webhook_detour_relay_direct_prefix_delivers_while_non_first_direct_configs_fail_parse() {
    let (socks_a_addr, socks_a, socks_a_task) = spawn_tracked_socks5_proxy().await;
    let (socks_b_addr, _socks_b, socks_b_task) = spawn_tracked_socks5_proxy().await;
    let (receiver_addr, receiver_posts, receiver_task) =
        spawn_keep_alive_https_webhook_receiver().await;

    let base_outbounds = serde_json::json!([
        {
            "tag": "d",
            "protocol": { "type": "direct" }
        },
        {
            "tag": "a",
            "protocol": { "type": "socks5", "server": "127.0.0.1", "port": socks_a_addr.port() }
        },
        {
            "tag": "b",
            "protocol": { "type": "socks5", "server": "127.0.0.1", "port": socks_b_addr.port() }
        }
    ]);

    // 1. relay=[a, d] and relay=[a, selector(b, d)] must be rejected before runtime activation.
    for (label, groups, detour) in [
        (
            "relay=[a,d]",
            serde_json::json!([{ "tag": "bad-direct-tail", "type": "relay", "proxies": ["a", "d"] }]),
            "bad-direct-tail",
        ),
        (
            "relay=[a,selector(b,d)]",
            serde_json::json!([
                { "tag": "tail", "type": "selector", "outbounds": ["b", "d"], "default": "b" },
                { "tag": "bad-sel-tail", "type": "relay", "proxies": ["a", "tail"] }
            ]),
            "bad-sel-tail",
        ),
    ] {
        let invalid = serde_json::json!({
            "outbounds": base_outbounds,
            "outbound_groups": groups,
            "route": { "rules": [], "final": { "type": "direct" } },
            "api": {
                "event_sinks": [{
                    "type": "webhook",
                    "tag": "bad-relay-sink",
                    "url": format!("https://127.0.0.1:{}/events", receiver_addr.port()),
                    "events": ["engine.warning"],
                    "allow_insecure": true,
                    "detour": detour,
                    "fallback_direct": true
                }]
            }
        })
        .to_string();
        let err = RuntimeConfig::parse(&invalid)
            .expect_err(&format!("{label} must be rejected at config validation"));
        assert!(err.to_string().contains("non-first hop"), "{label}: {err}");
    }

    // 2. relay=[d, a] (valid direct prefix) parses and delivers real HTTPS POST over proxy `a`.
    let valid = serde_json::json!({
        "outbounds": base_outbounds,
        "outbound_groups": [
            { "tag": "relay-prefix", "type": "relay", "proxies": ["d", "a"] },
            { "tag": "unused-business-relay", "type": "relay", "proxies": ["a", "d"] }
        ],
        "route": { "rules": [], "final": { "type": "direct" } },
        "api": {
            "dispatcher": {
                "webhook_timeout_ms": 3000,
                "retry_initial_delay_ms": 100,
                "retry_max_delay_ms": 200
            },
            "event_sinks": [{
                "type": "webhook",
                "tag": "direct-prefix-sink",
                "url": format!("https://127.0.0.1:{}/events", receiver_addr.port()),
                "events": ["engine.warning"],
                "allow_insecure": true,
                "detour": "relay-prefix",
                "fallback_direct": true
            }]
        }
    })
    .to_string();

    let config =
        RuntimeConfig::parse(&valid).expect("relay=[d,a] with unused business relay must parse");
    let engine = Engine::new(config).unwrap();
    let proxy = Proxy::from_engine(engine.clone()).unwrap();
    let services = ApplicationServices::start_with_proxy_isolated(&proxy, None)
        .await
        .unwrap();
    let running = proxy.spawn();
    running
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();

    engine.emit_warning("direct-prefix-1", "first over relay=[d,a]");
    let st1 =
        wait_for_sink_status(&services, "direct-prefix-sink", |s| s.total_delivered == 1).await;
    assert_eq!(socks_a.connects.load(Ordering::Acquire), 1);
    assert_eq!(receiver_posts.load(Ordering::Acquire), 1);
    let eg1 = st1.egress.as_ref().expect("egress status");
    assert_eq!(eg1.actual_egress.as_deref(), Some("a"));
    assert_eq!(eg1.fallback_active, Some(false));

    running.shutdown().await.unwrap();
    services.shutdown_status_monitor().await.unwrap();
    services.shutdown_dispatcher().await.unwrap();
    assert!(services.service_retirement_complete().await);
    socks_a_task.abort();
    socks_b_task.abort();
    receiver_task.abort();
}

#[tokio::test]
async fn webhook_detour_selector_switching_between_fallback_pools_clears_direct_backoff() {
    let (auth_addr, auth_attempts, auth_task) = spawn_rejecting_auth_socks5_proxy().await;
    let (good_addr, good_tunnels, good_task) = spawn_tracked_socks5_proxy().await;
    let (receiver_addr, receiver_posts, receiver_task) =
        spawn_keep_alive_https_webhook_receiver().await;

    // Two closed loopback ports for unreachable `down` and `down2` proxies.
    let down_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let down2_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };

    let raw = serde_json::json!({
        "outbounds": [
            {
                "tag": "down",
                "protocol": { "type": "socks5", "server": "127.0.0.1", "port": down_port }
            },
            {
                "tag": "down2",
                "protocol": { "type": "socks5", "server": "127.0.0.1", "port": down2_port }
            },
            {
                "tag": "auth",
                "protocol": {
                    "type": "socks5",
                    "server": "127.0.0.1",
                    "port": auth_addr.port(),
                    "username": "operator",
                    "password": "wrong-password"
                }
            },
            {
                "tag": "good",
                "protocol": { "type": "socks5", "server": "127.0.0.1", "port": good_addr.port() }
            }
        ],
        "outbound_groups": [
            { "tag": "offline", "type": "fallback", "outbounds": ["down", "down2"] },
            { "tag": "refused", "type": "fallback", "outbounds": ["auth", "down"] },
            { "tag": "online", "type": "fallback", "outbounds": ["good", "down"] },
            {
                "tag": "pick",
                "type": "selector",
                "outbounds": ["offline", "refused", "online", "good"],
                "default": "offline"
            }
        ],
        "route": { "rules": [], "final": { "type": "direct" } },
        "api": {
            "dispatcher": {
                "webhook_timeout_ms": 3000,
                "retry_initial_delay_ms": 30000,
                "retry_max_delay_ms": 30000,
                "max_retry_attempts": 1
            },
            "event_sinks": [{
                "type": "webhook",
                "tag": "pool-switch-sink",
                "url": format!("https://127.0.0.1:{}/events", receiver_addr.port()),
                "events": ["engine.warning"],
                "allow_insecure": true,
                "detour": "pick",
                "fallback_direct": true
            }]
        }
    })
    .to_string();

    let config = RuntimeConfig::parse(&raw).unwrap();
    let engine = Engine::new(config).unwrap();
    let proxy = Proxy::from_engine(engine.clone()).unwrap();
    let services = ApplicationServices::start_with_proxy_isolated(&proxy, None)
        .await
        .unwrap();
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy.clone())
        .with_config_apply_reconciler(services.clone());
    let running = proxy.spawn();
    running
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();

    // Deterministic route_key remains None for candidate pools, while route_state
    // provides a non-poolable fingerprint for route-change detection.
    assert_eq!(handle.detour_route_key("pick"), None);
    let state_offline = handle
        .detour_route_state("pick")
        .expect("route state for offline pool");
    assert!(!state_offline.poolable);

    // 1. `offline` fallback pool fails -> explicit direct fallback delivers POST #1 and enters 30s backoff.
    engine.emit_warning("pool-1", "offline triggers direct fallback");
    let st1 = wait_for_sink_status(&services, "pool-switch-sink", |s| s.total_delivered == 1).await;
    assert_eq!(auth_attempts.load(Ordering::Acquire), 0);
    assert_eq!(good_tunnels.connects.load(Ordering::Acquire), 0);
    assert_eq!(receiver_posts.load(Ordering::Acquire), 1);
    assert_eq!(
        st1.egress.as_ref().and_then(|e| e.actual_egress.as_deref()),
        Some("direct")
    );
    assert_eq!(
        st1.egress.as_ref().and_then(|e| e.fallback_active),
        Some(true)
    );

    // 2. Staying on `offline` during 30s backoff keeps using direct fallback without re-probing.
    engine.emit_warning("pool-2", "still offline during backoff");
    let st2 = wait_for_sink_status(&services, "pool-switch-sink", |s| s.total_delivered == 2).await;
    assert_eq!(auth_attempts.load(Ordering::Acquire), 0);
    assert_eq!(good_tunnels.connects.load(Ordering::Acquire), 0);
    assert_eq!(receiver_posts.load(Ordering::Acquire), 2);
    assert_eq!(
        st2.egress.as_ref().and_then(|e| e.actual_egress.as_deref()),
        Some("direct")
    );
    assert_eq!(
        st2.egress.as_ref().and_then(|e| e.fallback_active),
        Some(true)
    );

    // 3. During 30s backoff, switch `pick` via PolicySelect to `refused=[auth, down]`.
    //    Must clear old pool's direct backoff, try `refused`, observe auth rejection, and fail closed (no POST).
    handle
        .execute_acknowledged(CommandRequest::PolicySelect(PolicySelectCommand {
            policy_tag: "pick".to_owned(),
            target_tag: "refused".to_owned(),
        }))
        .await
        .expect("PolicySelect pick -> refused");
    let state_refused = handle
        .detour_route_state("pick")
        .expect("route state for refused pool");
    assert!(!state_refused.poolable);
    assert_ne!(state_offline.route_key, state_refused.route_key);

    engine.emit_warning("pool-3", "refused must reject without direct fallback");
    let st3 = wait_for_sink_status(&services, "pool-switch-sink", |s| s.total_failed == 1).await;
    assert_eq!(
        auth_attempts.load(Ordering::Acquire),
        1,
        "switching to refused pool during backoff must probe auth proxy"
    );
    assert_eq!(good_tunnels.connects.load(Ordering::Acquire), 0);
    assert_eq!(
        receiver_posts.load(Ordering::Acquire),
        2,
        "auth rejection in refused pool must not fall back to direct HTTPS POST"
    );
    assert_eq!(st3.total_delivered, 2);
    assert_eq!(
        st3.egress.as_ref().and_then(|e| e.actual_egress.as_deref()),
        None
    );
    assert_eq!(
        st3.egress.as_ref().and_then(|e| e.fallback_active),
        Some(false)
    );

    // 4. Switch `pick` via PolicySelect to `online=[good, down]`.
    //    Must try `online` and deliver over `good` (tunnel 0 -> 1, POST 2 -> 3).
    handle
        .execute_acknowledged(CommandRequest::PolicySelect(PolicySelectCommand {
            policy_tag: "pick".to_owned(),
            target_tag: "online".to_owned(),
        }))
        .await
        .expect("PolicySelect pick -> online");
    let state_online = handle
        .detour_route_state("pick")
        .expect("route state for online pool");
    assert!(!state_online.poolable);
    assert_ne!(state_refused.route_key, state_online.route_key);

    engine.emit_warning("pool-4", "online delivers over good proxy");
    let st4 = wait_for_sink_status(&services, "pool-switch-sink", |s| s.total_delivered == 3).await;
    assert_eq!(auth_attempts.load(Ordering::Acquire), 1);
    assert_eq!(good_tunnels.connects.load(Ordering::Acquire), 1);
    assert_eq!(receiver_posts.load(Ordering::Acquire), 3);
    assert_eq!(
        st4.egress.as_ref().and_then(|e| e.actual_egress.as_deref()),
        Some("good")
    );
    assert_eq!(
        st4.egress.as_ref().and_then(|e| e.fallback_active),
        Some(false)
    );

    // 5. Another delivery on non-poolable `online` dials a fresh tunnel rather than pooling.
    engine.emit_warning("pool-5", "second delivery over non-poolable online");
    let st5 = wait_for_sink_status(&services, "pool-switch-sink", |s| s.total_delivered == 4).await;
    assert_eq!(good_tunnels.connects.load(Ordering::Acquire), 2);
    assert_eq!(receiver_posts.load(Ordering::Acquire), 4);
    assert_eq!(
        st5.egress.as_ref().and_then(|e| e.actual_egress.as_deref()),
        Some("good")
    );

    running.shutdown().await.unwrap();
    services.shutdown_status_monitor().await.unwrap();
    services.shutdown_dispatcher().await.unwrap();
    assert!(services.service_retirement_complete().await);
    auth_task.abort();
    good_task.abort();
    receiver_task.abort();
}

#[tokio::test]
async fn webhook_detour_nested_urltest_and_loadbalance_switches_reset_backoff_and_preserve_round_robin(
) {
    let (good_a_addr, good_a, good_a_task) = spawn_tracked_socks5_proxy().await;
    let (good_b_addr, good_b, good_b_task) = spawn_tracked_socks5_proxy().await;
    let (receiver_addr, receiver_posts, receiver_task) =
        spawn_keep_alive_https_webhook_receiver().await;

    let down_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let down2_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };

    let raw = serde_json::json!({
        "outbounds": [
            {
                "tag": "down",
                "protocol": { "type": "socks5", "server": "127.0.0.1", "port": down_port }
            },
            {
                "tag": "down2",
                "protocol": { "type": "socks5", "server": "127.0.0.1", "port": down2_port }
            },
            {
                "tag": "good-a",
                "protocol": { "type": "socks5", "server": "127.0.0.1", "port": good_a_addr.port() }
            },
            {
                "tag": "good-b",
                "protocol": { "type": "socks5", "server": "127.0.0.1", "port": good_b_addr.port() }
            }
        ],
        "outbound_groups": [
            {
                "tag": "inner-sel",
                "type": "selector",
                "outbounds": ["down2", "good-a"],
                "default": "down2"
            },
            {
                "tag": "lb-nested",
                "type": "load_balance",
                "outbounds": ["inner-sel", "down"],
                "strategy": "round_robin"
            },
            {
                "tag": "lb-healthy",
                "type": "load_balance",
                "outbounds": ["good-a", "good-b"],
                "strategy": "round_robin"
            },
            {
                "tag": "ut-root",
                "type": "url_test",
                "outbounds": ["lb-nested", "lb-healthy"],
                "url": format!("http://127.0.0.1:{down_port}/probe"),
                "interval_seconds": 300,
                "tolerance_ms": 50
            }
        ],
        "route": { "rules": [], "final": { "type": "direct" } },
        "api": {
            "dispatcher": {
                "webhook_timeout_ms": 3000,
                "retry_initial_delay_ms": 30000,
                "retry_max_delay_ms": 30000,
                "max_retry_attempts": 1
            },
            "event_sinks": [{
                "type": "webhook",
                "tag": "nested-lb-sink",
                "url": format!("https://127.0.0.1:{}/events", receiver_addr.port()),
                "events": ["engine.warning"],
                "allow_insecure": true,
                "detour": "ut-root",
                "fallback_direct": true
            }]
        }
    })
    .to_string();

    let config = RuntimeConfig::parse(&raw).unwrap();
    let engine = Engine::new(config).unwrap();
    let proxy = Proxy::from_engine(engine.clone()).unwrap();
    let services = ApplicationServices::start_with_proxy_isolated(&proxy, None)
        .await
        .unwrap();
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy.clone())
        .with_config_apply_reconciler(services.clone());
    let running = proxy.spawn();
    running
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();

    // 1. Initially `ut-root -> lb-nested(inner-sel=down2, down)`: fails -> direct fallback -> 30s backoff.
    engine.emit_warning("nested-1", "initial offline nested lb");
    let st1 = wait_for_sink_status(&services, "nested-lb-sink", |s| s.total_delivered == 1).await;
    assert_eq!(good_a.connects.load(Ordering::Acquire), 0);
    assert_eq!(good_b.connects.load(Ordering::Acquire), 0);
    assert_eq!(
        st1.egress.as_ref().and_then(|e| e.actual_egress.as_deref()),
        Some("direct")
    );
    assert_eq!(
        st1.egress.as_ref().and_then(|e| e.fallback_active),
        Some(true)
    );

    // 2. Switch `inner-sel` (nested INSIDE `load_balance` inside `url_test`) to `good-a` during backoff.
    //    Route state must detect the nested switch, clear backoff, and deliver via `good-a`.
    handle
        .execute_acknowledged(CommandRequest::PolicySelect(PolicySelectCommand {
            policy_tag: "inner-sel".to_owned(),
            target_tag: "good-a".to_owned(),
        }))
        .await
        .expect("PolicySelect inner-sel -> good-a");
    engine.emit_warning("nested-2", "nested selector switch clears backoff");
    let st2 = wait_for_sink_status(&services, "nested-lb-sink", |s| s.total_delivered == 2).await;
    assert_eq!(good_a.connects.load(Ordering::Acquire), 1);
    assert_eq!(good_b.connects.load(Ordering::Acquire), 0);
    assert_eq!(
        st2.egress.as_ref().and_then(|e| e.actual_egress.as_deref()),
        Some("good-a")
    );
    assert_eq!(
        st2.egress.as_ref().and_then(|e| e.fallback_active),
        Some(false)
    );

    // 3. Switch `inner-sel` back to `down2` -> fails -> re-enters 30s direct fallback backoff.
    handle
        .execute_acknowledged(CommandRequest::PolicySelect(PolicySelectCommand {
            policy_tag: "inner-sel".to_owned(),
            target_tag: "down2".to_owned(),
        }))
        .await
        .expect("PolicySelect inner-sel -> down2");
    engine.emit_warning("nested-3", "re-enter direct backoff on offline nested lb");
    let st3 = wait_for_sink_status(&services, "nested-lb-sink", |s| s.total_delivered == 3).await;
    assert_eq!(
        st3.egress.as_ref().and_then(|e| e.actual_egress.as_deref()),
        Some("direct")
    );
    assert_eq!(
        st3.egress.as_ref().and_then(|e| e.fallback_active),
        Some(true)
    );

    // 4. During 30s backoff, switch `ut-root` (`url_test`) to `lb-healthy = load_balance(good-a, good-b, round_robin)`.
    //    Must clear backoff immediately AND preserve round-robin sequence `good-a -> good-b -> good-a`.
    {
        let snap = engine.runtime_snapshot();
        let ut_id = snap.plan().target_id("ut-root").unwrap();
        let lb_healthy_id = snap.plan().target_id("lb-healthy").unwrap();
        let selection = snap
            .plan()
            .target(ut_id)
            .unwrap()
            .as_urltest()
            .unwrap()
            .select(None, &[(lb_healthy_id, 10)]);
        snap.update_urltest_state(ut_id, lb_healthy_id, Some(10), Vec::new(), selection);
    }

    // Call detour_route_state several times first to confirm fingerprinting does NOT advance round-robin.
    let rr_state = handle
        .detour_route_state("ut-root")
        .expect("route state for ut-root -> lb-healthy");
    assert!(!rr_state.poolable);
    assert_eq!(handle.detour_route_state("ut-root"), Some(rr_state.clone()));
    assert_eq!(handle.detour_route_state("ut-root"), Some(rr_state));

    let a_before_rr = good_a.connects.load(Ordering::Acquire);
    let b_before_rr = good_b.connects.load(Ordering::Acquire);

    engine.emit_warning("nested-4", "rr pick 0");
    let st4 = wait_for_sink_status(&services, "nested-lb-sink", |s| s.total_delivered == 4).await;
    let first_rr = st4
        .egress
        .as_ref()
        .and_then(|e| e.actual_egress.as_deref())
        .expect("first rr egress")
        .to_owned();
    assert!(
        first_rr == "good-a" || first_rr == "good-b",
        "unexpected first rr egress: {first_rr}"
    );
    assert_eq!(
        st4.egress.as_ref().and_then(|e| e.fallback_active),
        Some(false)
    );
    let second_expected = if first_rr == "good-a" {
        "good-b"
    } else {
        "good-a"
    };

    engine.emit_warning("nested-5", "rr pick 1");
    let st5 = wait_for_sink_status(&services, "nested-lb-sink", |s| s.total_delivered == 5).await;
    assert_eq!(
        st5.egress.as_ref().and_then(|e| e.actual_egress.as_deref()),
        Some(second_expected),
        "second delivery on round_robin load_balance must alternate to the other peer"
    );

    engine.emit_warning("nested-6", "rr pick 2");
    let st6 = wait_for_sink_status(&services, "nested-lb-sink", |s| s.total_delivered == 6).await;
    assert_eq!(
        st6.egress.as_ref().and_then(|e| e.actual_egress.as_deref()),
        Some(first_rr.as_str()),
        "third delivery on round_robin load_balance must wrap back to the first peer"
    );
    let a_delta = good_a.connects.load(Ordering::Acquire) - a_before_rr;
    let b_delta = good_b.connects.load(Ordering::Acquire) - b_before_rr;
    assert_eq!(
        a_delta + b_delta,
        3,
        "three round-robin deliveries must open exactly three fresh tunnels"
    );
    assert!(
        (a_delta == 2 && b_delta == 1) || (a_delta == 1 && b_delta == 2),
        "round-robin deliveries must distribute 2/1 across good-a and good-b, got a={a_delta}, b={b_delta}"
    );
    assert_eq!(receiver_posts.load(Ordering::Acquire), 6);

    running.shutdown().await.unwrap();
    services.shutdown_status_monitor().await.unwrap();
    services.shutdown_dispatcher().await.unwrap();
    assert!(services.service_retirement_complete().await);
    good_a_task.abort();
    good_b_task.abort();
    receiver_task.abort();
}

#[tokio::test]
async fn webhook_detour_cold_start_and_lost_ack_restart_wait_for_proxy_readiness() {
    let (socks_addr, socks_connects, socks_task) = spawn_socks5_proxy().await;

    // Self-signed HTTPS receiver: drops POST #1 without ACK, then returns 204 for all later POSTs.
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .unwrap();
    let cert = certified.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
    let server_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key.into())
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let receiver_addr = listener.local_addr().unwrap();
    let received_bodies: Arc<std::sync::Mutex<Vec<String>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let received_bodies_clone = received_bodies.clone();
    let receiver_task = tokio::spawn(async move {
        let mut seen = 0usize;
        while let Ok((tcp, _)) = listener.accept().await {
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                continue;
            };
            if let Some(req) = read_https_request(&mut tls).await {
                seen += 1;
                if let Some((_, body)) = req.split_once("\r\n\r\n") {
                    received_bodies_clone.lock().unwrap().push(body.to_owned());
                }
                if seen > 1 {
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                }
            }
        }
    });

    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("config.json");
    let outbox_path = directory.path().join("outbox.jsonl");
    let dead_letter_path = directory.path().join("dead-letter.jsonl");

    let cfg = serde_json::json!({
        "outbounds": [{
            "tag": "primary",
            "protocol": { "type": "socks5", "server": "127.0.0.1", "port": socks_addr.port() }
        }],
        "outbound_groups": [{
            "tag": "pick",
            "type": "selector",
            "outbounds": ["primary"],
            "default": "primary"
        }],
        "route": { "rules": [], "final": { "type": "direct" } },
        "api": {
            "outbox_path": outbox_path.display().to_string(),
            "dead_letter_path": dead_letter_path.display().to_string(),
            "dispatcher": {
                "max_retry_attempts": 1,
                "exhausted_delivery_policy": "dead_letter",
                "retry_initial_delay_ms": 15000,
                "retry_max_delay_ms": 15000,
                "webhook_timeout_ms": 3000,
                "outbox_min_free_bytes": 1,
                "outbox_min_free_percent": 1
            },
            "event_sinks": [{
                "type": "webhook",
                "tag": "zboard-telemetry",
                "url": format!("https://127.0.0.1:{}/api/zero/events", receiver_addr.port()),
                "events": ["engine.warning"],
                "allow_insecure": true,
                "detour": "pick",
                "fallback_direct": false
            }]
        }
    });
    std::fs::write(&config_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();

    // Process 1: cold-start emits warning BEFORE proxy.spawn(); must wait for proxy readiness,
    // then attempt once through SOCKS5 -> receiver drops ACK -> total_failed=1, unacked_count=1.
    let initial_1 =
        zero_runtime::configuration::ConfigurationSource::load_document(&config_path).unwrap();
    let engine_1 = Engine::new_with_config_path(initial_1, &config_path).unwrap();
    let proxy_1 = Proxy::from_engine(engine_1.clone()).unwrap();
    let services_1 = ApplicationServices::start_with_proxy_isolated(&proxy_1, None)
        .await
        .unwrap();
    engine_1.emit_warning("cold-start-1", "emitted before proxy startup");
    tokio::time::sleep(Duration::from_millis(120)).await;
    {
        let state = services_1.state.lock().await;
        let st = state
            .dispatcher
            .as_ref()
            .unwrap()
            .sink_status()
            .into_iter()
            .find(|s| s.name == "zboard-telemetry")
            .unwrap();
        assert_eq!(
            st.total_failed, 0,
            "cold-start wait before proxy.spawn() must not count as a failed delivery"
        );
        assert_eq!(st.backlog.map(|b| b.unacked_count), Some(1));
    }
    let running_1 = proxy_1.spawn();
    running_1
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    let st1 = wait_for_sink_status(&services_1, "zboard-telemetry", |s| {
        s.total_failed == 1 && s.backlog.is_some_and(|b| b.unacked_count == 1)
    })
    .await;
    assert_eq!(st1.total_delivered, 0);
    assert_eq!(socks_connects.load(Ordering::Acquire), 1);

    // Shut down Process 1 during its 15s retry backoff.
    running_1.shutdown().await.unwrap();
    services_1.shutdown_status_monitor().await.unwrap();
    services_1.shutdown_dispatcher().await.unwrap();
    assert!(services_1.service_retirement_complete().await);
    assert!(
        std::fs::read_to_string(&dead_letter_path)
            .unwrap_or_default()
            .trim()
            .is_empty(),
        "Process 1 must not dead-letter before retry is attempted"
    );

    // Process 2: starts ApplicationServices BEFORE proxy.spawn() (just like run.rs:151 vs :284).
    // Even if proxy startup is delayed 150ms, Process 2 must wait instead of failing with
    // StalePlan and dead-lettering the recovered attempts=1 event.
    let initial_2 =
        zero_runtime::configuration::ConfigurationSource::load_document(&config_path).unwrap();
    let engine_2 = Engine::new_with_config_path(initial_2, &config_path).unwrap();
    let proxy_2 = Proxy::from_engine(engine_2.clone()).unwrap();
    let services_2 = ApplicationServices::start_with_proxy_isolated(&proxy_2, None)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    {
        let state = services_2.state.lock().await;
        let st = state
            .dispatcher
            .as_ref()
            .unwrap()
            .sink_status()
            .into_iter()
            .find(|s| s.name == "zboard-telemetry")
            .unwrap();
        assert_eq!(
            st.total_failed, 0,
            "restarted dispatcher must wait for proxy readiness without burning attempts"
        );
        assert_eq!(st.backlog.map(|b| b.unacked_count), Some(1));
    }
    assert!(
        std::fs::read_to_string(&dead_letter_path)
            .unwrap_or_default()
            .trim()
            .is_empty(),
        "dead-letter must remain empty while waiting for proxy startup"
    );

    let running_2 = proxy_2.spawn();
    running_2
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    let st2 = wait_for_sink_status(&services_2, "zboard-telemetry", |s| {
        s.total_delivered == 1 && s.backlog.is_some_and(|b| b.unacked_count == 0)
    })
    .await;
    assert_eq!(st2.total_failed, 0);
    assert_eq!(
        st2.egress.as_ref().and_then(|e| e.actual_egress.as_deref()),
        Some("primary")
    );
    assert_eq!(
        st2.egress.as_ref().and_then(|e| e.fallback_active),
        Some(false)
    );
    assert_eq!(socks_connects.load(Ordering::Acquire), 2);
    assert!(
        std::fs::read_to_string(&dead_letter_path)
            .unwrap_or_default()
            .trim()
            .is_empty(),
        "dead-letter must remain empty after recovered delivery succeeds"
    );

    let bodies = received_bodies.lock().unwrap().clone();
    assert_eq!(
        bodies.len(),
        2,
        "receiver must observe original POST + retry POST"
    );
    let first_event: serde_json::Value = serde_json::from_str(&bodies[0]).unwrap();
    let retry_event: serde_json::Value = serde_json::from_str(&bodies[1]).unwrap();
    assert_eq!(
        first_event["event_id"], retry_event["event_id"],
        "restarted delivery must resend the exact original event_id"
    );

    running_2.shutdown().await.unwrap();
    services_2.shutdown_status_monitor().await.unwrap();
    services_2.shutdown_dispatcher().await.unwrap();
    assert!(services_2.service_retirement_complete().await);
    socks_task.abort();
    receiver_task.abort();
}
