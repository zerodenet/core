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
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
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
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let status = {
                let state = services.state.lock().await;
                state
                    .dispatcher
                    .as_ref()
                    .map(|d| d.sink_status())
                    .unwrap_or_default()
            };
            if let Some(found) = status.into_iter().find(|s| s.name == sink && predicate(s)) {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("timed out waiting for expected webhook sink status")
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
                    "url": format!("https://localhost:{}/events", receiver_addr.port()),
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
