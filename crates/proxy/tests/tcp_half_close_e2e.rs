//! End-to-end TCP half-close delayed post-EOF response regression tests (#163).

#![cfg(all(feature = "socks5", feature = "shadowsocks"))]

use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use crate::support::{free_port, spawn_engine, wait_for, wait_for_listener};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;
use zero_config::RuntimeConfig;
use zero_core::Address;
use zero_engine::RouteDecision;
use zero_proxy::Proxy;

const TEST_TIMEOUT: Duration = Duration::from_secs(15);

async fn socks5_connect(proxy_port: u16, target_port: u16) -> TcpStream {
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("connect socks5 inbound");
    client
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("write socks5 greeting");
    let mut method = [0_u8; 2];
    client
        .read_exact(&mut method)
        .await
        .expect("read socks5 method");
    assert_eq!(method, [0x05, 0x00]);

    let mut connect = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    connect.extend_from_slice(&target_port.to_be_bytes());
    client
        .write_all(&connect)
        .await
        .expect("write socks5 connect");
    let mut reply = [0_u8; 10];
    client
        .read_exact(&mut reply)
        .await
        .expect("read socks5 reply");
    assert_eq!(reply[0], 0x05);
    assert_eq!(reply[1], 0x00, "socks5 connect must succeed");
    client
}

async fn assert_no_early_bytes(stream: &mut TcpStream) {
    tokio::time::sleep(Duration::from_millis(25)).await;
    let mut peek = [0_u8; 1];
    let read = stream.read(&mut peek);
    tokio::pin!(read);
    let polled = std::future::poll_fn(|cx| Poll::Ready(read.as_mut().poll(cx))).await;
    assert!(
        polled.is_pending(),
        "client must not receive any bytes before controlled target confirms EOF and releases reply"
    );
}

async fn spawn_shadowsocks_chain(
    cipher: &str,
    password: &str,
) -> (u16, zero_proxy::RunningProxy, zero_proxy::RunningProxy) {
    let ss_port = free_port();
    let socks_port = free_port();

    let server_config = RuntimeConfig::parse(
        &serde_json::json!({
            "inbounds": [{
                "tag": "ss-in",
                "listen": { "address": "127.0.0.1", "port": ss_port },
                "protocol": {
                    "type": "shadowsocks",
                    "cipher": cipher,
                    "password": password
                }
            }],
            "route": { "rules": [], "final": { "type": "direct" } }
        })
        .to_string(),
    )
    .expect("parse ss server config");
    let server_running = spawn_engine(Proxy::new(server_config).expect("build ss server"));
    wait_for_listener(ss_port).await;

    let client_config = RuntimeConfig::parse(
        &serde_json::json!({
            "inbounds": [{
                "tag": "socks-in",
                "listen": { "address": "127.0.0.1", "port": socks_port },
                "protocol": { "type": "socks5" }
            }],
            "outbounds": [{
                "tag": "ss-out",
                "protocol": {
                    "type": "shadowsocks",
                    "server": "127.0.0.1",
                    "port": ss_port,
                    "cipher": cipher,
                    "password": password
                }
            }],
            "route": {
                "rules": [],
                "final": { "type": "route", "outbound": "ss-out" }
            }
        })
        .to_string(),
    )
    .expect("parse socks->ss client config");
    let client_running = spawn_engine(Proxy::new(client_config).expect("build socks->ss client"));
    wait_for_listener(socks_port).await;

    (socks_port, client_running, server_running)
}

#[tokio::test]
async fn socks5_to_shadowsocks_immediate_half_close_delivers_eof_gated_response() {
    timeout(
        TEST_TIMEOUT,
        Box::pin(run_socks5_to_shadowsocks_immediate_half_close()),
    )
    .await
    .expect("immediate half-close E2E timed out");
}

async fn run_socks5_to_shadowsocks_immediate_half_close() {
    for (cipher, password) in [
        ("aes-256-gcm", "legacy-half-close-secret"),
        ("2022-blake3-aes-128-gcm", "MDEyMzQ1Njc4OWFiY2RlZg=="),
    ] {
        let (socks_port, client_running, server_running) =
            spawn_shadowsocks_chain(cipher, password).await;

        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target.local_addr().unwrap().port();
        let request_payload = format!("immediate-half-close-request:{cipher}").into_bytes();
        let expected_reply: Vec<u8> = format!("eof-gated-reply:{cipher}:")
            .into_bytes()
            .into_iter()
            .chain((0..24 * 1024).map(|idx| (idx % 251) as u8))
            .collect();

        let (eof_observed_tx, eof_observed_rx) = oneshot::channel();
        let (release_reply_tx, release_reply_rx) = oneshot::channel();
        let expected_req = request_payload.clone();
        let reply_for_target = expected_reply.clone();
        let target_task = tokio::spawn(async move {
            let (mut socket, _) = target.accept().await.unwrap();
            let mut received = Vec::new();
            socket.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, expected_req);
            eof_observed_tx.send(()).unwrap();
            release_reply_rx.await.unwrap();
            for chunk in reply_for_target.chunks(4096) {
                socket.write_all(chunk).await.unwrap();
            }
            socket.flush().await.unwrap();
            socket.shutdown().await.unwrap();
        });

        let mut client = socks5_connect(socks_port, target_port).await;
        client.write_all(&request_payload).await.unwrap();
        client.flush().await.unwrap();
        client.shutdown().await.unwrap();

        eof_observed_rx
            .await
            .expect("target must observe client EOF");
        assert_no_early_bytes(&mut client).await;
        release_reply_tx.send(()).unwrap();

        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(
            response, expected_reply,
            "{cipher}: client must receive complete post-EOF response on same connection"
        );

        target_task.await.unwrap();
        client_running.shutdown().await.unwrap();
        server_running.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn socks5_to_shadowsocks_bidirectional_then_half_close_delivers_eof_gated_response() {
    timeout(
        TEST_TIMEOUT,
        Box::pin(run_socks5_to_shadowsocks_bidirectional_then_half_close()),
    )
    .await
    .expect("bidirectional then half-close E2E timed out");
}

async fn run_socks5_to_shadowsocks_bidirectional_then_half_close() {
    for (cipher, password) in [
        ("aes-256-gcm", "legacy-bidir-secret"),
        ("2022-blake3-aes-128-gcm", "MDEyMzQ1Njc4OWFiY2RlZg=="),
    ] {
        let (socks_port, client_running, server_running) =
            spawn_shadowsocks_chain(cipher, password).await;

        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target.local_addr().unwrap().port();
        let phase1_req = b"bidir-phase-1-ping";
        let phase1_ack = b"bidir-phase-1-pong";
        let phase2_req = format!("bidir-phase-2-final:{cipher}").into_bytes();
        let phase2_reply = format!("bidir-phase-2-after-eof-reply:{cipher}").into_bytes();

        let (eof_observed_tx, eof_observed_rx) = oneshot::channel();
        let (release_reply_tx, release_reply_rx) = oneshot::channel();
        let expected_phase2 = phase2_req.clone();
        let reply_phase2 = phase2_reply.clone();
        let target_task = tokio::spawn(async move {
            let (mut socket, _) = target.accept().await.unwrap();
            let mut first = [0_u8; 18];
            socket.read_exact(&mut first).await.unwrap();
            assert_eq!(&first, phase1_req);
            socket.write_all(phase1_ack).await.unwrap();
            socket.flush().await.unwrap();

            let mut tail = Vec::new();
            socket.read_to_end(&mut tail).await.unwrap();
            assert_eq!(tail, expected_phase2);
            eof_observed_tx.send(()).unwrap();
            release_reply_rx.await.unwrap();
            socket.write_all(&reply_phase2).await.unwrap();
            socket.flush().await.unwrap();
            socket.shutdown().await.unwrap();
        });

        let mut client = socks5_connect(socks_port, target_port).await;
        client.write_all(phase1_req).await.unwrap();
        client.flush().await.unwrap();
        let mut ack = [0_u8; 18];
        client.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, phase1_ack);

        client.write_all(&phase2_req).await.unwrap();
        client.flush().await.unwrap();
        client.shutdown().await.unwrap();

        eof_observed_rx
            .await
            .expect("target must observe phase-2 EOF");
        assert_no_early_bytes(&mut client).await;
        release_reply_tx.send(()).unwrap();

        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(
            response, phase2_reply,
            "{cipher}: client must receive complete post-EOF response after bidirectional phase"
        );

        target_task.await.unwrap();
        client_running.shutdown().await.unwrap();
        server_running.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn socks5_to_shadowsocks_upstream_closes_on_fin_without_replay_false_reply_or_avoidance() {
    timeout(
        TEST_TIMEOUT,
        Box::pin(run_socks5_to_shadowsocks_upstream_closes_on_fin()),
    )
    .await
    .expect("upstream close-on-FIN contrast timed out");
}

async fn run_socks5_to_shadowsocks_upstream_closes_on_fin() {
    const CONTRAST_TARGET_PORT: u16 = 44443;

    let http_probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_probe_port = http_probe_listener.local_addr().unwrap().port();
    let http_probe_task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = http_probe_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0_u8; 512];
                let _ = socket.read(&mut buf).await;
                let _ = socket
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });

    let primary_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary_port = primary_listener.local_addr().unwrap().port();
    let primary_contrast_accepts = Arc::new(AtomicUsize::new(0));
    let primary_counter = primary_contrast_accepts.clone();

    // Controlled Shadowsocks upstream: answers startup probe normally, and for
    // the contrast target observes forwarded FIN and drops immediately without
    // emitting any response salt or payload.
    let primary_server = tokio::spawn(async move {
        let acceptor = shadowsocks::ShadowsocksInboundTcpAcceptor::new(
            shadowsocks::ShadowsocksInboundProfile::from_config("aes-256-gcm", "eof-secret")
                .unwrap(),
        );
        loop {
            let Ok((io, _)) = primary_listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let primary_counter = primary_counter.clone();
            tokio::spawn(async move {
                let Ok((dest, _, mut ss_stream)) = acceptor
                    .accept_stream_facts(zero_platform_tokio::TokioSocket::new(io))
                    .await
                else {
                    return;
                };
                if dest.port == CONTRAST_TARGET_PORT {
                    primary_counter.fetch_add(1, Ordering::SeqCst);
                    let mut received = Vec::new();
                    ss_stream.read_to_end(&mut received).await.unwrap();
                    assert_eq!(received, b"client-fin-contrast");
                    drop(ss_stream);
                } else if let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", dest.port)).await
                {
                    let _ = tokio::io::copy_bidirectional(&mut ss_stream, &mut upstream).await;
                }
            });
        }
    });

    let backup_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backup_port = backup_listener.local_addr().unwrap().port();
    let backup_contrast_accepts = Arc::new(AtomicUsize::new(0));
    let backup_counter = backup_contrast_accepts.clone();
    let backup_server = tokio::spawn(async move {
        let acceptor = shadowsocks::ShadowsocksInboundTcpAcceptor::new(
            shadowsocks::ShadowsocksInboundProfile::from_config("aes-256-gcm", "eof-secret")
                .unwrap(),
        );
        loop {
            let Ok((io, _)) = backup_listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let backup_counter = backup_counter.clone();
            tokio::spawn(async move {
                let Ok((dest, _, mut ss_stream)) = acceptor
                    .accept_stream_facts(zero_platform_tokio::TokioSocket::new(io))
                    .await
                else {
                    return;
                };
                if dest.port == CONTRAST_TARGET_PORT {
                    backup_counter.fetch_add(1, Ordering::SeqCst);
                } else {
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    if let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", dest.port)).await {
                        let _ = tokio::io::copy_bidirectional(&mut ss_stream, &mut upstream).await;
                    }
                }
            });
        }
    });

    let socks_port = free_port();
    let config = RuntimeConfig::parse(
        &serde_json::json!({
            "inbounds": [{
                "tag": "socks-in",
                "listen": { "address": "127.0.0.1", "port": socks_port },
                "protocol": { "type": "socks5" }
            }],
            "outbounds": [
                {
                    "tag": "primary",
                    "protocol": {
                        "type": "shadowsocks",
                        "server": "127.0.0.1",
                        "port": primary_port,
                        "cipher": "aes-256-gcm",
                        "password": "eof-secret"
                    }
                },
                {
                    "tag": "backup",
                    "protocol": {
                        "type": "shadowsocks",
                        "server": "127.0.0.1",
                        "port": backup_port,
                        "cipher": "aes-256-gcm",
                        "password": "eof-secret"
                    }
                }
            ],
            "outbound_groups": [{
                "tag": "auto",
                "type": "url_test",
                "outbounds": ["primary", "backup"],
                "url": format!("http://127.0.0.1:{http_probe_port}/generate_204"),
                "interval_seconds": 3600
            }],
            "route": {
                "rules": [],
                "final": { "type": "route", "outbound": "auto" }
            }
        })
        .to_string(),
    )
    .expect("parse contrast config");

    let proxy = Proxy::new(config).expect("build proxy");
    let engine = proxy.engine().clone();
    let running = spawn_engine(proxy);
    wait_for_listener(socks_port).await;
    wait_for("auto startup probe selects primary", || {
        engine
            .export_status()
            .config
            .outbound_groups
            .iter()
            .find(|g| g.tag == "auto")
            .and_then(|g| g.selected.as_deref())
            == Some("primary")
    })
    .await;

    let baseline_completed = engine.completed_sessions().len();
    for attempt in 1..=4 {
        let mut client = socks5_connect(socks_port, CONTRAST_TARGET_PORT).await;
        client.write_all(b"client-fin-contrast").await.unwrap();
        client.flush().await.unwrap();
        client.shutdown().await.unwrap();

        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert!(
            response.is_empty(),
            "attempt {attempt}: upstream closing on FIN must not fabricate a response"
        );
        wait_for("flow settled", || {
            engine.completed_sessions().len() >= baseline_completed + attempt
        })
        .await;
        assert_eq!(
            primary_contrast_accepts.load(Ordering::SeqCst),
            attempt,
            "attempt {attempt}: empty EOF after client FIN must not replay the request"
        );
        assert_eq!(backup_contrast_accepts.load(Ordering::SeqCst), 0);
        engine
            .check_outbound_health("primary")
            .expect("client-FIN-first EOF must not quarantine primary");
        let selected = engine
            .resolve_route_decision_for_flow(
                RouteDecision::Route("auto".into()),
                &Address::Ipv4([127, 0, 0, 1]),
                CONTRAST_TARGET_PORT,
            )
            .expect("resolve auto group")
            .2;
        assert_eq!(
            selected[0].member_tag, "primary",
            "attempt {attempt}: client-FIN-first EOF must not trigger avoidance"
        );
    }

    running.shutdown().await.unwrap();
    http_probe_task.abort();
    primary_server.abort();
    backup_server.abort();
}

#[tokio::test]
async fn socks5_to_direct_half_close_delivers_eof_gated_response_and_exercises_linux_splice() {
    timeout(TEST_TIMEOUT, Box::pin(run_socks5_to_direct_half_close()))
        .await
        .expect("direct path half-close E2E timed out");
}

async fn run_socks5_to_direct_half_close() {
    let socks_port = free_port();
    let config = RuntimeConfig::parse(
        &serde_json::json!({
            "inbounds": [{
                "tag": "socks-in",
                "listen": { "address": "127.0.0.1", "port": socks_port },
                "protocol": { "type": "socks5" }
            }],
            "route": {
                "rules": [],
                "final": { "type": "direct" }
            }
        })
        .to_string(),
    )
    .expect("parse direct config");
    let running = spawn_engine(Proxy::new(config).expect("build direct proxy"));
    wait_for_listener(socks_port).await;

    #[cfg(target_os = "linux")]
    let splice_relays_before = zero_platform_tokio::splice::splice_relay_count();
    #[cfg(target_os = "linux")]
    let splice_bytes_before = zero_platform_tokio::splice::splice_bytes_total();

    // Case 1: Immediate half-close over direct path.
    {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target.local_addr().unwrap().port();
        let req = b"direct-immediate-half-close";
        let reply = b"direct-after-eof-immediate-reply";
        let (eof_tx, eof_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let target_task = tokio::spawn(async move {
            let (mut socket, _) = target.accept().await.unwrap();
            let mut got = Vec::new();
            socket.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, req);
            eof_tx.send(()).unwrap();
            release_rx.await.unwrap();
            socket.write_all(reply).await.unwrap();
            socket.flush().await.unwrap();
            socket.shutdown().await.unwrap();
        });

        let mut client = socks5_connect(socks_port, target_port).await;
        client.write_all(req).await.unwrap();
        client.flush().await.unwrap();
        client.shutdown().await.unwrap();

        eof_rx.await.unwrap();
        assert_no_early_bytes(&mut client).await;
        release_tx.send(()).unwrap();

        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, reply);
        target_task.await.unwrap();
    }

    // Case 2: Bidirectional exchange then half-close over direct path.
    {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target.local_addr().unwrap().port();
        let (eof_tx, eof_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let target_task = tokio::spawn(async move {
            let (mut socket, _) = target.accept().await.unwrap();
            let mut hello = [0_u8; 12];
            socket.read_exact(&mut hello).await.unwrap();
            assert_eq!(&hello, b"direct-hello");
            socket.write_all(b"direct-ack").await.unwrap();
            socket.flush().await.unwrap();

            let mut tail = Vec::new();
            socket.read_to_end(&mut tail).await.unwrap();
            assert_eq!(tail, b"direct-tail");
            eof_tx.send(()).unwrap();
            release_rx.await.unwrap();
            socket.write_all(b"direct-post-eof").await.unwrap();
            socket.flush().await.unwrap();
            socket.shutdown().await.unwrap();
        });

        let mut client = socks5_connect(socks_port, target_port).await;
        client.write_all(b"direct-hello").await.unwrap();
        client.flush().await.unwrap();
        let mut ack = [0_u8; 10];
        client.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"direct-ack");

        client.write_all(b"direct-tail").await.unwrap();
        client.flush().await.unwrap();
        client.shutdown().await.unwrap();

        eof_rx.await.unwrap();
        assert_no_early_bytes(&mut client).await;
        release_tx.send(()).unwrap();

        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"direct-post-eof");
        target_task.await.unwrap();
    }

    #[cfg(target_os = "linux")]
    {
        let splice_relays_after = zero_platform_tokio::splice::splice_relay_count();
        let splice_bytes_after = zero_platform_tokio::splice::splice_bytes_total();
        assert!(
            splice_relays_after >= splice_relays_before + 2,
            "expected direct SOCKS5->direct flows to execute Linux splice(2) (before={splice_relays_before}, after={splice_relays_after})"
        );
        assert!(
            splice_bytes_after > splice_bytes_before,
            "expected Linux splice(2) byte counter to advance (before={splice_bytes_before}, after={splice_bytes_after})"
        );
    }

    running.shutdown().await.unwrap();
}

#[cfg(feature = "vmess")]
fn build_vmess_mux_configs(
    user_id: &str,
    vmess_port: u16,
    carrier_proxy_port: u16,
    socks_port: u16,
) -> (
    crate::support::interop::TempMaterial,
    RuntimeConfig,
    RuntimeConfig,
) {
    let material = crate::support::interop::TempMaterial::new("zero-mux-half-close-e2e");
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_path = material.path("server.crt");
    let key_path = material.path("server.key");
    std::fs::write(&cert_path, certified.cert.pem()).unwrap();
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).unwrap();
    let cert_escaped = cert_path.display().to_string().replace('\\', "\\\\");
    let key_escaped = key_path.display().to_string().replace('\\', "\\\\");

    let upstream_config = RuntimeConfig::parse(&format!(
        r#"{{
            "inbounds": [{{
                "tag": "vmess-in",
                "listen": {{ "address": "127.0.0.1", "port": {vmess_port} }},
                "protocol": {{
                    "type": "vmess",
                    "users": [{{
                        "id": "{user_id}",
                        "cipher": "chacha20-poly1305"
                    }}],
                    "tls": {{
                        "cert_path": "{cert_escaped}",
                        "key_path": "{key_escaped}"
                    }}
                }}
            }}],
            "route": {{ "rules": [], "final": {{ "type": "direct" }} }}
        }}"#
    ))
    .expect("parse vmess inbound config");

    let client_config = RuntimeConfig::parse(&format!(
        r#"{{
            "inbounds": [{{
                "tag": "socks-in",
                "listen": {{ "address": "127.0.0.1", "port": {socks_port} }},
                "protocol": {{ "type": "socks5" }}
            }}],
            "outbounds": [{{
                "tag": "vmess-mux-out",
                "protocol": {{
                    "type": "vmess",
                    "server": "127.0.0.1",
                    "port": {carrier_proxy_port},
                    "id": "{user_id}",
                    "cipher": "chacha20-poly1305",
                    "mux_concurrency": 8,
                    "tls": {{
                        "server_name": "localhost",
                        "ca_cert_path": "{cert_escaped}"
                    }}
                }}
            }}],
            "route": {{
                "rules": [],
                "final": {{ "type": "route", "outbound": "vmess-mux-out" }}
            }}
        }}"#
    ))
    .expect("parse vmess mux client config");

    (material, upstream_config, client_config)
}

#[cfg(feature = "vmess")]
#[tokio::test(flavor = "multi_thread")]
async fn mux_single_stream_half_close_preserves_sibling_stream_on_shared_carrier() {
    timeout(
        TEST_TIMEOUT,
        Box::pin(run_mux_single_stream_half_close_isolation()),
    )
    .await
    .expect("mux single-stream half-close isolation E2E timed out");
}

#[cfg(feature = "vmess")]
async fn run_mux_single_stream_half_close_isolation() {
    let user_id = "11111111-2222-3333-4444-555555555555";
    let vmess_port = free_port();
    let carrier_proxy_port = free_port();
    let socks_port = free_port();

    let (_material, upstream_config, client_config) =
        build_vmess_mux_configs(user_id, vmess_port, carrier_proxy_port, socks_port);
    let upstream_running = spawn_engine(Proxy::new(upstream_config).expect("build vmess server"));
    wait_for_listener(vmess_port).await;

    // Transparent TCP counter proxy proving both logical streams share one mux carrier.
    let carrier_listener = TcpListener::bind(("127.0.0.1", carrier_proxy_port))
        .await
        .unwrap();
    let carrier_count = Arc::new(AtomicUsize::new(0));
    let carrier_counter = carrier_count.clone();
    let carrier_task = tokio::spawn(async move {
        loop {
            let Ok((mut inbound, _)) = carrier_listener.accept().await else {
                break;
            };
            carrier_counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                if let Ok(mut outbound) = TcpStream::connect(("127.0.0.1", vmess_port)).await {
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                }
            });
        }
    });

    let client_running = spawn_engine(Proxy::new(client_config).expect("build vmess mux client"));
    wait_for_listener(socks_port).await;

    // Target B: stays open across stream A's half-close and full close.
    let target_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_b_port = target_b.local_addr().unwrap().port();
    let target_b_task = tokio::spawn(async move {
        let (mut socket, _) = target_b.accept().await.unwrap();
        for (expect, reply) in [
            (&b"b-step-1"[..], &b"b-ack-1"[..]),
            (&b"b-during"[..], &b"b-ack-2"[..]),
            (&b"b-after!"[..], &b"b-ack-3"[..]),
        ] {
            let mut buf = vec![0_u8; expect.len()];
            socket.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf.as_slice(), expect);
            socket.write_all(reply).await.unwrap();
            socket.flush().await.unwrap();
        }
        let mut end = Vec::new();
        socket.read_to_end(&mut end).await.unwrap();
        assert!(end.is_empty());
    });

    // Target A: strict EOF-gated delayed reply on stream A.
    let target_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_a_port = target_a.local_addr().unwrap().port();
    let (a_eof_tx, a_eof_rx) = oneshot::channel();
    let (a_release_tx, a_release_rx) = oneshot::channel();
    let target_a_task = tokio::spawn(async move {
        let (mut socket, _) = target_a.accept().await.unwrap();
        let mut got = Vec::new();
        socket.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"stream-a-half-close-payload");
        a_eof_tx.send(()).unwrap();
        a_release_rx.await.unwrap();
        socket.write_all(b"stream-a-post-eof-reply").await.unwrap();
        socket.flush().await.unwrap();
        socket.shutdown().await.unwrap();
    });

    // Open Stream B first so the shared mux carrier is established.
    let mut stream_b = socks5_connect(socks_port, target_b_port).await;
    stream_b.write_all(b"b-step-1").await.unwrap();
    stream_b.flush().await.unwrap();
    let mut ack1 = [0_u8; 7];
    stream_b.read_exact(&mut ack1).await.unwrap();
    assert_eq!(&ack1, b"b-ack-1");

    // Open Stream A on the same mux carrier and half-close its write half.
    let mut stream_a = socks5_connect(socks_port, target_a_port).await;
    stream_a
        .write_all(b"stream-a-half-close-payload")
        .await
        .unwrap();
    stream_a.flush().await.unwrap();
    stream_a.shutdown().await.unwrap();

    a_eof_rx.await.expect("target A must observe stream A EOF");
    assert_no_early_bytes(&mut stream_a).await;

    // While Stream A is half-closed, Stream B continues exchanging data undisturbed.
    stream_b.write_all(b"b-during").await.unwrap();
    stream_b.flush().await.unwrap();
    let mut ack2 = [0_u8; 7];
    stream_b.read_exact(&mut ack2).await.unwrap();
    assert_eq!(&ack2, b"b-ack-2");

    // Release Stream A's post-EOF reply and finish Stream A completely.
    a_release_tx.send(()).unwrap();
    let mut reply_a = Vec::new();
    stream_a.read_to_end(&mut reply_a).await.unwrap();
    assert_eq!(reply_a, b"stream-a-post-eof-reply");
    drop(stream_a);
    target_a_task.await.unwrap();

    // After Stream A is fully closed, Stream B still works on the same mux carrier.
    stream_b.write_all(b"b-after!").await.unwrap();
    stream_b.flush().await.unwrap();
    let mut ack3 = [0_u8; 7];
    stream_b.read_exact(&mut ack3).await.unwrap();
    assert_eq!(&ack3, b"b-ack-3");
    stream_b.shutdown().await.unwrap();
    target_b_task.await.unwrap();

    assert_eq!(
        carrier_count.load(Ordering::SeqCst),
        1,
        "both mux streams must share one upstream TCP carrier"
    );

    client_running.shutdown().await.unwrap();
    upstream_running.shutdown().await.unwrap();
    carrier_task.abort();
}
