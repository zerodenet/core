#![cfg(all(
    feature = "http",
    feature = "anytls",
    feature = "tuic",
    feature = "socks5"
))]

#[path = "../support/mod.rs"]
mod support;

use base64::Engine as _;
use support::interop::{
    init_logs, socks5_tcp_echo, socks5_udp_echo_sequence, spawn_bound_tcp_echo, TempMaterial,
};
use support::{free_port, free_udp_port, spawn_engine, wait_for_listener};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{timeout, Duration},
};
use zero_config::RuntimeConfig;
use zero_proxy::Proxy;

fn write_self_signed_cert(material: &TempMaterial) -> (std::path::PathBuf, std::path::PathBuf) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])
        .expect("generate self-signed cert");
    let cert_path = material.path("cert.pem");
    let key_path = material.path("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).expect("write cert.pem");
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).expect("write key.pem");
    (cert_path, key_path)
}

async fn spawn_multi_tcp_echo(
    count: usize,
    payload_len: usize,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp echo");
    let port = listener.local_addr().expect("tcp echo addr").port();
    let task = tokio::spawn(async move {
        for _ in 0..count {
            let (mut stream, _) = listener.accept().await.expect("accept tcp echo");
            let mut buf = vec![0_u8; payload_len];
            stream.read_exact(&mut buf).await.expect("read tcp echo");
            stream.write_all(&buf).await.expect("write tcp echo");
        }
    });
    (port, task)
}

async fn spawn_bound_udp_echo(count: usize) -> (u16, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp echo");
    let port = socket.local_addr().expect("udp echo addr").port();
    let task = tokio::spawn(async move {
        let mut buf = vec![0_u8; 4096];
        for _ in 0..count {
            let (len, peer) = socket.recv_from(&mut buf).await.expect("recv udp echo");
            socket
                .send_to(&buf[..len], peer)
                .await
                .expect("send udp echo");
        }
    });
    (port, task)
}

async fn socks5_connect_reply(proxy_port: u16, target_port: u16) -> u8 {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("connect socks5");
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("socks greeting");
    let mut auth = [0_u8; 2];
    stream
        .read_exact(&mut auth)
        .await
        .expect("socks auth reply");
    assert_eq!(auth, [0x05, 0x00]);

    let mut request = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    request.extend_from_slice(&target_port.to_be_bytes());
    stream
        .write_all(&request)
        .await
        .expect("socks connect request");
    let mut response = [0_u8; 10];
    stream
        .read_exact(&mut response)
        .await
        .expect("socks connect reply");
    response[1]
}

#[tokio::test]
async fn http_connect_outbound_e2e_routes_tcp_through_http_inbound() {
    init_logs("http=debug");
    timeout(Duration::from_secs(20), async {
        let payload = b"hello-http-connect-outbound-e2e";
        let (echo_port, echo_task) = spawn_bound_tcp_echo(payload.len()).await;

        let http_port = free_port();
        let socks_port = free_port();
        let config = serde_json::json!({
            "inbounds": [
                {
                    "tag": "http-in",
                    "listen": { "address": "127.0.0.1", "port": http_port },
                    "protocol": { "type": "http" }
                },
                {
                    "tag": "socks-in",
                    "listen": { "address": "127.0.0.1", "port": socks_port },
                    "protocol": { "type": "socks5" }
                }
            ],
            "outbounds": [
                {
                    "tag": "http-out",
                    "protocol": {
                        "type": "http",
                        "server": "127.0.0.1",
                        "port": http_port
                    }
                }
            ],
            "route": {
                "rules": [
                    {
                        "condition": { "type": "inbound", "values": ["socks-in"] },
                        "action": { "type": "route", "outbound": "http-out" }
                    }
                ],
                "final": { "type": "direct" }
            }
        });

        let proxy =
            spawn_engine(Proxy::new(RuntimeConfig::parse(&config.to_string()).unwrap()).unwrap());
        wait_for_listener(http_port).await;
        wait_for_listener(socks_port).await;

        let echoed = socks5_tcp_echo(socks_port, echo_port, payload).await;
        assert_eq!(echoed, payload);

        echo_task.await.unwrap();
        proxy.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http_connect_outbound_basic_auth_and_407_rejection() {
    init_logs("http=debug");
    timeout(Duration::from_secs(20), async {
        let payload = b"hello-http-basic-auth-e2e";
        let (echo_port, echo_task) = spawn_bound_tcp_echo(payload.len()).await;

        let expected_token = base64::engine::general_purpose::STANDARD.encode("alice:secret");
        let expected_auth_line = format!("proxy-authorization: basic {expected_token}");

        let mock_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock http proxy");
        let mock_port = mock_listener.local_addr().unwrap().port();
        let mock_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut client, _) = mock_listener.accept().await.expect("accept mock http");
                let expected_auth = expected_auth_line.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0_u8; 1024];
                    let head_end = loop {
                        let n = client.read(&mut chunk).await.expect("read connect head");
                        assert!(n > 0, "unexpected EOF reading CONNECT head");
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head = std::str::from_utf8(&buf[..head_end]).expect("utf8 head");
                    let mut lines = head.lines();
                    let request_line = lines.next().expect("request line");
                    let target = request_line
                        .split_whitespace()
                        .nth(1)
                        .expect("CONNECT target");

                    let mut auth_ok = false;
                    let mut custom_header_ok = false;
                    for line in lines {
                        let lower = line.to_ascii_lowercase();
                        if lower == expected_auth.to_ascii_lowercase() {
                            auth_ok = true;
                        }
                        if lower == "x-zero-test: yes" {
                            custom_header_ok = true;
                        }
                    }

                    if auth_ok && custom_header_ok {
                        let mut upstream = TcpStream::connect(target)
                            .await
                            .expect("connect echo target");
                        client
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await
                            .expect("write 200");
                        if head_end < buf.len() {
                            upstream
                                .write_all(&buf[head_end..])
                                .await
                                .expect("write leftover");
                        }
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    } else {
                        let _ = client
                            .write_all(
                                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\n\r\n",
                            )
                            .await;
                    }
                });
            }
        });

        let socks_ok = free_port();
        let socks_bad = free_port();
        let config = serde_json::json!({
            "inbounds": [
                {
                    "tag": "socks-ok",
                    "listen": { "address": "127.0.0.1", "port": socks_ok },
                    "protocol": { "type": "socks5" }
                },
                {
                    "tag": "socks-bad",
                    "listen": { "address": "127.0.0.1", "port": socks_bad },
                    "protocol": { "type": "socks5" }
                }
            ],
            "outbounds": [
                {
                    "tag": "http-auth-ok",
                    "protocol": {
                        "type": "http",
                        "server": "127.0.0.1",
                        "port": mock_port,
                        "username": "alice",
                        "password": "secret",
                        "headers": { "X-Zero-Test": "yes" }
                    }
                },
                {
                    "tag": "http-auth-bad",
                    "protocol": {
                        "type": "http",
                        "server": "127.0.0.1",
                        "port": mock_port,
                        "username": "alice",
                        "password": "wrong",
                        "headers": { "X-Zero-Test": "yes" }
                    }
                }
            ],
            "route": {
                "rules": [
                    {
                        "condition": { "type": "inbound", "values": ["socks-ok"] },
                        "action": { "type": "route", "outbound": "http-auth-ok" }
                    },
                    {
                        "condition": { "type": "inbound", "values": ["socks-bad"] },
                        "action": { "type": "route", "outbound": "http-auth-bad" }
                    }
                ],
                "final": { "type": "direct" }
            }
        });

        let proxy = spawn_engine(Proxy::new(RuntimeConfig::parse(&config.to_string()).unwrap()).unwrap());
        wait_for_listener(socks_ok).await;
        wait_for_listener(socks_bad).await;

        let echoed = socks5_tcp_echo(socks_ok, echo_port, payload).await;
        assert_eq!(echoed, payload);

        let reply_code = socks5_connect_reply(socks_bad, echo_port).await;
        assert_ne!(reply_code, 0x00, "407 rejection must fail SOCKS5 CONNECT");

        echo_task.await.unwrap();
        mock_task.await.unwrap();
        proxy.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn anytls_e2e_tcp_reuse_and_udp_uot_v2() {
    init_logs("anytls=debug");
    timeout(Duration::from_secs(20), async {
        let material = TempMaterial::new("anytls-e2e");
        let (cert_path, key_path) = write_self_signed_cert(&material);

        let tcp_payload = b"hello-anytls-0.0.13-stream";
        let (tcp_echo_port, tcp_echo_task) = spawn_multi_tcp_echo(3, tcp_payload.len()).await;

        let udp_payloads = [b"anytls-uot-pkt-1".to_vec(), b"anytls-uot-pkt-2".to_vec()];
        let (udp_echo_port, udp_echo_task) = spawn_bound_udp_echo(udp_payloads.len()).await;

        let anytls_port = free_port();
        let socks_port = free_port();
        let config = serde_json::json!({
            "inbounds": [
                {
                    "tag": "anytls-in",
                    "listen": { "address": "127.0.0.1", "port": anytls_port },
                    "protocol": {
                        "type": "anytls",
                        "password": "anytls-test-password",
                        "padding_scheme": ["stop=4", "0=16-32", "1=40-60"],
                        "tls": {
                            "cert_path": cert_path,
                            "key_path": key_path
                        }
                    }
                },
                {
                    "tag": "socks-in",
                    "listen": { "address": "127.0.0.1", "port": socks_port },
                    "protocol": { "type": "socks5" }
                }
            ],
            "outbounds": [
                {
                    "tag": "anytls-out",
                    "protocol": {
                        "type": "anytls",
                        "server": "127.0.0.1",
                        "port": anytls_port,
                        "password": "anytls-test-password",
                        "idle_session_check_interval_secs": 30,
                        "idle_session_timeout_secs": 30,
                        "min_idle_session": 1,
                        "tls": {
                            "server_name": "localhost",
                            "insecure": true
                        }
                    }
                }
            ],
            "route": {
                "rules": [
                    {
                        "condition": { "type": "inbound", "values": ["socks-in"] },
                        "action": { "type": "route", "outbound": "anytls-out" }
                    }
                ],
                "final": { "type": "direct" }
            }
        });

        let raw_proxy = Proxy::new(RuntimeConfig::parse(&config.to_string()).unwrap()).unwrap();
        let egress = raw_proxy.egress_interface_control();
        let proxy = spawn_engine(raw_proxy);
        wait_for_listener(anytls_port).await;
        wait_for_listener(socks_port).await;

        // 2 sequential TCP streams exercise AnyTLS idle session pooling & reuse.
        for _ in 0..2 {
            let echoed = socks5_tcp_echo(socks_port, tcp_echo_port, tcp_payload).await;
            assert_eq!(echoed, tcp_payload);
        }

        // Advance host network generation: AnyTLS must retire the stale idle
        // session and transparently establish a fresh carrier on stream 3 + UDP.
        egress.invalidate_network();
        let echoed = socks5_tcp_echo(socks_port, tcp_echo_port, tcp_payload).await;
        assert_eq!(echoed, tcp_payload);

        // UDP echo sequence over AnyTLS UoT v2.
        let udp_refs: Vec<&[u8]> = udp_payloads.iter().map(Vec::as_slice).collect();
        let udp_replies = socks5_udp_echo_sequence(socks_port, udp_echo_port, &udp_refs).await;
        assert_eq!(udp_replies, udp_payloads);

        tcp_echo_task.await.unwrap();
        udp_echo_task.await.unwrap();
        proxy.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

async fn run_tuic_v5_e2e(udp_relay_mode: &str) {
    init_logs("tuic=debug");
    timeout(Duration::from_secs(20), async {
        let material = TempMaterial::new(&format!("tuic-e2e-{udp_relay_mode}"));
        let (cert_path, key_path) = write_self_signed_cert(&material);

        let tcp_payload = b"hello-tuic-v5-1.0.0-stream";
        let (tcp_echo_port, tcp_echo_task) = spawn_multi_tcp_echo(2, tcp_payload.len()).await;

        let udp_payloads = [
            format!("tuic-{udp_relay_mode}-pkt-1").into_bytes(),
            vec![0x5a_u8; 1600],
        ];
        let (udp_echo_port, udp_echo_task) = spawn_bound_udp_echo(udp_payloads.len()).await;

        let tuic_port = free_udp_port();
        let socks_port = free_port();
        let uuid = "12345678-1234-5678-1234-567812345678";
        let config = serde_json::json!({
            "inbounds": [
                {
                    "tag": "tuic-in",
                    "listen": { "address": "127.0.0.1", "port": tuic_port },
                    "protocol": {
                        "type": "tuic",
                        "uuid": uuid,
                        "password": "tuic-test-password",
                        "cert_path": cert_path,
                        "key_path": key_path,
                        "alpn": ["h3"]
                    }
                },
                {
                    "tag": "socks-in",
                    "listen": { "address": "127.0.0.1", "port": socks_port },
                    "protocol": { "type": "socks5" }
                }
            ],
            "outbounds": [
                {
                    "tag": "tuic-out",
                    "protocol": {
                        "type": "tuic",
                        "server": "127.0.0.1",
                        "port": tuic_port,
                        "uuid": uuid,
                        "password": "tuic-test-password",
                        "udp_relay_mode": udp_relay_mode,
                        "alpn": ["h3"],
                        "server_name": "localhost",
                        "insecure": true
                    }
                }
            ],
            "route": {
                "rules": [
                    {
                        "condition": { "type": "inbound", "values": ["socks-in"] },
                        "action": { "type": "route", "outbound": "tuic-out" }
                    }
                ],
                "final": { "type": "direct" }
            }
        });

        let raw_proxy = Proxy::new(RuntimeConfig::parse(&config.to_string()).unwrap()).unwrap();
        let egress = raw_proxy.egress_interface_control();
        let proxy = spawn_engine(raw_proxy);
        wait_for_listener(socks_port).await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let echoed = socks5_tcp_echo(socks_port, tcp_echo_port, tcp_payload).await;
        assert_eq!(echoed, tcp_payload);

        let udp_refs: Vec<&[u8]> = udp_payloads.iter().map(Vec::as_slice).collect();
        let udp_replies = socks5_udp_echo_sequence(socks_port, udp_echo_port, &udp_refs).await;
        assert_eq!(udp_replies, udp_payloads);

        // Advance host network generation: TUIC QUIC pool must retire old session and reconnect cleanly.
        egress.invalidate_network();
        let echoed_after = socks5_tcp_echo(socks_port, tcp_echo_port, tcp_payload).await;
        assert_eq!(echoed_after, tcp_payload);

        tcp_echo_task.await.unwrap();
        udp_echo_task.await.unwrap();
        proxy.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tuic_v5_e2e_tcp_and_udp_native_mode() {
    run_tuic_v5_e2e("native").await;
}

#[tokio::test]
async fn tuic_v5_e2e_tcp_and_udp_quic_mode() {
    run_tuic_v5_e2e("quic").await;
}
