#![cfg(all(feature = "masque", feature = "shadowtls", feature = "socks5"))]

#[path = "../support/mod.rs"]
mod support;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use std::sync::Arc;
use support::interop::{
    init_logs, socks5_tcp_echo, socks5_udp_echo_sequence, spawn_bound_tcp_echo, TempMaterial,
};
use support::{free_port, free_udp_port, spawn_engine, wait_for_listener};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{timeout, Duration},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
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

async fn spawn_decoy_tls13_server(
    sni: &str,
    reply_banner: &'static [u8],
) -> (u16, Vec<u8>, tokio::task::JoinHandle<()>) {
    let certified =
        rcgen::generate_simple_self_signed(vec![sni.to_owned()]).expect("generate decoy cert");
    let cert_pem = certified.cert.pem().into_bytes();
    let key_pem = certified.signing_key.serialize_pem().into_bytes();

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<_, _>>()
        .expect("parse cert pem");
    let key = PrivateKeyDer::from_pem_slice(&key_pem).expect("parse key pem");

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13 version")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server cert");
    let acceptor = TlsAcceptor::from(Arc::new(server_config));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind decoy");
    let port = listener.local_addr().expect("decoy addr").port();

    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = tls.read(&mut buf).await {
                        if n > 0 {
                            let _ = tls.write_all(reply_banner).await;
                            let _ = tls.flush().await;
                        }
                    }
                    let _ = tls.shutdown().await;
                }
            });
        }
    });

    (port, cert_pem, handle)
}

#[tokio::test]
async fn masque_e2e_connect_ip_tcp_and_connect_udp() {
    init_logs("masque=debug");
    timeout(Duration::from_secs(20), async {
        let material = TempMaterial::new("masque-e2e");
        let (cert_path, key_path) = write_self_signed_cert(&material);

        let tcp_payload = b"hello-masque-connect-ip-tcp-stream";
        let (tcp_echo_port, tcp_echo_task) = spawn_multi_tcp_echo(2, tcp_payload.len()).await;

        let udp_payloads = [
            b"masque-connect-udp-pkt-1".to_vec(),
            b"masque-connect-udp-pkt-2".to_vec(),
        ];
        let (udp_echo_port, udp_echo_task) = spawn_bound_udp_echo(udp_payloads.len()).await;

        let masque_port = free_udp_port();
        let socks_port = free_port();
        let config = serde_json::json!({
            "inbounds": [
                {
                    "tag": "masque-in",
                    "listen": { "address": "127.0.0.1", "port": masque_port },
                    "protocol": {
                        "type": "masque",
                        "mode": "both",
                        "auth_token": "masque-e2e-token",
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
                    "tag": "masque-out",
                    "protocol": {
                        "type": "masque",
                        "server": "127.0.0.1",
                        "port": masque_port,
                        "mode": "both",
                        "auth_token": "masque-e2e-token",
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
                        "action": { "type": "route", "outbound": "masque-out" }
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

        // TCP echo via MASQUE CONNECT-IP + zero-stack.
        let echoed = socks5_tcp_echo(socks_port, tcp_echo_port, tcp_payload).await;
        assert_eq!(echoed, tcp_payload);

        // UDP echo sequence via MASQUE CONNECT-UDP.
        let udp_refs: Vec<&[u8]> = udp_payloads.iter().map(Vec::as_slice).collect();
        let udp_replies = socks5_udp_echo_sequence(socks_port, udp_echo_port, &udp_refs).await;
        assert_eq!(udp_replies, udp_payloads);

        // Advance host network generation: MASQUE QUIC pool must retire old session and reconnect cleanly.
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
async fn shadowtls_v3_e2e_authenticated_detour_and_decoy_fallback() {
    init_logs("shadowtls=debug");
    timeout(Duration::from_secs(20), async {
        let decoy_banner = b"DECOY-TLS13-OK";
        let (decoy_port, decoy_cert_pem, decoy_task) =
            spawn_decoy_tls13_server("localhost", decoy_banner).await;

        let tcp_payload = b"hello-shadowtls-v3-authenticated-echo";
        let (tcp_echo_port, tcp_echo_task) = spawn_multi_tcp_echo(2, tcp_payload.len()).await;

        let stls_port = free_port();
        let socks_port = free_port();
        let config = serde_json::json!({
            "inbounds": [
                {
                    "tag": "shadowtls-in",
                    "listen": { "address": "127.0.0.1", "port": stls_port },
                    "protocol": {
                        "type": "shadowtls",
                        "version": 3,
                        "password": "shadowtls-e2e-password",
                        "handshake": {
                            "server": "127.0.0.1",
                            "port": decoy_port
                        },
                        "detour_server": "127.0.0.1",
                        "detour_port": tcp_echo_port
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
                    "tag": "shadowtls-out",
                    "protocol": {
                        "type": "shadowtls",
                        "server": "127.0.0.1",
                        "port": stls_port,
                        "version": 3,
                        "password": "shadowtls-e2e-password",
                        "sni": "localhost",
                        "strict_mode": true,
                        "insecure": true
                    }
                }
            ],
            "route": {
                "rules": [
                    {
                        "condition": { "type": "inbound", "values": ["socks-in"] },
                        "action": { "type": "route", "outbound": "shadowtls-out" }
                    }
                ],
                "final": { "type": "direct" }
            }
        });

        let raw_proxy = Proxy::new(RuntimeConfig::parse(&config.to_string()).unwrap()).unwrap();
        let egress = raw_proxy.egress_interface_control();
        let proxy = spawn_engine(raw_proxy);
        wait_for_listener(stls_port).await;
        wait_for_listener(socks_port).await;

        // 1) Authenticated ShadowTLS v3 handshake + bidirectional TCP echo through detour.
        let echoed = socks5_tcp_echo(socks_port, tcp_echo_port, tcp_payload).await;
        assert_eq!(echoed, tcp_payload);

        // 1b) Advance host network generation and confirm ShadowTLS v3 dials cleanly on fresh generation.
        egress.invalidate_network();
        let echoed_after = socks5_tcp_echo(socks_port, tcp_echo_port, tcp_payload).await;
        assert_eq!(echoed_after, tcp_payload);

        // 2) Unauthenticated raw TLS 1.3 client transparently falls back to the decoy server.
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(&decoy_cert_pem) {
            roots.add(cert.expect("decoy cert")).expect("add root");
        }
        let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13 client")
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client_config));
        let raw_tcp = TcpStream::connect(("127.0.0.1", stls_port))
            .await
            .expect("connect shadowtls listener");
        let mut raw_tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), raw_tcp)
            .await
            .expect("decoy fallback TLS handshake");
        raw_tls.write_all(b"PROBE").await.expect("write probe");
        raw_tls.flush().await.expect("flush probe");
        let mut reply = vec![0u8; decoy_banner.len()];
        raw_tls
            .read_exact(&mut reply)
            .await
            .expect("read decoy banner");
        assert_eq!(reply, decoy_banner);

        tcp_echo_task.await.unwrap();
        proxy.shutdown().await.unwrap();
        decoy_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn shadowtls_v3_e2e_relay_group_chaining_with_socks5() {
    init_logs("shadowtls=debug,socks5=debug");
    timeout(Duration::from_secs(20), async {
        let (decoy_port, _decoy_cert_pem, decoy_task) =
            spawn_decoy_tls13_server("localhost", b"DECOY").await;

        let tcp_payload = b"hello-shadowtls-v3-relay-chained-socks5";
        let (tcp_echo_port, tcp_echo_task) = spawn_bound_tcp_echo(tcp_payload.len()).await;

        let inner_socks_port = free_port();
        let stls_port = free_port();
        let entry_socks_port = free_port();
        let config = serde_json::json!({
            "inbounds": [
                {
                    "tag": "inner-socks-in",
                    "listen": { "address": "127.0.0.1", "port": inner_socks_port },
                    "protocol": { "type": "socks5" }
                },
                {
                    "tag": "shadowtls-in",
                    "listen": { "address": "127.0.0.1", "port": stls_port },
                    "protocol": {
                        "type": "shadowtls",
                        "version": 3,
                        "password": "relay-chain-password",
                        "handshake": {
                            "server": "127.0.0.1",
                            "port": decoy_port
                        },
                        "detour_server": "127.0.0.1",
                        "detour_port": inner_socks_port
                    }
                },
                {
                    "tag": "entry-socks-in",
                    "listen": { "address": "127.0.0.1", "port": entry_socks_port },
                    "protocol": { "type": "socks5" }
                }
            ],
            "outbounds": [
                {
                    "tag": "shadowtls-out",
                    "protocol": {
                        "type": "shadowtls",
                        "server": "127.0.0.1",
                        "port": stls_port,
                        "version": 3,
                        "password": "relay-chain-password",
                        "sni": "localhost",
                        "strict_mode": true,
                        "insecure": true
                    }
                },
                {
                    "tag": "inner-socks-out",
                    "protocol": {
                        "type": "socks5",
                        "server": "127.0.0.1",
                        "port": inner_socks_port
                    }
                }
            ],
            "outbound_groups": [
                {
                    "tag": "stls-relay",
                    "type": "relay",
                    "proxies": ["shadowtls-out", "inner-socks-out"]
                }
            ],
            "route": {
                "rules": [
                    {
                        "condition": { "type": "inbound", "values": ["entry-socks-in"] },
                        "action": { "type": "route", "outbound": "stls-relay" }
                    }
                ],
                "final": { "type": "direct" }
            }
        });

        let proxy =
            spawn_engine(Proxy::new(RuntimeConfig::parse(&config.to_string()).unwrap()).unwrap());
        wait_for_listener(inner_socks_port).await;
        wait_for_listener(stls_port).await;
        wait_for_listener(entry_socks_port).await;

        let echoed = socks5_tcp_echo(entry_socks_port, tcp_echo_port, tcp_payload).await;
        assert_eq!(echoed, tcp_payload);

        tcp_echo_task.await.unwrap();
        proxy.shutdown().await.unwrap();
        decoy_task.abort();
    })
    .await
    .unwrap();
}
