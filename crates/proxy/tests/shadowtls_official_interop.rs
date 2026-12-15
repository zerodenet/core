#![cfg(all(feature = "socks5", feature = "shadowtls"))]

mod support;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::sync::Arc;
use support::interop::{
    init_logs, socks5_tcp_echo, spawn_bound_tcp_echo, ExternalProcess, TempMaterial,
};
use support::{spawn_engine, wait_for_listener};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, Duration};
use tokio_rustls::TlsAcceptor;
use zero_config::RuntimeConfig;
use zero_proxy::Proxy;

const PASSWORD: &str = "official-shadowtls-v3-0.2.25-password";

async fn spawn_local_tls13_decoy(sni: &str) -> (u16, tokio::task::JoinHandle<()>) {
    let cert = rcgen::generate_simple_self_signed(vec![sni.to_owned()]).expect("decoy cert");
    let cert_pem = cert.cert.pem().into_bytes();
    let key_pem = cert.signing_key.serialize_pem().into_bytes();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<_, _>>()
        .expect("parse cert");
    let key = PrivateKeyDer::from_pem_slice(&key_pem).expect("parse key");
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server cert");
    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind decoy");
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    let mut buf = [0_u8; 64];
                    let _ = tls.read(&mut buf).await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    (port, task)
}

#[tokio::test]
#[ignore = "requires SHADOWTLS_BIN pointing to official ihciah/shadow-tls v0.2.25"]
async fn zero_client_reaches_official_shadowtls_v3_server() {
    init_logs("shadowtls=debug");
    timeout(Duration::from_secs(30), async {
        let binary = std::env::var("SHADOWTLS_BIN")
            .expect("SHADOWTLS_BIN must point to official ihciah/shadow-tls v0.2.25");
        let material = TempMaterial::new("zero-shadowtls-official-server");
        let (decoy_port, decoy_task) = spawn_local_tls13_decoy("localhost").await;

        let tcp_payload = b"zero-client-to-official-shadowtls-v3";
        let (echo_port, echo_task) = spawn_bound_tcp_echo(tcp_payload.len()).await;

        let stls_socket = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let stls_port = stls_socket.local_addr().unwrap().port();
        let socks_socket = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let socks_port = socks_socket.local_addr().unwrap().port();
        let listen = format!("127.0.0.1:{stls_port}");
        let detour = format!("127.0.0.1:{echo_port}");
        let decoy = format!("127.0.0.1:{decoy_port}");

        drop(stls_socket);
        let mut official = ExternalProcess::start(
            binary,
            &[
                "--v3",
                "--strict",
                "server",
                "--listen",
                &listen,
                "--server",
                &detour,
                "--tls",
                &decoy,
                "--password",
                PASSWORD,
            ],
            &material,
            "shadow-tls-server",
        );
        wait_for_listener(stls_port).await;

        let zero_config = serde_json::json!({
            "inbounds": [{
                "tag": "socks",
                "listen": { "address": "127.0.0.1", "port": socks_port },
                "protocol": { "type": "socks5" }
            }],
            "outbounds": [{
                "tag": "stls",
                "protocol": {
                    "type": "shadowtls",
                    "server": "127.0.0.1",
                    "port": stls_port,
                    "version": 3,
                    "password": PASSWORD,
                    "sni": "localhost",
                    "strict_mode": true,
                    "insecure": true
                }
            }],
            "route": { "rules": [], "final": { "type": "route", "outbound": "stls" } }
        });
        let proxy = Proxy::new(RuntimeConfig::parse(&zero_config.to_string()).unwrap()).unwrap();
        drop(socks_socket);
        let zero = spawn_engine(proxy);
        wait_for_listener(socks_port).await;

        let echoed = socks5_tcp_echo(socks_port, echo_port, tcp_payload).await;
        assert_eq!(echoed, tcp_payload, "logs: {}", official.logs());

        echo_task.await.unwrap();
        zero.shutdown().await.unwrap();
        official.kill();
        decoy_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires SHADOWTLS_BIN and reachable TLS 1.3 handshake server (SHADOWTLS_HANDSHAKE_HOST/PORT/SNI)"]
async fn official_shadowtls_v3_client_reaches_zero_server() {
    init_logs("shadowtls=debug");
    timeout(Duration::from_secs(30), async {
        let binary = std::env::var("SHADOWTLS_BIN")
            .expect("SHADOWTLS_BIN must point to official ihciah/shadow-tls v0.2.25");
        let handshake_host =
            std::env::var("SHADOWTLS_HANDSHAKE_HOST").unwrap_or_else(|_| "cloudflare.com".into());
        let handshake_port: u16 = std::env::var("SHADOWTLS_HANDSHAKE_PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(443);
        let handshake_sni =
            std::env::var("SHADOWTLS_HANDSHAKE_SNI").unwrap_or_else(|_| handshake_host.clone());

        let material = TempMaterial::new("official-shadowtls-client-zero-server");
        let tcp_payload = b"official-shadowtls-client-to-zero-server";
        let (echo_port, echo_task) = spawn_bound_tcp_echo(tcp_payload.len()).await;

        let stls_socket = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let stls_port = stls_socket.local_addr().unwrap().port();
        let client_listen_socket = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let client_listen_port = client_listen_socket.local_addr().unwrap().port();

        let zero_config = serde_json::json!({
            "inbounds": [{
                "tag": "shadowtls-in",
                "listen": { "address": "127.0.0.1", "port": stls_port },
                "protocol": {
                    "type": "shadowtls",
                    "version": 3,
                    "password": PASSWORD,
                    "handshake": {
                        "server": handshake_host,
                        "port": handshake_port
                    },
                    "detour_server": "127.0.0.1",
                    "detour_port": echo_port
                }
            }],
            "outbounds": [],
            "route": { "rules": [], "final": { "type": "direct" } }
        });
        let proxy = Proxy::new(RuntimeConfig::parse(&zero_config.to_string()).unwrap()).unwrap();
        drop(stls_socket);
        let zero = spawn_engine(proxy);
        wait_for_listener(stls_port).await;

        let listen = format!("127.0.0.1:{client_listen_port}");
        let server = format!("127.0.0.1:{stls_port}");
        drop(client_listen_socket);
        let mut official = ExternalProcess::start(
            binary,
            &[
                "--v3",
                "client",
                "--listen",
                &listen,
                "--server",
                &server,
                "--sni",
                &handshake_sni,
                "--password",
                PASSWORD,
            ],
            &material,
            "shadow-tls-client",
        );
        wait_for_listener(client_listen_port).await;

        let mut stream = TcpStream::connect(("127.0.0.1", client_listen_port))
            .await
            .expect("connect official shadow-tls client");
        stream.write_all(tcp_payload).await.expect("write payload");
        stream.flush().await.expect("flush payload");
        let mut reply = vec![0_u8; tcp_payload.len()];
        stream.read_exact(&mut reply).await.expect("read echo");
        assert_eq!(reply, tcp_payload, "logs: {}", official.logs());

        echo_task.await.unwrap();
        zero.shutdown().await.unwrap();
        official.kill();
    })
    .await
    .unwrap();
}
