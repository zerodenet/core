#![cfg(all(feature = "socks5", feature = "anytls"))]

mod support;

use support::interop::{
    init_logs, socks5_tcp_echo, socks5_udp_echo_sequence, spawn_bound_tcp_echo, ExternalProcess,
    TempMaterial,
};
use support::{spawn_engine, wait_for_listener};
use tokio::net::UdpSocket;
use tokio::time::{timeout, Duration};
use zero_config::RuntimeConfig;
use zero_proxy::Proxy;

const PASSWORD: &str = "official-anytls-0.0.13-password";

fn write_self_signed_cert(material: &TempMaterial) -> (std::path::PathBuf, std::path::PathBuf) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_path = material.path("cert.pem");
    let key_path = material.path("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
    (cert_path, key_path)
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

#[tokio::test]
#[ignore = "requires ANYTLS_SERVER_BIN pointing to official anytls-go v0.0.13 anytls-server"]
async fn zero_client_reaches_official_anytls_server_over_tcp_and_udp() {
    init_logs("anytls=debug");
    timeout(Duration::from_secs(30), async {
        let binary = std::env::var("ANYTLS_SERVER_BIN")
            .expect("ANYTLS_SERVER_BIN must point to official anytls-go v0.0.13 anytls-server");
        let material = TempMaterial::new("zero-anytls-official-server");
        let server_socket = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let server_port = server_socket.local_addr().unwrap().port();
        let socks_socket = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let socks_port = socks_socket.local_addr().unwrap().port();
        let server_listen = format!("127.0.0.1:{server_port}");

        drop(server_socket);
        let mut official = ExternalProcess::start(
            binary,
            &["-l", &server_listen, "-p", PASSWORD],
            &material,
            "anytls-server",
        );
        wait_for_listener(server_port).await;

        let tcp_payload = b"zero-client-to-official-anytls-v0.0.13-tcp";
        let (tcp_echo_port, tcp_echo_task) = spawn_bound_tcp_echo(tcp_payload.len()).await;
        let udp_payloads = [
            b"anytls-official-uot-1".to_vec(),
            b"anytls-official-uot-2".to_vec(),
        ];
        let (udp_echo_port, udp_echo_task) = spawn_bound_udp_echo(udp_payloads.len()).await;

        let zero_config = serde_json::json!({
            "inbounds": [{
                "tag": "socks",
                "listen": { "address": "127.0.0.1", "port": socks_port },
                "protocol": { "type": "socks5" }
            }],
            "outbounds": [{
                "tag": "anytls",
                "protocol": {
                    "type": "anytls",
                    "server": "127.0.0.1",
                    "port": server_port,
                    "password": PASSWORD,
                    "tls": { "server_name": "localhost", "insecure": true }
                }
            }],
            "route": { "rules": [], "final": { "type": "route", "outbound": "anytls" } }
        });
        let proxy = Proxy::new(RuntimeConfig::parse(&zero_config.to_string()).unwrap()).unwrap();
        drop(socks_socket);
        let zero = spawn_engine(proxy);
        wait_for_listener(socks_port).await;

        let echoed = socks5_tcp_echo(socks_port, tcp_echo_port, tcp_payload).await;
        assert_eq!(echoed, tcp_payload, "logs: {}", official.logs());

        let udp_refs: Vec<&[u8]> = udp_payloads.iter().map(Vec::as_slice).collect();
        let udp_replies = socks5_udp_echo_sequence(socks_port, udp_echo_port, &udp_refs).await;
        assert_eq!(udp_replies, udp_payloads, "logs: {}", official.logs());

        tcp_echo_task.await.unwrap();
        udp_echo_task.await.unwrap();
        zero.shutdown().await.unwrap();
        official.kill();
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires ANYTLS_CLIENT_BIN pointing to official anytls-go v0.0.13 anytls-client"]
async fn official_anytls_client_reaches_zero_server_over_tcp_and_udp() {
    init_logs("anytls=debug");
    timeout(Duration::from_secs(30), async {
        let binary = std::env::var("ANYTLS_CLIENT_BIN")
            .expect("ANYTLS_CLIENT_BIN must point to official anytls-go v0.0.13 anytls-client");
        let material = TempMaterial::new("official-anytls-client-zero-server");
        let (cert_path, key_path) = write_self_signed_cert(&material);
        let server_socket = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let server_port = server_socket.local_addr().unwrap().port();
        let socks_socket = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let socks_port = socks_socket.local_addr().unwrap().port();

        let tcp_payload = b"official-anytls-client-to-zero-server-tcp";
        let (tcp_echo_port, tcp_echo_task) = spawn_bound_tcp_echo(tcp_payload.len()).await;
        let udp_payloads = [
            b"official-client-uot-1".to_vec(),
            b"official-client-uot-2".to_vec(),
        ];
        let (udp_echo_port, udp_echo_task) = spawn_bound_udp_echo(udp_payloads.len()).await;

        let zero_config = serde_json::json!({
            "inbounds": [{
                "tag": "anytls",
                "listen": { "address": "127.0.0.1", "port": server_port },
                "protocol": {
                    "type": "anytls",
                    "password": PASSWORD,
                    "tls": { "cert_path": cert_path, "key_path": key_path }
                }
            }],
            "outbounds": [],
            "route": { "rules": [], "final": { "type": "direct" } }
        });
        let proxy = Proxy::new(RuntimeConfig::parse(&zero_config.to_string()).unwrap()).unwrap();
        drop(server_socket);
        let zero = spawn_engine(proxy);
        wait_for_listener(server_port).await;

        let socks_listen = format!("127.0.0.1:{socks_port}");
        let server_addr = format!("127.0.0.1:{server_port}");
        drop(socks_socket);
        let mut official = ExternalProcess::start(
            binary,
            &["-l", &socks_listen, "-s", &server_addr, "-p", PASSWORD],
            &material,
            "anytls-client",
        );
        wait_for_listener(socks_port).await;

        let echoed = socks5_tcp_echo(socks_port, tcp_echo_port, tcp_payload).await;
        assert_eq!(echoed, tcp_payload, "logs: {}", official.logs());

        let udp_refs: Vec<&[u8]> = udp_payloads.iter().map(Vec::as_slice).collect();
        let udp_replies = socks5_udp_echo_sequence(socks_port, udp_echo_port, &udp_refs).await;
        assert_eq!(udp_replies, udp_payloads, "logs: {}", official.logs());

        tcp_echo_task.await.unwrap();
        udp_echo_task.await.unwrap();
        zero.shutdown().await.unwrap();
        official.kill();
    })
    .await
    .unwrap();
}
