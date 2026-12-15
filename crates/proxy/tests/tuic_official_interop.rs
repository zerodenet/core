#![cfg(all(feature = "socks5", feature = "tuic"))]

mod support;

use support::interop::{
    init_logs, socks5_tcp_echo, socks5_udp_echo_sequence, spawn_bound_tcp_echo, ExternalProcess,
    TempMaterial,
};
use support::{spawn_engine, wait_for_listener};
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout, Duration};
use zero_config::RuntimeConfig;
use zero_proxy::Proxy;

const UUID: &str = "12345678-1234-5678-1234-567812345678";
const PASSWORD: &str = "official-tuic-v5-1.0.0-password";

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

async fn run_zero_client_to_official_server(udp_relay_mode: &str) {
    init_logs("tuic=debug");
    timeout(Duration::from_secs(30), async {
        let binary = std::env::var("TUIC_SERVER_BIN")
            .expect("TUIC_SERVER_BIN must point to official EAimTY/tuic 1.0.0 tuic-server");
        let material = TempMaterial::new(&format!("zero-tuic-official-server-{udp_relay_mode}"));
        let (cert_path, key_path) = write_self_signed_cert(&material);
        let tuic_socket = std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let tuic_port = tuic_socket.local_addr().unwrap().port();
        let socks_socket = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let socks_port = socks_socket.local_addr().unwrap().port();

        let official_config = serde_json::json!({
            "server": format!("127.0.0.1:{tuic_port}"),
            "users": { UUID: PASSWORD },
            "certificate": cert_path,
            "private_key": key_path,
            "congestion_control": "bbr",
            "alpn": ["h3"]
        });
        let config_path = material.path("tuic-server.json");
        std::fs::write(&config_path, official_config.to_string()).unwrap();

        drop(tuic_socket);
        let mut official = ExternalProcess::start(
            binary,
            &["-c", config_path.to_str().unwrap()],
            &material,
            "tuic-server",
        );
        sleep(Duration::from_millis(300)).await;

        let tcp_payload = b"zero-client-to-official-tuic-v5-tcp";
        let (tcp_echo_port, tcp_echo_task) = spawn_bound_tcp_echo(tcp_payload.len()).await;
        let udp_payloads = [
            format!("tuic-zero-client-{udp_relay_mode}-1").into_bytes(),
            vec![0x3c_u8; 1400],
        ];
        let (udp_echo_port, udp_echo_task) = spawn_bound_udp_echo(udp_payloads.len()).await;

        let zero_config = serde_json::json!({
            "inbounds": [{
                "tag": "socks",
                "listen": { "address": "127.0.0.1", "port": socks_port },
                "protocol": { "type": "socks5" }
            }],
            "outbounds": [{
                "tag": "tuic",
                "protocol": {
                    "type": "tuic",
                    "server": "127.0.0.1",
                    "port": tuic_port,
                    "uuid": UUID,
                    "password": PASSWORD,
                    "udp_relay_mode": udp_relay_mode,
                    "alpn": ["h3"],
                    "server_name": "localhost",
                    "insecure": true
                }
            }],
            "route": { "rules": [], "final": { "type": "route", "outbound": "tuic" } }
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

async fn run_official_client_to_zero_server(udp_relay_mode: &str) {
    init_logs("tuic=debug");
    timeout(Duration::from_secs(30), async {
        let binary = std::env::var("TUIC_CLIENT_BIN")
            .expect("TUIC_CLIENT_BIN must point to official EAimTY/tuic 1.0.0 tuic-client");
        let material = TempMaterial::new(&format!("official-tuic-client-zero-{udp_relay_mode}"));
        let (cert_path, key_path) = write_self_signed_cert(&material);
        let tuic_socket = std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let tuic_port = tuic_socket.local_addr().unwrap().port();
        let socks_socket = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let socks_port = socks_socket.local_addr().unwrap().port();

        let tcp_payload = b"official-tuic-client-to-zero-server-tcp";
        let (tcp_echo_port, tcp_echo_task) = spawn_bound_tcp_echo(tcp_payload.len()).await;
        let udp_payloads = [
            format!("tuic-official-client-{udp_relay_mode}-1").into_bytes(),
            vec![0x5a_u8; 1400],
        ];
        let (udp_echo_port, udp_echo_task) = spawn_bound_udp_echo(udp_payloads.len()).await;

        let zero_config = serde_json::json!({
            "inbounds": [{
                "tag": "tuic",
                "listen": { "address": "127.0.0.1", "port": tuic_port },
                "protocol": {
                    "type": "tuic",
                    "uuid": UUID,
                    "password": PASSWORD,
                    "cert_path": cert_path,
                    "key_path": key_path,
                    "alpn": ["h3"]
                }
            }],
            "outbounds": [],
            "route": { "rules": [], "final": { "type": "direct" } }
        });
        let proxy = Proxy::new(RuntimeConfig::parse(&zero_config.to_string()).unwrap()).unwrap();
        drop(tuic_socket);
        let zero = spawn_engine(proxy);
        sleep(Duration::from_millis(200)).await;

        let official_config = serde_json::json!({
            "relay": {
                "server": format!("localhost:{tuic_port}"),
                "ip": "127.0.0.1",
                "uuid": UUID,
                "password": PASSWORD,
                "certificates": [cert_path],
                "udp_relay_mode": udp_relay_mode,
                "congestion_control": "bbr",
                "alpn": ["h3"]
            },
            "local": { "server": format!("127.0.0.1:{socks_port}") }
        });
        let config_path = material.path("tuic-client.json");
        std::fs::write(&config_path, official_config.to_string()).unwrap();

        drop(socks_socket);
        let mut official = ExternalProcess::start(
            binary,
            &["-c", config_path.to_str().unwrap()],
            &material,
            "tuic-client",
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

#[tokio::test]
#[ignore = "requires TUIC_SERVER_BIN pointing to official EAimTY/tuic 1.0.0 tuic-server"]
async fn zero_client_reaches_official_tuic_server_native_udp() {
    run_zero_client_to_official_server("native").await;
}

#[tokio::test]
#[ignore = "requires TUIC_SERVER_BIN pointing to official EAimTY/tuic 1.0.0 tuic-server"]
async fn zero_client_reaches_official_tuic_server_quic_udp() {
    run_zero_client_to_official_server("quic").await;
}

#[tokio::test]
#[ignore = "requires TUIC_CLIENT_BIN pointing to official EAimTY/tuic 1.0.0 tuic-client"]
async fn official_tuic_client_reaches_zero_server_native_udp() {
    run_official_client_to_zero_server("native").await;
}

#[tokio::test]
#[ignore = "requires TUIC_CLIENT_BIN pointing to official EAimTY/tuic 1.0.0 tuic-client"]
async fn official_tuic_client_reaches_zero_server_quic_udp() {
    run_official_client_to_zero_server("quic").await;
}
