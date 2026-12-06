use super::inbound_receipts::{closed, owner};
use crate::Proxy;
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream},
    time::{timeout, Instant},
};
use zero_config::RuntimeConfig;

#[tokio::test]
async fn sniffed_connect_preserves_replies_and_replays_pipelined_data() {
    timeout(Duration::from_secs(20), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let refusing = TcpSocket::new_v4().unwrap();
        refusing.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let unavailable = refusing.local_addr().unwrap();
        let config = RuntimeConfig::parse(
            r#"{
                "inbounds": [{
                    "tag": "entry", "listen": {"address": "127.0.0.1", "port": 0},
                    "protocol": {"type": "mixed"}, "sniff": true,
                    "sniff_override_destination": false
                }],
                "route": {
                    "rules": [
                        {"condition": {"type": "protocol", "values": ["bittorrent"]}, "action": {"type": "reject"}},
                        {"condition": {"type": "domain", "values": ["blocked.example"]}, "action": {"type": "reject"}}
                    ],
                    "final": {"type": "direct"}
                }
            }"#,
        )
        .unwrap();
        let proxy = Proxy::new(config).unwrap();
        let running = proxy.spawn();
        let source = owner(&proxy, "entry").await;
        let address = *source.original_listener_address.get().unwrap();
        running
            .wait_ready(Instant::now() + Duration::from_secs(5))
            .await
            .unwrap();

        let (_, socks_denied) = socks_connect(address, target.port(), b"\x13BitTorrent protocol").await;
        assert_eq!(socks_denied, 0x02);
        let (_, http_denied) =
            http_connect(address, target, b"GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n").await;
        assert!(http_denied.starts_with(b"HTTP/1.1 403 "));
        // Darwin drops SYNs while the socket is bound without listening.
        #[cfg(target_os = "macos")]
        drop(refusing);
        let (_, socks_failed) = socks_connect(address, unavailable.port(), &[]).await;
        assert_eq!(socks_failed, 0x04);
        let (_, http_failed) = http_connect(address, unavailable, &[]).await;
        assert!(http_failed.starts_with(b"HTTP/1.1 502 "));
        #[cfg(not(target_os = "macos"))]
        drop(refusing);

        let echo = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut wire, _) = listener.accept().await.unwrap();
                let mut bytes = Vec::new();
                wire.read_to_end(&mut bytes).await.unwrap();
                wire.write_all(&bytes).await.unwrap();
                wire.shutdown().await.unwrap();
            }
        });
        let pipelined = b"GET / HTTP/1.1\r\nHost: allowed.example\r\n\r\n";
        let (mut socks, reply) = socks_connect(address, target.port(), pipelined).await;
        assert_eq!(reply, 0);
        assert_echo(&mut socks, pipelined).await;

        // A normal CONNECT client waits for its outcome before sending payload.
        let (mut http, reply) = http_connect(address, target, &[]).await;
        assert!(reply.starts_with(b"HTTP/1.1 200 "));
        http.write_all(b"payload after CONNECT").await.unwrap();
        assert_echo(&mut http, b"payload after CONNECT").await;

        echo.await.unwrap();
        running.shutdown().await.unwrap();
        closed(&source);
    })
    .await
    .unwrap();
}

async fn socks_connect(proxy: SocketAddr, target_port: u16, prefix: &[u8]) -> (TcpStream, u8) {
    let mut client = TcpStream::connect(proxy).await.unwrap();
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut auth = [0; 2];
    client.read_exact(&mut auth).await.unwrap();
    assert_eq!(auth, [5, 0]);
    let [high, low] = target_port.to_be_bytes();
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1, high, low];
    request.extend_from_slice(prefix);
    client.write_all(&request).await.unwrap();
    let mut response = [0; 10];
    client.read_exact(&mut response).await.unwrap();
    (client, response[1])
}

async fn http_connect(
    proxy: SocketAddr,
    target: SocketAddr,
    prefix: &[u8],
) -> (TcpStream, Vec<u8>) {
    let mut client = TcpStream::connect(proxy).await.unwrap();
    let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").into_bytes();
    request.extend_from_slice(prefix);
    client.write_all(&request).await.unwrap();
    let mut response = Vec::new();
    while !response.ends_with(b"\r\n\r\n") {
        response.push(client.read_u8().await.unwrap());
        assert!(response.len() < 8192);
    }
    (client, response)
}

async fn assert_echo(client: &mut TcpStream, expected: &[u8]) {
    client.shutdown().await.unwrap();
    let mut received = Vec::new();
    client.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, expected);
}
