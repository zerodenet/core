use super::*;
use crate::runtime::tcp_ingress::NoClientResponseStreamProtocol;
use crate::runtime::udp_ingress::test_source;
use crate::transport::establishment::establishment_failure;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpSocket;
use tokio::time::{timeout, Duration, Instant};
use zero_engine::EngineError;

fn reserve() -> TcpSocket {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    socket
}

async fn setup(node: &TcpSocket, backup: &TcpSocket, route: &str, failures: usize) -> crate::Proxy {
    let config = json!({
        "outbounds": [
            {"tag":"node","protocol":{"type":"socks5","server":"127.0.0.1","port":node.local_addr().unwrap().port()}},
            {"tag":"backup","protocol":{"type":"socks5","server":"127.0.0.1","port":backup.local_addr().unwrap().port()}}
        ],
        "outbound_groups": [
            {"tag":"auto","type":"url_test","outbounds":["node"],"url":"http://probe.example/","interval_seconds":300},
            {"tag":"wrapper","type":"selector","outbounds":["auto"]},
            {"tag":"outer","type":"fallback","outbounds":["auto","backup"]}
        ],
        "route":{"final":{"type":"route","outbound":route}}
    });
    let proxy = crate::Proxy::new(serde_json::from_value(config).unwrap()).unwrap();
    let config = proxy.engine().config();
    proxy
        .protocols
        .start_components(config.clone(), deadline())
        .await
        .unwrap();
    proxy
        .protocols
        .commit_components(&config, || Ok(()))
        .unwrap();
    for _ in 0..failures {
        proxy.engine().record_outbound_failure("node");
    }
    proxy
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

async fn serve(proxy: &crate::Proxy) -> Result<(), EngineError> {
    let (client, mut app) = tokio::io::duplex(64);
    let session = Session::new(
        0,
        Address::Ipv4([203, 0, 113, 9]),
        443,
        Network::Tcp,
        ProtocolType::UNKNOWN,
    );
    app.write_all(b"ping").await.unwrap();
    app.shutdown().await.unwrap();
    let flow = test_source::run(proxy, move |_, source| async move {
        source
            .tcp_runtime("in")
            .serve(session, client, &NoClientResponseStreamProtocol::new())
            .await
    });
    let (result, response) = tokio::join!(flow, async {
        let mut reply = Vec::new();
        app.read_to_end(&mut reply).await.unwrap();
        reply
    });
    if result.is_ok() {
        assert_eq!(response, b"pong");
    }
    result
}

#[tokio::test]
async fn only_a_failed_retained_dial_reports_the_group_and_original_cause() {
    for (route, failures, expected_tag, expected_code) in [
        ("wrapper", 5, "node", "no_usable_urltest_member"),
        ("wrapper", 4, "node", "io"),
        ("node", 5, "node", "io"),
        ("outer", 5, "backup", "io"),
    ] {
        let node = reserve();
        let backup = reserve();
        let proxy = setup(&node, &backup, route, failures).await;
        // macOS can silently drop SYNs to bound, non-listening sockets.
        // Release both ports so the kernel rejects the dial immediately.
        drop((node, backup));
        let error = timeout(Duration::from_secs(5), serve(&proxy))
            .await
            .unwrap()
            .unwrap_err();
        proxy
            .protocols
            .shutdown_components(deadline())
            .await
            .unwrap();
        assert_eq!(error.code(), expected_code, "{route}: {error}");
        let cause = establishment_failure(&error).expect("preserve typed dial error");
        assert_eq!(cause.tag.as_deref(), Some(expected_tag));
        assert_eq!(cause.stage, "connect_socket");
        assert!(cause.dial.as_ref().unwrap().os_error.is_some());
        let records = proxy.engine().completed_sessions();
        assert_eq!(records.len(), 1);
        let failure = records[0].failure.as_ref().unwrap();
        assert_eq!(failure.code.as_deref(), Some(expected_code));
        assert_eq!(failure.stage, cause.stage);
        assert_eq!(failure.message, error.to_string());
        if expected_code == "io" {
            assert!(!failure.message.contains("URLTest"));
        } else {
            assert!(failure
                .message
                .contains("URLTest group `auto` has no usable candidate"));
            assert!(failure.message.contains("retained member `node`"));
            assert!(failure.message.contains(&cause.to_string()));
        }
    }
}

#[tokio::test]
async fn retained_dial_relays_traffic_and_clears_cooldown_without_a_probe() {
    let node = reserve();
    let backup = reserve();
    let proxy = setup(&node, &backup, "wrapper", 5).await;
    proxy.engine().check_outbound_health("node").unwrap_err();
    let listener = node.listen(1).unwrap();
    let peer = async {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut greeting = [0; 3];
        socket.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        socket.write_all(&[5, 0]).await.unwrap();
        let mut request = [0; 10];
        socket.read_exact(&mut request).await.unwrap();
        assert_eq!(request, [5, 1, 0, 1, 203, 0, 113, 9, 1, 187]);
        socket
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
            .await
            .unwrap();
        let mut data = [0; 4];
        socket.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"ping");
        socket.write_all(b"pong").await.unwrap();
        socket.shutdown().await.unwrap();
    };
    timeout(Duration::from_secs(5), async {
        tokio::join!(serve(&proxy), peer).0.unwrap();
    })
    .await
    .unwrap();
    proxy
        .protocols
        .shutdown_components(deadline())
        .await
        .unwrap();
    proxy.engine().check_outbound_health("node").unwrap();
    assert!(proxy.engine().completed_sessions()[0].failure.is_none());
}
