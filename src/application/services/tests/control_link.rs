#[cfg(feature = "socks5")]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::{timeout_at, Instant};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use zero_api::RawResponse;
use zero_config::RuntimeConfig;
use zero_engine::{Engine, EngineHandle};
use zero_proxy::{Proxy, ProxyHandle};

use super::super::control_link::{build_control_link_transports, ProxyControlLinkDialer};
use super::ApplicationServices;

async fn before<T>(end: Instant, step: &str, work: impl std::future::Future<Output = T>) -> T {
    timeout_at(end, work)
        .await
        .unwrap_or_else(|_| panic!("reverse control-link timed out: {step}"))
}

async fn accept_panel(
    listener: TcpListener,
    end: Instant,
    panel: &str,
) -> WebSocketStream<TcpStream> {
    let step = format!("{panel} TCP accept");
    let (tcp, _) = before(end, &step, listener.accept()).await.unwrap();
    let step = format!("{panel} WebSocket upgrade");
    before(end, &step, tokio_tungstenite::accept_async(tcp))
        .await
        .unwrap()
}

async fn receive_ack(ws: &mut WebSocketStream<TcpStream>, end: Instant, id: &str) -> RawResponse {
    let step = format!("{id} command acknowledgement");
    let Message::Text(text) = before(end, &step, ws.next()).await.unwrap().unwrap() else {
        panic!("expected text response to {id}");
    };
    let response: RawResponse = serde_json::from_str(&text).unwrap();
    assert_eq!(response.id, Some(serde_json::json!(id)));
    assert!(response.ok, "{id} failed: {:?}", response.error);
    response
}

async fn confirm_peer_closed(mut ws: WebSocketStream<TcpStream>, end: Instant, panel: &str) {
    let step = format!("{panel} WebSocket close");
    assert!(matches!(
        before(end, &step, ws.next()).await,
        Some(Ok(Message::Close(_)))
    ));
    let step = format!("{panel} original TCP EOF");
    assert_eq!(
        before(end, &step, ws.get_mut().read(&mut [0; 1]))
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn reverse_control_link_survives_unrelated_config_apply_and_rotates_on_connect_change() {
    let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr1 = listener1.local_addr().unwrap();
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();

    let url1 = format!("ws://{addr1}/zero/control");
    let url2 = format!("ws://{addr2}/zero/control");

    let initial_raw = serde_json::json!({
        "api": {
            "control": {
                "connect": {
                    "urls": [url1],
                    "api_key": "panel-key",
                    "reconnect_initial_delay_ms": 20,
                    "reconnect_max_delay_ms": 80
                }
            }
        },
        "route": { "final": { "type": "direct" } }
    })
    .to_string();

    let config = RuntimeConfig::parse(&initial_raw).unwrap();
    let engine = Engine::new(config).unwrap();
    let proxy = Proxy::from_engine(engine.clone()).unwrap();
    let services = ApplicationServices::start(engine.clone(), None)
        .await
        .unwrap();
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy.clone())
        .with_config_apply_reconciler(services.clone());

    let running = proxy.spawn();
    running
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();

    let link = zero_connector::prepare_control_link(
        engine.config().api.control.connect.as_ref(),
        zero_connector::ControlLinkOptions::new(
            engine.core_instance_id(),
            build_control_link_transports(),
        ),
        Arc::new(ProxyControlLinkDialer::new(handle.clone())),
        services.control_budget(),
    )
    .unwrap();
    services.install_control_link(link.clone()).unwrap();
    link.start(handle.clone()).await.unwrap();

    let end = Instant::now() + Duration::from_secs(10);
    let (done2_tx, done2_rx) = oneshot::channel::<()>();

    let updated_hosts_cfg = serde_json::json!({
        "hosts": {
            "panel-added.internal": "10.99.0.1"
        },
        "api": {
            "control": {
                "connect": {
                    "urls": [format!("ws://{addr1}/zero/control")],
                    "api_key": "panel-key",
                    "reconnect_initial_delay_ms": 20,
                    "reconnect_max_delay_ms": 80
                }
            }
        },
        "route": { "final": { "type": "direct" } }
    });

    let rotated_cfg = serde_json::json!({
        "hosts": {
            "panel-added.internal": "10.99.0.1"
        },
        "api": {
            "control": {
                "connect": {
                    "urls": [url2],
                    "api_key": "panel-key",
                    "reconnect_initial_delay_ms": 20,
                    "reconnect_max_delay_ms": 80
                }
            }
        },
        "route": { "final": { "type": "direct" } }
    });

    let server1 = tokio::spawn(async move {
        let mut ws = accept_panel(listener1, end, "initial panel").await;

        // 1. Apply config changing only `hosts` — connection must stay open.
        let apply_req = serde_json::json!({
            "type": "command",
            "id": "apply-hosts",
            "method": "config.apply_runtime",
            "params": { "config": updated_hosts_cfg }
        });
        ws.send(Message::Text(apply_req.to_string())).await.unwrap();
        receive_ack(&mut ws, end, "apply-hosts").await;

        // 2. Verify new host resolves over the exact same WebSocket connection.
        let lookup_req = serde_json::json!({
            "type": "command",
            "id": "lookup-1",
            "method": "diagnostics.dns_lookup",
            "params": { "hostname": "panel-added.internal" }
        });
        ws.send(Message::Text(lookup_req.to_string()))
            .await
            .unwrap();
        let lookup_resp = receive_ack(&mut ws, end, "lookup-1").await;
        let lookup_result = lookup_resp.result.unwrap();
        assert_eq!(lookup_result["result"]["selection_source"], "hosts");
        assert_eq!(
            lookup_result["result"]["resolved_addresses"],
            serde_json::json!(["10.99.0.1"])
        );

        // 3. Apply config rotating `api.control.connect.urls` to server2.
        let rotate_req = serde_json::json!({
            "type": "command",
            "id": "rotate-url",
            "method": "config.apply_runtime",
            "params": { "config": rotated_cfg }
        });
        ws.send(Message::Text(rotate_req.to_string()))
            .await
            .unwrap();
        receive_ack(&mut ws, end, "rotate-url").await;
        confirm_peer_closed(ws, end, "initial panel").await;
    });

    let server2 = tokio::spawn(async move {
        let mut ws = accept_panel(listener2, end, "replacement panel").await;
        ws.send(Message::Text(r#"{"type":"ping","id":"on-2"}"#.to_owned()))
            .await
            .unwrap();
        receive_ack(&mut ws, end, "on-2").await;
        done2_tx.send(()).unwrap();
        confirm_peer_closed(ws, end, "replacement panel").await;
    });

    server1.await.unwrap();
    before(end, "replacement panel ping response", done2_rx)
        .await
        .unwrap();

    services.shutdown_control().await.unwrap();
    server2.await.unwrap();
    assert!(services.control_retirement_complete());
    running.shutdown().await.unwrap();
    services.shutdown_status_monitor().await.unwrap();
    services.shutdown_dispatcher().await.unwrap();
}

#[cfg(feature = "socks5")]
#[tokio::test]
async fn reverse_control_link_dials_through_configured_socks5_detour() {
    // 1. Start a local SOCKS5 relay server on an ephemeral port.
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = socks_listener.local_addr().unwrap();
    let panel_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let panel_addr = panel_listener.local_addr().unwrap();

    let socks_used = Arc::new(AtomicUsize::new(0));
    let socks_used_clone = socks_used.clone();

    let socks_task = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut client, _) = socks_listener.accept().await.unwrap();
        // Minimal RFC 1928 no-auth CONNECT relay.
        let mut greeting = [0u8; 3];
        client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting[0], 0x05);
        client.write_all(&[0x05, 0x00]).await.unwrap();

        let mut header = [0u8; 4];
        client.read_exact(&mut header).await.unwrap();
        assert_eq!(&header[..2], &[0x05, 0x01]);
        let target_addr = match header[3] {
            0x01 => {
                let mut ip = [0u8; 4];
                client.read_exact(&mut ip).await.unwrap();
                let mut port = [0u8; 2];
                client.read_exact(&mut port).await.unwrap();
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
                client.read_exact(&mut len).await.unwrap();
                let mut domain = vec![0u8; len[0] as usize];
                client.read_exact(&mut domain).await.unwrap();
                let mut port = [0u8; 2];
                client.read_exact(&mut port).await.unwrap();
                format!(
                    "{}:{}",
                    String::from_utf8(domain).unwrap(),
                    u16::from_be_bytes(port)
                )
            }
            other => panic!("unexpected SOCKS5 atyp {other}"),
        };
        let mut upstream = tokio::net::TcpStream::connect(&target_addr).await.unwrap();
        socks_used_clone.fetch_add(1, Ordering::AcqRel);
        client
            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
            .await
            .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    });

    let panel_task = tokio::spawn(async move {
        let (tcp, _) = panel_listener.accept().await.unwrap();
        let ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        let (mut tx, mut rx) = ws.split();
        tx.send(Message::Text(
            r#"{"type":"ping","id":"via-detour"}"#.to_owned(),
        ))
        .await
        .unwrap();
        let pong: RawResponse = match rx.next().await.unwrap().unwrap() {
            Message::Text(t) => serde_json::from_str(&t).unwrap(),
            other => panic!("expected pong through detour, got {other:?}"),
        };
        assert!(pong.ok);
        assert_eq!(pong.id, Some(serde_json::json!("via-detour")));
    });

    let raw = serde_json::json!({
        "outbounds": [{
            "tag": "relay-socks",
            "protocol": {
                "type": "socks5",
                "server": "127.0.0.1",
                "port": socks_addr.port()
            }
        }],
        "api": {
            "control": {
                "connect": {
                    "urls": [format!("ws://{panel_addr}/zero/control")],
                    "detour": "relay-socks",
                    "reconnect_initial_delay_ms": 20,
                    "reconnect_max_delay_ms": 80
                }
            }
        },
        "route": { "final": { "type": "direct" } }
    })
    .to_string();

    let config = RuntimeConfig::parse(&raw).unwrap();
    let engine = Engine::new(config).unwrap();
    let proxy = Proxy::from_engine(engine.clone()).unwrap();
    let services = ApplicationServices::start(engine.clone(), None)
        .await
        .unwrap();
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy.clone())
        .with_config_apply_reconciler(services.clone());

    let running = proxy.spawn();
    running
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();

    let link = zero_connector::prepare_control_link(
        engine.config().api.control.connect.as_ref(),
        zero_connector::ControlLinkOptions::new(
            engine.core_instance_id(),
            build_control_link_transports(),
        ),
        Arc::new(ProxyControlLinkDialer::new(handle.clone())),
        services.control_budget(),
    )
    .unwrap();
    services.install_control_link(link.clone()).unwrap();
    link.start(handle).await.unwrap();

    tokio::time::timeout(Duration::from_secs(10), panel_task)
        .await
        .expect("detour reverse control-link timed out")
        .unwrap();

    assert_eq!(
        socks_used.load(Ordering::Acquire),
        1,
        "reverse control-link must connect through the configured SOCKS5 detour"
    );

    services.shutdown_control().await.unwrap();
    assert!(services.control_retirement_complete());
    let _ = tokio::time::timeout(Duration::from_secs(3), socks_task).await;
    running.shutdown().await.unwrap();
    services.shutdown_status_monitor().await.unwrap();
    services.shutdown_dispatcher().await.unwrap();
}
