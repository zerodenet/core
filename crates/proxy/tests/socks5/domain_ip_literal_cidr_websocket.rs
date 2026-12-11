#![cfg(feature = "socks5")]

use super::*;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use ring::digest;
use zero_core::Address;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

fn compute_ws_accept(key: &str) -> String {
    let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(key.as_bytes());
    ctx.update(WS_GUID.as_bytes());
    BASE64.encode(ctx.finish().as_ref())
}

/// Real local WebSocket echo/ping server: validates Upgrade headers, replies
/// HTTP 101 with RFC 6455 Sec-WebSocket-Accept, then answers masked Ping frames
/// (opcode 0x9) with unmasked Pong frames (opcode 0xA).
async fn spawn_ws_ping_server(listener: TcpListener) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut req = Vec::new();
                let mut buf = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    req.extend_from_slice(&buf[..n]);
                }
                let text = String::from_utf8_lossy(&req);
                let key = text
                    .lines()
                    .find_map(|line| {
                        let (name, val) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("sec-websocket-key")
                            .then(|| val.trim().to_owned())
                    })
                    .unwrap_or_default();
                let accept = compute_ws_accept(&key);
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                if stream.write_all(resp.as_bytes()).await.is_err() {
                    return;
                }
                // Read one masked Ping frame (FIN=1, opcode=0x9, MASK=1, len<126)
                let mut hdr = [0u8; 2];
                if stream.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                if hdr[0] != 0x89 || (hdr[1] & 0x80) == 0 {
                    return;
                }
                let payload_len = (hdr[1] & 0x7f) as usize;
                let mut mask = [0u8; 4];
                if stream.read_exact(&mut mask).await.is_err() {
                    return;
                }
                let mut payload = vec![0u8; payload_len];
                if stream.read_exact(&mut payload).await.is_err() {
                    return;
                }
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mask[i % 4];
                }
                // Send unmasked Pong frame (FIN=1, opcode=0xA)
                let mut pong = vec![0x8A, payload.len() as u8];
                pong.extend_from_slice(&payload);
                let _ = stream.write_all(&pong).await;
            });
        }
    })
}

async fn socks5_connect_and_ws_ping(socks_port: u16, target_wire: &[u8], target_port: u16) {
    let mut stream = timeout(
        Duration::from_secs(3),
        TcpStream::connect(("127.0.0.1", socks_port)),
    )
    .await
    .expect("socks5 tcp connect timeout")
    .expect("socks5 tcp connect");

    // SOCKS5 method negotiation (NO AUTH)
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [0x05, 0x00]);

    // SOCKS5 CONNECT with caller-provided ATYP + ADDR bytes
    let mut req = vec![0x05, 0x01, 0x00];
    req.extend_from_slice(target_wire);
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).await.unwrap();

    let mut reply_head = [0u8; 4];
    timeout(Duration::from_secs(3), stream.read_exact(&mut reply_head))
        .await
        .expect("socks5 reply timeout")
        .expect("socks5 reply");
    assert_eq!(
        reply_head[1], 0x00,
        "SOCKS5 CONNECT failed (reply code {}) — likely routed to wrong default outbound",
        reply_head[1]
    );
    let addr_len = match reply_head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await.unwrap();
            l[0] as usize
        }
        other => panic!("unexpected SOCKS5 reply ATYP {other}"),
    };
    let mut rest = vec![0u8; addr_len + 2];
    stream.read_exact(&mut rest).await.unwrap();

    // Send real HTTP/1.1 WebSocket Upgrade request
    let ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
    let upgrade = format!(
        "GET /v1/ws/client HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(upgrade.as_bytes()).await.unwrap();

    let mut resp = Vec::new();
    let mut byte = [0u8; 1];
    while !resp.windows(4).any(|w| w == b"\r\n\r\n") {
        timeout(Duration::from_secs(3), stream.read_exact(&mut byte))
            .await
            .expect("ws 101 read timeout")
            .expect("ws 101 read");
        resp.push(byte[0]);
    }
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(
        resp_str.starts_with("HTTP/1.1 101 "),
        "expected HTTP 101 Switching Protocols, got: {resp_str}"
    );
    let expected_accept = compute_ws_accept(ws_key);
    assert!(
        resp_str.contains(&expected_accept),
        "missing expected Sec-WebSocket-Accept `{expected_accept}` in `{resp_str}`"
    );

    // Send masked WebSocket Ping (opcode 0x9) and verify Pong (opcode 0xA)
    let ping_body = b"zero-ws-ping";
    let mask = [0x12, 0x34, 0x56, 0x78];
    let mut frame = vec![0x89, 0x80 | (ping_body.len() as u8)];
    frame.extend_from_slice(&mask);
    for (i, b) in ping_body.iter().enumerate() {
        frame.push(b ^ mask[i % 4]);
    }
    stream.write_all(&frame).await.unwrap();

    let mut pong_hdr = [0u8; 2];
    timeout(Duration::from_secs(3), stream.read_exact(&mut pong_hdr))
        .await
        .expect("ws pong header timeout")
        .expect("ws pong header");
    assert_eq!(pong_hdr[0], 0x8A, "expected WebSocket Pong opcode 0x8A");
    let pong_len = (pong_hdr[1] & 0x7f) as usize;
    let mut pong_body = vec![0u8; pong_len];
    stream.read_exact(&mut pong_body).await.unwrap();
    assert_eq!(pong_body, ping_body);
}

fn socks5_cidr_config(socks_port: u16, cidr: &str) -> RuntimeConfig {
    // Route rule matches the IP CIDR to `direct`, while `final` is `reject` so
    // any IP literal that falls through as an unmatched `Address::Domain` fails
    // immediately (reproducing issue #139's wrong-default-outbound failure).
    RuntimeConfig::parse(
        &serde_json::json!({
            "inbounds": [{
                "tag": "socks-in",
                "listen": { "address": "127.0.0.1", "port": socks_port },
                "protocol": { "type": "socks5" }
            }],
            "outbounds": [
                { "tag": "direct", "protocol": { "type": "direct" } }
            ],
            "route": {
                "rules": [
                    {
                        "condition": { "type": "domain", "values": ["blocked.example"] },
                        "action": { "type": "reject" }
                    },
                    {
                        "condition": { "type": "ip", "values": [cidr] },
                        "action": { "type": "route", "outbound": "direct" }
                    }
                ],
                "final": { "type": "reject" }
            }
        })
        .to_string(),
    )
    .expect("parse socks5 cidr config")
}

#[tokio::test]
async fn socks5_domain_ipv4_matches_slash8_and_slash32_cidr_for_websocket_101_and_pong() {
    for cidr in ["127.0.0.0/8", "127.0.0.1/32"] {
        let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_port = ws_listener.local_addr().unwrap().port();
        let ws_task = spawn_ws_ping_server(ws_listener).await;

        let socks_port = free_port();
        let proxy = Engine::new(socks5_cidr_config(socks_port, cidr)).unwrap();
        let engine = proxy.engine().clone();
        let running = spawn_engine(proxy);
        wait_for_listener(socks_port).await;

        // 1. ATYP_IPV4 (0x01)
        socks5_connect_and_ws_ping(socks_port, &[0x01, 127, 0, 0, 1], ws_port).await;

        // 2. ATYP_DOMAIN (0x03) carrying "127.0.0.1" — must match the exact same CIDR rule
        let mut domain_wire = vec![0x03, 9];
        domain_wire.extend_from_slice(b"127.0.0.1");
        socks5_connect_and_ws_ping(socks_port, &domain_wire, ws_port).await;

        // Both sessions must be recorded as Address::Ipv4([127, 0, 0, 1]) via `direct`.
        wait_for("both websocket sessions completed", || {
            engine.completed_sessions().len() >= 2
        })
        .await;
        let completed = engine.completed_sessions();
        assert_eq!(completed.len(), 2, "expected 2 sessions for cidr {cidr}");
        for session in &completed {
            assert_eq!(
                session.target,
                Address::Ipv4([127, 0, 0, 1]),
                "both ATYP_IPV4 and ATYP_DOMAIN must normalize to Address::Ipv4 for cidr {cidr}"
            );
            assert_eq!(session.outbound_tag.as_deref(), Some("direct"));
        }

        // Ordinary domain rule (`blocked.example` -> reject) must still reject.
        let mut stream = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
        stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method = [0u8; 2];
        stream.read_exact(&mut method).await.unwrap();
        let dom = b"blocked.example";
        let mut req = vec![0x05, 0x01, 0x00, 0x03, dom.len() as u8];
        req.extend_from_slice(dom);
        req.extend_from_slice(&80_u16.to_be_bytes());
        stream.write_all(&req).await.unwrap();
        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply).await.unwrap();
        assert_ne!(
            reply[1], 0x00,
            "ordinary blocked domain must still be rejected"
        );

        running.shutdown().await.unwrap();
        ws_task.abort();
    }
}

#[tokio::test]
async fn socks5_domain_ipv6_matches_ipv6_cidr_for_websocket_101_and_pong() {
    let Ok(ws_listener) = TcpListener::bind("[::1]:0").await else {
        // Skip only if the host OS has IPv6 loopback disabled.
        return;
    };
    let ws_port = ws_listener.local_addr().unwrap().port();
    let ws_task = spawn_ws_ping_server(ws_listener).await;

    let socks_port = free_port();
    let proxy = Engine::new(socks5_cidr_config(socks_port, "::1/128")).unwrap();
    let engine = proxy.engine().clone();
    let running = spawn_engine(proxy);
    wait_for_listener(socks_port).await;

    // 1. ATYP_IPV6 (0x04)
    let mut v6_wire = vec![0x04];
    v6_wire.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
    socks5_connect_and_ws_ping(socks_port, &v6_wire, ws_port).await;

    // 2. ATYP_DOMAIN (0x03) carrying bare "::1"
    let mut bare_wire = vec![0x03, 3];
    bare_wire.extend_from_slice(b"::1");
    socks5_connect_and_ws_ping(socks_port, &bare_wire, ws_port).await;

    // 3. ATYP_DOMAIN (0x03) carrying bracketed "[::1]"
    let mut bracket_wire = vec![0x03, 5];
    bracket_wire.extend_from_slice(b"[::1]");
    socks5_connect_and_ws_ping(socks_port, &bracket_wire, ws_port).await;

    wait_for("three ipv6 websocket sessions completed", || {
        engine.completed_sessions().len() >= 3
    })
    .await;
    let completed = engine.completed_sessions();
    assert_eq!(completed.len(), 3);
    for session in &completed {
        assert_eq!(
            session.target,
            Address::Ipv6(std::net::Ipv6Addr::LOCALHOST.octets())
        );
        assert_eq!(session.outbound_tag.as_deref(), Some("direct"));
    }

    running.shutdown().await.unwrap();
    ws_task.abort();
}
