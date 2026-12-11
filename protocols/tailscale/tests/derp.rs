use std::time::Duration;

use crypto_box::aead::Aead;
use crypto_box::{Nonce, PublicKey, SalsaBox, SecretKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

use tailscale::derp::{
    read_frame, write_frame, ClientInfoPayload, DerpClient, DerpError, DerpFrame, PeerGoneReason,
    ServerInfoPayload, DERP_MAGIC, FRAME_HEADER_LEN, FRAME_PEER_GONE, FRAME_SERVER_KEY, KEY_LEN,
    MAX_FRAME_SIZE, MAX_PACKET_SIZE, NONCE_LEN, PROTOCOL_VERSION,
};
use tailscale::key::{NodePrivate, NodePublic};

struct MockDerpServerConfig {
    server_priv: NodePrivate,
    server_info: ServerInfoPayload,
    cork_server_key: bool,
    extra_server_key_bytes: Vec<u8>,
}

struct MockDerpSession {
    stream: DuplexStream,
    request_head: String,
    client_key: NodePublic,
    client_info: ClientInfoPayload,
}

async fn read_http_request(stream: &mut DuplexStream) -> String {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).await.unwrap();
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return String::from_utf8(buf).unwrap();
        }
    }
}

async fn accept_mock_derp(mut stream: DuplexStream, cfg: MockDerpServerConfig) -> MockDerpSession {
    let request_head = read_http_request(&mut stream).await;
    assert!(request_head.starts_with("GET /derp HTTP/1.1\r\n"));

    let server_pub = cfg.server_priv.public();
    let http_101 = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: DERP\r\n\
         Connection: Upgrade\r\n\
         Derp-Version: 2\r\n\
         Derp-Public-Key: {}\r\n\r\n",
        server_pub.untyped_hex()
    );

    let mut key_body =
        Vec::with_capacity(DERP_MAGIC.len() + KEY_LEN + cfg.extra_server_key_bytes.len());
    key_body.extend_from_slice(&DERP_MAGIC);
    key_body.extend_from_slice(server_pub.as_bytes());
    key_body.extend_from_slice(&cfg.extra_server_key_bytes);

    let mut key_frame = Vec::with_capacity(FRAME_HEADER_LEN + key_body.len());
    key_frame.push(FRAME_SERVER_KEY);
    key_frame.extend_from_slice(&(key_body.len() as u32).to_be_bytes());
    key_frame.extend_from_slice(&key_body);

    if cfg.cork_server_key {
        let mut combined = Vec::with_capacity(http_101.len() + key_frame.len());
        combined.extend_from_slice(http_101.as_bytes());
        combined.extend_from_slice(&key_frame);
        stream.write_all(&combined).await.unwrap();
        stream.flush().await.unwrap();
    } else {
        stream.write_all(http_101.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        stream.write_all(&key_frame).await.unwrap();
        stream.flush().await.unwrap();
    }

    let (client_key, nonce, sealed) = match read_frame(&mut stream).await.unwrap() {
        DerpFrame::ClientInfo {
            public_key,
            nonce,
            sealed,
        } => (public_key, nonce, sealed),
        other => panic!("expected ClientInfo, got {other:?}"),
    };

    let salsa_box = SalsaBox::new(
        &PublicKey::from(*client_key.as_bytes()),
        &SecretKey::from(cfg.server_priv.to_bytes()),
    );
    let client_json = salsa_box
        .decrypt(Nonce::from_slice(&nonce), sealed.as_slice())
        .unwrap();
    assert_eq!(
        std::str::from_utf8(&client_json).unwrap(),
        r#"{"version":2,"CanAckPings":true}"#
    );
    let client_info: ClientInfoPayload = serde_json::from_slice(&client_json).unwrap();

    let server_json = serde_json::to_vec(&cfg.server_info).unwrap();
    let resp_nonce = [0xAB; NONCE_LEN];
    let resp_sealed = salsa_box
        .encrypt(Nonce::from_slice(&resp_nonce), server_json.as_slice())
        .unwrap();
    write_frame(
        &mut stream,
        &DerpFrame::ServerInfo {
            nonce: resp_nonce,
            sealed: resp_sealed,
        },
    )
    .await
    .unwrap();

    MockDerpSession {
        stream,
        request_head,
        client_key,
        client_info,
    }
}

#[tokio::test]
async fn derp_handshake_corked_upgrade_and_frame_exchange() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server_priv = NodePrivate::generate();
    let server_pub = server_priv.public();
    let client_priv = NodePrivate::generate();
    let client_pub = client_priv.public();
    let peer_pub = NodePrivate::generate().public();

    let server_task = tokio::spawn(async move {
        let mut session = accept_mock_derp(
            server_io,
            MockDerpServerConfig {
                server_priv,
                server_info: ServerInfoPayload {
                    version: PROTOCOL_VERSION,
                    token_bucket_bytes_per_second: 0,
                    token_bucket_bytes_burst: 0,
                },
                cork_server_key: true,
                extra_server_key_bytes: vec![0xDE, 0xAD],
            },
        )
        .await;

        assert!(session
            .request_head
            .contains("Host: derp1.tailscale.com\r\n"));
        assert!(session.request_head.contains("Ideal-Node: 1a\r\n"));
        assert_eq!(session.client_key, client_pub);
        assert_eq!(session.client_info.version, 2);
        assert!(session.client_info.can_ack_pings);

        // Preferred client must immediately send NotePreferred(true).
        assert_eq!(
            read_frame(&mut session.stream).await.unwrap(),
            DerpFrame::NotePreferred(true)
        );

        // Receive packet from client and deliver a RecvPacket back.
        assert_eq!(
            read_frame(&mut session.stream).await.unwrap(),
            DerpFrame::SendPacket {
                dst: peer_pub,
                data: b"hello-wireguard".to_vec(),
            }
        );
        write_frame(
            &mut session.stream,
            &DerpFrame::RecvPacket {
                src: peer_pub,
                data: b"reply-from-peer".to_vec(),
            },
        )
        .await
        .unwrap();

        // Ping/Pong, KeepAlive, PeerGone, Health, Restarting, Unknown.
        write_frame(&mut session.stream, &DerpFrame::Ping(*b"12345678"))
            .await
            .unwrap();
        assert_eq!(
            read_frame(&mut session.stream).await.unwrap(),
            DerpFrame::Pong(*b"12345678")
        );

        write_frame(&mut session.stream, &DerpFrame::KeepAlive)
            .await
            .unwrap();
        write_frame(
            &mut session.stream,
            &DerpFrame::PeerGone {
                peer: peer_pub,
                reason: PeerGoneReason::NotHere,
            },
        )
        .await
        .unwrap();

        // Legacy 32-byte PeerGone without reason byte defaults to Disconnected.
        let mut legacy_pg = Vec::with_capacity(FRAME_HEADER_LEN + KEY_LEN);
        legacy_pg.push(FRAME_PEER_GONE);
        legacy_pg.extend_from_slice(&(KEY_LEN as u32).to_be_bytes());
        legacy_pg.extend_from_slice(peer_pub.as_bytes());
        session.stream.write_all(&legacy_pg).await.unwrap();
        session.stream.flush().await.unwrap();

        write_frame(
            &mut session.stream,
            &DerpFrame::Health("duplicate client".to_string()),
        )
        .await
        .unwrap();
        write_frame(
            &mut session.stream,
            &DerpFrame::Restarting {
                reconnect_in_ms: 250,
                try_for_ms: 5000,
            },
        )
        .await
        .unwrap();
        write_frame(
            &mut session.stream,
            &DerpFrame::Unknown {
                frame_type: 0x09,
                payload: vec![1, 2, 3],
            },
        )
        .await
        .unwrap();
    });

    let mut client = DerpClient::connect(
        client_io,
        "derp1.tailscale.com",
        Some("1a"),
        &client_priv,
        true,
    )
    .await
    .unwrap();

    assert_eq!(client.server_key(), server_pub);
    assert_eq!(client.server_info().version, 2);

    assert!(client
        .send_packet(peer_pub, b"hello-wireguard")
        .await
        .unwrap());
    assert_eq!(
        client.recv_frame().await.unwrap(),
        DerpFrame::RecvPacket {
            src: peer_pub,
            data: b"reply-from-peer".to_vec(),
        }
    );

    match client.recv_frame().await.unwrap() {
        DerpFrame::Ping(data) => {
            assert_eq!(data, *b"12345678");
            client.send_pong(data).await.unwrap();
        }
        other => panic!("expected Ping, got {other:?}"),
    }

    assert_eq!(client.recv_frame().await.unwrap(), DerpFrame::KeepAlive);
    assert_eq!(
        client.recv_frame().await.unwrap(),
        DerpFrame::PeerGone {
            peer: peer_pub,
            reason: PeerGoneReason::NotHere,
        }
    );
    assert_eq!(
        client.recv_frame().await.unwrap(),
        DerpFrame::PeerGone {
            peer: peer_pub,
            reason: PeerGoneReason::Disconnected,
        }
    );
    assert_eq!(
        client.recv_frame().await.unwrap(),
        DerpFrame::Health("duplicate client".to_string())
    );
    assert_eq!(
        client.recv_frame().await.unwrap(),
        DerpFrame::Restarting {
            reconnect_in_ms: 250,
            try_for_ms: 5000,
        }
    );
    assert_eq!(
        client.recv_frame().await.unwrap(),
        DerpFrame::Unknown {
            frame_type: 0x09,
            payload: vec![1, 2, 3],
        }
    );

    server_task.await.unwrap();
}

#[tokio::test]
async fn derp_into_split_supports_concurrent_reader_and_writer() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server_priv = NodePrivate::generate();
    let client_priv = NodePrivate::generate();
    let peer_pub = NodePrivate::generate().public();

    let server_task = tokio::spawn(async move {
        let mut session = accept_mock_derp(
            server_io,
            MockDerpServerConfig {
                server_priv,
                server_info: ServerInfoPayload {
                    version: 2,
                    ..Default::default()
                },
                cork_server_key: false,
                extra_server_key_bytes: vec![],
            },
        )
        .await;
        assert!(!session.request_head.contains("Ideal-Node:"));

        // Server echoes SendPacket back as RecvPacket and Ping back as Pong.
        for _ in 0..2 {
            match read_frame(&mut session.stream).await.unwrap() {
                DerpFrame::SendPacket { dst, data } => {
                    write_frame(
                        &mut session.stream,
                        &DerpFrame::RecvPacket { src: dst, data },
                    )
                    .await
                    .unwrap();
                }
                DerpFrame::Ping(payload) => {
                    write_frame(&mut session.stream, &DerpFrame::Pong(payload))
                        .await
                        .unwrap();
                }
                other => panic!("unexpected frame on server: {other:?}"),
            }
        }
    });

    let client = DerpClient::connect(client_io, "derp2.tailscale.com", None, &client_priv, false)
        .await
        .unwrap();
    let (mut reader, mut writer) = client.into_split();

    let write_task = tokio::spawn(async move {
        assert!(writer
            .send_packet(peer_pub, b"split-payload")
            .await
            .unwrap());
        writer.send_ping(*b"pingpong").await.unwrap();
    });

    let read_task = tokio::spawn(async move {
        let f1 = reader.recv_frame().await.unwrap();
        let f2 = reader.recv_frame().await.unwrap();
        (f1, f2)
    });

    write_task.await.unwrap();
    let (f1, f2) = read_task.await.unwrap();
    assert_eq!(
        f1,
        DerpFrame::RecvPacket {
            src: peer_pub,
            data: b"split-payload".to_vec(),
        }
    );
    assert_eq!(f2, DerpFrame::Pong(*b"pingpong"));

    server_task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn derp_token_bucket_rate_limit_drops_excess_and_refills() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server_priv = NodePrivate::generate();
    let client_priv = NodePrivate::generate();
    let peer_pub = NodePrivate::generate().public();

    // Wire cost per 13-byte payload = 5B header + 32B dst key + 13B data = 50 bytes.
    // Burst = 50 bytes (1 packet), rate = 50 bytes/sec.
    let server_task = tokio::spawn(async move {
        let mut session = accept_mock_derp(
            server_io,
            MockDerpServerConfig {
                server_priv,
                server_info: ServerInfoPayload {
                    version: 2,
                    token_bucket_bytes_per_second: 50,
                    token_bucket_bytes_burst: 50,
                },
                cork_server_key: false,
                extra_server_key_bytes: vec![],
            },
        )
        .await;

        // Only packet #1 and packet #3 (after refill) should arrive; #2 was dropped.
        assert_eq!(
            read_frame(&mut session.stream).await.unwrap(),
            DerpFrame::SendPacket {
                dst: peer_pub,
                data: b"packet-000001".to_vec(),
            }
        );
        assert_eq!(
            read_frame(&mut session.stream).await.unwrap(),
            DerpFrame::SendPacket {
                dst: peer_pub,
                data: b"packet-000003".to_vec(),
            }
        );
    });

    let mut client =
        DerpClient::connect(client_io, "derp3.tailscale.com", None, &client_priv, false)
            .await
            .unwrap();

    assert!(client
        .send_packet(peer_pub, b"packet-000001")
        .await
        .unwrap());
    // Immediately sending another 50B wire frame exceeds bucket -> silently dropped.
    assert!(!client
        .send_packet(peer_pub, b"packet-000002")
        .await
        .unwrap());

    // Advance virtual clock by 1 second -> refills 50 bytes -> next packet succeeds.
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(client
        .send_packet(peer_pub, b"packet-000003")
        .await
        .unwrap());

    server_task.await.unwrap();
}

#[tokio::test]
async fn derp_rejects_oversized_packets_and_frames_and_bad_server_key() {
    let (mut client_io, mut server_io) = tokio::io::duplex(1024);

    // Oversized incoming frame (> 1 MiB) rejected before reading payload.
    let mut bad_hdr = [0u8; FRAME_HEADER_LEN];
    bad_hdr[0] = 0x05;
    bad_hdr[1..5].copy_from_slice(&((MAX_FRAME_SIZE + 1) as u32).to_be_bytes());
    server_io.write_all(&bad_hdr).await.unwrap();
    server_io.flush().await.unwrap();
    match read_frame(&mut client_io).await {
        Err(DerpError::FrameTooLarge(n)) => assert_eq!(n, MAX_FRAME_SIZE + 1),
        other => panic!("expected FrameTooLarge, got {other:?}"),
    }

    // Oversized outbound packet (> 64 KiB) rejected before writing.
    let big = vec![0u8; MAX_PACKET_SIZE + 1];
    let dst = NodePrivate::generate().public();
    match write_frame(&mut client_io, &DerpFrame::SendPacket { dst, data: big }).await {
        Err(DerpError::PacketTooLarge(n)) => assert_eq!(n, MAX_PACKET_SIZE + 1),
        other => panic!("expected PacketTooLarge, got {other:?}"),
    }

    // Bad ServerKey magic during handshake fails with InvalidServerKey.
    let (c_io, mut s_io) = tokio::io::duplex(4096);
    let client_priv = NodePrivate::generate();
    let srv = tokio::spawn(async move {
        let _ = read_http_request(&mut s_io).await;
        let resp =
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n";
        s_io.write_all(resp.as_bytes()).await.unwrap();
        let mut frame = vec![FRAME_SERVER_KEY];
        frame.extend_from_slice(&(40u32).to_be_bytes());
        frame.extend_from_slice(&[0x00; 40]);
        s_io.write_all(&frame).await.unwrap();
        s_io.flush().await.unwrap();
    });
    match DerpClient::connect(c_io, "bad.tailscale.com", None, &client_priv, false).await {
        Err(DerpError::InvalidServerKey) => {}
        other => panic!("expected InvalidServerKey, got {other:?}"),
    }
    srv.await.unwrap();
}
