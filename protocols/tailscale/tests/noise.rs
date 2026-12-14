use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use tailscale::key::MachinePrivate;
use tailscale::noise::{
    encode_early_payload, encode_error_frame, NoiseCipherState, NoiseError, NoiseInitiator,
    NoiseResponder, NoiseStream, HEADER_LEN, INITIATION_LEN, MAX_FRAME_LEN, MAX_PLAINTEXT_LEN,
    MSG_INITIATION, MSG_RESPONSE, MSG_TRANSPORT, RESPONSE_LEN,
};
use tailscale::CAPABILITY_VERSION;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn noise_ik_handshake_roundtrip_and_wire_layout() {
    let client_priv = MachinePrivate::from_bytes([0x11; 32]);
    let client_eph = MachinePrivate::from_bytes([0x22; 32]);
    let server_priv = MachinePrivate::from_bytes([0x33; 32]);
    let server_eph = MachinePrivate::from_bytes([0x44; 32]);

    let (initiator, init_msg) = NoiseInitiator::new_with_ephemeral(
        CAPABILITY_VERSION,
        &client_priv,
        client_eph,
        server_priv.public(),
    );
    assert_eq!(init_msg.len(), INITIATION_LEN);
    assert_eq!(
        u16::from_be_bytes([init_msg[0], init_msg[1]]),
        CAPABILITY_VERSION
    );
    assert_eq!(init_msg[2], MSG_INITIATION);
    assert_eq!(u16::from_be_bytes([init_msg[3], init_msg[4]]), 96);

    let (version, peer_pub, resp_msg, mut server_cipher) =
        NoiseResponder::accept_initiation_with_ephemeral(&server_priv, &server_eph, &init_msg)
            .expect("responder accepts initiation");
    assert_eq!(version, CAPABILITY_VERSION);
    assert_eq!(peer_pub, client_priv.public());
    assert_eq!(resp_msg.len(), RESPONSE_LEN);
    assert_eq!(resp_msg[0], MSG_RESPONSE);
    assert_eq!(u16::from_be_bytes([resp_msg[1], resp_msg[2]]), 48);

    let mut client_cipher = initiator
        .complete_response(&resp_msg)
        .expect("initiator completes handshake");

    // Client TX -> Server RX
    let mut ct = vec![0u8; 5 + 16];
    client_cipher
        .encrypt_record(b"hello", &mut ct)
        .expect("client encrypt");
    let plain_len = server_cipher
        .decrypt_record_in_place(&mut ct)
        .expect("server decrypt");
    assert_eq!(&ct[..plain_len], b"hello");

    // Server TX -> Client RX
    let mut ct2 = vec![0u8; 5 + 16];
    server_cipher
        .encrypt_record(b"world", &mut ct2)
        .expect("server encrypt");
    let plain_len2 = client_cipher
        .decrypt_record_in_place(&mut ct2)
        .expect("client decrypt");
    assert_eq!(&ct2[..plain_len2], b"world");
}

#[test]
fn noise_transport_nonce_is_big_endian_and_rejects_max_u64() {
    let key = [0xA5; 32];
    let mut cipher = NoiseCipherState::from_keys(key, key);
    let raw_aead = ChaCha20Poly1305::new((&key).into());

    // Record 0 (counter = 0)
    let mut rec0 = vec![0u8; 4 + 16];
    cipher
        .encrypt_record(b"rec0", &mut rec0)
        .expect("encrypt rec0");
    assert_eq!(cipher.tx_counter(), 1);

    // Record 1 (counter = 1): big-endian nonce = [0,0,0,0, 0,0,0,0, 0,0,0,1]
    let mut rec1 = vec![0u8; 4 + 16];
    cipher
        .encrypt_record(b"rec1", &mut rec1)
        .expect("encrypt rec1");
    assert_eq!(cipher.tx_counter(), 2);

    let be_nonce = Nonce::from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let mut check_be = rec1[..4].to_vec();
    let tag = Tag::from_slice(&rec1[4..]);
    raw_aead
        .decrypt_in_place_detached(&be_nonce, &[], &mut check_be, tag)
        .expect("big-endian nonce must decrypt");
    assert_eq!(&check_be, b"rec1");

    // Little-endian nonce [0,0,0,0, 1,0,0,0, 0,0,0,0] must NOT decrypt record 1.
    let le_nonce = Nonce::from([0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
    let mut check_le = rec1[..4].to_vec();
    assert!(
        raw_aead
            .decrypt_in_place_detached(&le_nonce, &[], &mut check_le, tag)
            .is_err(),
        "little-endian nonce must fail"
    );

    // Nonce counter == u64::MAX must be rejected on both TX and RX.
    let mut exhausted = NoiseCipherState::from_keys_with_counters(key, key, u64::MAX, u64::MAX);
    let mut out = vec![0u8; 16];
    assert!(matches!(
        exhausted.encrypt_record(b"", &mut out),
        Err(NoiseError::NonceOverflow)
    ));
    assert!(matches!(
        exhausted.decrypt_record_in_place(&mut out),
        Err(NoiseError::NonceOverflow)
    ));
}

#[test]
fn noise_handshake_rejects_bad_mac_and_handles_error_frame() {
    let client_priv = MachinePrivate::generate();
    let server_priv = MachinePrivate::generate();
    let wrong_server = MachinePrivate::generate();

    // Wrong control private key rejects initiation MAC.
    let (_init_state, init_msg) =
        NoiseInitiator::new(CAPABILITY_VERSION, &client_priv, server_priv.public());
    assert!(matches!(
        NoiseResponder::accept_initiation(&wrong_server, &init_msg),
        Err(NoiseError::AuthFailed)
    ));

    // Tampered response tag fails client completion.
    let (init_state, init_msg) =
        NoiseInitiator::new(CAPABILITY_VERSION, &client_priv, server_priv.public());
    let (_ver, _pub, mut resp_msg, _server_cipher) =
        NoiseResponder::accept_initiation(&server_priv, &init_msg).expect("server accept");
    resp_msg[RESPONSE_LEN - 1] ^= 0x01;
    assert!(matches!(
        init_state.complete_response(&resp_msg),
        Err(NoiseError::AuthFailed)
    ));

    // Unauthenticated error frame 0x03 surfaces UTF-8 message.
    let (init_state, _init_msg) =
        NoiseInitiator::new(CAPABILITY_VERSION, &client_priv, server_priv.public());
    let err_frame = encode_error_frame("unsupported protocol version").expect("encode error");
    let err = init_state
        .complete_response(&err_frame)
        .expect_err("error frame must fail");
    match err {
        NoiseError::RemoteError(msg) => assert_eq!(msg, "unsupported protocol version"),
        other => panic!("expected RemoteError, got {other:?}"),
    }
}

#[tokio::test]
async fn noise_stream_splits_large_writes_and_skips_zero_length_records() {
    let client_priv = MachinePrivate::generate();
    let server_priv = MachinePrivate::generate();
    let (initiator, init_msg) =
        NoiseInitiator::new(CAPABILITY_VERSION, &client_priv, server_priv.public());
    let (_ver, _pub, resp_msg, server_cipher) =
        NoiseResponder::accept_initiation(&server_priv, &init_msg).expect("server accept");
    let client_cipher = initiator
        .complete_response(&resp_msg)
        .expect("client complete");

    let (client_io, server_io) = tokio::io::duplex(2048);
    let mut client_stream = NoiseStream::new(client_io, client_cipher);
    let mut server_stream = NoiseStream::new(server_io, server_cipher);

    // Payload spans 4 transport frames (> 3 * MAX_PLAINTEXT_LEN).
    let expected_c2s: Vec<u8> = (0..(MAX_PLAINTEXT_LEN * 3 + 512))
        .map(|i| (i % 251) as u8)
        .collect();
    let expected_s2c: Vec<u8> = (0..(MAX_PLAINTEXT_LEN * 2 + 17))
        .map(|i| ((i * 7) % 251) as u8)
        .collect();

    let c2s_copy = expected_c2s.clone();
    let s2c_copy = expected_s2c.clone();

    let server_task = tokio::spawn(async move {
        let mut received = vec![0u8; c2s_copy.len()];
        server_stream
            .read_exact(&mut received)
            .await
            .expect("server read_exact");
        assert_eq!(received, c2s_copy);
        // 1 leading empty record + 4 data records consumed so far.
        assert_eq!(server_stream.cipher().rx_counter(), 5);

        server_stream
            .write_empty_record()
            .await
            .expect("server empty 1");
        server_stream
            .write_all(&s2c_copy)
            .await
            .expect("server write large");
        server_stream
            .write_empty_record()
            .await
            .expect("server empty 2");
        server_stream.flush().await.expect("server flush");

        // Trailing empty record is skipped cleanly before EOF.
        let mut eof_buf = [0u8; 1];
        assert_eq!(server_stream.read(&mut eof_buf).await.expect("eof"), 0);
        assert_eq!(server_stream.cipher().rx_counter(), 6);
    });

    client_stream
        .write_empty_record()
        .await
        .expect("client empty 1");
    client_stream
        .write_all(&expected_c2s)
        .await
        .expect("client write large");
    client_stream
        .write_empty_record()
        .await
        .expect("client empty 2");
    client_stream.flush().await.expect("client flush");

    let mut received_s2c = vec![0u8; expected_s2c.len()];
    client_stream
        .read_exact(&mut received_s2c)
        .await
        .expect("client read_exact");
    assert_eq!(received_s2c, expected_s2c);
    client_stream.shutdown().await.expect("client shutdown");

    server_task.await.expect("server task");
}

#[tokio::test]
async fn noise_stream_rejects_tampered_and_oversized_frames_and_marks_dead() {
    let key = [0x42; 32];

    // 1. Tampered ciphertext fails decryption and poisons stream.
    let (client_io, mut server_io) = tokio::io::duplex(4096);
    let mut tx_cipher = NoiseCipherState::from_keys(key, key);
    let rx_cipher = NoiseCipherState::from_keys(key, key);
    let mut client_stream = NoiseStream::new(client_io, rx_cipher);

    let mut frame = vec![0u8; HEADER_LEN + 8 + 16];
    frame[0] = MSG_TRANSPORT;
    frame[1..3].copy_from_slice(&(24u16).to_be_bytes());
    tx_cipher
        .encrypt_record(b"tampered", &mut frame[HEADER_LEN..])
        .expect("encrypt");
    frame[HEADER_LEN + 2] ^= 0xFF;

    server_io
        .write_all(&frame)
        .await
        .expect("write tampered frame");
    let mut buf = [0u8; 16];
    let err = client_stream
        .read(&mut buf)
        .await
        .expect_err("tampered frame must fail");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(client_stream.is_dead());
    let second_err = client_stream
        .write(b"x")
        .await
        .expect_err("dead stream must reject writes");
    assert_eq!(second_err.kind(), std::io::ErrorKind::BrokenPipe);

    // 2. Oversized frame (3 + payload_len > 4096) rejected immediately.
    let (client_io, mut server_io) = tokio::io::duplex(8192);
    let mut client_stream = NoiseStream::new(client_io, NoiseCipherState::from_keys(key, key));
    let oversized_len = (MAX_FRAME_LEN - HEADER_LEN + 1) as u16;
    let mut bad_hdr = [0u8; HEADER_LEN];
    bad_hdr[0] = MSG_TRANSPORT;
    bad_hdr[1..3].copy_from_slice(&oversized_len.to_be_bytes());
    server_io.write_all(&bad_hdr).await.expect("write bad hdr");

    let err = client_stream
        .read(&mut buf)
        .await
        .expect_err("oversized frame must fail");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(client_stream.is_dead());
}

async fn parse_upgrade_handshake(server: &mut tokio::io::DuplexStream) -> Vec<u8> {
    let mut req = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = server.read(&mut tmp).await.expect("read upgrade req");
        assert!(n > 0, "unexpected EOF reading upgrade request");
        req.extend_from_slice(&tmp[..n]);
        if req.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let text = std::str::from_utf8(&req).expect("utf8 req");
    let line = text
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("x-tailscale-handshake:"))
        .expect("missing X-Tailscale-Handshake header");
    let b64 = line.split_once(':').unwrap().1.trim();
    // Standard base64 WITH padding: 101 bytes (101 % 3 == 2) -> 136 chars ending in "=".
    assert_eq!(b64.len(), 136);
    assert!(b64.ends_with('='));
    BASE64_STANDARD
        .decode(b64)
        .expect("valid base64 initiation")
}

#[tokio::test]
async fn upgrade_and_handshake_strips_early_payload_or_preserves_h2_preface() {
    let client_priv = MachinePrivate::generate();
    let server_priv = MachinePrivate::generate();

    // Case A: server sends corked 101 + 51B Noise response + encrypted early payload + body.
    let (client_io, mut server_io) = tokio::io::duplex(8192);
    let srv_priv_a = server_priv.clone();
    let server_a = tokio::spawn(async move {
        let init = parse_upgrade_handshake(&mut server_io).await;
        let (_ver, _pub, resp, cipher) =
            NoiseResponder::accept_initiation(&srv_priv_a, &init).expect("accept");
        let mut corked = Vec::new();
        corked.extend_from_slice(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\nConnection: upgrade\r\n\r\n",
        );
        corked.extend_from_slice(&resp);
        server_io.write_all(&corked).await.expect("write 101+resp");

        let mut noise = NoiseStream::new(server_io, cipher);
        let early_json = br#"{"nodeKeyChallenge":"chalpub:0000000000000000000000000000000000000000000000000000000000000001"}"#;
        let early_frame = encode_early_payload(early_json).expect("encode early");
        noise.write_all(&early_frame).await.expect("write early");
        noise
            .write_all(b"H2-SETTINGS-AFTER-EARLY")
            .await
            .expect("write post-early");
        noise.flush().await.expect("flush server");
    });

    let (mut noise_a, early) = NoiseInitiator::upgrade_and_handshake(
        client_io,
        "control.example",
        CAPABILITY_VERSION,
        &client_priv,
        server_priv.public(),
    )
    .await
    .expect("upgrade with early payload");
    let early_bytes = early.expect("early payload must be present");
    assert!(std::str::from_utf8(&early_bytes)
        .unwrap()
        .contains("nodeKeyChallenge"));

    let mut after = [0u8; 23];
    noise_a
        .read_exact(&mut after)
        .await
        .expect("read after early");
    assert_eq!(&after, b"H2-SETTINGS-AFTER-EARLY");
    server_a.await.expect("server A");

    // Case B: no early payload; raw HTTP/2 SETTINGS frame (9B header + payload) preserved intact.
    let (client_io, mut server_io) = tokio::io::duplex(8192);
    let srv_priv_b = server_priv.clone();
    let fake_h2_settings = b"\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x64";
    let server_b = tokio::spawn(async move {
        let init = parse_upgrade_handshake(&mut server_io).await;
        let (_ver, _pub, resp, cipher) =
            NoiseResponder::accept_initiation(&srv_priv_b, &init).expect("accept");
        server_io
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\nConnection: upgrade\r\n\r\n",
            )
            .await
            .expect("write 101");
        server_io.write_all(&resp).await.expect("write resp");
        let mut noise = NoiseStream::new(server_io, cipher);
        noise
            .write_all(fake_h2_settings)
            .await
            .expect("write h2 settings");
        noise.flush().await.expect("flush");
    });

    let (mut noise_b, early_b) = NoiseInitiator::upgrade_and_handshake(
        client_io,
        "control.example",
        CAPABILITY_VERSION,
        &client_priv,
        server_priv.public(),
    )
    .await
    .expect("upgrade without early payload");
    assert!(early_b.is_none());

    let mut read_back = vec![0u8; fake_h2_settings.len()];
    noise_b
        .read_exact(&mut read_back)
        .await
        .expect("read preserved h2 bytes");
    assert_eq!(read_back, fake_h2_settings);
    server_b.await.expect("server B");

    // Case C: server sends 0x03 error frame over upgraded stream.
    let (client_io, mut server_io) = tokio::io::duplex(4096);
    let server_c = tokio::spawn(async move {
        let _init = parse_upgrade_handshake(&mut server_io).await;
        let mut corked = Vec::new();
        corked.extend_from_slice(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\nConnection: upgrade\r\n\r\n",
        );
        corked.extend_from_slice(&encode_error_frame("server busy").expect("err frame"));
        server_io.write_all(&corked).await.expect("write error");
    });

    let err = NoiseInitiator::upgrade_and_handshake(
        client_io,
        "control.example",
        CAPABILITY_VERSION,
        &client_priv,
        server_priv.public(),
    )
    .await
    .err()
    .expect("server error frame must fail");
    match err {
        NoiseError::RemoteError(msg) => assert_eq!(msg, "server busy"),
        other => panic!("expected RemoteError, got {other:?}"),
    }
    server_c.await.expect("server C");
}
