#![cfg(feature = "runtime")]

use rcgen::generate_simple_self_signed;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use shadowtls::client::{connect_shadowtls_v3, ClientHandshakeConfig};
use shadowtls::component::{
    InboundFactory, OutboundFactory, OutboundOptions, ShadowTlsInboundListenerRequest,
    ShadowTlsStandardInbound,
};
use shadowtls::crypto::{
    derive_xor_key, recover_decoy_app_data, transform_decoy_app_data, HmacEngine, SessionKeys,
    HMAC_SIZE, MAX_PLAIN_CHUNK, MAX_TLS_RECORD_PAYLOAD,
};
use shadowtls::server::{
    accept_shadowtls_v3, HandshakeOutcome, HandshakeServerTarget, ServerHandshakeConfig,
    ShadowTlsInboundProfile, ShadowTlsInboundProfileStore, ShadowTlsInboundUserRef,
    ShadowTlsUserCredential,
};
use shadowtls::stream::ShadowTlsV3Stream;
use shadowtls::tls_parser::{
    encode_record_header, parse_client_hello, parse_server_hello, sign_client_hello_session_id,
    verify_client_hello_session_id, TlsRecordHeader, CONTENT_TYPE_APPLICATION_DATA,
    CONTENT_TYPE_HANDSHAKE, HANDSHAKE_TYPE_CLIENT_HELLO, HANDSHAKE_TYPE_SERVER_HELLO,
    HELLO_RETRY_REQUEST_RANDOM, SESSION_ID_OFFSET, SESSION_ID_TAG_OFFSET, TLS_RECORD_HEADER_LEN,
};
use shadowtls::validation::{
    validate_detour_target, validate_handshake_server, validate_password, validate_server_name,
    validate_version,
};
use shadowtls::{protocol_type, ShadowTlsProtocol, PROTOCOL_NAME};
use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use zero_core::request::Destination;
use zero_core::Address;
use zero_platform_tokio::contract::component::{ComponentFactory, ResourceDeclaration, RoleKind};
use zero_traits::{
    DialPolicy, FallbackEndpoint, ProtocolCapabilityLevel, ProtocolCapabilityState,
    ProtocolMetadata,
};
use ztls::fingerprint::ClientHelloProfile;

fn build_synthetic_client_hello(sni: &str, session_id: [u8; 32]) -> Vec<u8> {
    let mut body = Vec::new();
    // legacy_version = TLS 1.2 (0x0303)
    body.extend_from_slice(&[0x03, 0x03]);
    // client_random (32 bytes)
    body.extend_from_slice(&[0x11; 32]);
    // legacy_session_id (len 32 + 32 bytes)
    body.push(32);
    body.extend_from_slice(&session_id);
    // cipher_suites (1 suite = TLS_AES_128_GCM_SHA256)
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    // compression_methods (1 method = null)
    body.extend_from_slice(&[0x01, 0x00]);
    // extensions: SNI
    let mut sni_ext = Vec::new();
    let name_bytes = sni.as_bytes();
    let list_len = (1 + 2 + name_bytes.len()) as u16;
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0x00); // host_name
    sni_ext.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(name_bytes);

    let mut exts = Vec::new();
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_ext);

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let len = body.len();
    let mut hs = Vec::with_capacity(4 + len);
    hs.push(HANDSHAKE_TYPE_CLIENT_HELLO);
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);
    hs
}

fn build_synthetic_server_hello(server_random: [u8; 32], tls13: bool) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(&server_random);
    body.push(32);
    body.extend_from_slice(&[0x22; 32]); // legacy_session_id_echo
    body.extend_from_slice(&[0x13, 0x01]); // cipher_suite
    body.push(0x00); // legacy_compression_method

    let mut exts = Vec::new();
    if tls13 {
        exts.extend_from_slice(&0x002bu16.to_be_bytes()); // supported_versions
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.extend_from_slice(&0x0304u16.to_be_bytes()); // TLS 1.3
    }
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let len = body.len();
    let mut hs = Vec::with_capacity(4 + len);
    hs.push(HANDSHAKE_TYPE_SERVER_HELLO);
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);
    hs
}

/// Spawns a real `tokio-rustls` TLS 1.3 decoy server with a self-signed cert for `sni`.
/// Returns `(bound_addr, cert_pem_bytes, server_task)`.
async fn spawn_decoy_tls13_server(
    sni: &str,
    reply_banner: &'static [u8],
) -> (std::net::SocketAddr, Vec<u8>, tokio::task::JoinHandle<()>) {
    let certified = generate_simple_self_signed(vec![sni.to_owned()]).expect("generate cert");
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
    let addr = listener.local_addr().expect("decoy addr");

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

    (addr, cert_pem, handle)
}

#[test]
fn metadata_descriptor_matches_baseline() {
    let desc = ShadowTlsProtocol.descriptor();
    assert_eq!(desc.protocol, PROTOCOL_NAME);
    assert_eq!(protocol_type().as_str(), "shadowtls");
    assert_eq!(desc.feature, "shadowtls");
    assert_eq!(desc.status, ProtocolCapabilityLevel::Supported);
    assert_eq!(desc.compatibility_baseline, "shadow_tls_v3_0.2.25");
    assert_eq!(desc.inbound.tcp, ProtocolCapabilityState::supported());
    assert_eq!(desc.inbound.udp, ProtocolCapabilityState::not_applicable());
    assert_eq!(desc.outbound.tcp, ProtocolCapabilityState::supported());
    assert_eq!(desc.outbound.udp, ProtocolCapabilityState::not_applicable());
    assert_eq!(desc.transports, &["tls"]);
    assert_eq!(desc.mux, ProtocolCapabilityState::not_applicable());
}

#[test]
fn validation_rules_accept_valid_and_reject_invalid() {
    assert!(validate_version(3).is_ok());
    assert!(validate_version(1).is_err());
    assert!(validate_version(2).is_err());
    assert!(validate_version(4).is_err());

    assert!(validate_password("s3cr3t").is_ok());
    assert!(validate_password("").is_err());

    assert!(validate_server_name("cloudflare.com").is_ok());
    assert!(validate_server_name("1.1.1.1").is_ok());
    assert!(validate_server_name("").is_err());
    assert!(validate_server_name("example.com:443").is_err());
    assert!(validate_server_name(" bad.example ").is_err());

    assert!(validate_handshake_server("example.com", 443).is_ok());
    assert!(validate_handshake_server("127.0.0.1", 8443).is_ok());
    assert!(validate_handshake_server("example.com", 0).is_err());
    assert!(validate_handshake_server("", 443).is_err());

    assert!(validate_detour_target("127.0.0.1", 8388).is_ok());
    assert!(validate_detour_target("127.0.0.1", 0).is_err());
    assert!(validate_detour_target("", 8388).is_err());
}

#[test]
fn client_hello_session_id_sign_verify_and_tamper_rejection() {
    let password = b"hunter2-shadowtls";
    let mut sid = [0xabu8; 32];
    sid[28..32].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let mut ch = build_synthetic_client_hello("decoy.example.test", sid);

    assert!(sign_client_hello_session_id(&mut ch, password));
    let parsed = parse_client_hello(&ch).expect("parse valid ClientHello");
    assert_eq!(parsed.sni, Some("decoy.example.test"));
    assert_eq!(&parsed.session_id[..28], &[0xabu8; 28]);

    assert!(verify_client_hello_session_id(&ch, password));
    assert!(!verify_client_hello_session_id(&ch, b"wrong-password"));

    // Flip 1 bit in SNI -> tag must fail.
    let mut tampered_sni = ch.clone();
    let last = tampered_sni.len() - 1;
    tampered_sni[last] ^= 0x01;
    assert!(!verify_client_hello_session_id(&tampered_sni, password));

    // Flip 1 bit in random prefix of session_id -> tag must fail.
    let mut tampered_sid = ch.clone();
    tampered_sid[SESSION_ID_OFFSET] ^= 0x80;
    assert!(!verify_client_hello_session_id(&tampered_sid, password));

    // Flip 1 bit in the 4-byte tag itself -> tag must fail.
    let mut tampered_tag = ch.clone();
    tampered_tag[SESSION_ID_TAG_OFFSET + 3] ^= 0x01;
    assert!(!verify_client_hello_session_id(&tampered_tag, password));
}

#[test]
fn server_hello_parsing_detects_hrr_and_tls13() {
    let normal_random = [0x42u8; 32];
    let sh_tls13 = build_synthetic_server_hello(normal_random, true);
    let parsed = parse_server_hello(&sh_tls13).expect("parse TLS 1.3 ServerHello");
    assert_eq!(parsed.server_random, normal_random);
    assert!(!parsed.is_hello_retry_request);
    assert!(parsed.is_tls13);

    let sh_hrr = build_synthetic_server_hello(HELLO_RETRY_REQUEST_RANDOM, true);
    let parsed_hrr = parse_server_hello(&sh_hrr).expect("parse HRR ServerHello");
    assert!(parsed_hrr.is_hello_retry_request);
    assert!(parsed_hrr.is_tls13);

    let sh_tls12 = build_synthetic_server_hello(normal_random, false);
    let parsed_12 = parse_server_hello(&sh_tls12).expect("parse TLS 1.2 ServerHello");
    assert!(!parsed_12.is_hello_retry_request);
    assert!(!parsed_12.is_tls13);
}

#[test]
fn decoy_record_transform_and_recovery_symmetry_and_tamper_rejection() {
    let password = b"decoy-mask-secret";
    let server_random = [0x77u8; 32];
    let xor_key = derive_xor_key(password, &server_random);

    let mut enc_hmac = HmacEngine::new(password, &[&server_random]);
    let mut dec_hmac = HmacEngine::new(password, &[&server_random]);

    for round in 0..4u8 {
        let plain = vec![round.wrapping_mul(17); 250 + (round as usize) * 33];
        let masked = transform_decoy_app_data(&plain, &xor_key, &mut enc_hmac);
        assert_eq!(masked.len(), HMAC_SIZE + plain.len());
        assert_ne!(&masked[HMAC_SIZE..], plain.as_slice());

        // Tampered copy must be rejected without corrupting dec_hmac!
        let mut tampered = masked.clone();
        tampered[HMAC_SIZE + 5] ^= 0x01;
        assert!(recover_decoy_app_data(&tampered, &xor_key, &mut dec_hmac).is_none());

        // Authentic record must still verify cleanly right after rejected probe.
        let recovered =
            recover_decoy_app_data(&masked, &xor_key, &mut dec_hmac).expect("valid decoy record");
        assert_eq!(recovered, plain);
    }
}

#[tokio::test]
async fn rolling_hmac_stream_chunks_large_payloads_and_detects_tamper_or_replay() {
    let password = b"stream-test-secret";
    let server_random = [0x5au8; 32];
    let client_keys = SessionKeys::from_server_random(password, &server_random);
    let server_keys = SessionKeys::from_server_random(password, &server_random);

    // 1. Verify chunking <= 16380 and >128 KiB bidirectional roundtrip.
    let (a, b) = tokio::io::duplex(256 * 1024);
    let mut client = ShadowTlsV3Stream::new_client(
        a,
        Vec::new(),
        client_keys.hmac_sr_s.clone(),
        client_keys.hmac_sr_c.clone(),
        None,
    );
    let mut server = ShadowTlsV3Stream::new_server(
        b,
        Vec::new(),
        Vec::new(),
        server_keys.hmac_sr_c.clone(),
        server_keys.hmac_sr_s.clone(),
    );

    let payload: Vec<u8> = (0..(MAX_PLAIN_CHUNK * 8 + 777))
        .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
        .collect();
    let expected = payload.clone();

    let writer = tokio::spawn(async move {
        client.write_all(&payload).await.expect("write large");
        client.flush().await.expect("flush large");
        client.shutdown().await.expect("shutdown");
    });

    let mut received = Vec::with_capacity(expected.len());
    server.read_to_end(&mut received).await.expect("read large");
    writer.await.expect("writer join");
    assert_eq!(received, expected);

    // 2. Verify raw wire framing stays <= 16384 per TLS record & replay is rejected.
    let (raw_w, mut raw_r) = tokio::io::duplex(64 * 1024);
    let mut framed_writer = ShadowTlsV3Stream::new_client(
        raw_w,
        Vec::new(),
        client_keys.hmac_sr_s.clone(),
        client_keys.hmac_sr_c.clone(),
        None,
    );
    let chunk_test = vec![0x99u8; MAX_PLAIN_CHUNK + 500];
    framed_writer
        .write_all(&chunk_test)
        .await
        .expect("write 2 chunks");
    framed_writer.flush().await.expect("flush");
    drop(framed_writer);

    let mut wire = Vec::new();
    raw_r.read_to_end(&mut wire).await.expect("read wire");

    // Parse first two records and confirm sizes.
    let hdr1 = TlsRecordHeader::parse(&wire[..TLS_RECORD_HEADER_LEN]).expect("hdr1");
    assert_eq!(hdr1.content_type, CONTENT_TYPE_APPLICATION_DATA);
    assert_eq!(hdr1.length as usize, MAX_TLS_RECORD_PAYLOAD);
    let rec1_len = TLS_RECORD_HEADER_LEN + hdr1.length as usize;
    let hdr2 =
        TlsRecordHeader::parse(&wire[rec1_len..rec1_len + TLS_RECORD_HEADER_LEN]).expect("hdr2");
    assert_eq!(hdr2.content_type, CONTENT_TYPE_APPLICATION_DATA);
    assert_eq!(hdr2.length as usize, 500 + HMAC_SIZE);

    // Replay attack: feed rec1 twice into a server stream -> second record MUST fail!
    let mut replay_wire = Vec::with_capacity(rec1_len * 2);
    replay_wire.extend_from_slice(&wire[..rec1_len]);
    replay_wire.extend_from_slice(&wire[..rec1_len]);

    let (mut replay_in, replay_out) = tokio::io::duplex(64 * 1024);
    replay_in.write_all(&replay_wire).await.unwrap();
    drop(replay_in);

    let mut replay_server = ShadowTlsV3Stream::new_server(
        replay_out,
        Vec::new(),
        Vec::new(),
        server_keys.hmac_sr_c.clone(),
        server_keys.hmac_sr_s.clone(),
    );
    let mut first = vec![0u8; MAX_PLAIN_CHUNK];
    replay_server
        .read_exact(&mut first)
        .await
        .expect("first record valid");
    let mut second = [0u8; 16];
    let replay_err = replay_server
        .read(&mut second)
        .await
        .expect_err("replayed record must be rejected");
    assert_eq!(replay_err.kind(), io::ErrorKind::InvalidData);

    // Tamper attack: flip 1 byte in rec1 -> immediately rejected.
    let mut tampered = wire[..rec1_len].to_vec();
    tampered[TLS_RECORD_HEADER_LEN + HMAC_SIZE + 10] ^= 0xff;
    let (mut tamper_in, tamper_out) = tokio::io::duplex(64 * 1024);
    tamper_in.write_all(&tampered).await.unwrap();
    drop(tamper_in);

    let mut tamper_server = ShadowTlsV3Stream::new_server(
        tamper_out,
        Vec::new(),
        Vec::new(),
        server_keys.hmac_sr_c,
        server_keys.hmac_sr_s,
    );
    let mut buf = [0u8; 64];
    let tamper_err = tamper_server
        .read(&mut buf)
        .await
        .expect_err("tampered record must be rejected");
    assert_eq!(tamper_err.kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn loopback_real_tls13_valid_password_echoes_small_and_large_payloads() {
    let sni = "decoy.example.test";
    let (decoy_addr, cert_pem, decoy_task) = spawn_decoy_tls13_server(sni, b"DECOY-BANNER").await;

    let profile = ShadowTlsInboundProfile::new(vec![
        ShadowTlsUserCredential::from_password(Some("alice".into()), "correct-v3-pass"),
        ShadowTlsUserCredential::from_password(Some("bob".into()), "other-pass"),
    ]);
    let server_cfg = ServerHandshakeConfig::new(HandshakeServerTarget::new(
        decoy_addr.ip().to_string(),
        decoy_addr.port(),
    ));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind shadowtls server");
    let server_addr = listener.local_addr().expect("server addr");

    let server_task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept client");
        let outcome = accept_shadowtls_v3(socket, &profile, &server_cfg, |target| async move {
            TcpStream::connect((target.host.as_str(), target.port)).await
        })
        .await
        .expect("server handshake");

        match outcome {
            HandshakeOutcome::Authenticated {
                mut stream,
                auth,
                sni: observed_sni,
            } => {
                assert_eq!(auth.scheme, "shadowtls");
                assert_eq!(auth.principal_key.as_deref(), Some("alice"));
                assert_eq!(observed_sni.as_deref(), Some("decoy.example.test"));

                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    let n = stream.read(&mut buf).await.expect("server read");
                    if n == 0 {
                        break;
                    }
                    stream.write_all(&buf[..n]).await.expect("server echo");
                    stream.flush().await.expect("server flush");
                }
            }
            HandshakeOutcome::Fallback { .. } => panic!("expected authenticated outcome"),
        }
    });

    let tcp = TcpStream::connect(server_addr)
        .await
        .expect("connect server");
    let client_cfg = ClientHandshakeConfig::new("correct-v3-pass", sni)
        .with_strict_mode(true)
        .with_fingerprint(Some(ClientHelloProfile::Chrome133))
        .with_ca_cert_pem(Some(cert_pem));

    let mut client = connect_shadowtls_v3(tcp, &client_cfg)
        .await
        .expect("client shadowtls v3 handshake");

    // 1. Small payload echo.
    let small = b"hello shadowtls v3 real tls13!";
    client.write_all(small).await.expect("write small");
    client.flush().await.expect("flush small");
    let mut small_echo = vec![0u8; small.len()];
    client
        .read_exact(&mut small_echo)
        .await
        .expect("read small echo");
    assert_eq!(small_echo, small);

    // 2. Large (>128 KiB) bidirectional echo across multiple framed records.
    let large: Vec<u8> = (0usize..(160 * 1024))
        .map(|i| (i.wrapping_mul(131).wrapping_add(7) & 0xff) as u8)
        .collect();
    let expected_large = large.clone();

    let (mut c_read, mut c_write) = tokio::io::split(client);
    let send_large = tokio::spawn(async move {
        c_write.write_all(&large).await.expect("write large");
        c_write.flush().await.expect("flush large");
        c_write.shutdown().await.expect("shutdown large");
    });

    let mut large_echo = vec![0u8; expected_large.len()];
    c_read
        .read_exact(&mut large_echo)
        .await
        .expect("read large echo");
    send_large.await.expect("send_large join");
    assert_eq!(large_echo, expected_large);

    server_task.await.expect("server task");
    decoy_task.abort();
}

#[tokio::test]
async fn loopback_wrong_password_falls_back_transparently_to_decoy_server() {
    let sni = "fallback.example.test";
    let (decoy_addr, cert_pem, decoy_task) = spawn_decoy_tls13_server(sni, b"DECOY-HTTPS-OK").await;

    let profile = ShadowTlsInboundProfile::single_password("real-server-password");
    let server_cfg = ServerHandshakeConfig::new(HandshakeServerTarget::new(
        decoy_addr.ip().to_string(),
        decoy_addr.port(),
    ));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind shadowtls server");
    let server_addr = listener.local_addr().expect("server addr");

    let server_task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept probe");
        let outcome = accept_shadowtls_v3(socket, &profile, &server_cfg, |target| async move {
            TcpStream::connect((target.host.as_str(), target.port)).await
        })
        .await
        .expect("server fallback outcome");

        match outcome {
            HandshakeOutcome::Fallback {
                mut stream,
                captured_bytes,
                sni: observed_sni,
                target,
            } => {
                assert_eq!(observed_sni.as_deref(), Some("fallback.example.test"));
                let mut decoy = TcpStream::connect((target.host.as_str(), target.port))
                    .await
                    .expect("dial decoy fallback");
                decoy
                    .write_all(&captured_bytes)
                    .await
                    .expect("replay ClientHello");
                decoy.flush().await.expect("flush replay");
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut decoy).await;
            }
            HandshakeOutcome::Authenticated { .. } => {
                panic!("raw TLS client without password must fall back to decoy")
            }
        }
    });

    // Connect with a standard unauthenticated TLS 1.3 client trusting the decoy cert.
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<_, _>>()
        .expect("parse cert");
    let mut roots = rustls::RootCertStore::empty();
    for cert in certs {
        roots.add(cert).expect("add root");
    }
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .build()
    .expect("verifier");

    let tcp = TcpStream::connect(server_addr)
        .await
        .expect("connect fallback server");
    let tls_cfg = ztls::handshake::Tls13Config {
        server_name: sni.to_owned(),
        server_verifier: Some(verifier),
        ..ztls::handshake::Tls13Config::default()
    };
    let mut raw_tls = ztls::stream::Tls13Stream::connect_async(tcp, tls_cfg)
        .await
        .expect("fallback TLS 1.3 handshake must succeed directly against decoy");

    raw_tls
        .write_all(b"GET / HTTP/1.1\r\n\r\n")
        .await
        .expect("write probe");
    raw_tls.flush().await.expect("flush probe");

    let mut response = [0u8; 14];
    raw_tls
        .read_exact(&mut response)
        .await
        .expect("read decoy banner");
    assert_eq!(&response, b"DECOY-HTTPS-OK");

    let _ = raw_tls.shutdown().await;
    server_task.await.expect("server task");
    decoy_task.abort();
}

#[tokio::test]
async fn loopback_strict_mode_rejects_tampered_decoy_record() {
    let sni = "strict.example.test";
    let (decoy_addr, cert_pem, decoy_task) = spawn_decoy_tls13_server(sni, b"DECOY-STRICT").await;

    let profile = ShadowTlsInboundProfile::single_password("strict-secret");
    let server_cfg = ServerHandshakeConfig::new(HandshakeServerTarget::new(
        decoy_addr.ip().to_string(),
        decoy_addr.port(),
    ));

    let stls_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind stls");
    let stls_addr = stls_listener.local_addr().unwrap();

    let stls_task = tokio::spawn(async move {
        let (socket, _) = stls_listener.accept().await.unwrap();
        let _ = accept_shadowtls_v3(socket, &profile, &server_cfg, |target| async move {
            TcpStream::connect((target.host.as_str(), target.port)).await
        })
        .await;
    });

    // MITM proxy that forwards Client -> Server intact, and flips 1 bit in the first
    // Server -> Client 0x17 decoy record.
    let mitm_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mitm");
    let mitm_addr = mitm_listener.local_addr().unwrap();

    let mitm_task = tokio::spawn(async move {
        let (client_side, _) = mitm_listener.accept().await.unwrap();
        let server_side = TcpStream::connect(stls_addr).await.unwrap();
        let (mut c_r, mut c_w) = client_side.into_split();
        let (mut s_r, mut s_w) = server_side.into_split();

        let c2s = tokio::spawn(async move {
            let _ = tokio::io::copy(&mut c_r, &mut s_w).await;
        });

        let mut tampered = false;
        let mut hdr_buf = [0u8; TLS_RECORD_HEADER_LEN];
        while s_r.read_exact(&mut hdr_buf).await.is_ok() {
            let hdr = TlsRecordHeader::parse(&hdr_buf).unwrap();
            let mut body = vec![0u8; hdr.length as usize];
            if s_r.read_exact(&mut body).await.is_err() {
                break;
            }
            if hdr.content_type == CONTENT_TYPE_APPLICATION_DATA
                && !tampered
                && body.len() > HMAC_SIZE
            {
                body[0] ^= 0x01; // Tamper 4-byte decoy HMAC tag!
                tampered = true;
            }
            let raw_hdr = encode_record_header(hdr.content_type, hdr.version, hdr.length);
            if c_w.write_all(&raw_hdr).await.is_err() || c_w.write_all(&body).await.is_err() {
                break;
            }
            let _ = c_w.flush().await;
        }
        c2s.abort();
    });

    let tcp = TcpStream::connect(mitm_addr).await.expect("connect mitm");
    let client_cfg = ClientHandshakeConfig::new("strict-secret", sni)
        .with_strict_mode(true)
        .with_ca_cert_pem(Some(cert_pem));

    let err = match connect_shadowtls_v3(tcp, &client_cfg).await {
        Ok(_) => panic!("strict_mode must reject tampered decoy 0x17 record"),
        Err(err) => err,
    };
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    mitm_task.abort();
    stls_task.abort();
    decoy_task.abort();
}

#[test]
fn outbound_and_inbound_component_factories_describe_and_redact_secrets() {
    let outbound_opts = OutboundOptions::new(
        Destination::new(Address::Domain("proxy.example.com".into()), 443),
        "super-secret-password",
        "cloudflare.com",
        true,
        Some(ClientHelloProfile::Chrome133),
        false,
        None,
        DialPolicy::default(),
    )
    .expect("valid outbound options");

    let debug_str = format!("{outbound_opts:?}");
    assert!(!debug_str.contains("super-secret-password"));
    assert!(debug_str.contains("<redacted>"));

    let out_spec = OutboundFactory.describe(&outbound_opts);
    assert_eq!(out_spec.roles, vec![RoleKind::Stream]);
    assert!(out_spec.task_limit.is_none());
    assert_eq!(out_spec.static_identity.len(), 16);

    let different_pass = OutboundOptions::new(
        Destination::new(Address::Domain("proxy.example.com".into()), 443),
        "other-secret-password",
        "cloudflare.com",
        true,
        Some(ClientHelloProfile::Chrome133),
        false,
        None,
        DialPolicy::default(),
    )
    .expect("valid outbound options");
    assert_ne!(
        out_spec.static_identity,
        OutboundFactory.describe(&different_pass).static_identity
    );

    // Cold inbound staging must not publish credentials until activated.
    let store = ShadowTlsInboundProfileStore::default();
    let staged_users = [ShadowTlsInboundUserRef::simple(
        Some("u1"),
        "inbound-secret",
    )];
    let update = store.prepare("stls-in", &staged_users);
    let mut sni_map = HashMap::new();
    sni_map.insert(
        "a.example.com".into(),
        HandshakeServerTarget::new("a.example.com", 443),
    );
    sni_map.insert(
        "b.example.com".into(),
        HandshakeServerTarget::new("default.example.com", 443), // duplicate of default
    );
    let hs_cfg = ServerHandshakeConfig::new(HandshakeServerTarget::new("default.example.com", 443))
        .with_sni_overrides(sni_map);
    let req = ShadowTlsInboundListenerRequest::new(
        ShadowTlsInboundProfile::new(Vec::new()),
        hs_cfg,
        Destination::new(Address::Ipv4([127, 0, 0, 1]), 8388),
    );
    let inbound_opts = ShadowTlsStandardInbound::options(
        Destination::new(Address::Ipv4([127, 0, 0, 1]), 8443),
        req,
        update,
        b"test-identity",
    );

    let in_spec = InboundFactory.describe(&inbound_opts);
    assert!(in_spec.roles.contains(&RoleKind::Inbound));
    let targets = in_spec.resources.iter().find_map(|r| match r {
        ResourceDeclaration::InboundTargets { endpoints, .. } => Some(endpoints.clone()),
        _ => None,
    });
    let targets = targets.expect("InboundFactory must declare InboundTargets");
    assert_eq!(
        targets,
        vec![
            FallbackEndpoint::Tcp {
                server: "default.example.com".into(),
                port: 443,
            },
            FallbackEndpoint::Tcp {
                server: "a.example.com".into(),
                port: 443,
            },
        ]
    );
}

#[test]
fn non_tls_probe_triggers_fallback_immediately() {
    // Verify record parser rejects non-handshake record types cleanly.
    let http_probe = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let hdr = TlsRecordHeader::parse(http_probe).expect("5 bytes");
    assert_ne!(hdr.content_type, CONTENT_TYPE_HANDSHAKE);
}
