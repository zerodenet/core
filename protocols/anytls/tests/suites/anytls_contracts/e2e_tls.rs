use anytls::auth::UserCredential;
use anytls::client::{start_client_on_stream, AnytlsClient, BoxedTlsDialer};
use anytls::component::{
    AnytlsInboundListenerRequest, AnytlsSessionPool, AnytlsStandardInbound, InboundFactory,
    OutboundOptions, PoolFactory, RoleFactory,
};
use anytls::padding::{PaddingFactory, SharedPadding};
use anytls::pool::PoolTimingPolicy;
use anytls::server::{
    accept_server_session, AnytlsInboundProfile, AnytlsInboundProfileStore, AnytlsInboundUserRef,
};
use anytls::uot::{
    detect_uot_version, encode_uot_datagram, read_uot_datagram, UotRequest, UotVersion,
};
use anytls::wire::{encode_frame, read_socks_addr, Command, FrameHeader};
use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zero_core::address::Address;
use zero_core::component::ComponentId;
use zero_core::request::Destination;
use zero_platform_tokio::contract::component::ComponentFactory;
use zero_platform_tokio::contract::network::UpstreamBinding;
use zero_platform_tokio::contract::CancellationToken;
use zero_platform_tokio::TcpRelayStream;
use zero_transport::profile::OwnedClientTlsProfile;

struct TestTlsPair {
    acceptor: TlsAcceptor,
    connector: TlsConnector,
    cert_pem: String,
    key_pem: String,
}

fn build_test_tls() -> TestTlsPair {
    let certified = generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert_der = CertificateDer::from(certified.cert.der().to_vec());
    let key_der = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap();
    let cert_pem = certified.cert.pem();
    let key_pem = certified.signing_key.serialize_pem();

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();

    TestTlsPair {
        acceptor: TlsAcceptor::from(Arc::new(server_cfg)),
        connector: TlsConnector::from(Arc::new(client_cfg)),
        cert_pem,
        key_pem,
    }
}

fn make_tls_dialer(addr: SocketAddr, connector: TlsConnector) -> BoxedTlsDialer {
    Arc::new(move || {
        let connector = connector.clone();
        Box::pin(async move {
            let tcp = TcpStream::connect(addr).await?;
            let name = ServerName::try_from("localhost").unwrap();
            let tls = connector.connect(name, tcp).await?;
            Ok(TcpRelayStream::new(tls))
        })
    })
}

enum ServerMode {
    Echo,
    FailSynAck(&'static str),
}

async fn spawn_anytls_test_server(
    acceptor: TlsAcceptor,
    profile: AnytlsInboundProfile,
    mode: ServerMode,
    cancel: CancellationToken,
) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted_conns = Arc::new(AtomicUsize::new(0));
    let accepted_counter = accepted_conns.clone();
    let mode = Arc::new(mode);

    let handle = tokio::spawn(async move {
        loop {
            let accept = tokio::select! {
                _ = cancel.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((tcp, _)) = accept else {
                break;
            };
            let acceptor = acceptor.clone();
            let profile = profile.clone();
            let conn_cancel = cancel.child_token();
            let accepted_counter = accepted_counter.clone();
            let mode = mode.clone();

            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok((_client, session, mut streams, driver)) =
                    accept_server_session(tls, &profile, conn_cancel.clone(), 64).await
                else {
                    return;
                };
                accepted_counter.fetch_add(1, Ordering::AcqRel);
                let driver_task = tokio::spawn(driver);

                while let Some(mut stream) = streams.recv().await {
                    let mode = mode.clone();
                    tokio::spawn(async move {
                        let Ok(dest) = read_socks_addr(&mut stream).await else {
                            stream.handshake_failure("bad destination");
                            return;
                        };
                        match mode.as_ref() {
                            ServerMode::FailSynAck(reason) => {
                                stream.handshake_failure(reason);
                                stream.close_local();
                                return;
                            }
                            ServerMode::Echo => {}
                        }

                        if let Some(version) = detect_uot_version(&dest) {
                            let (is_connect, connect_dest) = match version {
                                UotVersion::V2 => match UotRequest::read_from(&mut stream).await {
                                    Ok(req) => (req.is_connect, req.destination),
                                    Err(_) => {
                                        stream.handshake_failure("bad uot request");
                                        return;
                                    }
                                },
                                UotVersion::V1 => (false, dest),
                            };
                            stream.handshake_success();
                            while let Ok(Some((src_dest, payload))) =
                                read_uot_datagram(&mut stream, is_connect, &connect_dest).await
                            {
                                let Ok(reply) =
                                    encode_uot_datagram(is_connect, &src_dest, &payload)
                                else {
                                    break;
                                };
                                if stream.write_all(&reply).await.is_err() {
                                    break;
                                }
                                let _ = stream.flush().await;
                            }
                            return;
                        }

                        stream.handshake_success();
                        let mut buf = vec![0u8; 32 * 1024];
                        loop {
                            match stream.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if stream.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                    let _ = stream.flush().await;
                                }
                            }
                        }
                    });
                }

                session.close();
                let _ = driver_task.await;
            });
        }
    });

    (addr, accepted_conns, handle)
}

#[tokio::test]
async fn e2e_tls_tcp_echo_large_payload_and_lifo_session_reuse() {
    let tls = build_test_tls();
    let cancel = CancellationToken::new();
    let profile = AnytlsInboundProfile::single_password("top-secret");
    let (addr, accepted_conns, server_task) =
        spawn_anytls_test_server(tls.acceptor, profile, ServerMode::Echo, cancel.clone()).await;

    let client = AnytlsClient::with_dialer(
        "top-secret",
        PoolTimingPolicy::default(),
        make_tls_dialer(addr, tls.connector),
    );
    let target = Destination::new(Address::Domain("echo.example".into()), 8080);

    // Stream 1: small echo + > 128 KiB payload across multiple cmdPSH frames
    {
        let mut s1 = client.open_stream(&target).await.unwrap();
        assert_eq!(s1.id(), 1);
        s1.write_all(b"hello anytls").await.unwrap();
        let mut small = [0u8; 12];
        s1.read_exact(&mut small).await.unwrap();
        assert_eq!(&small, b"hello anytls");

        let large: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 251) as u8).collect();
        let write_large = large.clone();
        let (mut r, mut w) = tokio::io::split(s1);
        let writer = tokio::spawn(async move {
            w.write_all(&write_large).await.unwrap();
            w.flush().await.unwrap();
            w
        });
        let mut echoed = vec![0u8; large.len()];
        r.read_exact(&mut echoed).await.unwrap();
        let w = writer.await.unwrap();
        assert_eq!(echoed, large);
        let s1 = r.unsplit(w);
        drop(s1);
    }

    assert_eq!(client.idle_session_count(), 1);

    // Stream 2: MUST reuse the existing TLS session (sid == 2, still only 1 accepted TLS conn)
    {
        let mut s2 = client.open_stream(&target).await.unwrap();
        assert_eq!(s2.id(), 2);
        s2.write_all(b"reused-stream").await.unwrap();
        let mut buf = [0u8; 13];
        s2.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"reused-stream");
    }

    assert_eq!(accepted_conns.load(Ordering::Acquire), 1);

    client.close().await;
    cancel.cancel();
    let _ = server_task.await;
}

#[tokio::test]
async fn e2e_tls_update_padding_scheme_is_per_client() {
    let tls = build_test_tls();
    let cancel = CancellationToken::new();
    let custom_raw = b"stop=3\n0=16-16\n1=64-64\n2=128-128";
    let custom_factory = PaddingFactory::parse(custom_raw).unwrap();
    let expected_md5 = custom_factory.md5_hex().to_owned();

    let profile = AnytlsInboundProfile::new(
        vec![UserCredential::from_password(Some("u1".into()), "pw-pad")],
        custom_factory,
    );
    let (addr, _, server_task) =
        spawn_anytls_test_server(tls.acceptor, profile, ServerMode::Echo, cancel.clone()).await;

    let client_a = AnytlsClient::with_dialer(
        "pw-pad",
        PoolTimingPolicy::default(),
        make_tls_dialer(addr, tls.connector.clone()),
    );
    let client_b = AnytlsClient::with_dialer(
        "pw-pad",
        PoolTimingPolicy::default(),
        make_tls_dialer(addr, tls.connector),
    );
    assert_eq!(
        client_a.padding().md5_hex(),
        "75cff2ad89aadf5e257059ee571ebe11"
    );

    let target = Destination::new(Address::Ipv4([127, 0, 0, 1]), 9999);
    let mut stream = client_a.open_stream(&target).await.unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut out = [0u8; 4];
    stream.read_exact(&mut out).await.unwrap();
    assert_eq!(&out, b"ping");
    drop(stream);

    // Client A updated its per-client PaddingFactory; Client B remains untouched (default).
    assert_eq!(client_a.padding().md5_hex(), expected_md5);
    assert_eq!(
        client_b.padding().md5_hex(),
        "75cff2ad89aadf5e257059ee571ebe11"
    );

    client_a.close().await;
    client_b.close().await;
    cancel.cancel();
    let _ = server_task.await;
}

#[tokio::test]
async fn e2e_tls_uot_v2_udp_echo_non_connect_and_connect() {
    let tls = build_test_tls();
    let cancel = CancellationToken::new();
    let profile = AnytlsInboundProfile::single_password("pw-udp");
    let (addr, _, server_task) =
        spawn_anytls_test_server(tls.acceptor, profile, ServerMode::Echo, cancel.clone()).await;

    let client = AnytlsClient::with_dialer(
        "pw-udp",
        PoolTimingPolicy::default(),
        make_tls_dialer(addr, tls.connector),
    );

    // 1. Non-connect mode (multi-destination)
    {
        let mut uot = client
            .open_uot_v2(false, Destination::new(Address::Ipv4([0, 0, 0, 0]), 0))
            .await
            .unwrap();
        let d1 = Destination::new(Address::Ipv4([8, 8, 8, 8]), 53);
        let d2 = Destination::new(Address::Domain("dns.example".into()), 5353);
        uot.send_datagram(&d1, b"dns-query-1").await.unwrap();
        uot.send_datagram(&d2, b"dns-query-2").await.unwrap();

        let r1 = uot.recv_datagram().await.unwrap().unwrap();
        let r2 = uot.recv_datagram().await.unwrap().unwrap();
        assert_eq!(r1, (d1, b"dns-query-1".to_vec()));
        assert_eq!(r2, (d2, b"dns-query-2".to_vec()));
    }

    // 2. Connect mode (fixed destination) reusing the same pooled session
    {
        let fixed = Destination::new(Address::Ipv4([1, 1, 1, 1]), 53);
        let mut uot = client.open_uot_v2(true, fixed.clone()).await.unwrap();
        assert_eq!(uot.stream_id(), 2);
        uot.send_datagram(&fixed, b"connected-udp").await.unwrap();
        let r = uot.recv_datagram().await.unwrap().unwrap();
        assert_eq!(r, (fixed, b"connected-udp".to_vec()));
    }

    client.close().await;
    cancel.cancel();
    let _ = server_task.await;
}

#[tokio::test]
async fn e2e_tls_wrong_password_rejected_cleanly() {
    let tls = build_test_tls();
    let cancel = CancellationToken::new();
    let profile = AnytlsInboundProfile::single_password("correct-pw");
    let (addr, accepted_conns, server_task) =
        spawn_anytls_test_server(tls.acceptor, profile, ServerMode::Echo, cancel.clone()).await;

    let client = AnytlsClient::with_dialer(
        "wrong-pw",
        PoolTimingPolicy::default(),
        make_tls_dialer(addr, tls.connector),
    );
    let target = Destination::new(Address::Ipv4([127, 0, 0, 1]), 80);
    let mut stream = client.open_stream(&target).await.unwrap();
    let _ = stream.write_all(b"hi").await;
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
        .await
        .expect("server must close bad auth connection promptly");
    assert!(matches!(n, Ok(0) | Err(_)));
    assert_eq!(accepted_conns.load(Ordering::Acquire), 0);

    client.close().await;
    cancel.cancel();
    let _ = server_task.await;
}

#[tokio::test]
async fn e2e_tls_heartbeat_echoes_sid_and_synack_error_propagates() {
    let tls = build_test_tls();
    let cancel = CancellationToken::new();
    let profile = AnytlsInboundProfile::single_password("pw-ctrl");
    let (addr, _, server_task) = spawn_anytls_test_server(
        tls.acceptor,
        profile,
        ServerMode::FailSynAck("dial tcp: connection refused"),
        cancel.clone(),
    )
    .await;

    let client = AnytlsClient::with_dialer(
        "pw-ctrl",
        PoolTimingPolicy::default(),
        make_tls_dialer(addr, tls.connector),
    );

    // Heartbeat ping echoes exact arbitrary sid
    client
        .ping(0x1234_5678, Duration::from_secs(3))
        .await
        .unwrap();

    // Server cmdSYNACK error propagates to client stream as `remote: ...`
    let target = Destination::new(Address::Ipv4([127, 0, 0, 1]), 1);
    let mut stream = client.open_stream(&target).await.unwrap();
    let mut buf = [0u8; 16];
    let err = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
        .await
        .expect("cmdSYNACK error arrives promptly")
        .expect_err("stream must fail with remote error");
    assert_eq!(err.to_string(), "remote: dial tcp: connection refused");

    client.close().await;
    cancel.cancel();
    let _ = server_task.await;
}

#[tokio::test]
async fn server_sends_cmd_alert_when_syn_precedes_settings() {
    let (mut client_io, server_io) = tokio::io::duplex(4096);
    let cancel = CancellationToken::new();
    let profile = AnytlsInboundProfile::single_password("pw-alert");

    let server_cancel = cancel.clone();
    let server_task = tokio::spawn(async move {
        let (_, session, _rx, driver) =
            accept_server_session(server_io, &profile, server_cancel, 8)
                .await
                .unwrap();
        driver.await;
        session.close();
    });

    // Send valid auth header, then immediately send cmdSYN(1) WITHOUT cmdSettings
    let hash = anytls::auth::hash_password("pw-alert");
    anytls::auth::write_auth_packet(&mut client_io, &hash, &PaddingFactory::default())
        .await
        .unwrap();
    let syn = encode_frame(Command::Syn, 1, &[]).unwrap();
    client_io.write_all(&syn).await.unwrap();
    client_io.flush().await.unwrap();

    let hdr = FrameHeader::read_from(&mut client_io)
        .await
        .unwrap()
        .expect("server must send cmdAlert");
    assert_eq!(hdr.cmd, Command::Alert);
    let mut msg = vec![0u8; usize::from(hdr.len)];
    client_io.read_exact(&mut msg).await.unwrap();
    assert_eq!(
        String::from_utf8_lossy(&msg),
        "client did not send its settings"
    );

    cancel.cancel();
    let _ = server_task.await;
}

#[tokio::test]
async fn stream_chunking_handles_writes_over_65535_bytes() {
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let cancel = CancellationToken::new();
    let profile = AnytlsInboundProfile::single_password("pw-chunk");

    let srv_cancel = cancel.child_token();
    let srv = tokio::spawn(async move {
        let (_, _, mut streams, driver) = accept_server_session(server_io, &profile, srv_cancel, 8)
            .await
            .unwrap();
        let d = tokio::spawn(driver);
        let mut s = streams.recv().await.unwrap();
        let dest = read_socks_addr(&mut s).await.unwrap();
        assert_eq!(dest.port, 443);
        s.handshake_success();
        let mut got = vec![0u8; 90_000];
        s.read_exact(&mut got).await.unwrap();
        d.abort();
        got
    });

    let (client_session, client_driver) = start_client_on_stream(
        client_io,
        "pw-chunk",
        SharedPadding::default(),
        cancel.child_token(),
    )
    .await
    .unwrap();
    let cd = tokio::spawn(client_driver);

    let mut s = client_session
        .open_stream(&Destination::new(Address::Ipv4([1, 1, 1, 1]), 443))
        .unwrap();
    let payload: Vec<u8> = (0..90_000).map(|i| (i % 251) as u8).collect();
    s.write_all(&payload).await.unwrap();
    s.flush().await.unwrap();

    let received = srv.await.unwrap();
    assert_eq!(received, payload);

    client_session.close();
    cancel.cancel();
    let _ = cd.await;
}

#[test]
fn hosted_component_factories_describe_and_cold_staging_isolated() {
    // 1. Outbound PoolFactory + RoleFactory describe contracts
    let pool = AnytlsSessionPool::new();
    let outbound_opts = OutboundOptions::new(
        "anytls-out",
        Destination::new(Address::Ipv4([127, 0, 0, 1]), 8443),
        "example.com",
        "super-secret",
        OwnedClientTlsProfile {
            options: zero_traits::ClientTlsOptions::default(),
            server_name: Some("example.com".into()),
            disable_sni: false,
            ca_cert_path: None,
            insecure: true,
            alpn: Vec::new(),
            client_fingerprint: None,
        },
        None,
        PoolTimingPolicy::default(),
        UpstreamBinding {
            prefix: Vec::new(),
            dial: zero_traits::DialPolicy::default(),
            network_generation: zero_core::component::NetworkGeneration(1),
        },
        NonZeroUsize::new(4).unwrap(),
        Duration::from_secs(5),
    )
    .unwrap();

    let prepared = outbound_opts.prepare(&pool).unwrap();
    let pool_spec = PoolFactory.describe(prepared.pool_options());
    assert_eq!(pool_spec.task_limit, NonZeroUsize::new(4));
    assert_eq!(pool_spec.resources.len(), 1);

    let owner_id = ComponentId(42);
    let role_opts = prepared.bind(owner_id);
    let role_spec = RoleFactory.describe(&role_opts);
    assert_eq!(role_spec.task_limit, None);
    assert_eq!(role_spec.dependencies, vec![owner_id]);
    assert_eq!(role_spec.roles.len(), 2); // Stream + Datagram

    let stream_only_spec = RoleFactory.describe(&role_opts.stream_only());
    assert_eq!(stream_only_spec.roles.len(), 1); // Stream only

    // 2. Inbound cold staging: dropping staged update never mutates live store
    let tls = build_test_tls();
    let dir = tempfile::tempdir().unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, &tls.cert_pem).unwrap();
    std::fs::write(&key_path, &tls.key_pem).unwrap();

    let store = AnytlsInboundProfileStore::default();
    let live = store.replace(
        "in-1",
        &[AnytlsInboundUserRef::simple(Some("v1"), "pw-v1")],
        PaddingFactory::default(),
    );
    let staged_update = store.prepare(
        "in-1",
        &[AnytlsInboundUserRef::simple(Some("v2"), "pw-v2")],
        PaddingFactory::parse(b"stop=0").unwrap(),
    );
    let tls_profile = zero_transport::profile::OwnedServerTlsProfile {
        options: zero_traits::ServerTlsOptions::default(),
        cert_path: cert_path.to_string_lossy().into_owned(),
        key_path: key_path.to_string_lossy().into_owned(),
        alpn: Vec::new(),
        server_fingerprint: None,
    };
    let listener_req =
        AnytlsInboundListenerRequest::from_tls_profile(None, &tls_profile, live.clone()).unwrap();
    let inbound_opts = AnytlsStandardInbound::options(
        Destination::new(Address::Ipv4([127, 0, 0, 1]), 0),
        listener_req,
        staged_update,
        b"anytls-in-1",
    );
    let inbound_spec = InboundFactory.describe(&inbound_opts);
    assert_eq!(inbound_spec.roles.len(), 1);
    assert!(inbound_spec.task_limit.is_some());

    // Dropping inbound_opts without building must leave live profile unchanged!
    drop(inbound_opts);
    assert!(live
        .user_store()
        .verify(&anytls::auth::hash_password("pw-v1"))
        .is_some());
    assert!(live
        .user_store()
        .verify(&anytls::auth::hash_password("pw-v2"))
        .is_none());
    assert_eq!(
        live.padding().load().md5_hex(),
        "75cff2ad89aadf5e257059ee571ebe11"
    );
}

#[tokio::test]
async fn e2e_tls_server_restart_discards_dead_idle_session_and_redials() {
    let tls = build_test_tls();
    let profile = AnytlsInboundProfile::single_password("pw-restart");
    let target = Destination::new(Address::Domain("restart.example".into()), 8080);

    // Phase 1: start server 1 on an ephemeral port and complete stream 1 (returned to idle pool).
    let cancel1 = CancellationToken::new();
    let (addr1, conns1, server1) = spawn_anytls_test_server(
        tls.acceptor.clone(),
        profile.clone(),
        ServerMode::Echo,
        cancel1.clone(),
    )
    .await;

    let current_addr = Arc::new(std::sync::Mutex::new(addr1));
    let dial_addr = Arc::clone(&current_addr);
    let connector = tls.connector.clone();
    let dialer: anytls::client::BoxedTlsDialer = Arc::new(move || {
        let addr = *dial_addr.lock().unwrap();
        let connector = connector.clone();
        Box::pin(async move {
            let tcp = TcpStream::connect(addr).await?;
            let domain = ServerName::try_from("localhost").unwrap();
            let tls_stream = connector.connect(domain, tcp).await?;
            Ok(TcpRelayStream::new(tls_stream))
        })
    });

    let client = AnytlsClient::with_dialer("pw-restart", PoolTimingPolicy::default(), dialer);
    {
        let mut s1 = client.open_stream(&target).await.unwrap();
        s1.write_all(b"before-drop").await.unwrap();
        let mut buf = [0u8; 11];
        s1.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"before-drop");
    }
    assert_eq!(conns1.load(Ordering::Acquire), 1);

    // Kill server 1 and spin up server 2.
    cancel1.cancel();
    let _ = server1.await;

    let cancel2 = CancellationToken::new();
    let (addr2, conns2, server2) =
        spawn_anytls_test_server(tls.acceptor, profile, ServerMode::Echo, cancel2.clone()).await;
    *current_addr.lock().unwrap() = addr2;

    // Brief yield so the client's idle session observes EOF from server 1.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Opening stream 2 must discard the dead idle session and transparently dial server 2.
    let mut s2 = client.open_stream(&target).await.unwrap();
    s2.write_all(b"after-redial").await.unwrap();
    let mut buf2 = [0u8; 12];
    s2.read_exact(&mut buf2).await.unwrap();
    assert_eq!(&buf2, b"after-redial");
    assert_eq!(conns2.load(Ordering::Acquire), 1);
    drop(s2);

    client.close().await;
    cancel2.cancel();
    let _ = server2.await;
}
