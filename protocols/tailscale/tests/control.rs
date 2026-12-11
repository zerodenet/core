use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use bytes::Bytes;
use http::{Method, Response, StatusCode};
use tailscale::control::{
    encode_map_frame, fetch_control_key, fetch_control_key_at, handshake_h2, handshake_h2_at,
    ControlError,
};
use tailscale::key::{
    random_nl_public, ChallengePublic, DiscoPrivate, MachinePrivate, NodePrivate,
};
use tailscale::noise::{encode_early_payload, NoiseInitiator, NoiseResponder, NoiseStream};
use tailscale::tailcfg::{
    EarlyNoise, KeyResponse, MapRequest, MapResponse, Node, PingRequest, RegisterAuth,
    RegisterRequest, RegisterResponse,
};
use tailscale::CAPABILITY_VERSION;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn fetch_control_key_handles_valid_zero_and_http_error() {
    let server_priv = MachinePrivate::generate();
    let expected_pub = server_priv.public();

    // 1. Valid 200 KeyResponse.
    let (mut client, mut server) = tokio::io::duplex(2048);
    let body = serde_json::to_vec(&KeyResponse {
        legacy_public_key: Some(format!("mkey:{}", "00".repeat(32))),
        public_key: Some(expected_pub),
    })
    .expect("serialize KeyResponse");
    let srv_body = body.clone();
    let server_task = tokio::spawn(async move {
        let mut req = [0u8; 256];
        let n = server.read(&mut req).await.expect("read GET");
        let text = std::str::from_utf8(&req[..n]).expect("utf8");
        assert!(text.starts_with("GET /key?v=151 HTTP/1.1\r\n"));
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            srv_body.len()
        );
        server
            .write_all(header.as_bytes())
            .await
            .expect("write hdr");
        server.write_all(&srv_body).await.expect("write body");
    });

    let key = fetch_control_key(&mut client, "control.example", CAPABILITY_VERSION)
        .await
        .expect("fetch valid key");
    assert_eq!(key, expected_pub);
    server_task.await.expect("server task");

    // 2. Zero publicKey -> ServerTooOld.
    let (mut client, mut server) = tokio::io::duplex(2048);
    let server_task = tokio::spawn(async move {
        let mut req = [0u8; 256];
        let _ = server.read(&mut req).await;
        let json = format!(r#"{{"publicKey":"mkey:{}"}}"#, "00".repeat(32));
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{json}",
            json.len()
        );
        server
            .write_all(resp.as_bytes())
            .await
            .expect("write zero key");
    });
    let err = fetch_control_key(&mut client, "control.example", CAPABILITY_VERSION)
        .await
        .expect_err("zero key must fail");
    assert!(matches!(err, ControlError::ServerTooOld));
    server_task.await.expect("server task");

    // 3. HTTP 500 -> HttpStatus.
    let (mut client, mut server) = tokio::io::duplex(1024);
    let server_task = tokio::spawn(async move {
        let mut req = [0u8; 256];
        let _ = server.read(&mut req).await;
        server
            .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\nboom")
            .await
            .expect("write 500");
    });
    let err = fetch_control_key(&mut client, "control.example", CAPABILITY_VERSION)
        .await
        .expect_err("500 must fail");
    assert!(matches!(err, ControlError::HttpStatus { status: 500, .. }));
    server_task.await.expect("server task");
}

async fn accept_ts2021_upgrade(
    mut server: tokio::io::DuplexStream,
    control_priv: &MachinePrivate,
    early_payload: &[u8],
) -> NoiseStream<tokio::io::DuplexStream> {
    let mut req = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = server.read(&mut tmp).await.expect("read upgrade req");
        assert!(n > 0);
        req.extend_from_slice(&tmp[..n]);
        if req.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let text = std::str::from_utf8(&req).expect("utf8 req");
    let b64 = text
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("x-tailscale-handshake:"))
        .expect("handshake header")
        .split_once(':')
        .unwrap()
        .1
        .trim();
    let init = BASE64_STANDARD.decode(b64).expect("decode handshake");
    let (version, _client_pub, resp, cipher) =
        NoiseResponder::accept_initiation(control_priv, &init).expect("accept initiation");
    assert_eq!(version, CAPABILITY_VERSION);

    let mut corked = Vec::new();
    corked.extend_from_slice(
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\nConnection: upgrade\r\n\r\n",
    );
    corked.extend_from_slice(&resp);
    server.write_all(&corked).await.expect("write 101+resp");

    let mut noise = NoiseStream::new(server, cipher);
    let early_wire = encode_early_payload(early_payload).expect("encode early");
    noise.write_all(&early_wire).await.expect("write early");
    noise.flush().await.expect("flush early");
    noise
}

async fn read_h2_req_body(mut body: h2::RecvStream) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.expect("read request chunk");
        let len = chunk.len();
        out.extend_from_slice(&chunk);
        if len > 0 {
            let _ = body.flow_control().release_capacity(len);
        }
    }
    out
}

#[tokio::test]
async fn ts2021_full_loopback_register_map_poll_update_and_ping() {
    let machine_priv = MachinePrivate::generate();
    let control_priv = MachinePrivate::generate();
    let old_node_pub = NodePrivate::generate().public();
    let node_pub = NodePrivate::generate().public();
    let disco_pub = DiscoPrivate::generate().public();
    let peer_pub = NodePrivate::generate().public();

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let srv_control_priv = control_priv.clone();

    let server_task = tokio::spawn(async move {
        let early_json = serde_json::to_vec(&EarlyNoise {
            node_key_challenge: Some(ChallengePublic::from_bytes([0xAB; 32])),
        })
        .expect("serialize EarlyNoise");
        let noise_srv = accept_ts2021_upgrade(server_io, &srv_control_priv, &early_json).await;

        let mut h2_conn = h2::server::handshake(noise_srv)
            .await
            .expect("h2 server handshake");

        let mut handlers = Vec::new();
        while let Some(res) = h2_conn.accept().await {
            let (request, mut respond) = res.expect("accept h2 stream");
            handlers.push(tokio::spawn(async move {
                assert_eq!(request.uri().scheme_str(), Some("https"));
                assert_eq!(
                    request.uri().authority().map(|a| a.as_str()),
                    Some("control.example")
                );

                match (request.method(), request.uri().path()) {
                    (&Method::POST, "/machine/register") => {
                        assert_eq!(
                            request
                                .headers()
                                .get("content-type")
                                .and_then(|v| v.to_str().ok()),
                            Some("application/json")
                        );
                        let lb_vals: Vec<&str> = request
                            .headers()
                            .get_all("ts-lb")
                            .iter()
                            .map(|v| v.to_str().unwrap())
                            .collect();
                        assert_eq!(
                            lb_vals,
                            vec![old_node_pub.to_string(), node_pub.to_string()]
                        );

                        let body = read_h2_req_body(request.into_body()).await;
                        let parsed: RegisterRequest =
                            serde_json::from_slice(&body).expect("reg req");
                        assert_eq!(parsed.version, CAPABILITY_VERSION);
                        assert_eq!(parsed.node_key, node_pub);

                        let reply = serde_json::to_vec(&RegisterResponse {
                            machine_authorized: true,
                            ..Default::default()
                        })
                        .expect("serialize reg resp");
                        let mut send = respond
                            .send_response(
                                Response::builder().status(StatusCode::OK).body(()).unwrap(),
                                false,
                            )
                            .expect("send reg head");
                        send.send_data(Bytes::from(reply), true)
                            .expect("send reg body");
                    }
                    (&Method::POST, "/machine/map") => {
                        let body = read_h2_req_body(request.into_body()).await;
                        let parsed: MapRequest = serde_json::from_slice(&body).expect("map req");
                        assert_eq!(parsed.node_key, node_pub);

                        if !parsed.stream {
                            assert!(parsed.omit_peers);
                            let mut send = respond
                                .send_response(
                                    Response::builder().status(StatusCode::OK).body(()).unwrap(),
                                    false,
                                )
                                .expect("send lite head");
                            send.send_data(Bytes::from_static(b"ok"), true)
                                .expect("send lite body");
                        } else {
                            assert_eq!(parsed.compress, "zstd");
                            let mut send = respond
                                .send_response(
                                    Response::builder().status(StatusCode::OK).body(()).unwrap(),
                                    false,
                                )
                                .expect("send map poll head");

                            let frame1 = encode_map_frame(
                                &MapResponse {
                                    node: Some(Node {
                                        id: 42,
                                        name: "rust-node.example.ts.net.".to_string(),
                                        key: node_pub,
                                        addresses: vec!["100.64.0.42/32".to_string()],
                                        ..Default::default()
                                    }),
                                    ..Default::default()
                                },
                                true,
                            )
                            .expect("encode frame 1");
                            let frame2 = encode_map_frame(
                                &MapResponse {
                                    keep_alive: true,
                                    ..Default::default()
                                },
                                true,
                            )
                            .expect("encode frame 2");
                            let frame3 = encode_map_frame(
                                &MapResponse {
                                    peers_changed: vec![Node {
                                        id: 99,
                                        name: "peer-1.example.ts.net.".to_string(),
                                        key: peer_pub,
                                        home_derp: 1,
                                        ..Default::default()
                                    }],
                                    ping_request: Some(PingRequest {
                                        url: "/machine/ping?id=check-1".to_string(),
                                        url_is_noise: true,
                                        ..Default::default()
                                    }),
                                    ..Default::default()
                                },
                                true,
                            )
                            .expect("encode frame 3");

                            // Deliver frame 1 split across chunks, then frame 2+3 combined to exercise framing.
                            let split = frame1.len() / 2;
                            send.send_data(Bytes::copy_from_slice(&frame1[..split]), false)
                                .expect("frame1 part1");
                            send.send_data(Bytes::copy_from_slice(&frame1[split..]), false)
                                .expect("frame1 part2");
                            let mut combined = Vec::with_capacity(frame2.len() + frame3.len());
                            combined.extend_from_slice(&frame2);
                            combined.extend_from_slice(&frame3);
                            send.send_data(Bytes::from(combined), true)
                                .expect("frame2+3");
                        }
                    }
                    (&Method::HEAD, "/machine/ping") => {
                        assert_eq!(request.uri().query(), Some("id=check-1"));
                        respond
                            .send_response(
                                Response::builder().status(StatusCode::OK).body(()).unwrap(),
                                true,
                            )
                            .expect("send ping head");
                    }
                    other => panic!("unexpected h2 request: {other:?}"),
                }
            }));
        }
        assert_eq!(handlers.len(), 4);
        for h in handlers {
            h.await.expect("handler task");
        }
    });

    // 1. Upgrade + Noise IK handshake + EarlyNoise.
    let (noise_client, early_bytes) = NoiseInitiator::upgrade_and_handshake(
        client_io,
        "control.example",
        CAPABILITY_VERSION,
        &machine_priv,
        control_priv.public(),
    )
    .await
    .expect("upgrade_and_handshake");
    let early: EarlyNoise =
        serde_json::from_slice(&early_bytes.expect("early bytes")).expect("parse EarlyNoise");
    assert_eq!(
        early.node_key_challenge,
        Some(ChallengePublic::from_bytes([0xAB; 32]))
    );

    // 2. Prior-knowledge HTTP/2 handshake; caller explicitly drives connection.
    let (client, h2_driver) = handshake_h2(noise_client, "control.example".to_string())
        .await
        .expect("handshake_h2");
    let driver_task = tokio::spawn(h2_driver.drive());

    // 3. Register.
    let reg_req = RegisterRequest {
        version: CAPABILITY_VERSION,
        node_key: node_pub,
        old_node_key: Some(old_node_pub),
        nl_key: random_nl_public(),
        auth: Some(RegisterAuth {
            auth_key: "tskey-auth-test".to_string(),
        }),
        ephemeral: true,
        ..Default::default()
    };
    let reg_resp = client
        .register(&reg_req, Some(old_node_pub))
        .await
        .expect("register");
    assert!(reg_resp.machine_authorized);

    // 4. Lite map update.
    let map_req = MapRequest {
        version: CAPABILITY_VERSION,
        compress: "zstd".to_string(),
        keep_alive: true,
        node_key: node_pub,
        disco_key: disco_pub,
        stream: true,
        endpoints: vec!["203.0.113.5:41641".to_string()],
        endpoint_types: vec![2],
        ..Default::default()
    };
    client
        .send_map_update(&map_req)
        .await
        .expect("send_map_update");

    // 5. Streaming zstd map poll.
    let mut poll = client
        .start_map_poll(&map_req)
        .await
        .expect("start_map_poll");

    let msg1 = poll
        .next_response()
        .await
        .expect("frame 1")
        .expect("non-empty 1");
    assert_eq!(msg1.node.as_ref().map(|n| n.id), Some(42));

    let msg2 = poll
        .next_response()
        .await
        .expect("frame 2")
        .expect("non-empty 2");
    assert!(msg2.keep_alive);

    let msg3 = poll
        .next_response()
        .await
        .expect("frame 3")
        .expect("non-empty 3");
    assert_eq!(msg3.peers_changed.len(), 1);
    assert_eq!(msg3.peers_changed[0].key, peer_pub);
    let ping_url = msg3.ping_request.expect("ping request").url;

    assert!(poll.next_response().await.expect("eof").is_none());
    drop(poll);

    // 6. Noise ping HEAD.
    client.ping_head(&ping_url).await.expect("ping_head");

    drop(client);
    driver_task
        .await
        .expect("driver join")
        .expect("h2 driver ok");
    server_task.await.expect("server task");
}

#[tokio::test]
async fn ts2021_maps_rate_limited_and_404_errors() {
    let machine_priv = MachinePrivate::generate();
    let control_priv = MachinePrivate::generate();
    let node_pub = NodePrivate::generate().public();

    let (client_io, server_io) = tokio::io::duplex(32 * 1024);
    let srv_priv = control_priv.clone();

    let server_task = tokio::spawn(async move {
        let noise_srv = accept_ts2021_upgrade(server_io, &srv_priv, b"{}").await;
        let mut h2_conn = h2::server::handshake(noise_srv).await.expect("h2 srv");

        let mut step = 0usize;
        let mut handlers = Vec::new();
        while let Some(res) = h2_conn.accept().await {
            let (req, mut respond) = res.expect("accept stream");
            let cur = step;
            step += 1;
            handlers.push(tokio::spawn(async move {
                let _ = read_h2_req_body(req.into_body()).await;
                let resp = match cur {
                    0 => Response::builder()
                        .status(StatusCode::TOO_MANY_REQUESTS)
                        .header("retry-after", "17")
                        .body(())
                        .unwrap(),
                    1 => Response::builder()
                        .status(StatusCode::SERVICE_UNAVAILABLE)
                        .header("retry-after", "5")
                        .body(())
                        .unwrap(),
                    2 | 3 => Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(())
                        .unwrap(),
                    other => panic!("unexpected stream {other}"),
                };
                respond.send_response(resp, true).unwrap();
            }));
        }
        assert_eq!(handlers.len(), 4);
        for h in handlers {
            h.await.expect("handler task");
        }
    });

    let (noise_client, _) = NoiseInitiator::upgrade_and_handshake(
        client_io,
        "control.example",
        CAPABILITY_VERSION,
        &machine_priv,
        control_priv.public(),
    )
    .await
    .expect("upgrade");
    let (client, driver) = handshake_h2(noise_client, "control.example".to_string())
        .await
        .expect("h2");
    let driver_task = tokio::spawn(driver.drive());

    let reg = RegisterRequest {
        version: CAPABILITY_VERSION,
        node_key: node_pub,
        ..Default::default()
    };
    let err429 = client.register(&reg, None).await.expect_err("429");
    assert!(matches!(
        err429,
        ControlError::RateLimited {
            status: 429,
            retry_after: Some(ref s),
        } if s == "17"
    ));

    let err503 = client.register(&reg, None).await.expect_err("503");
    assert!(matches!(
        err503,
        ControlError::RateLimited {
            status: 503,
            retry_after: Some(ref s),
        } if s == "5"
    ));

    let map = MapRequest {
        version: CAPABILITY_VERSION,
        node_key: node_pub,
        stream: true,
        ..Default::default()
    };
    let err404_upd = client.send_map_update(&map).await.expect_err("404 update");
    assert!(matches!(err404_upd, ControlError::NodeNotFound));

    let err404_poll = client.start_map_poll(&map).await.err().expect("404 poll");
    assert!(matches!(err404_poll, ControlError::NodeNotFound));

    drop(client);
    server_task.await.expect("server task");
    let _ = driver_task.await;
}

#[tokio::test]
async fn ts2021_custom_base_path_prefixes_key_upgrade_register_and_map() {
    let machine_priv = MachinePrivate::generate();
    let control_priv = MachinePrivate::generate();
    let control_pub = control_priv.public();
    let node_pub = NodePrivate::generate().public();
    let disco_pub = DiscoPrivate::generate().public();

    // 1. Key fetch at /headscale/key?v=151.
    let (mut key_client, mut key_server) = tokio::io::duplex(2048);
    let key_body = serde_json::to_vec(&KeyResponse {
        legacy_public_key: Some(format!("mkey:{}", "00".repeat(32))),
        public_key: Some(control_pub),
    })
    .expect("serialize KeyResponse");
    let key_srv = tokio::spawn(async move {
        let mut req = [0u8; 256];
        let n = key_server.read(&mut req).await.expect("read GET");
        let text = std::str::from_utf8(&req[..n]).expect("utf8");
        assert!(
            text.starts_with("GET /headscale/key?v=151 HTTP/1.1\r\n"),
            "unexpected key path: {text}"
        );
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            key_body.len()
        );
        key_server.write_all(resp.as_bytes()).await.unwrap();
        key_server.write_all(&key_body).await.unwrap();
    });

    let fetched = fetch_control_key_at(
        &mut key_client,
        "vpn.example.com",
        "/headscale/",
        CAPABILITY_VERSION,
    )
    .await
    .expect("fetch_control_key_at succeeds");
    assert_eq!(fetched, control_pub);
    key_srv.await.expect("key server");

    // 2. Noise upgrade at POST /headscale/ts2021 + H2 register & map at /headscale/machine/*.
    let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
    let srv_priv = control_priv.clone();
    let server_task = tokio::spawn(async move {
        let mut req = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = server_io.read(&mut tmp).await.expect("read upgrade");
            assert!(n > 0);
            req.extend_from_slice(&tmp[..n]);
            if req.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let text = std::str::from_utf8(&req).expect("utf8");
        assert!(
            text.starts_with("POST /headscale/ts2021 HTTP/1.1\r\n"),
            "unexpected upgrade request: {text}"
        );
        let b64 = text
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("x-tailscale-handshake:"))
            .unwrap()
            .split_once(':')
            .unwrap()
            .1
            .trim();
        let init = BASE64_STANDARD.decode(b64).unwrap();
        let (_ver, _cpub, resp, cipher) =
            NoiseResponder::accept_initiation(&srv_priv, &init).unwrap();

        let mut corked = Vec::new();
        corked.extend_from_slice(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\nConnection: upgrade\r\n\r\n",
        );
        corked.extend_from_slice(&resp);
        server_io.write_all(&corked).await.unwrap();

        let mut noise = NoiseStream::new(server_io, cipher);
        let early = encode_early_payload(b"{}").unwrap();
        noise.write_all(&early).await.unwrap();
        noise.flush().await.unwrap();

        let mut h2_conn = h2::server::handshake(noise).await.unwrap();
        let saw_register = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_map_update = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_map_poll = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut handlers = Vec::new();
        while let Some(res) = h2_conn.accept().await {
            let (request, mut respond) = res.unwrap();
            let saw_register = std::sync::Arc::clone(&saw_register);
            let saw_map_update = std::sync::Arc::clone(&saw_map_update);
            let saw_map_poll = std::sync::Arc::clone(&saw_map_poll);
            handlers.push(tokio::spawn(async move {
                match (request.method(), request.uri().path()) {
                    (&Method::POST, "/headscale/machine/register") => {
                        saw_register.store(true, std::sync::atomic::Ordering::SeqCst);
                        let _ = read_h2_req_body(request.into_body()).await;
                        let reply = serde_json::to_vec(&RegisterResponse {
                            machine_authorized: true,
                            ..Default::default()
                        })
                        .unwrap();
                        let mut send = respond
                            .send_response(
                                Response::builder().status(StatusCode::OK).body(()).unwrap(),
                                false,
                            )
                            .unwrap();
                        send.send_data(Bytes::from(reply), true).unwrap();
                    }
                    (&Method::POST, "/headscale/machine/map") => {
                        let body = read_h2_req_body(request.into_body()).await;
                        let parsed: MapRequest = serde_json::from_slice(&body).unwrap();
                        let mut send = respond
                            .send_response(
                                Response::builder().status(StatusCode::OK).body(()).unwrap(),
                                false,
                            )
                            .unwrap();
                        if parsed.stream {
                            saw_map_poll.store(true, std::sync::atomic::Ordering::SeqCst);
                            let frame = encode_map_frame(
                                &MapResponse {
                                    node: Some(Node {
                                        id: 7,
                                        name: "hs-node.example.ts.net.".to_string(),
                                        key: node_pub,
                                        addresses: vec!["100.64.0.7/32".to_string()],
                                        ..Default::default()
                                    }),
                                    ..Default::default()
                                },
                                true,
                            )
                            .unwrap();
                            send.send_data(Bytes::from(frame), true).unwrap();
                        } else {
                            saw_map_update.store(true, std::sync::atomic::Ordering::SeqCst);
                            send.send_data(Bytes::from_static(b"ok"), true).unwrap();
                        }
                    }
                    (method, path) => panic!("unexpected H2 request: {method} {path}"),
                }
            }));
        }
        for handler in handlers {
            handler.await.expect("handler task");
        }
        assert!(saw_register.load(std::sync::atomic::Ordering::SeqCst));
        assert!(saw_map_update.load(std::sync::atomic::Ordering::SeqCst));
        assert!(saw_map_poll.load(std::sync::atomic::Ordering::SeqCst));
    });

    let (noise_client, _) = NoiseInitiator::upgrade_and_handshake_at(
        client_io,
        "vpn.example.com",
        "/headscale",
        CAPABILITY_VERSION,
        &machine_priv,
        control_pub,
    )
    .await
    .expect("upgrade_and_handshake_at");
    let (client, driver) = handshake_h2_at(
        noise_client,
        "vpn.example.com".to_string(),
        "/headscale".to_string(),
    )
    .await
    .expect("handshake_h2_at");
    assert_eq!(client.base_path(), "/headscale");
    let driver_task = tokio::spawn(driver.drive());

    let reg = RegisterRequest {
        version: CAPABILITY_VERSION,
        node_key: node_pub,
        nl_key: random_nl_public(),
        ..Default::default()
    };
    let reg_resp = client.register(&reg, None).await.expect("register");
    assert!(reg_resp.machine_authorized);

    let map_req = MapRequest {
        version: CAPABILITY_VERSION,
        compress: "zstd".to_string(),
        keep_alive: true,
        node_key: node_pub,
        disco_key: disco_pub,
        stream: true,
        ..Default::default()
    };
    client.send_map_update(&map_req).await.expect("map update");

    let mut poll = client.start_map_poll(&map_req).await.expect("map poll");
    let first = poll
        .next_response()
        .await
        .expect("next")
        .expect("some MapResponse");
    assert_eq!(first.node.unwrap().id, 7);

    drop(poll);
    drop(client);
    server_task.await.expect("server task");
    let _ = driver_task.await;
}

#[tokio::test]
async fn map_poll_stream_is_cancel_safe_mid_frame() {
    let machine_priv = MachinePrivate::generate();
    let control_priv = MachinePrivate::generate();
    let control_pub = control_priv.public();
    let node_pub = NodePrivate::generate().public();
    let disco_pub = DiscoPrivate::generate().public();

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (release_tail_tx, release_tail_rx) = tokio::sync::oneshot::channel::<()>();
    let (head_sent_tx, head_sent_rx) = tokio::sync::oneshot::channel::<()>();

    let server_task = tokio::spawn(async move {
        let noise_srv = accept_ts2021_upgrade(server_io, &control_priv, b"{}").await;
        let mut h2_conn = h2::server::handshake(noise_srv).await.expect("h2 srv");

        let mut head_sent_tx = Some(head_sent_tx);
        let mut release_tail_rx = Some(release_tail_rx);
        let mut handlers = Vec::new();
        while let Some(res) = h2_conn.accept().await {
            let (request, mut respond) = res.expect("req");
            let head_tx = head_sent_tx.take();
            let release_rx = release_tail_rx.take();
            handlers.push(tokio::spawn(async move {
                let _ = read_h2_req_body(request.into_body()).await;
                let mut send = respond
                    .send_response(
                        Response::builder().status(StatusCode::OK).body(()).unwrap(),
                        false,
                    )
                    .expect("send map poll headers");

                let frame = encode_map_frame(
                    &MapResponse {
                        node: Some(Node {
                            id: 77,
                            name: "cancel-safe.example.ts.net.".to_string(),
                            key: node_pub,
                            addresses: vec!["100.64.0.77/32".to_string()],
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                    true,
                )
                .expect("encode frame");
                assert!(frame.len() > 8, "frame must include header and body");
                // Send the 4-byte length prefix plus 2 bytes of payload, then wait before the rest.
                send.send_data(Bytes::copy_from_slice(&frame[..6]), false)
                    .expect("send head chunk");
                if let Some(tx) = head_tx {
                    let _ = tx.send(());
                }
                if let Some(rx) = release_rx {
                    let _ = rx.await;
                }
                send.send_data(Bytes::copy_from_slice(&frame[6..]), true)
                    .expect("send tail chunk");
            }));
        }
        for handler in handlers {
            handler.await.expect("handler task");
        }
    });

    let (noise_client, _) = NoiseInitiator::upgrade_and_handshake(
        client_io,
        "control.example",
        CAPABILITY_VERSION,
        &machine_priv,
        control_pub,
    )
    .await
    .expect("upgrade_and_handshake");
    let (client, driver) = handshake_h2(noise_client, "control.example".to_string())
        .await
        .expect("handshake_h2");
    let driver_task = tokio::spawn(driver.drive());

    let map_req = MapRequest {
        version: CAPABILITY_VERSION,
        compress: "zstd".to_string(),
        keep_alive: true,
        node_key: node_pub,
        disco_key: disco_pub,
        stream: true,
        ..Default::default()
    };
    let mut poll = client.start_map_poll(&map_req).await.expect("map poll");
    head_sent_rx.await.expect("head chunk sent");

    // Interrupt `next_response()` after it has read the 4-byte length header and partial payload.
    let interrupted =
        tokio::time::timeout(std::time::Duration::from_millis(50), poll.next_response()).await;
    assert!(
        interrupted.is_err(),
        "expected next_response to be pending mid-frame"
    );

    release_tail_tx.send(()).expect("release tail chunk");
    let decoded = poll
        .next_response()
        .await
        .expect("resumed next_response must not corrupt framing")
        .expect("expected MapResponse");
    assert_eq!(decoded.node.expect("self node").id, 77);
    assert!(poll.next_response().await.expect("eof").is_none());

    drop(poll);
    drop(client);
    server_task.await.expect("server task");
    let _ = driver_task.await;
}
