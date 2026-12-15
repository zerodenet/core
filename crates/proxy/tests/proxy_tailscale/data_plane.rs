//! End-to-end outbound and inbound TCP data-plane tests over mock ts2021 + TLS DERP + WireGuard.

use std::{
    collections::{BTreeMap, HashMap},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use bytes::Bytes;
use http_uri::{Method, Response, StatusCode};
use rustls::pki_types::PrivateKeyDer;
use serde_json::json;
use tailscale::{
    control::encode_map_frame,
    derp::{
        read_frame, write_frame, DerpClient, DerpFrame, DERP_MAGIC, FRAME_HEADER_LEN,
        FRAME_SERVER_KEY, KEY_LEN,
    },
    key::{MachinePrivate, NodePrivate, NodePublic},
    noise::{encode_early_payload, NoiseResponder, NoiseStream},
    tailcfg::{
        DerpMap, DerpNode, DerpRegion, DnsConfig, FilterRule, KeyResponse, MapRequest, MapResponse,
        NetPortRange, Node, PortRange, RegisterRequest, RegisterResponse,
    },
    CAPABILITY_VERSION,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
};
use tokio_rustls::TlsAcceptor;
use wireguard::{
    runtime::{DynamicDevice, PeerConfig, TunnelAction},
    validation::IpNetwork,
};
use zero_api::{
    EndpointGetQuery, QueryRequest, QueryResponse, QueryService, TrafficGetQuery, TrafficPlane,
    TrafficScope,
};
use zero_config::RuntimeConfig;
use zero_platform_tokio::contract::CancellationToken;
use zero_proxy::Proxy;
use zero_stack::ClientTcpStack;
#[cfg(feature = "socks5")]
use zero_stack::{tcp_mss_for_mtu, UserNetworkStack};
use zero_traits::ClientTlsOptions;
#[cfg(feature = "socks5")]
use zero_traits::TcpStack;
use zero_transport::profile::OwnedClientTlsProfile;

use super::{make_handle, read_h2_body, read_http_head};
use crate::support::spawn_engine;
#[cfg(feature = "socks5")]
use crate::support::{free_port, wait_for_listener};

const PEER_IP: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 20);
#[cfg(feature = "socks5")]
const PEER_IPV6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x20);

struct MockDerpServer {
    addr: SocketAddr,
    clients: Arc<Mutex<HashMap<NodePublic, mpsc::UnboundedSender<DerpFrame>>>>,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl MockDerpServer {
    async fn start() -> Self {
        let certified =
            rcgen::generate_simple_self_signed(vec!["derp.local".to_owned()]).expect("rcgen cert");
        let cert_der = certified.cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(certified.signing_key.serialize_der().into());
        let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("tls server config");
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind mock DERP");
        let addr = listener.local_addr().expect("mock DERP local addr");
        let server_priv = Arc::new(NodePrivate::generate());
        let clients = Arc::new(Mutex::new(HashMap::new()));
        let cancel = CancellationToken::new();

        let task_cancel = cancel.clone();
        let task_clients = clients.clone();
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = task_cancel.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((tcp, _)) = accepted else { break };
                let acceptor = acceptor.clone();
                let priv_key = server_priv.clone();
                let clients = task_clients.clone();
                let conn_cancel = task_cancel.child_token();
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        let _ = serve_derp_conn(tls, priv_key, clients, conn_cancel).await;
                    }
                });
            }
        });

        Self {
            addr,
            clients,
            cancel,
            task,
        }
    }

    fn has_client(&self, key: &NodePublic) -> bool {
        self.clients.lock().unwrap().contains_key(key)
    }

    async fn shutdown(self) {
        self.cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(3), self.task).await;
    }
}

async fn read_head_generic<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<String> {
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "eof before head",
            ));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return String::from_utf8(buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-utf8 head"));
        }
        if buf.len() > 16_384 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "head too large"));
        }
    }
}

async fn serve_derp_conn<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut stream: S,
    server_priv: Arc<NodePrivate>,
    clients: Arc<Mutex<HashMap<NodePublic, mpsc::UnboundedSender<DerpFrame>>>>,
    cancel: CancellationToken,
) -> io::Result<()> {
    let head = read_head_generic(&mut stream).await?;
    if !head.starts_with("GET /derp ") {
        return Ok(());
    }

    let server_pub = server_priv.public();
    let http_101 = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: DERP\r\n\
         Connection: Upgrade\r\n\
         Derp-Version: 2\r\n\
         Derp-Public-Key: {}\r\n\r\n",
        server_pub.untyped_hex()
    );
    let mut corked =
        Vec::with_capacity(http_101.len() + FRAME_HEADER_LEN + DERP_MAGIC.len() + KEY_LEN);
    corked.extend_from_slice(http_101.as_bytes());
    corked.push(FRAME_SERVER_KEY);
    corked.extend_from_slice(&((DERP_MAGIC.len() + KEY_LEN) as u32).to_be_bytes());
    corked.extend_from_slice(&DERP_MAGIC);
    corked.extend_from_slice(server_pub.as_bytes());
    stream.write_all(&corked).await?;
    stream.flush().await?;

    let (client_key, nonce, sealed) = match read_frame(&mut stream).await {
        Ok(DerpFrame::ClientInfo {
            public_key,
            nonce,
            sealed,
        }) => (public_key, nonce, sealed),
        _ => return Ok(()),
    };

    // Echo ClientInfo's valid NaCl box back as ServerInfo: both share the same
    // SalsaBox shared secret and `{"version":2,"CanAckPings":true}` deserializes
    // cleanly into `ServerInfoPayload`.
    write_frame(&mut stream, &DerpFrame::ServerInfo { nonce, sealed })
        .await
        .map_err(|err| io::Error::other(err.to_string()))?;

    let (tx, mut rx) = mpsc::unbounded_channel::<DerpFrame>();
    clients.lock().unwrap().insert(client_key, tx);

    let (mut reader, mut writer) = tokio::io::split(stream);
    let write_cancel = cancel.clone();
    let write_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = write_cancel.cancelled() => break,
                maybe = rx.recv() => {
                    let Some(frame) = maybe else { break };
                    if write_frame(&mut writer, &frame).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    loop {
        let next = cancel.run_until_cancelled(read_frame(&mut reader)).await;
        let Some(Ok(frame)) = next else { break };
        match frame {
            DerpFrame::SendPacket { dst, data } => {
                let target = clients.lock().unwrap().get(&dst).cloned();
                if let Some(target_tx) = target {
                    let _ = target_tx.send(DerpFrame::RecvPacket {
                        src: client_key,
                        data,
                    });
                }
            }
            DerpFrame::Ping(data) => {
                if let Some(me) = clients.lock().unwrap().get(&client_key).cloned() {
                    let _ = me.send(DerpFrame::Pong(data));
                }
            }
            _ => {}
        }
    }

    cancel.cancel();
    clients.lock().unwrap().remove(&client_key);
    let _ = write_task.await;
    Ok(())
}

struct DataPlaneControlServer {
    addr: SocketAddr,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl DataPlaneControlServer {
    async fn start(peer_pub: NodePublic, derp_port: u16) -> (Self, oneshot::Receiver<NodePublic>) {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind data-plane control server");
        let addr = listener.local_addr().expect("control server local addr");
        let cancel = CancellationToken::new();
        let control_priv = Arc::new(MachinePrivate::generate());
        let (ts_pub_tx, ts_pub_rx) = oneshot::channel();
        let ts_pub_tx = Arc::new(Mutex::new(Some(ts_pub_tx)));

        let task_cancel = cancel.clone();
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = task_cancel.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((stream, _)) = accepted else { break };
                let priv_key = control_priv.clone();
                let conn_cancel = task_cancel.clone();
                let pub_tx = ts_pub_tx.clone();
                tokio::spawn(async move {
                    let _ = handle_dp_control_conn(
                        stream,
                        priv_key,
                        peer_pub,
                        derp_port,
                        pub_tx,
                        conn_cancel,
                    )
                    .await;
                });
            }
        });

        (Self { addr, cancel, task }, ts_pub_rx)
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    async fn shutdown(self) {
        self.cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(3), self.task).await;
    }
}

async fn handle_dp_control_conn(
    mut stream: TcpStream,
    control_priv: Arc<MachinePrivate>,
    peer_pub: NodePublic,
    derp_port: u16,
    ts_pub_tx: Arc<Mutex<Option<oneshot::Sender<NodePublic>>>>,
    cancel: CancellationToken,
) -> io::Result<()> {
    let head = read_http_head(&mut stream).await?;
    let first_line = head.lines().next().unwrap_or("");

    if first_line.starts_with("GET /key?") {
        let body = serde_json::to_vec(&KeyResponse {
            legacy_public_key: Some(format!("mkey:{}", "00".repeat(32))),
            public_key: Some(control_priv.public()),
        })
        .unwrap();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        stream.write_all(resp.as_bytes()).await?;
        stream.write_all(&body).await?;
        stream.flush().await?;
        return Ok(());
    }

    if first_line.starts_with("POST /ts2021 ") {
        let b64 = head
            .lines()
            .find(|line| {
                line.to_ascii_lowercase()
                    .starts_with("x-tailscale-handshake:")
            })
            .and_then(|line| line.split_once(':'))
            .map(|(_, value)| value.trim())
            .ok_or_else(|| io::Error::other("missing handshake header"))?;
        let init = BASE64_STANDARD
            .decode(b64)
            .map_err(|_| io::Error::other("invalid handshake base64"))?;
        let (version, _client_pub, resp_frame, cipher) =
            NoiseResponder::accept_initiation(&control_priv, &init)
                .map_err(|err| io::Error::other(err.to_string()))?;
        assert_eq!(version, CAPABILITY_VERSION);

        let mut corked = Vec::new();
        corked.extend_from_slice(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\nConnection: upgrade\r\n\r\n",
        );
        corked.extend_from_slice(&resp_frame);
        stream.write_all(&corked).await?;
        stream.flush().await?;

        let mut noise = NoiseStream::new(stream, cipher);
        let early = encode_early_payload(b"{}").unwrap();
        noise.write_all(&early).await?;
        noise.flush().await?;

        let mut h2_conn = match h2::server::handshake(noise).await {
            Ok(conn) => conn,
            Err(_) => return Ok(()),
        };

        loop {
            let accepted = cancel.run_until_cancelled(h2_conn.accept()).await;
            let Some(Some(Ok((req, respond)))) = accepted else {
                break;
            };
            let stream_cancel = cancel.clone();
            let stream_pub_tx = ts_pub_tx.clone();
            tokio::spawn(async move {
                handle_dp_h2_stream(
                    req,
                    respond,
                    peer_pub,
                    derp_port,
                    stream_pub_tx,
                    stream_cancel,
                )
                .await;
            });
        }
    }
    Ok(())
}

async fn handle_dp_h2_stream(
    req: http_uri::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    peer_pub: NodePublic,
    derp_port: u16,
    ts_pub_tx: Arc<Mutex<Option<oneshot::Sender<NodePublic>>>>,
    cancel: CancellationToken,
) {
    match (req.method(), req.uri().path()) {
        (&Method::POST, "/machine/register") => {
            let body = read_h2_body(req.into_body()).await;
            let parsed: RegisterRequest = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed.version, CAPABILITY_VERSION);
            let reply = serde_json::to_vec(&RegisterResponse {
                machine_authorized: true,
                ..Default::default()
            })
            .unwrap();
            if let Ok(mut send) = respond.send_response(
                Response::builder().status(StatusCode::OK).body(()).unwrap(),
                false,
            ) {
                let _ = send.send_data(Bytes::from(reply), true);
            }
        }
        (&Method::POST, "/machine/map") => {
            let body = read_h2_body(req.into_body()).await;
            let parsed: MapRequest = serde_json::from_slice(&body).unwrap();
            if !parsed.stream {
                if let Ok(mut send) = respond.send_response(
                    Response::builder().status(StatusCode::OK).body(()).unwrap(),
                    false,
                ) {
                    let _ = send.send_data(Bytes::from_static(b"ok"), true);
                }
                return;
            }

            if let Some(tx) = ts_pub_tx.lock().unwrap().take() {
                let _ = tx.send(parsed.node_key);
            }

            let Ok(mut send) = respond.send_response(
                Response::builder().status(StatusCode::OK).body(()).unwrap(),
                false,
            ) else {
                return;
            };

            let mut regions = BTreeMap::new();
            regions.insert(
                1,
                Some(DerpRegion {
                    region_id: 1,
                    region_code: "mock1".into(),
                    region_name: "Mock DERP 1".into(),
                    nodes: vec![DerpNode {
                        name: "1a".into(),
                        region_id: 1,
                        host_name: "derp.local".into(),
                        ipv4: "127.0.0.1".into(),
                        derp_port,
                        stun_port: -1,
                        insecure_for_tests: true,
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
            );

            let map_resp = MapResponse {
                node: Some(Node {
                    id: 1,
                    name: "zero-test.example.ts.net.".into(),
                    key: parsed.node_key,
                    addresses: vec!["100.64.0.10/32".into(), "fd7a:115c:a1e0::10/128".into()],
                    allowed_ips: Some(vec![
                        "100.64.0.10/32".into(),
                        "fd7a:115c:a1e0::10/128".into(),
                    ]),
                    home_derp: 1,
                    ..Default::default()
                }),
                peers: Some(vec![Node {
                    id: 2,
                    name: "peer-echo.example.ts.net.".into(),
                    key: peer_pub,
                    addresses: vec![format!("{PEER_IP}/32"), "fd7a:115c:a1e0::20/128".into()],
                    allowed_ips: Some(vec![
                        format!("{PEER_IP}/32"),
                        "fd7a:115c:a1e0::20/128".into(),
                    ]),
                    home_derp: 1,
                    ..Default::default()
                }]),
                derp_map: Some(DerpMap {
                    regions: Some(regions),
                    omit_default_regions: true,
                    ..Default::default()
                }),
                dns_config: Some(DnsConfig {
                    domains: vec!["example.ts.net".into()],
                    ..Default::default()
                }),
                packet_filter: Some(vec![FilterRule {
                    src_ips: vec!["*".into()],
                    dst_ports: vec![NetPortRange {
                        ip: "*".into(),
                        ports: PortRange {
                            first: 0,
                            last: 65535,
                        },
                    }],
                    ..Default::default()
                }]),
                ..Default::default()
            };
            let frame = encode_map_frame(&map_resp, true).unwrap();
            let _ = send.send_data(Bytes::from(frame), false);
            cancel.cancelled().await;
            let _ = send.send_data(Bytes::new(), true);
        }
        _ => {
            let _ = respond.send_response(
                Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(())
                    .unwrap(),
                true,
            );
        }
    }
}

async fn spawn_wg_derp_pump(
    derp_addr: SocketAddr,
    peer_priv: NodePrivate,
    ts_pub: NodePublic,
    mut from_stack_rx: mpsc::Receiver<Vec<u8>>,
    to_stack_tx: mpsc::Sender<Vec<u8>>,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let tcp = zero_platform_tokio::TokioSocket::connect_addr_on(derp_addr, None)
        .await
        .expect("peer connect mock DERP TCP");
    let profile = OwnedClientTlsProfile {
        options: ClientTlsOptions::default(),
        server_name: Some("derp.local".to_owned()),
        disable_sni: false,
        ca_cert_path: None,
        insecure: true,
        alpn: Vec::new(),
        client_fingerprint: None,
    };
    let tls = zero_transport::tls::connect_tls_stream(tcp, &profile, None, "derp.local")
        .await
        .expect("peer DERP TLS handshake");
    let http_host = format!("derp.local:{}", derp_addr.port());
    let client = DerpClient::connect(tls, &http_host, None, &peer_priv, true)
        .await
        .expect("peer DERP client handshake");
    let (mut derp_reader, mut derp_writer) = client.into_split();

    let mut wg = DynamicDevice::new(&peer_priv.to_wireguard_key(), 1280).expect("peer wg device");
    let ts_wg_key = ts_pub.to_wireguard_key();
    wg.upsert_peer(
        PeerConfig {
            public_key: &ts_wg_key,
            pre_shared_key: None,
            keepalive_secs: 0,
        },
        vec![
            IpNetwork::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).expect("default v4 cidr"),
            IpNetwork::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).expect("default v6 cidr"),
        ],
    )
    .expect("peer wg upsert ts0");

    tokio::spawn(async move {
        let mut timer = tokio::time::interval(Duration::from_millis(100));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                maybe_ip = from_stack_rx.recv() => {
                    let Some(ip_pkt) = maybe_ip else { break };
                    if let Ok(actions) = wg.send_ip_packet(ts_pub.as_bytes(), &ip_pkt) {
                        for action in actions {
                            if let TunnelAction::SendNetwork(buf) = action {
                                if derp_writer.send_packet(ts_pub, &buf).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                }
                res = derp_reader.recv_frame() => {
                    let Ok(frame) = res else { break };
                    if let DerpFrame::RecvPacket { src, data } = frame {
                        if src != ts_pub {
                            continue;
                        }
                        if let Ok(dispatch) = wg.receive_datagram_from_peer(ts_pub.as_bytes(), None, &data) {
                            for action in dispatch.actions {
                                match action {
                                    TunnelAction::SendNetwork(buf) => {
                                        if derp_writer.send_packet(ts_pub, &buf).await.is_err() {
                                            return;
                                        }
                                    }
                                    TunnelAction::ReceiveIp { packet, .. } => {
                                        if to_stack_tx.send(packet.to_vec()).await.is_err() {
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                _ = timer.tick() => {
                    if let Ok(actions) = wg.tick_peer(ts_pub.as_bytes()) {
                        for action in actions {
                            if let TunnelAction::SendNetwork(buf) = action {
                                if derp_writer.send_packet(ts_pub, &buf).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        }
    })
}

async fn wait_for_tailscale_derp_ready(
    handle: &zero_proxy::ProxyHandle,
    derp: &MockDerpServer,
    ts_pub: &NodePublic,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(QueryResponse::EndpointDetails(details)) =
            handle.query(QueryRequest::EndpointDetails(EndpointGetQuery {
                endpoint_id: "endpoint:ts0".into(),
            }))
        {
            let running = details.details["phase"] == "running";
            let has_ip = details.details["self_addresses"]
                .as_array()
                .is_some_and(|addrs| addrs.iter().any(|ip| ip == "100.64.0.10"));
            let has_derp = details.details["connected_derp_regions"]
                .as_array()
                .is_some_and(|regions| regions.iter().any(|id| id == 1));
            if running && has_ip && has_derp && derp.has_client(ts_pub) {
                return;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!("tailscale node did not connect to DERP in time; details={details:?}");
            }
        } else if tokio::time::Instant::now() >= deadline {
            panic!("tailscale endpoint details unavailable before deadline");
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[cfg(feature = "socks5")]
#[tokio::test]
async fn tailscale_outbound_tcp_via_magic_dns_and_derp_roundtrips_through_proxy() {
    let peer_priv = NodePrivate::generate();
    let peer_pub = peer_priv.public();

    let derp = MockDerpServer::start().await;
    let (control, ts_pub_rx) = DataPlaneControlServer::start(peer_pub, derp.addr.port()).await;
    let socks_port = free_port();

    let raw = json!({
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": { "address": "127.0.0.1", "port": socks_port },
                "protocol": { "type": "socks5" }
            }
        ],
        "endpoints": [
            {
                "tag": "ts0",
                "enabled": true,
                "directions": { "inbound": false, "outbound": true },
                "protocol": {
                    "type": "tailscale",
                    "control_url": control.url(),
                    "auth_key": "tskey-auth-outbound-e2e",
                    "hostname": "zero-test",
                    "ephemeral": true,
                    "accept_dns": true,
                    "mtu": 1280,
                    "udp_port": 0
                }
            }
        ],
        "route": {
            "rules": [
                {
                    "condition": { "type": "inbound", "values": ["socks-in"] },
                    "action": { "type": "route", "outbound": "ts0" }
                }
            ],
            "final": { "type": "direct" }
        }
    });
    let config = RuntimeConfig::parse(&raw.to_string()).expect("valid outbound e2e config");
    let proxy = Proxy::new(config).expect("proxy builds");
    let handle = make_handle(&proxy);
    let running = spawn_engine(proxy.clone());

    wait_for_listener(socks_port).await;
    let ts_pub = tokio::time::timeout(Duration::from_secs(5), ts_pub_rx)
        .await
        .expect("ts0 mapped within 5s")
        .expect("ts0 node key");
    wait_for_tailscale_derp_ready(&handle, &derp, &ts_pub).await;

    // Spin up the remote Tailscale peer with a UserNetworkStack TCP echo server on 100.64.0.20:8080.
    let peer_cancel = CancellationToken::new();
    let (stack_out_tx, stack_out_rx) = mpsc::channel::<Vec<u8>>(128);
    let (to_stack_tx, mut to_stack_rx) = mpsc::channel::<Vec<u8>>(128);
    let (peer_tcp, _peer_udp) =
        UserNetworkStack::new(stack_out_tx, tcp_mss_for_mtu(1280)).into_parts();

    let pump_task = spawn_wg_derp_pump(
        derp.addr,
        peer_priv,
        ts_pub,
        stack_out_rx,
        to_stack_tx,
        peer_cancel.clone(),
    )
    .await;

    let feed_tcp = peer_tcp.clone();
    let feed_cancel = peer_cancel.clone();
    let feed_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = feed_cancel.cancelled() => break,
                maybe = to_stack_rx.recv() => {
                    let Some(pkt) = maybe else { break };
                    feed_tcp.feed(&pkt).await;
                }
            }
        }
    });

    let echo_cancel = peer_cancel.clone();
    let echo_task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = echo_cancel.cancelled() => break,
                res = peer_tcp.accept() => res,
            };
            let Some((mut stream, _src, dst)) = accepted else {
                break;
            };
            assert_eq!(dst.port, 8080);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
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
    });

    // Connect through SOCKS5 using the MagicDNS hostname `peer-echo.example.ts.net:8080`.
    let roundtrip = tokio::time::timeout(Duration::from_secs(8), async {
        let mut socks = TcpStream::connect(("127.0.0.1", socks_port))
            .await
            .expect("connect socks5");
        socks.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method_resp = [0u8; 2];
        socks.read_exact(&mut method_resp).await.unwrap();
        assert_eq!(method_resp, [0x05, 0x00]);

        let host = b"peer-echo.example.ts.net";
        let mut req = Vec::with_capacity(7 + host.len());
        req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host.len() as u8]);
        req.extend_from_slice(host);
        req.extend_from_slice(&8080u16.to_be_bytes());
        socks.write_all(&req).await.unwrap();

        let mut rep_head = [0u8; 4];
        socks.read_exact(&mut rep_head).await.unwrap();
        assert_eq!(rep_head[0], 0x05);
        assert_eq!(
            rep_head[1],
            0x00,
            "SOCKS5 CONNECT failed: {rep_head:?}; completed={:?}",
            proxy.engine().completed_sessions()
        );
        match rep_head[3] {
            0x01 => {
                let mut tail = [0u8; 6];
                socks.read_exact(&mut tail).await.unwrap();
            }
            0x04 => {
                let mut tail = [0u8; 18];
                socks.read_exact(&mut tail).await.unwrap();
            }
            other => panic!("unexpected SOCKS5 atyp {other}"),
        }

        let payload = b"hello-over-tailnet";
        socks.write_all(payload).await.unwrap();
        socks.flush().await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        socks.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
        drop(socks);
    })
    .await;
    roundtrip.expect("outbound tailscale TCP roundtrip completed within 8s");

    // Verify endpoint and outbound traffic accounting on outbound-only Tailscale endpoint.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let ep_stat = traffic_snapshot(
            &handle,
            TrafficScope::Endpoint {
                endpoint_id: "endpoint:ts0".into(),
            },
        );
        let out_stat = traffic_snapshot(&handle, TrafficScope::Outbound { tag: "ts0".into() });
        let ep_inner = plane_counters(&ep_stat, TrafficPlane::Inner);
        let ep_outer = plane_counters(&ep_stat, TrafficPlane::Outer);
        let out_inner = plane_counters(&out_stat, TrafficPlane::Inner);
        let out_flow = plane_counters(&out_stat, TrafficPlane::Flow);
        if ep_inner.rx_bytes.unwrap_or(0) > 0
            && ep_inner.tx_bytes.unwrap_or(0) > 0
            && ep_outer.rx_bytes.unwrap_or(0) > 0
            && ep_outer.tx_bytes.unwrap_or(0) > 0
            && out_inner.rx_bytes.unwrap_or(0) > 0
            && out_inner.tx_bytes.unwrap_or(0) > 0
            && out_flow.rx_bytes.unwrap_or(0) >= 18
            && out_flow.tx_bytes.unwrap_or(0) >= 18
        {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!(
                "tailscale outbound traffic did not settle; ep_stat={ep_stat:?}, out_stat={out_stat:?}"
            );
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let ep_stat = traffic_snapshot(
        &handle,
        TrafficScope::Endpoint {
            endpoint_id: "endpoint:ts0".into(),
        },
    );
    let ep_snap = endpoint_snapshot_from_list(&handle, "endpoint:ts0");
    let ep_inner = plane_counters(&ep_stat, TrafficPlane::Inner);
    let ep_outer = plane_counters(&ep_stat, TrafficPlane::Outer);
    assert_eq!(ep_snap.counters.inner_rx_bytes, ep_inner.rx_bytes);
    assert_eq!(ep_snap.counters.inner_tx_bytes, ep_inner.tx_bytes);
    assert_eq!(ep_snap.counters.outer_rx_bytes, ep_outer.rx_bytes);
    assert_eq!(ep_snap.counters.outer_tx_bytes, ep_outer.tx_bytes);
    assert!(ep_inner.rx_packets.unwrap_or(0) > 0);
    assert!(ep_inner.tx_packets.unwrap_or(0) > 0);

    peer_cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), pump_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), feed_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), echo_task).await;
    tokio::time::timeout(Duration::from_secs(5), running.shutdown())
        .await
        .expect("proxy shutdown within 5s")
        .expect("clean proxy shutdown");
    control.shutdown().await;
    derp.shutdown().await;
}

#[tokio::test]
async fn tailscale_inbound_tcp_from_peer_routes_through_engine_to_local_echo() {
    let peer_priv = NodePrivate::generate();
    let peer_pub = peer_priv.public();

    // Start local TCP echo server on 127.0.0.1:<echo_port>.
    let echo_listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind local echo server");
    let echo_addr = echo_listener.local_addr().expect("echo local addr");
    let echo_cancel = CancellationToken::new();
    let echo_task_cancel = echo_cancel.clone();
    let local_echo_task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = echo_task_cancel.cancelled() => break,
                res = echo_listener.accept() => res,
            };
            let Ok((mut stream, _)) = accepted else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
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
    });

    let derp = MockDerpServer::start().await;
    let (control, ts_pub_rx) = DataPlaneControlServer::start(peer_pub, derp.addr.port()).await;

    let raw = json!({
        "endpoints": [
            {
                "tag": "ts0",
                "enabled": true,
                "directions": { "inbound": true, "outbound": true },
                "protocol": {
                    "type": "tailscale",
                    "control_url": control.url(),
                    "auth_key": "tskey-auth-inbound-e2e",
                    "hostname": "zero-test",
                    "ephemeral": true,
                    "advertise_routes": ["127.0.0.1/32"],
                    "accept_dns": true,
                    "mtu": 1280,
                    "udp_port": 0
                }
            }
        ],
        "route": {
            "rules": [],
            "final": { "type": "direct" }
        }
    });
    let config = RuntimeConfig::parse(&raw.to_string()).expect("valid inbound e2e config");
    let proxy = Proxy::new(config).expect("proxy builds");
    let handle = make_handle(&proxy);
    let running = spawn_engine(proxy.clone());

    let ts_pub = tokio::time::timeout(Duration::from_secs(5), ts_pub_rx)
        .await
        .expect("ts0 mapped within 5s")
        .expect("ts0 node key");
    wait_for_tailscale_derp_ready(&handle, &derp, &ts_pub).await;

    // Spin up the remote Tailscale peer with a ClientTcpStack dialing 127.0.0.1:<echo_port>.
    let peer_cancel = CancellationToken::new();
    let (stack_out_tx, stack_out_rx) = mpsc::channel::<Vec<u8>>(128);
    let (to_stack_tx, mut to_stack_rx) = mpsc::channel::<Vec<u8>>(128);
    let client_stack = Arc::new(
        ClientTcpStack::new(vec![IpAddr::V4(PEER_IP)], stack_out_tx, 1280)
            .expect("peer ClientTcpStack"),
    );

    let pump_task = spawn_wg_derp_pump(
        derp.addr,
        peer_priv,
        ts_pub,
        stack_out_rx,
        to_stack_tx,
        peer_cancel.clone(),
    )
    .await;

    let feed_stack = client_stack.clone();
    let feed_cancel = peer_cancel.clone();
    let feed_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = feed_cancel.cancelled() => break,
                maybe = to_stack_rx.recv() => {
                    let Some(pkt) = maybe else { break };
                    feed_stack.feed(&pkt).await;
                }
            }
        }
    });

    let roundtrip = tokio::time::timeout(Duration::from_secs(8), async {
        let mut stream = client_stack
            .connect(IpAddr::V4(PEER_IP), echo_addr)
            .await
            .expect("peer TCP connect through tailscale inbound to local echo");
        let payload = b"inbound-tailnet-ping";
        stream.write_all(payload).await.expect("write ping");
        stream.flush().await.expect("flush ping");
        let mut echoed = vec![0u8; payload.len()];
        stream.read_exact(&mut echoed).await.unwrap_or_else(|err| {
            panic!(
                "read pong: {err:?}; completed={:?}",
                proxy.engine().completed_sessions()
            )
        });
        assert_eq!(echoed, payload);
        drop(stream);
    })
    .await;
    roundtrip.expect("inbound tailscale TCP roundtrip completed within 8s");

    let ep_stat = traffic_snapshot(
        &handle,
        TrafficScope::Endpoint {
            endpoint_id: "endpoint:ts0".into(),
        },
    );
    let ep_snap = endpoint_snapshot_from_list(&handle, "endpoint:ts0");
    let ep_inner = plane_counters(&ep_stat, TrafficPlane::Inner);
    let ep_outer = plane_counters(&ep_stat, TrafficPlane::Outer);
    assert!(ep_inner.rx_bytes.unwrap_or(0) > 0);
    assert!(ep_inner.tx_bytes.unwrap_or(0) > 0);
    assert!(ep_outer.rx_bytes.unwrap_or(0) > 0);
    assert!(ep_outer.tx_bytes.unwrap_or(0) > 0);
    assert_eq!(ep_snap.counters.inner_rx_bytes, ep_inner.rx_bytes);
    assert_eq!(ep_snap.counters.inner_tx_bytes, ep_inner.tx_bytes);
    assert_eq!(ep_snap.counters.outer_rx_bytes, ep_outer.rx_bytes);
    assert_eq!(ep_snap.counters.outer_tx_bytes, ep_outer.tx_bytes);

    peer_cancel.cancel();
    echo_cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), pump_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), feed_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), local_echo_task).await;
    tokio::time::timeout(Duration::from_secs(5), running.shutdown())
        .await
        .expect("proxy shutdown within 5s")
        .expect("clean proxy shutdown");
    control.shutdown().await;
    derp.shutdown().await;
}

fn traffic_snapshot(
    handle: &zero_proxy::ProxyHandle,
    scope: TrafficScope,
) -> zero_api::TrafficSnapshot {
    match handle
        .query(QueryRequest::TrafficStat(TrafficGetQuery { scope }))
        .expect("traffic_stat query")
    {
        QueryResponse::TrafficStat(snapshot) => snapshot,
        other => panic!("unexpected traffic_stat response: {other:?}"),
    }
}

fn plane_counters(
    snapshot: &zero_api::TrafficSnapshot,
    plane: TrafficPlane,
) -> &zero_api::TrafficCounters {
    &snapshot
        .planes
        .iter()
        .find(|entry| entry.plane == plane)
        .expect("traffic plane present")
        .counters
}

fn endpoint_snapshot_from_list(
    handle: &zero_proxy::ProxyHandle,
    endpoint_id: &str,
) -> zero_api::EndpointSnapshot {
    match handle
        .query(QueryRequest::Endpoints(Default::default()))
        .expect("endpoints query")
    {
        QueryResponse::Endpoints(list) => list
            .endpoints
            .into_iter()
            .find(|ep| ep.endpoint_id == endpoint_id)
            .expect("endpoint present in list"),
        other => panic!("unexpected endpoints response: {other:?}"),
    }
}

#[cfg(feature = "socks5")]
#[tokio::test]
async fn dynamically_applied_tailscale_endpoint_accounts_inner_and_outer_traffic_once() {
    let peer_priv = NodePrivate::generate();
    let peer_pub = peer_priv.public();

    let derp = MockDerpServer::start().await;
    let (control, ts_pub_rx) = DataPlaneControlServer::start(peer_pub, derp.addr.port()).await;
    let socks_port = free_port();

    // Start with only a SOCKS5 inbound and no Tailscale endpoint.
    let initial = RuntimeConfig::parse(
        &json!({
            "inbounds": [
                {
                    "tag": "socks-in",
                    "listen": { "address": "127.0.0.1", "port": socks_port },
                    "protocol": { "type": "socks5" }
                }
            ],
            "route": {
                "rules": [],
                "final": { "type": "direct" }
            }
        })
        .to_string(),
    )
    .expect("valid initial config");
    let proxy = Proxy::new(initial).expect("proxy builds");
    let handle = make_handle(&proxy);
    let running = spawn_engine(proxy.clone());
    wait_for_listener(socks_port).await;

    // Dynamically apply a config adding a bidirectional Tailscale endpoint `ts0`.
    let applied = RuntimeConfig::parse(
        &json!({
            "inbounds": [
                {
                    "tag": "socks-in",
                    "listen": { "address": "127.0.0.1", "port": socks_port },
                    "protocol": { "type": "socks5" }
                }
            ],
            "endpoints": [
                {
                    "tag": "ts0",
                    "enabled": true,
                    "directions": { "inbound": true, "outbound": true },
                    "protocol": {
                        "type": "tailscale",
                        "control_url": control.url(),
                        "auth_key": "tskey-auth-dynamic-apply",
                        "hostname": "zero-test",
                        "ephemeral": true,
                        "accept_dns": true,
                        "mtu": 1280,
                        "udp_port": 0
                    }
                }
            ],
            "route": {
                "rules": [
                    {
                        "condition": { "type": "inbound", "values": ["socks-in"] },
                        "action": { "type": "route", "outbound": "ts0" }
                    }
                ],
                "final": { "type": "direct" }
            }
        })
        .to_string(),
    )
    .expect("valid applied tailscale config");

    handle
        .apply_config_and_wait(applied, Duration::from_secs(5))
        .await
        .expect("dynamic apply_config_and_wait succeeds");

    let ts_pub = tokio::time::timeout(Duration::from_secs(5), ts_pub_rx)
        .await
        .expect("ts0 mapped within 5s")
        .expect("ts0 node key");
    wait_for_tailscale_derp_ready(&handle, &derp, &ts_pub).await;

    // Baseline after DERP/control connect and before inner business traffic: inner must be 0.
    let baseline = endpoint_snapshot_from_list(&handle, "endpoint:ts0");
    assert_eq!(baseline.counters.inner_rx_bytes, Some(0));
    assert_eq!(baseline.counters.inner_tx_bytes, Some(0));

    let peer_cancel = CancellationToken::new();
    let (stack_out_tx, mut stack_out_rx) = mpsc::channel::<Vec<u8>>(128);
    let (counted_out_tx, counted_out_rx) = mpsc::channel::<Vec<u8>>(128);
    let (to_stack_tx, mut to_stack_rx) = mpsc::channel::<Vec<u8>>(128);
    let (peer_tcp, _peer_udp) =
        UserNetworkStack::new(stack_out_tx, tcp_mss_for_mtu(1280)).into_parts();

    // Count exact inner IP packets/bytes sent by the remote peer toward `ts0`.
    let peer_tx_bytes = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let peer_tx_packets = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let count_bytes = Arc::clone(&peer_tx_bytes);
    let count_packets = Arc::clone(&peer_tx_packets);
    let count_cancel = peer_cancel.clone();
    let count_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = count_cancel.cancelled() => break,
                maybe = stack_out_rx.recv() => {
                    let Some(pkt) = maybe else { break };
                    count_bytes.fetch_add(pkt.len() as u64, std::sync::atomic::Ordering::SeqCst);
                    count_packets.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if counted_out_tx.send(pkt).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let pump_task = spawn_wg_derp_pump(
        derp.addr,
        peer_priv,
        ts_pub,
        counted_out_rx,
        to_stack_tx,
        peer_cancel.clone(),
    )
    .await;

    let feed_tcp = peer_tcp.clone();
    let feed_cancel = peer_cancel.clone();
    let feed_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = feed_cancel.cancelled() => break,
                maybe = to_stack_rx.recv() => {
                    let Some(pkt) = maybe else { break };
                    feed_tcp.feed(&pkt).await;
                }
            }
        }
    });

    let echo_cancel = peer_cancel.clone();
    let echo_task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = echo_cancel.cancelled() => break,
                res = peer_tcp.accept() => res,
            };
            let Some((mut stream, _src, _dst)) = accepted else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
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
    });

    let payload = b"dynamic-tailscale-traffic-check";
    let roundtrip = tokio::time::timeout(Duration::from_secs(8), async {
        let mut socks = TcpStream::connect(("127.0.0.1", socks_port))
            .await
            .expect("connect socks5");
        socks.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method_resp = [0u8; 2];
        socks.read_exact(&mut method_resp).await.unwrap();
        assert_eq!(method_resp, [0x05, 0x00]);

        let host = b"peer-echo.example.ts.net";
        let mut req = Vec::with_capacity(7 + host.len());
        req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host.len() as u8]);
        req.extend_from_slice(host);
        req.extend_from_slice(&8080u16.to_be_bytes());
        socks.write_all(&req).await.unwrap();

        let mut rep_head = [0u8; 4];
        socks.read_exact(&mut rep_head).await.unwrap();
        assert_eq!(rep_head[0], 0x05);
        assert_eq!(rep_head[1], 0x00);
        let mut tail = [0u8; 6];
        socks.read_exact(&mut tail).await.unwrap();

        socks.write_all(payload).await.unwrap();
        socks.flush().await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        socks.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
        drop(socks);
    })
    .await;
    roundtrip.expect("dynamic tailscale roundtrip completed");

    // Wait for the FIN/ACK exchange to settle so endpoint inner RX matches peer TX 1:1.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let ep_stat = traffic_snapshot(
            &handle,
            TrafficScope::Endpoint {
                endpoint_id: "endpoint:ts0".into(),
            },
        );
        let ep_inner = plane_counters(&ep_stat, TrafficPlane::Inner);
        let expected_rx = peer_tx_bytes.load(std::sync::atomic::Ordering::SeqCst);
        let expected_pkts = peer_tx_packets.load(std::sync::atomic::Ordering::SeqCst);
        if expected_rx > 0
            && ep_inner.rx_bytes == Some(expected_rx)
            && ep_inner.rx_packets == Some(expected_pkts)
            && ep_inner.tx_bytes.unwrap_or(0) > 0
        {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!(
                "endpoint:ts0 inner counters did not match peer TX ({expected_rx} B / {expected_pkts} pkts); ep_stat={ep_stat:?}"
            );
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let ep_stat = traffic_snapshot(
        &handle,
        TrafficScope::Endpoint {
            endpoint_id: "endpoint:ts0".into(),
        },
    );
    let out_stat = traffic_snapshot(&handle, TrafficScope::Outbound { tag: "ts0".into() });
    let ep_snap = endpoint_snapshot_from_list(&handle, "endpoint:ts0");
    let ep_inner = plane_counters(&ep_stat, TrafficPlane::Inner);
    let ep_outer = plane_counters(&ep_stat, TrafficPlane::Outer);
    let out_inner = plane_counters(&out_stat, TrafficPlane::Inner);

    assert_eq!(ep_snap.counters.inner_rx_bytes, ep_inner.rx_bytes);
    assert_eq!(ep_snap.counters.inner_tx_bytes, ep_inner.tx_bytes);
    assert_eq!(ep_snap.counters.inner_rx_packets, ep_inner.rx_packets);
    assert_eq!(ep_snap.counters.inner_tx_packets, ep_inner.tx_packets);
    assert_eq!(ep_snap.counters.outer_rx_bytes, ep_outer.rx_bytes);
    assert_eq!(ep_snap.counters.outer_tx_bytes, ep_outer.tx_bytes);
    assert!(ep_outer.rx_bytes.unwrap_or(0) > ep_inner.rx_bytes.unwrap_or(0));
    assert!(ep_outer.tx_bytes.unwrap_or(0) > ep_inner.tx_bytes.unwrap_or(0));
    assert!(out_inner.rx_bytes.unwrap_or(0) > 0);
    assert!(out_inner.tx_bytes.unwrap_or(0) > 0);

    peer_cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), count_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), pump_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), feed_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), echo_task).await;
    tokio::time::timeout(Duration::from_secs(5), running.shutdown())
        .await
        .expect("proxy shutdown within 5s")
        .expect("clean proxy shutdown");
    control.shutdown().await;
    derp.shutdown().await;
}

#[cfg(feature = "socks5")]
#[tokio::test]
async fn tailscale_inbound_routes_ipv4_and_ipv6_tcp_and_udp_via_socks5_outbound() {
    use tokio::net::UdpSocket;

    let peer_priv = NodePrivate::generate();
    let peer_pub = peer_priv.public();

    // Start IPv4 + IPv6 TCP and UDP echo servers.
    let v4_tcp_listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind v4 TCP echo");
    let v4_tcp_addr = v4_tcp_listener.local_addr().unwrap();
    let v6_tcp_listener = TcpListener::bind((Ipv6Addr::LOCALHOST, 0))
        .await
        .expect("bind v6 TCP echo");
    let v6_tcp_addr = v6_tcp_listener.local_addr().unwrap();

    let v4_udp_sock = Arc::new(
        UdpSocket::bind(("127.0.0.1", 0))
            .await
            .expect("bind v4 UDP echo"),
    );
    let v4_udp_addr = v4_udp_sock.local_addr().unwrap();
    let v6_udp_sock = Arc::new(
        UdpSocket::bind((Ipv6Addr::LOCALHOST, 0))
            .await
            .expect("bind v6 UDP echo"),
    );
    let v6_udp_addr = v6_udp_sock.local_addr().unwrap();

    let echo_cancel = CancellationToken::new();
    let spawn_tcp_echo = |listener: TcpListener, cancel: CancellationToken| {
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = cancel.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((mut stream, _)) = accepted else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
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
        })
    };
    let spawn_udp_echo = |sock: Arc<UdpSocket>, cancel: CancellationToken| {
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let received = tokio::select! {
                    _ = cancel.cancelled() => break,
                    res = sock.recv_from(&mut buf) => res,
                };
                let Ok((n, from)) = received else { break };
                let _ = sock.send_to(&buf[..n], from).await;
            }
        })
    };
    let v4_tcp_task = spawn_tcp_echo(v4_tcp_listener, echo_cancel.clone());
    let v6_tcp_task = spawn_tcp_echo(v6_tcp_listener, echo_cancel.clone());
    let v4_udp_task = spawn_udp_echo(v4_udp_sock, echo_cancel.clone());
    let v6_udp_task = spawn_udp_echo(v6_udp_sock, echo_cancel.clone());

    // Upstream SOCKS5 server (Zero proxy with SOCKS5 inbound + UDP enabled -> direct).
    let socks_port = free_port();
    let socks_cfg_raw = json!({
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": { "address": "127.0.0.1", "port": socks_port },
                "udp": { "enabled": true },
                "protocol": { "type": "socks5" }
            }
        ],
        "route": {
            "rules": [],
            "final": { "type": "direct" }
        }
    });
    let socks_proxy = Proxy::new(
        RuntimeConfig::parse(&socks_cfg_raw.to_string()).expect("valid socks5 server config"),
    )
    .expect("socks5 proxy builds");
    let socks_running = spawn_engine(socks_proxy.clone());
    wait_for_listener(socks_port).await;

    // Edge Zero proxy: Tailscale inbound -> SOCKS5 outbound.
    let derp = MockDerpServer::start().await;
    let (control, ts_pub_rx) = DataPlaneControlServer::start(peer_pub, derp.addr.port()).await;
    let ts_cfg_raw = json!({
        "endpoints": [
            {
                "tag": "ts0",
                "enabled": true,
                "directions": { "inbound": true, "outbound": true },
                "protocol": {
                    "type": "tailscale",
                    "control_url": control.url(),
                    "auth_key": "tskey-auth-inbound-socks5",
                    "hostname": "zero-ts-socks5",
                    "ephemeral": true,
                    "advertise_routes": ["127.0.0.1/32", "::1/128"],
                    "accept_dns": true,
                    "mtu": 1280,
                    "udp_port": 0
                }
            }
        ],
        "outbounds": [
            {
                "tag": "socks-out",
                "protocol": {
                    "type": "socks5",
                    "server": "127.0.0.1",
                    "port": socks_port
                }
            }
        ],
        "route": {
            "rules": [],
            "final": { "type": "route", "outbound": "socks-out" }
        }
    });
    let ts_proxy = Proxy::new(
        RuntimeConfig::parse(&ts_cfg_raw.to_string()).expect("valid tailscale->socks5 config"),
    )
    .expect("tailscale proxy builds");
    let ts_handle = make_handle(&ts_proxy);
    let ts_running = spawn_engine(ts_proxy.clone());

    let ts_pub = tokio::time::timeout(Duration::from_secs(5), ts_pub_rx)
        .await
        .expect("ts0 mapped within 5s")
        .expect("ts0 node key");
    wait_for_tailscale_derp_ready(&ts_handle, &derp, &ts_pub).await;

    // Peer stack: dual-stack ClientTcpStack + raw UDP channel sharing the WireGuard-over-DERP pump.
    let peer_cancel = CancellationToken::new();
    let (stack_out_tx, stack_out_rx) = mpsc::channel::<Vec<u8>>(128);
    let (to_stack_tx, mut to_stack_rx) = mpsc::channel::<Vec<u8>>(128);
    let (udp_rx_tx, mut udp_rx_rx) = mpsc::channel::<Vec<u8>>(64);
    let client_stack = Arc::new(
        ClientTcpStack::new(
            vec![IpAddr::V4(PEER_IP), IpAddr::V6(PEER_IPV6)],
            stack_out_tx.clone(),
            1280,
        )
        .expect("dual-stack peer ClientTcpStack"),
    );

    let pump_task = spawn_wg_derp_pump(
        derp.addr,
        peer_priv,
        ts_pub,
        stack_out_rx,
        to_stack_tx,
        peer_cancel.clone(),
    )
    .await;

    let feed_stack = client_stack.clone();
    let feed_cancel = peer_cancel.clone();
    let feed_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = feed_cancel.cancelled() => break,
                maybe = to_stack_rx.recv() => {
                    let Some(pkt) = maybe else { break };
                    match zero_stack::packet::ip_protocol(&pkt) {
                        Some(zero_stack::packet::IPPROTO_UDP) => {
                            let _ = udp_rx_tx.send(pkt).await;
                        }
                        _ => {
                            feed_stack.feed(&pkt).await;
                        }
                    }
                }
            }
        }
    });

    // 1. IPv4 TCP through Tailscale inbound -> SOCKS5 outbound.
    tokio::time::timeout(Duration::from_secs(8), async {
        let mut stream = client_stack
            .connect(IpAddr::V4(PEER_IP), v4_tcp_addr)
            .await
            .expect("v4 TCP connect through tailscale -> socks5");
        let payload = b"ts-v4-tcp-via-socks5";
        stream.write_all(payload).await.expect("write v4 tcp");
        stream.flush().await.expect("flush v4 tcp");
        let mut echoed = vec![0u8; payload.len()];
        stream.read_exact(&mut echoed).await.unwrap_or_else(|err| {
            panic!(
                "v4 TCP echo failed: {err:?}; completed={:?}",
                ts_proxy.engine().completed_sessions()
            )
        });
        assert_eq!(echoed, payload);
    })
    .await
    .expect("v4 TCP roundtrip within 8s");

    // 2. IPv6 TCP through Tailscale inbound -> SOCKS5 outbound.
    tokio::time::timeout(Duration::from_secs(8), async {
        let mut stream = client_stack
            .connect(IpAddr::V6(PEER_IPV6), v6_tcp_addr)
            .await
            .expect("v6 TCP connect through tailscale -> socks5");
        let payload = b"ts-v6-tcp-via-socks5";
        stream.write_all(payload).await.expect("write v6 tcp");
        stream.flush().await.expect("flush v6 tcp");
        let mut echoed = vec![0u8; payload.len()];
        stream.read_exact(&mut echoed).await.unwrap_or_else(|err| {
            panic!(
                "v6 TCP echo failed: {err:?}; completed={:?}",
                ts_proxy.engine().completed_sessions()
            )
        });
        assert_eq!(echoed, payload);
    })
    .await
    .expect("v6 TCP roundtrip within 8s");

    // 3. IPv4 UDP through Tailscale inbound -> SOCKS5 outbound.
    tokio::time::timeout(Duration::from_secs(8), async {
        let payload = b"ts-v4-udp-via-socks5";
        let req_pkt = zero_stack::packet::build_udp(
            IpAddr::V4(PEER_IP),
            v4_udp_addr.ip(),
            41004,
            v4_udp_addr.port(),
            payload,
        );
        stack_out_tx.send(req_pkt).await.expect("send v4 udp");
        let reply_raw = udp_rx_rx.recv().await.expect("receive v4 udp reply");
        let parsed = zero_stack::packet::parse_udp(&reply_raw).expect("parse v4 udp reply");
        assert_eq!(parsed.src.ip, v4_udp_addr.ip());
        assert_eq!(parsed.src.port, v4_udp_addr.port());
        assert_eq!(parsed.dst.ip, IpAddr::V4(PEER_IP));
        assert_eq!(parsed.dst.port, 41004);
        assert_eq!(parsed.payload, payload);
    })
    .await
    .expect("v4 UDP roundtrip within 8s");

    // 4. IPv6 UDP through Tailscale inbound -> SOCKS5 outbound.
    tokio::time::timeout(Duration::from_secs(8), async {
        let payload = b"ts-v6-udp-via-socks5";
        let req_pkt = zero_stack::packet::build_udp(
            IpAddr::V6(PEER_IPV6),
            v6_udp_addr.ip(),
            41006,
            v6_udp_addr.port(),
            payload,
        );
        stack_out_tx.send(req_pkt).await.expect("send v6 udp");
        let reply_raw = udp_rx_rx.recv().await.expect("receive v6 udp reply");
        let parsed = zero_stack::packet::parse_udp(&reply_raw).expect("parse v6 udp reply");
        assert_eq!(parsed.src.ip, v6_udp_addr.ip());
        assert_eq!(parsed.src.port, v6_udp_addr.port());
        assert_eq!(parsed.dst.ip, IpAddr::V6(PEER_IPV6));
        assert_eq!(parsed.dst.port, 41006);
        assert_eq!(parsed.payload, payload);
    })
    .await
    .expect("v6 UDP roundtrip within 8s");

    // 5. Concurrent multi-source IPv4 UDP isolation through Tailscale inbound -> SOCKS5 outbound.
    // Both distinct tailnet client source ports send to the exact same destination
    // simultaneously; each must receive its own distinct payload with zero cross-talk.
    tokio::time::timeout(Duration::from_secs(8), async {
        let p1 = b"ts-multi-udp-client-one";
        let p2 = b"ts-multi-udp-client-two";
        let pkt1 = zero_stack::packet::build_udp(
            IpAddr::V4(PEER_IP),
            v4_udp_addr.ip(),
            42001,
            v4_udp_addr.port(),
            p1,
        );
        let pkt2 = zero_stack::packet::build_udp(
            IpAddr::V4(PEER_IP),
            v4_udp_addr.ip(),
            42002,
            v4_udp_addr.port(),
            p2,
        );
        stack_out_tx.send(pkt1).await.expect("send client 1 udp");
        stack_out_tx.send(pkt2).await.expect("send client 2 udp");

        let mut received = HashMap::new();
        while received.len() < 2 {
            let reply_raw = udp_rx_rx
                .recv()
                .await
                .expect("receive concurrent udp reply");
            let parsed = zero_stack::packet::parse_udp(&reply_raw).expect("parse udp reply");
            assert_eq!(parsed.src.ip, v4_udp_addr.ip());
            assert_eq!(parsed.src.port, v4_udp_addr.port());
            assert_eq!(parsed.dst.ip, IpAddr::V4(PEER_IP));
            received.insert(parsed.dst.port, parsed.payload.to_vec());
        }
        assert_eq!(received.get(&42001).map(Vec::as_slice), Some(p1.as_slice()));
        assert_eq!(received.get(&42002).map(Vec::as_slice), Some(p2.as_slice()));
    })
    .await
    .expect("concurrent multi-source UDP isolation within 8s");

    peer_cancel.cancel();
    echo_cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), pump_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), feed_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), v4_tcp_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), v6_tcp_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), v4_udp_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), v6_udp_task).await;

    tokio::time::timeout(Duration::from_secs(5), ts_running.shutdown())
        .await
        .expect("tailscale proxy shutdown within 5s")
        .expect("clean tailscale proxy shutdown");
    tokio::time::timeout(Duration::from_secs(5), socks_running.shutdown())
        .await
        .expect("socks5 proxy shutdown within 5s")
        .expect("clean socks5 proxy shutdown");
    control.shutdown().await;
    derp.shutdown().await;
}

fn build_ipv4_icmp_echo_request(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    id: u16,
    seq: u16,
    payload: &[u8],
) -> Vec<u8> {
    fn internet_checksum(data: &[u8]) -> u16 {
        let mut sum = 0u32;
        let (chunks, remainder) = data.as_chunks::<2>();
        for &[hi, lo] in chunks {
            sum += u32::from(u16::from_be_bytes([hi, lo]));
        }
        if let Some(&rem) = remainder.first() {
            sum += u32::from(rem) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    let icmp_len = 8 + payload.len();
    let total_len = (20 + icmp_len) as u16;
    let mut pkt = vec![0u8; usize::from(total_len)];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = zero_stack::packet::IPPROTO_ICMP;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let ip_csum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20] = 8; // Echo Request
    pkt[21] = 0;
    pkt[24..26].copy_from_slice(&id.to_be_bytes());
    pkt[26..28].copy_from_slice(&seq.to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    let icmp_csum = internet_checksum(&pkt[20..]);
    pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
    pkt
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tailscale_inbound_routed_icmp_echo_forwards_direct_and_rejects_blocked() {
    let derp = MockDerpServer::start().await;
    let peer_priv = NodePrivate::generate();
    let peer_pub = peer_priv.public();
    let (control, ts_pub_rx) = DataPlaneControlServer::start(peer_pub, derp.addr.port()).await;

    let config_json = json!({
        "endpoints": [
            {
                "tag": "ts0",
                "enabled": true,
                "directions": { "outbound": true, "inbound": true },
                "protocol": {
                    "type": "tailscale",
                    "control_url": control.url(),
                    "auth_key": "tskey-auth-icmp-test",
                    "hostname": "zero-ts-icmp-test",
                    "ephemeral": true,
                    "advertise_routes": ["127.0.0.1/32", "203.0.113.0/24"],
                    "accept_dns": true,
                    "mtu": 1280,
                    "udp_port": 0
                }
            }
        ],
        "route": {
            "rules": [
                {
                    "condition": { "type": "ip", "values": ["203.0.113.0/24"] },
                    "action": { "type": "reject" }
                }
            ],
            "final": { "type": "direct" }
        }
    });
    let config = RuntimeConfig::parse(&config_json.to_string()).expect("parse tailscale config");
    let ts_proxy = Proxy::new(config).expect("build tailscale proxy");
    let ts_handle = make_handle(&ts_proxy);
    let ts_running = spawn_engine(ts_proxy.clone());

    let zero_node_pub = tokio::time::timeout(Duration::from_secs(10), ts_pub_rx)
        .await
        .expect("ts0 mapped within 10s")
        .expect("ts0 node key");
    wait_for_tailscale_derp_ready(&ts_handle, &derp, &zero_node_pub).await;

    let peer_cancel = CancellationToken::new();
    let (stack_out_tx, stack_out_rx) = mpsc::channel::<Vec<u8>>(64);
    let (to_stack_tx, mut to_stack_rx) = mpsc::channel::<Vec<u8>>(64);

    let pump_task = spawn_wg_derp_pump(
        derp.addr,
        peer_priv,
        zero_node_pub,
        stack_out_rx,
        to_stack_tx,
        peer_cancel.clone(),
    )
    .await;

    // 1. Routed ICMP Echo to a reject-ruled CIDR must return ICMP Destination Unreachable.
    let blocked_dst = Ipv4Addr::new(203, 0, 113, 9);
    let blocked_req = build_ipv4_icmp_echo_request(PEER_IP, blocked_dst, 0x1234, 1, b"blocked");
    stack_out_tx
        .send(blocked_req)
        .await
        .expect("send blocked icmp echo");
    let blocked_reply = tokio::time::timeout(Duration::from_secs(8), to_stack_rx.recv())
        .await
        .expect("receive blocked icmp error within 8s")
        .expect("icmp error packet");
    assert_eq!(
        zero_stack::packet::ip_protocol(&blocked_reply),
        Some(zero_stack::packet::IPPROTO_ICMP)
    );
    assert!(blocked_reply.len() >= 20 + 8 + 20);
    assert_eq!(
        blocked_reply[20], 3,
        "expected ICMPv4 Destination Unreachable"
    );
    assert_eq!(&blocked_reply[16..20], &PEER_IP.octets());
    assert_eq!(&blocked_reply[28 + 12..28 + 16], &PEER_IP.octets());
    assert_eq!(&blocked_reply[28 + 16..28 + 20], &blocked_dst.octets());

    // 2. Routed ICMP Echo to 127.0.0.1 (direct route):
    //    Probe whether this host permits raw or unprivileged ping ICMP sockets.
    //    When the host supports ICMP sockets, strictly require an authentic ICMP
    //    Echo Reply and NEVER accept ICMP Destination Unreachable as success.
    //    Only when the host itself denies ICMP socket creation may the relay fall
    //    back to an ICMP Destination Unreachable error.
    let host_icmp_available =
        zero_platform_tokio::IcmpSocket::bind(IpAddr::V4(Ipv4Addr::UNSPECIFIED), None).is_ok();
    let direct_dst = Ipv4Addr::LOCALHOST;
    let payload = b"ts-exit-node-icmp";
    let direct_req = build_ipv4_icmp_echo_request(PEER_IP, direct_dst, 0x4321, 7, payload);
    stack_out_tx
        .send(direct_req)
        .await
        .expect("send direct icmp echo");
    let direct_reply = tokio::time::timeout(Duration::from_secs(8), to_stack_rx.recv())
        .await
        .expect("receive direct icmp response within 8s")
        .expect("direct icmp response packet");
    if host_icmp_available {
        let echo = zero_stack::packet::parse_icmp_echo_reply(&direct_reply).unwrap_or_else(|| {
            panic!(
                "host supports ICMP sockets, expected authentic ICMP Echo Reply (type=0) from {direct_dst}, got ICMP type={:?}",
                direct_reply.get(20)
            )
        });
        assert_eq!(echo.source, IpAddr::V4(direct_dst));
        assert_eq!(echo.destination, IpAddr::V4(PEER_IP));
        assert_eq!(echo.identifier, 0x4321);
        assert_eq!(u16::from_be_bytes([echo.message[6], echo.message[7]]), 7);
        assert_eq!(&echo.message[8..], payload);
    } else {
        assert_eq!(
            zero_stack::packet::ip_protocol(&direct_reply),
            Some(zero_stack::packet::IPPROTO_ICMP)
        );
        assert!(direct_reply.len() >= 20 + 8 + 20);
        assert_eq!(
            direct_reply[20], 3,
            "without host ICMP socket privileges, direct relay must return ICMPv4 Destination Unreachable"
        );
        assert_eq!(&direct_reply[28 + 16..28 + 20], &direct_dst.octets());
    }

    peer_cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), pump_task).await;
    tokio::time::timeout(Duration::from_secs(5), ts_running.shutdown())
        .await
        .expect("tailscale proxy shutdown within 5s")
        .expect("clean tailscale proxy shutdown");
    control.shutdown().await;
    derp.shutdown().await;
}
