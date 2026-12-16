use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use bytes::Bytes;
use crypto_box::aead::Aead;
use crypto_box::{Nonce, PublicKey, SalsaBox, SecretKey};
use http::{Method, Response, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use zero_platform_tokio::contract::CancellationToken;

use tailscale::control::encode_map_frame;
use tailscale::derp::{
    read_frame, write_frame, DerpFrame, ServerInfoPayload, DERP_MAGIC, FRAME_HEADER_LEN,
    FRAME_SERVER_KEY, KEY_LEN, NONCE_LEN, PROTOCOL_VERSION,
};
use tailscale::dns::MAGIC_DNS_IPV4;
use tailscale::key::{DiscoPublic, MachinePrivate, NodePrivate, NodePublic};
use tailscale::noise::{encode_early_payload, NoiseResponder, NoiseStream};
use tailscale::runtime::{
    BoxFuture, BoxNodeStream, NodeConfig, NodeEvent, NodePhase, NodeTaskSpawner, NodeTransport,
    NodeUdpSocket, TailscaleNode, TailscaleNodeHandle, REQUIRED_TASK_BUDGET,
};
use tailscale::stun::{build_binding_response, parse_binding_request};
use tailscale::tailcfg::{
    DerpMap, DerpNode, DerpRegion, DnsConfig, DnsResolver, FilterRule, KeyResponse, MapRequest,
    MapResponse, NetInfo, NetPortRange, Node, PeerChange, PortRange, RegisterRequest,
    RegisterResponse, ENDPOINT_TYPE_PORTMAPPED,
};
use tailscale::validation::{parse_control_url, DEFAULT_MTU};
use tailscale::CAPABILITY_VERSION;

// ---------------------------------------------------------------------------
// Task spawner enforcing REQUIRED_TASK_BUDGET and tracking graceful shutdown
// ---------------------------------------------------------------------------

struct TrackingSpawner {
    tasks: Mutex<Vec<(&'static str, JoinHandle<()>)>>,
    active: Arc<AtomicUsize>,
    max_active: Arc<AtomicUsize>,
}

impl TrackingSpawner {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            tasks: Mutex::new(Vec::new()),
            active: Arc::new(AtomicUsize::new(0)),
            max_active: Arc::new(AtomicUsize::new(0)),
        })
    }

    async fn assert_all_finished(&self, timeout: Duration) {
        let handles: Vec<(&'static str, JoinHandle<()>)> = {
            let mut guard = self.tasks.lock().unwrap();
            std::mem::take(&mut *guard)
        };
        assert!(!handles.is_empty(), "expected spawned runtime tasks");
        for (name, handle) in handles {
            tokio::time::timeout(timeout, handle)
                .await
                .unwrap_or_else(|_| panic!("task {name} did not exit within {timeout:?}"))
                .unwrap_or_else(|err| panic!("task {name} panicked: {err}"));
        }
        assert_eq!(self.active.load(Ordering::SeqCst), 0);
        assert!(
            self.max_active.load(Ordering::SeqCst) <= REQUIRED_TASK_BUDGET,
            "exceeded REQUIRED_TASK_BUDGET"
        );
    }
}

impl NodeTaskSpawner for TrackingSpawner {
    fn spawn(
        &self,
        name: &'static str,
        fut: Pin<Box<dyn Future<Output = ()> + Send + 'static>>,
    ) -> io::Result<()> {
        let active = Arc::clone(&self.active);
        let max_active = Arc::clone(&self.max_active);
        let now = active.fetch_add(1, Ordering::SeqCst) + 1;
        max_active.fetch_max(now, Ordering::SeqCst);

        let handle = tokio::spawn(async move {
            fut.await;
            active.fetch_sub(1, Ordering::SeqCst);
        });
        self.tasks.lock().unwrap().push((name, handle));
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// In-memory UDP router + socket (zero real OS sockets)
// ---------------------------------------------------------------------------

type DatagramTx = mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>;

struct MockUdpRouter {
    sockets: Mutex<HashMap<SocketAddr, DatagramTx>>,
    forwarded_count: AtomicUsize,
}

impl MockUdpRouter {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            sockets: Mutex::new(HashMap::new()),
            forwarded_count: AtomicUsize::new(0),
        })
    }

    fn bind(self: &Arc<Self>, addr: SocketAddr) -> Arc<MockUdpSocket> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.sockets.lock().unwrap().insert(addr, tx);
        Arc::new(MockUdpSocket {
            local_addr: addr,
            router: Arc::clone(self),
            rx: tokio::sync::Mutex::new(rx),
        })
    }

    fn forwarded_count(&self) -> usize {
        self.forwarded_count.load(Ordering::SeqCst)
    }
}

struct MockUdpSocket {
    local_addr: SocketAddr,
    router: Arc<MockUdpRouter>,
    rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>>,
}

impl NodeUdpSocket for MockUdpSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        let data = buf.to_vec();
        let src = self.local_addr;
        let router = Arc::clone(&self.router);
        Box::pin(async move {
            let tx = router.sockets.lock().unwrap().get(&target).cloned();
            if let Some(tx) = tx {
                router.forwarded_count.fetch_add(1, Ordering::SeqCst);
                let _ = tx.send((data.clone(), src));
            }
            Ok(data.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            match rx.recv().await {
                Some((data, src)) => {
                    let n = data.len().min(buf.len());
                    buf[..n].copy_from_slice(&data[..n]);
                    Ok((n, src))
                }
                None => Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mock UDP router closed",
                )),
            }
        })
    }
}

// ---------------------------------------------------------------------------
// In-memory DERP relay server over tokio::io::duplex
// ---------------------------------------------------------------------------

struct MockDerpServer {
    server_priv: NodePrivate,
    clients: Mutex<HashMap<NodePublic, mpsc::UnboundedSender<DerpFrame>>>,
    relayed_count: AtomicUsize,
    shutdown: CancellationToken,
}

impl MockDerpServer {
    fn new(shutdown: CancellationToken) -> Arc<Self> {
        Arc::new(Self {
            server_priv: NodePrivate::generate(),
            clients: Mutex::new(HashMap::new()),
            relayed_count: AtomicUsize::new(0),
            shutdown,
        })
    }

    fn relayed_count(&self) -> usize {
        self.relayed_count.load(Ordering::SeqCst)
    }

    fn accept(self: &Arc<Self>, stream: DuplexStream) {
        let server = Arc::clone(self);
        tokio::spawn(async move {
            let _ = server.serve_client(stream).await;
        });
    }

    async fn serve_client(self: Arc<Self>, mut stream: DuplexStream) -> io::Result<()> {
        let head = read_http_head(&mut stream).await?;
        assert!(head.starts_with("GET /derp HTTP/1.1\r\n"));

        let server_pub = self.server_priv.public();
        let http_101 = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: DERP\r\n\
             Connection: Upgrade\r\n\
             Derp-Version: 2\r\n\
             Derp-Public-Key: {}\r\n\r\n",
            server_pub.untyped_hex()
        );
        let mut key_frame = Vec::with_capacity(FRAME_HEADER_LEN + DERP_MAGIC.len() + KEY_LEN);
        key_frame.push(FRAME_SERVER_KEY);
        key_frame.extend_from_slice(&((DERP_MAGIC.len() + KEY_LEN) as u32).to_be_bytes());
        key_frame.extend_from_slice(&DERP_MAGIC);
        key_frame.extend_from_slice(server_pub.as_bytes());

        let mut corked = Vec::with_capacity(http_101.len() + key_frame.len());
        corked.extend_from_slice(http_101.as_bytes());
        corked.extend_from_slice(&key_frame);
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

        let salsa_box = SalsaBox::new(
            &PublicKey::from(*client_key.as_bytes()),
            &SecretKey::from(self.server_priv.to_bytes()),
        );
        let _client_json = salsa_box
            .decrypt(Nonce::from_slice(&nonce), sealed.as_slice())
            .map_err(|_| io::Error::other("derp decrypt"))?;

        let server_info = serde_json::to_vec(&ServerInfoPayload {
            version: PROTOCOL_VERSION,
            token_bucket_bytes_per_second: 0,
            token_bucket_bytes_burst: 0,
        })
        .unwrap();
        let resp_nonce = [0x42; NONCE_LEN];
        let resp_sealed = salsa_box
            .encrypt(Nonce::from_slice(&resp_nonce), server_info.as_slice())
            .map_err(|_| io::Error::other("derp encrypt"))?;
        write_frame(
            &mut stream,
            &DerpFrame::ServerInfo {
                nonce: resp_nonce,
                sealed: resp_sealed,
            },
        )
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;

        let (tx, mut rx) = mpsc::unbounded_channel::<DerpFrame>();
        self.clients.lock().unwrap().insert(client_key, tx);

        let (mut reader, mut writer) = tokio::io::split(stream);
        let cancel = self.shutdown.child_token();
        let write_cancel = cancel.clone();
        let write_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = write_cancel.cancelled() => break,
                    maybe = rx.recv() => {
                        let Some(frame) = maybe else { break; };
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
                    let target = self.clients.lock().unwrap().get(&dst).cloned();
                    if let Some(target_tx) = target {
                        self.relayed_count.fetch_add(1, Ordering::SeqCst);
                        let _ = target_tx.send(DerpFrame::RecvPacket {
                            src: client_key,
                            data,
                        });
                    }
                }
                DerpFrame::Ping(data) => {
                    if let Some(me) = self.clients.lock().unwrap().get(&client_key).cloned() {
                        let _ = me.send(DerpFrame::Pong(data));
                    }
                }
                DerpFrame::NotePreferred(_) | DerpFrame::Pong(_) => {}
                _ => {}
            }
        }

        cancel.cancel();
        self.clients.lock().unwrap().remove(&client_key);
        let _ = write_task.await;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// In-memory ts2021 control server over tokio::io::duplex
// ---------------------------------------------------------------------------

struct ControlNodeRecord {
    id: i64,
    hostname: String,
    ip: Ipv4Addr,
    ip6: Option<Ipv6Addr>,
    node_key: NodePublic,
    disco_key: Option<DiscoPublic>,
    endpoints: Vec<String>,
    endpoint_types: Vec<u32>,
    home_derp: u16,
    derp_latency: BTreeMap<String, f64>,
    last_net_info: Option<NetInfo>,
    stream_tx: Option<mpsc::UnboundedSender<MapResponse>>,
}

struct MockControlState {
    next_id: i64,
    nodes: HashMap<NodePublic, ControlNodeRecord>,
    expose_udp_endpoints: bool,
    filters: HashMap<NodePublic, Vec<FilterRule>>,
    base_path: String,
    assign_ipv6: bool,
    derp_map: DerpMap,
    dns_config: DnsConfig,
    expire_node_key_once: Option<NodePublic>,
    register_attempts: Vec<NodePublic>,
}

struct MockControlServer {
    control_priv: MachinePrivate,
    state: Mutex<MockControlState>,
    shutdown: CancellationToken,
}

impl MockControlServer {
    fn new(shutdown: CancellationToken) -> Arc<Self> {
        Arc::new(Self {
            control_priv: MachinePrivate::generate(),
            state: Mutex::new(MockControlState {
                next_id: 1,
                nodes: HashMap::new(),
                expose_udp_endpoints: false,
                filters: HashMap::new(),
                base_path: String::new(),
                assign_ipv6: false,
                derp_map: build_mock_derp_map(),
                dns_config: DnsConfig {
                    proxied: true,
                    domains: vec!["example.ts.net".to_string()],
                    ..Default::default()
                },
                expire_node_key_once: None,
                register_attempts: Vec::new(),
            }),
            shutdown,
        })
    }

    fn set_base_path(&self, base_path: &str) {
        self.state.lock().unwrap().base_path = base_path.to_string();
    }

    fn set_assign_ipv6(&self, enable: bool) {
        self.state.lock().unwrap().assign_ipv6 = enable;
    }

    fn set_derp_map(&self, derp_map: DerpMap) {
        self.state.lock().unwrap().derp_map = derp_map;
    }

    fn set_expire_node_key_once(&self, key: NodePublic) {
        self.state.lock().unwrap().expire_node_key_once = Some(key);
    }

    fn register_attempts(&self) -> Vec<NodePublic> {
        self.state.lock().unwrap().register_attempts.clone()
    }

    fn push_derp_map(&self, derp_map: DerpMap) {
        let mut state = self.state.lock().unwrap();
        state.derp_map = derp_map.clone();
        for rec in state.nodes.values() {
            if let Some(tx) = &rec.stream_tx {
                let _ = tx.send(MapResponse {
                    derp_map: Some(derp_map.clone()),
                    ..Default::default()
                });
            }
        }
    }

    fn preseed_node_home_derp(&self, node_key: NodePublic, hostname: &str, home_derp: u16) {
        let mut state = self.state.lock().unwrap();
        let id = state.next_id;
        state.next_id += 1;
        state.nodes.insert(
            node_key,
            ControlNodeRecord {
                id,
                hostname: hostname.to_string(),
                ip: Ipv4Addr::new(100, 64, 0, id as u8),
                ip6: None,
                node_key,
                disco_key: None,
                endpoints: Vec::new(),
                endpoint_types: Vec::new(),
                home_derp,
                derp_latency: BTreeMap::new(),
                last_net_info: None,
                stream_tx: None,
            },
        );
    }

    fn node_net_info(&self, key: NodePublic) -> Option<NetInfo> {
        self.state
            .lock()
            .unwrap()
            .nodes
            .get(&key)
            .and_then(|r| r.last_net_info.clone())
    }

    fn node_endpoint_types(&self, key: NodePublic) -> Vec<u32> {
        self.state
            .lock()
            .unwrap()
            .nodes
            .get(&key)
            .map(|r| r.endpoint_types.clone())
            .unwrap_or_default()
    }

    fn node_home_derp(&self, key: NodePublic) -> u16 {
        self.state
            .lock()
            .unwrap()
            .nodes
            .get(&key)
            .map(|r| r.home_derp)
            .unwrap_or(0)
    }

    fn node_derp_latencies(&self, key: NodePublic) -> BTreeMap<String, f64> {
        self.state
            .lock()
            .unwrap()
            .nodes
            .get(&key)
            .map(|r| r.derp_latency.clone())
            .unwrap_or_default()
    }

    fn set_dns_config(&self, dns_config: DnsConfig) {
        let mut state = self.state.lock().unwrap();
        state.dns_config = dns_config.clone();
        for rec in state.nodes.values() {
            if let Some(tx) = &rec.stream_tx {
                let _ = tx.send(MapResponse {
                    dns_config: Some(dns_config.clone()),
                    ..Default::default()
                });
            }
        }
    }

    fn node_endpoints(&self, key: NodePublic) -> Vec<String> {
        self.state
            .lock()
            .unwrap()
            .nodes
            .get(&key)
            .map(|r| r.endpoints.clone())
            .unwrap_or_default()
    }

    fn accept_http_connection(self: &Arc<Self>, stream: DuplexStream) {
        let server = Arc::clone(self);
        tokio::spawn(async move {
            let _ = server.handle_connection(stream).await;
        });
    }

    fn set_node_filter(&self, key: NodePublic, rules: Vec<FilterRule>) {
        let mut state = self.state.lock().unwrap();
        state.filters.insert(key, rules.clone());
        if let Some(rec) = state.nodes.get(&key) {
            if let Some(tx) = &rec.stream_tx {
                let _ = tx.send(MapResponse {
                    packet_filter: Some(rules),
                    ..Default::default()
                });
            }
        }
    }

    fn publish_udp_endpoints(&self) {
        let mut state = self.state.lock().unwrap();
        state.expose_udp_endpoints = true;
        let patches: Vec<(NodePublic, PeerChange)> = state
            .nodes
            .values()
            .map(|rec| {
                (
                    rec.node_key,
                    PeerChange {
                        node_id: rec.id,
                        endpoints: Some(rec.endpoints.clone()),
                        ..Default::default()
                    },
                )
            })
            .collect();

        for rec in state.nodes.values() {
            if let Some(tx) = &rec.stream_tx {
                let peer_patches: Vec<PeerChange> = patches
                    .iter()
                    .filter(|(k, _)| *k != rec.node_key)
                    .map(|(_, p)| p.clone())
                    .collect();
                if !peer_patches.is_empty() {
                    let _ = tx.send(MapResponse {
                        peers_changed_patch: peer_patches,
                        ..Default::default()
                    });
                }
            }
        }
    }

    async fn handle_connection(self: Arc<Self>, mut stream: DuplexStream) -> io::Result<()> {
        let head = read_http_head(&mut stream).await?;
        let first_line = head.lines().next().unwrap_or("");
        let base_path = self.state.lock().unwrap().base_path.clone();
        let key_prefix = format!("GET {base_path}/key?");
        let upgrade_prefix = format!("POST {base_path}/ts2021 ");

        if first_line.starts_with(&key_prefix) {
            let body = serde_json::to_vec(&KeyResponse {
                legacy_public_key: Some(format!("mkey:{}", "00".repeat(32))),
                public_key: Some(self.control_priv.public()),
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

        if first_line.starts_with(&upgrade_prefix) {
            let b64 = head
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("x-tailscale-handshake:"))
                .and_then(|l| l.split_once(':'))
                .map(|(_, v)| v.trim())
                .ok_or_else(|| io::Error::other("missing handshake header"))?;
            let init = BASE64_STANDARD
                .decode(b64)
                .map_err(|_| io::Error::other("bad handshake b64"))?;
            let (version, _client_pub, resp_frame, cipher) =
                NoiseResponder::accept_initiation(&self.control_priv, &init)
                    .map_err(|e| io::Error::other(e.to_string()))?;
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

            let shutdown = self.shutdown.clone();
            loop {
                let accepted = shutdown.run_until_cancelled(h2_conn.accept()).await;
                let Some(Some(Ok((req, respond)))) = accepted else {
                    break;
                };
                let srv = Arc::clone(&self);
                tokio::spawn(async move {
                    srv.handle_h2_stream(req, respond).await;
                });
            }
        }
        Ok(())
    }

    async fn handle_h2_stream(
        self: Arc<Self>,
        req: http::Request<h2::RecvStream>,
        mut respond: h2::server::SendResponse<Bytes>,
    ) {
        let base_path = self.state.lock().unwrap().base_path.clone();
        let register_path = format!("{base_path}/machine/register");
        let map_path = format!("{base_path}/machine/map");
        let path = req.uri().path().to_string();

        if req.method() == Method::POST && path == register_path {
            let body = read_h2_body(req.into_body()).await;
            let parsed: RegisterRequest = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed.version, CAPABILITY_VERSION);
            let hostname = parsed
                .hostinfo
                .as_ref()
                .map(|h| h.hostname.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "node".to_string());

            let expired = {
                let mut state = self.state.lock().unwrap();
                state.register_attempts.push(parsed.node_key);
                if state.expire_node_key_once == Some(parsed.node_key) {
                    state.expire_node_key_once = None;
                    true
                } else {
                    if !state.nodes.contains_key(&parsed.node_key) {
                        let next_id = state.next_id;
                        state.next_id += 1;
                        let (assigned_ip, assigned_ip6) = match hostname.as_str() {
                            "node-a" => (
                                Ipv4Addr::new(100, 64, 0, 1),
                                Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1),
                            ),
                            "node-b" => (
                                Ipv4Addr::new(100, 64, 0, 2),
                                Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 2),
                            ),
                            _ => (
                                Ipv4Addr::new(100, 64, 0, next_id as u8),
                                Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, next_id as u16),
                            ),
                        };
                        let ip6 = state.assign_ipv6.then_some(assigned_ip6);
                        state.nodes.insert(
                            parsed.node_key,
                            ControlNodeRecord {
                                id: next_id,
                                hostname,
                                ip: assigned_ip,
                                ip6,
                                node_key: parsed.node_key,
                                disco_key: None,
                                endpoints: Vec::new(),
                                endpoint_types: Vec::new(),
                                home_derp: 1,
                                derp_latency: BTreeMap::new(),
                                last_net_info: None,
                                stream_tx: None,
                            },
                        );
                    }
                    false
                }
            };

            let reply = serde_json::to_vec(&RegisterResponse {
                machine_authorized: !expired,
                node_key_expired: expired,
                ..Default::default()
            })
            .unwrap();
            if let Ok(mut send) = respond.send_response(
                Response::builder().status(StatusCode::OK).body(()).unwrap(),
                false,
            ) {
                let _ = send.send_data(Bytes::from(reply), true);
            }
            return;
        }

        if req.method() == Method::POST && path == map_path {
            let body = read_h2_body(req.into_body()).await;
            let parsed: MapRequest = serde_json::from_slice(&body).unwrap();

            if !parsed.stream {
                {
                    let mut state = self.state.lock().unwrap();
                    if let Some(rec) = state.nodes.get_mut(&parsed.node_key) {
                        if !parsed.endpoints.is_empty() {
                            rec.endpoints = parsed.endpoints;
                            rec.endpoint_types = parsed.endpoint_types;
                        }
                        if let Some(net_info) =
                            parsed.hostinfo.as_ref().and_then(|h| h.net_info.as_ref())
                        {
                            rec.last_net_info = Some(net_info.clone());
                            if net_info.preferred_derp != 0 {
                                rec.home_derp = net_info.preferred_derp;
                            }
                            if !net_info.derp_latency.is_empty() {
                                rec.derp_latency = net_info.derp_latency.clone();
                            }
                        }
                    }
                }
                if let Ok(mut send) = respond.send_response(
                    Response::builder().status(StatusCode::OK).body(()).unwrap(),
                    false,
                ) {
                    let _ = send.send_data(Bytes::from_static(b"ok"), true);
                }
                return;
            }

            let (tx, mut rx) = mpsc::unbounded_channel::<MapResponse>();
            {
                let mut state = self.state.lock().unwrap();
                if let Some(rec) = state.nodes.get_mut(&parsed.node_key) {
                    rec.disco_key = Some(parsed.disco_key);
                    if !parsed.endpoints.is_empty() {
                        rec.endpoints = parsed.endpoints;
                    }
                    rec.stream_tx = Some(tx);
                }
                broadcast_full_netmaps(&state);
            }

            let Ok(mut send) = respond.send_response(
                Response::builder().status(StatusCode::OK).body(()).unwrap(),
                false,
            ) else {
                return;
            };

            let compress = parsed.compress == "zstd";
            let shutdown = self.shutdown.clone();
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    maybe = rx.recv() => {
                        let Some(resp) = maybe else { break; };
                        let frame = encode_map_frame(&resp, compress).unwrap();
                        if send.send_data(Bytes::from(frame), false).is_err() {
                            break;
                        }
                    }
                }
            }
            return;
        }

        if req.method() == Method::HEAD {
            let _ = respond.send_response(
                Response::builder().status(StatusCode::OK).body(()).unwrap(),
                true,
            );
            return;
        }

        let _ = respond.send_response(
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(())
                .unwrap(),
            true,
        );
    }
}

fn broadcast_full_netmaps(state: &MockControlState) {
    let derp_map = state.derp_map.clone();
    let dns_config = state.dns_config.clone();

    for self_rec in state.nodes.values() {
        let Some(tx) = &self_rec.stream_tx else {
            continue;
        };
        let self_node = build_tailcfg_node(self_rec, state.expose_udp_endpoints);
        let peers: Vec<Node> = state
            .nodes
            .values()
            .filter(|other| other.node_key != self_rec.node_key && other.disco_key.is_some())
            .map(|other| build_tailcfg_node(other, state.expose_udp_endpoints))
            .collect();
        let rules = state
            .filters
            .get(&self_rec.node_key)
            .cloned()
            .unwrap_or_else(allow_all_filter);

        let _ = tx.send(MapResponse {
            node: Some(self_node),
            derp_map: Some(derp_map.clone()),
            peers: Some(peers),
            dns_config: Some(dns_config.clone()),
            domain: Some("example.ts.net".to_string()),
            packet_filter: Some(rules),
            ..Default::default()
        });
    }
}

fn build_tailcfg_node(rec: &ControlNodeRecord, expose_endpoints: bool) -> Node {
    let mut addresses = vec![format!("{}/32", rec.ip)];
    if let Some(ip6) = rec.ip6 {
        addresses.push(format!("{ip6}/128"));
    }
    Node {
        id: rec.id,
        stable_id: format!("stable-{}", rec.id),
        name: format!("{}.example.ts.net.", rec.hostname),
        key: rec.node_key,
        disco_key: rec.disco_key,
        addresses: addresses.clone(),
        allowed_ips: Some(addresses),
        endpoints: if expose_endpoints {
            rec.endpoints.clone()
        } else {
            Vec::new()
        },
        home_derp: rec.home_derp,
        cap: CAPABILITY_VERSION,
        online: Some(true),
        ..Default::default()
    }
}

fn build_mock_derp_map() -> DerpMap {
    let mut regions = BTreeMap::new();
    regions.insert(
        1,
        Some(DerpRegion {
            region_id: 1,
            region_code: "mock1".to_string(),
            region_name: "Mock DERP 1".to_string(),
            nodes: vec![DerpNode {
                name: "1a".to_string(),
                region_id: 1,
                host_name: "derp1.example".to_string(),
                derp_port: 443,
                insecure_for_tests: true,
                ..Default::default()
            }],
            ..Default::default()
        }),
    );
    DerpMap {
        regions: Some(regions),
        ..Default::default()
    }
}

fn allow_all_filter() -> Vec<FilterRule> {
    vec![FilterRule {
        src_ips: vec!["*".to_string()],
        dst_ports: vec![NetPortRange {
            ip: "*".to_string(),
            ports: PortRange {
                first: 0,
                last: u16::MAX,
            },
        }],
        ..Default::default()
    }]
}

// ---------------------------------------------------------------------------
// Per-node NodeTransport wired to the shared MockControlAndDerpNetwork
// ---------------------------------------------------------------------------

type MockStreamHandler = Arc<dyn Fn(DuplexStream) + Send + Sync>;

struct MockControlAndDerpNetwork {
    control: Arc<MockControlServer>,
    derp: Arc<MockDerpServer>,
    udp: Arc<MockUdpRouter>,
    host_dns: Mutex<HashMap<String, Vec<IpAddr>>>,
    tcp_handlers: Mutex<HashMap<(String, u16), MockStreamHandler>>,
    tls_handlers: Mutex<HashMap<(String, u16), MockStreamHandler>>,
    next_ephemeral_port: AtomicU16,
    shutdown: CancellationToken,
}

impl MockControlAndDerpNetwork {
    fn new() -> Arc<Self> {
        let shutdown = CancellationToken::new();
        Arc::new(Self {
            control: MockControlServer::new(shutdown.clone()),
            derp: MockDerpServer::new(shutdown.clone()),
            udp: MockUdpRouter::new(),
            host_dns: Mutex::new(HashMap::new()),
            tcp_handlers: Mutex::new(HashMap::new()),
            tls_handlers: Mutex::new(HashMap::new()),
            next_ephemeral_port: AtomicU16::new(50_000),
            shutdown,
        })
    }

    fn register_host_dns(&self, host: &str, ips: Vec<IpAddr>) {
        self.host_dns
            .lock()
            .unwrap()
            .insert(host.to_ascii_lowercase(), ips);
    }

    fn register_tcp_handler(&self, host: &str, port: u16, handler: MockStreamHandler) {
        self.tcp_handlers
            .lock()
            .unwrap()
            .insert((host.to_ascii_lowercase(), port), handler);
    }

    fn register_tls_handler(&self, host: &str, port: u16, handler: MockStreamHandler) {
        self.tls_handlers
            .lock()
            .unwrap()
            .insert((host.to_ascii_lowercase(), port), handler);
    }

    fn transport_for_node(self: &Arc<Self>, udp_addr: SocketAddr) -> Arc<dyn NodeTransport> {
        Arc::new(MockNodeTransport {
            net: Arc::clone(self),
            udp_addr,
            gateway: None,
            primary_udp_bound: AtomicBool::new(false),
        })
    }

    fn transport_for_node_with_gateway(
        self: &Arc<Self>,
        udp_addr: SocketAddr,
        gateway: Ipv4Addr,
    ) -> Arc<dyn NodeTransport> {
        Arc::new(MockNodeTransport {
            net: Arc::clone(self),
            udp_addr,
            gateway: Some(gateway),
            primary_udp_bound: AtomicBool::new(false),
        })
    }

    fn shutdown(&self) {
        self.shutdown.cancel();
    }
}

struct MockNodeTransport {
    net: Arc<MockControlAndDerpNetwork>,
    udp_addr: SocketAddr,
    gateway: Option<Ipv4Addr>,
    primary_udp_bound: AtomicBool,
}

impl NodeTransport for MockNodeTransport {
    fn dial_tcp<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, io::Result<BoxNodeStream>> {
        let host = host.to_string();
        let net = Arc::clone(&self.net);
        Box::pin(async move {
            let (client, server) = tokio::io::duplex(128 * 1024);
            if let Some(handler) = net
                .tcp_handlers
                .lock()
                .unwrap()
                .get(&(host.to_ascii_lowercase(), port))
                .cloned()
            {
                handler(server);
                return Ok(Box::pin(client) as BoxNodeStream);
            }
            if host == "control.example" {
                net.control.accept_http_connection(server);
                Ok(Box::pin(client) as BoxNodeStream)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("unknown TCP host {host}:{port}"),
                ))
            }
        })
    }

    fn dial_tls<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        sni: &'a str,
        _verify_cert: bool,
        _cert_pin_sha256: Option<[u8; 32]>,
    ) -> BoxFuture<'a, io::Result<BoxNodeStream>> {
        let host_key = host.to_ascii_lowercase();
        let target = if !sni.is_empty() { sni } else { host }.to_string();
        let net = Arc::clone(&self.net);
        Box::pin(async move {
            let (client, server) = tokio::io::duplex(128 * 1024);
            let handler = {
                let guard = net.tls_handlers.lock().unwrap();
                guard
                    .get(&(host_key, port))
                    .or_else(|| guard.get(&(target.to_ascii_lowercase(), port)))
                    .cloned()
            };
            if let Some(handler) = handler {
                handler(server);
                return Ok(Box::pin(client) as BoxNodeStream);
            }
            if target == "control.example" {
                net.control.accept_http_connection(server);
                Ok(Box::pin(client) as BoxNodeStream)
            } else if target == "derp1.example" {
                net.derp.accept(server);
                Ok(Box::pin(client) as BoxNodeStream)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("unknown TLS host {target}:{port}"),
                ))
            }
        })
    }

    fn open_udp<'a>(&'a self, bind_port: u16) -> BoxFuture<'a, io::Result<Arc<dyn NodeUdpSocket>>> {
        let addr = if !self.primary_udp_bound.swap(true, Ordering::SeqCst) {
            self.udp_addr
        } else {
            let port = if bind_port != 0 {
                bind_port
            } else {
                self.net.next_ephemeral_port.fetch_add(1, Ordering::SeqCst)
            };
            SocketAddr::new(self.udp_addr.ip(), port)
        };
        let router = Arc::clone(&self.net.udp);
        Box::pin(async move { Ok(router.bind(addr) as Arc<dyn NodeUdpSocket>) })
    }

    fn local_interface_ips(&self) -> Vec<IpAddr> {
        vec![self.udp_addr.ip()]
    }

    fn default_gateway(&self) -> Option<Ipv4Addr> {
        self.gateway
    }

    fn resolve_host<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, io::Result<Vec<SocketAddr>>> {
        let host = host.to_ascii_lowercase();
        let net = Arc::clone(&self.net);
        Box::pin(async move {
            if let Ok(ip) = host.parse::<IpAddr>() {
                return Ok(vec![SocketAddr::new(ip, port)]);
            }
            if let Some(ips) = net.host_dns.lock().unwrap().get(&host).cloned() {
                return Ok(ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect());
            }
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no mock DNS record for {host}"),
            ))
        })
    }
}

// ---------------------------------------------------------------------------
// Wire packet helpers for tests
// ---------------------------------------------------------------------------

async fn read_http_head(stream: &mut DuplexStream) -> io::Result<String> {
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof in head"));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return String::from_utf8(buf).map_err(|_| io::Error::other("non-utf8 head"));
        }
    }
}

async fn read_h2_body(mut body: h2::RecvStream) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        let len = chunk.len();
        out.extend_from_slice(&chunk);
        if len > 0 {
            let _ = body.flow_control().release_capacity(len);
        }
    }
    out
}

fn build_ipv4_udp_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 20 + udp_len;
    let mut pkt = Vec::with_capacity(usize::from(total_len));
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0x4000u16.to_be_bytes());
    pkt.push(64);
    pkt.push(17); // UDP
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    let ip_csum = ones_complement_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let udp_start = pkt.len();
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(payload);

    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src.octets());
    pseudo[4..8].copy_from_slice(&dst.octets());
    pseudo[9] = 17;
    pseudo[10..12].copy_from_slice(&udp_len.to_be_bytes());
    let mut csum_buf = Vec::with_capacity(pseudo.len() + pkt.len() - udp_start);
    csum_buf.extend_from_slice(&pseudo);
    csum_buf.extend_from_slice(&pkt[udp_start..]);
    let mut udp_csum = ones_complement_checksum(&csum_buf);
    if udp_csum == 0 {
        udp_csum = 0xFFFF;
    }
    pkt[udp_start + 6..udp_start + 8].copy_from_slice(&udp_csum.to_be_bytes());
    pkt
}

fn ones_complement_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, rem) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(&b) = rem.first() {
        sum += u32::from(b) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_dns_a_query(tx_id: u16, fqdn: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&tx_id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&[0u8; 6]); // AN/NS/AR=0
    for label in fqdn.trim_end_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
    out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    out
}

fn node_config(hostname: &str) -> NodeConfig {
    NodeConfig {
        control_url: parse_control_url("https://control.example").unwrap(),
        auth_key: Some("tskey-auth-secret-test".to_string()),
        hostname: hostname.to_string(),
        state_path: None,
        ephemeral: true,
        exit_node: None,
        exit_node_allow_lan_access: false,
        accept_routes: false,
        advertise_routes: Vec::new(),
        advertise_exit_node: false,
        accept_dns: true,
        enable_portmap: true,
        mtu: DEFAULT_MTU,
        udp_port: 0,
    }
}

async fn wait_for<F>(desc: &str, mut cond: F)
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if cond() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for: {desc}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn recv_matching_event<T>(
    rx: &mut mpsc::Receiver<NodeEvent>,
    desc: &str,
    mut f: impl FnMut(NodeEvent) -> Option<T>,
) -> T {
    let fut = async {
        while let Some(ev) = rx.recv().await {
            if let Some(matched) = f(ev) {
                return matched;
            }
        }
        panic!("event channel closed while waiting for {desc}");
    };
    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for event: {desc}"))
}

fn verify_v4_udp_checksums(pkt: &[u8]) {
    assert!(pkt.len() >= 28);
    assert_eq!(ones_complement_checksum(&pkt[..20]), 0, "bad IPv4 checksum");
    let udp = &pkt[20..];
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]);
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&pkt[12..16]);
    pseudo[4..8].copy_from_slice(&pkt[16..20]);
    pseudo[9] = 17;
    pseudo[10..12].copy_from_slice(&udp_len.to_be_bytes());
    let mut csum_buf = Vec::with_capacity(pseudo.len() + udp.len());
    csum_buf.extend_from_slice(&pseudo);
    csum_buf.extend_from_slice(udp);
    assert_eq!(ones_complement_checksum(&csum_buf), 0, "bad UDP checksum");
}

// ---------------------------------------------------------------------------
// End-to-end tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn two_node_end_to_end_control_dns_derp_udp_upgrade_filter_and_shutdown() {
    let cfg_a = node_config("node-a");
    let cfg_b = node_config("node-b");

    // Verify auth_key is redacted in Debug output.
    let debug_text = format!("{cfg_a:?}");
    assert!(debug_text.contains("[REDACTED]"));
    assert!(!debug_text.contains("tskey-auth-secret-test"));

    let net = MockControlAndDerpNetwork::new();
    let udp_a: SocketAddr = "192.0.2.10:41641".parse().unwrap();
    let udp_b: SocketAddr = "192.0.2.20:41642".parse().unwrap();

    let spawner_a = TrackingSpawner::new();
    let spawner_b = TrackingSpawner::new();
    let cancel_a = CancellationToken::new();
    let cancel_b = CancellationToken::new();

    let (handle_a, mut events_a) = TailscaleNode::start(
        cfg_a,
        net.transport_for_node(udp_a),
        Arc::clone(&spawner_a) as Arc<dyn NodeTaskSpawner>,
        cancel_a.clone(),
    )
    .expect("start node A");

    let (handle_b, mut events_b) = TailscaleNode::start(
        cfg_b,
        net.transport_for_node(udp_b),
        Arc::clone(&spawner_b) as Arc<dyn NodeTaskSpawner>,
        cancel_b.clone(),
    )
    .expect("start node B");

    let ip_a = Ipv4Addr::new(100, 64, 0, 1);
    let ip_b = Ipv4Addr::new(100, 64, 0, 2);

    // 1. Both nodes register, receive SelfAddressesChanged, reach Running, and connect DERP 1.
    let addrs_a = recv_matching_event(
        &mut events_a,
        "node A SelfAddressesChanged",
        |ev| match ev {
            NodeEvent::SelfAddressesChanged(addrs) => Some(addrs),
            _ => None,
        },
    )
    .await;
    assert_eq!(addrs_a, vec![IpAddr::V4(ip_a)]);

    let addrs_b = recv_matching_event(
        &mut events_b,
        "node B SelfAddressesChanged",
        |ev| match ev {
            NodeEvent::SelfAddressesChanged(addrs) => Some(addrs),
            _ => None,
        },
    )
    .await;
    assert_eq!(addrs_b, vec![IpAddr::V4(ip_b)]);

    wait_for("both nodes Running with peer and DERP 1 connected", || {
        let sa = handle_a.snapshot();
        let sb = handle_b.snapshot();
        sa.phase == NodePhase::Running
            && sb.phase == NodePhase::Running
            && sa.home_derp == 1
            && sb.home_derp == 1
            && sa.connected_derp_regions == vec![1]
            && sb.connected_derp_regions == vec![1]
            && sa.peers.len() == 1
            && sb.peers.len() == 1
    })
    .await;

    let snap_a = handle_a.snapshot();
    assert_eq!(snap_a.magic_dns_suffix.as_deref(), Some("example.ts.net"));
    assert_eq!(handle_a.self_addresses(), vec![IpAddr::V4(ip_a)]);
    assert_eq!(
        handle_a.local_address_for(IpAddr::V4(ip_b)),
        Some(IpAddr::V4(ip_a))
    );

    // 2. MagicDNS resolution via handle method AND via intercepted IPv4 UDP packet to 100.100.100.100:53.
    assert_eq!(
        handle_a.resolve_magic_dns("node-b.example.ts.net"),
        Some(vec![IpAddr::V4(ip_b)])
    );
    assert_eq!(
        handle_a.resolve_magic_dns("node-b"),
        Some(vec![IpAddr::V4(ip_b)])
    );

    let dns_query_wire = build_dns_a_query(0xBEEF, "node-b.example.ts.net.");
    let dns_ip_pkt = build_ipv4_udp_packet(ip_a, MAGIC_DNS_IPV4, 53000, 53, &dns_query_wire);
    handle_a.send_ip(dns_ip_pkt).expect("send MagicDNS query");

    let dns_reply_pkt = recv_matching_event(&mut events_a, "MagicDnsReply", |ev| match ev {
        NodeEvent::MagicDnsReply { packet } => Some(packet),
        _ => None,
    })
    .await;
    verify_v4_udp_checksums(&dns_reply_pkt);
    assert_eq!(&dns_reply_pkt[12..16], &MAGIC_DNS_IPV4.octets());
    assert_eq!(&dns_reply_pkt[16..20], &ip_a.octets());
    assert_eq!(
        u16::from_be_bytes([dns_reply_pkt[20], dns_reply_pkt[21]]),
        53
    );
    assert_eq!(
        u16::from_be_bytes([dns_reply_pkt[22], dns_reply_pkt[23]]),
        53000
    );
    let dns_reply_wire = &dns_reply_pkt[28..];
    assert_eq!(
        u16::from_be_bytes([dns_reply_wire[0], dns_reply_wire[1]]),
        0xBEEF
    );
    // Final 4 bytes of the single A-record answer carry 100.64.0.2.
    assert_eq!(&dns_reply_wire[dns_reply_wire.len() - 4..], &ip_b.octets());

    // 3a. Initial IPv4 packet traverses DERP relay before direct UDP endpoints are advertised.
    let key_a = handle_a.snapshot().self_node_key;
    let key_b = handle_b.snapshot().self_node_key;
    let pkt1 = build_ipv4_udp_packet(ip_a, ip_b, 40001, 8080, b"hello-over-derp");
    handle_a.send_ip(pkt1.clone()).expect("send pkt1");

    let recv1 = recv_matching_event(&mut events_b, "ReceiveIp pkt1 via DERP", |ev| match ev {
        NodeEvent::ReceiveIp {
            peer,
            packet,
            source,
        } => Some((peer, packet, source)),
        _ => None,
    })
    .await;
    assert_eq!(recv1.0, key_a);
    assert_eq!(recv1.1, pkt1);
    assert_eq!(recv1.2, IpAddr::V4(ip_a));
    assert!(
        net.derp.relayed_count() > 0,
        "expected traffic relayed via DERP"
    );

    // 3b. Publish UDP endpoints via control delta; disco Ping/Pong upgrades path to direct UDP.
    net.control.publish_udp_endpoints();
    // Wait briefly for PeersChangedPatch to reach both nodes, then trigger a packet send.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let trigger_pkt = build_ipv4_udp_packet(ip_a, ip_b, 40002, 8080, b"trigger-disco-upgrade");
    handle_a.send_ip(trigger_pkt.clone()).expect("send trigger");
    let _ = recv_matching_event(&mut events_b, "ReceiveIp trigger", |ev| match ev {
        NodeEvent::ReceiveIp { packet, .. } if packet == trigger_pkt => Some(()),
        _ => None,
    })
    .await;

    wait_for("node A upgrades peer B to trusted direct UDP", || {
        handle_a
            .snapshot()
            .peers
            .iter()
            .any(|p| p.node_key == key_b && p.trusted_direct && p.best_addr == Some(udp_b))
    })
    .await;

    let derp_before = net.derp.relayed_count();
    let udp_before = net.udp.forwarded_count();
    let pkt2 = build_ipv4_udp_packet(ip_a, ip_b, 40003, 8080, b"direct-udp-after-pong");
    handle_a
        .send_ip_async(pkt2.clone())
        .await
        .expect("send pkt2");

    let recv2 = recv_matching_event(&mut events_b, "ReceiveIp pkt2 via UDP", |ev| match ev {
        NodeEvent::ReceiveIp {
            peer,
            packet,
            source,
        } => Some((peer, packet, source)),
        _ => None,
    })
    .await;
    assert_eq!(recv2.0, key_a);
    assert_eq!(recv2.1, pkt2);
    assert_eq!(recv2.2, IpAddr::V4(ip_a));
    assert!(
        net.udp.forwarded_count() > udp_before,
        "expected pkt2 over direct UDP"
    );
    assert_eq!(
        net.derp.relayed_count(),
        derp_before,
        "direct trusted UDP must bypass DERP"
    );

    // 4. Inbound PacketFilter: empty filter drops unsolicited inbound; permitting rule accepts it.
    net.control.set_node_filter(key_b, Vec::new());
    tokio::time::sleep(Duration::from_millis(50)).await;

    let udp_before_drop = net.udp.forwarded_count();
    let dropped_pkt = build_ipv4_udp_packet(ip_a, ip_b, 41000, 7777, b"should-be-dropped");
    handle_a.send_ip(dropped_pkt).expect("send dropped_pkt");
    wait_for("dropped_pkt delivered to node B UDP socket", || {
        net.udp.forwarded_count() > udp_before_drop
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Now install an explicit rule permitting UDP port 9090 only.
    net.control.set_node_filter(
        key_b,
        vec![FilterRule {
            src_ips: vec!["100.64.0.1".to_string()],
            dst_ports: vec![NetPortRange {
                ip: "100.64.0.2".to_string(),
                ports: PortRange {
                    first: 9090,
                    last: 9090,
                },
            }],
            ip_proto: vec![17],
            ..Default::default()
        }],
    );
    tokio::time::sleep(Duration::from_millis(50)).await;

    let allowed_pkt = build_ipv4_udp_packet(ip_a, ip_b, 41001, 9090, b"allowed-on-9090");
    handle_a
        .send_ip(allowed_pkt.clone())
        .expect("send allowed_pkt");

    // The very next ReceiveIp event on node B must be allowed_pkt (proving dropped_pkt was filtered).
    let next_received =
        recv_matching_event(&mut events_b, "ReceiveIp allowed_pkt", |ev| match ev {
            NodeEvent::ReceiveIp { packet, .. } => Some(packet),
            _ => None,
        })
        .await;
    assert_eq!(next_received, allowed_pkt);

    // 5. Cancelling CancellationToken cleanly stops every spawned task on both nodes.
    handle_a.request_shutdown();
    cancel_b.cancel();

    spawner_a.assert_all_finished(Duration::from_secs(2)).await;
    spawner_b.assert_all_finished(Duration::from_secs(2)).await;

    assert_eq!(handle_a.snapshot().phase, NodePhase::Stopped);
    assert_eq!(handle_b.snapshot().phase, NodePhase::Stopped);

    net.shutdown();
}

#[allow(dead_code)]
fn _assert_handle_is_send_sync_clone() {
    fn assert_bounds<T: Send + Sync + Clone>() {}
    assert_bounds::<TailscaleNodeHandle>();
}

fn build_ipv4_icmp_echo_request(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    ident: u16,
    seq: u16,
    payload: &[u8],
) -> Vec<u8> {
    let icmp_len = 8 + payload.len();
    let total_len = (20 + icmp_len) as u16;
    let mut pkt = Vec::with_capacity(usize::from(total_len));
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&0x1234u16.to_be_bytes());
    pkt.extend_from_slice(&0x4000u16.to_be_bytes());
    pkt.push(64);
    pkt.push(1); // ICMPv4
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    let ip_csum = ones_complement_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let icmp_start = pkt.len();
    pkt.push(8); // Echo Request
    pkt.push(0); // Code 0
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&ident.to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(payload);
    let icmp_csum = ones_complement_checksum(&pkt[icmp_start..]);
    pkt[icmp_start + 2..icmp_start + 4].copy_from_slice(&icmp_csum.to_be_bytes());
    pkt
}

fn build_ipv6_icmp_echo_request(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    ident: u16,
    seq: u16,
    payload: &[u8],
) -> Vec<u8> {
    let icmp_len = (8 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(40 + usize::from(icmp_len));
    pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&icmp_len.to_be_bytes());
    pkt.push(58); // ICMPv6
    pkt.push(64);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());

    let icmp_start = pkt.len();
    pkt.push(128); // Echo Request
    pkt.push(0);
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&ident.to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(payload);

    let mut pseudo = [0u8; 40];
    pseudo[0..16].copy_from_slice(&src.octets());
    pseudo[16..32].copy_from_slice(&dst.octets());
    pseudo[32..36].copy_from_slice(&u32::from(icmp_len).to_be_bytes());
    pseudo[39] = 58;
    let mut csum_buf = Vec::with_capacity(pseudo.len() + usize::from(icmp_len));
    csum_buf.extend_from_slice(&pseudo);
    csum_buf.extend_from_slice(&pkt[icmp_start..]);
    let icmp_csum = ones_complement_checksum(&csum_buf);
    pkt[icmp_start + 2..icmp_start + 4].copy_from_slice(&icmp_csum.to_be_bytes());
    pkt
}

fn build_dns_a_answer_for_query(query_wire: &[u8], ip: Ipv4Addr) -> Vec<u8> {
    let mut reply = Vec::with_capacity(query_wire.len() + 16);
    reply.extend_from_slice(&query_wire[0..2]); // TXID
    reply.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, NOERROR
    reply.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    reply.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
    reply.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    reply.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    reply.extend_from_slice(&query_wire[12..]); // Question
    reply.extend_from_slice(&[0xC0, 0x0C]); // Name pointer -> offset 12
    reply.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
    reply.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    reply.extend_from_slice(&60u32.to_be_bytes()); // TTL 60
    reply.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH 4
    reply.extend_from_slice(&ip.octets());
    reply
}

#[tokio::test]
async fn custom_control_base_path_end_to_end() {
    let net = MockControlAndDerpNetwork::new();
    net.control.set_base_path("/headscale");

    let mut cfg = node_config("node-a");
    cfg.control_url = parse_control_url("https://control.example/headscale").unwrap();

    let spawner = TrackingSpawner::new();
    let cancel = CancellationToken::new();
    let (handle, mut events) = TailscaleNode::start(
        cfg,
        net.transport_for_node("192.0.2.30:41641".parse().unwrap()),
        Arc::clone(&spawner) as Arc<dyn NodeTaskSpawner>,
        cancel.clone(),
    )
    .expect("start node with custom base_path");

    let addrs = recv_matching_event(&mut events, "SelfAddressesChanged", |ev| match ev {
        NodeEvent::SelfAddressesChanged(addrs) => Some(addrs),
        _ => None,
    })
    .await;
    assert_eq!(addrs, vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))]);

    wait_for("node Running against /headscale control", || {
        let s = handle.snapshot();
        s.phase == NodePhase::Running && s.connected_derp_regions == vec![1]
    })
    .await;

    handle.request_shutdown();
    spawner.assert_all_finished(Duration::from_secs(2)).await;
    net.shutdown();
}

#[tokio::test]
async fn icmpv4_and_icmpv6_echo_requests_receive_automatic_echo_replies() {
    let net = MockControlAndDerpNetwork::new();
    net.control.set_assign_ipv6(true);

    let udp_a: SocketAddr = "192.0.2.11:41641".parse().unwrap();
    let udp_b: SocketAddr = "192.0.2.21:41642".parse().unwrap();
    let spawner_a = TrackingSpawner::new();
    let spawner_b = TrackingSpawner::new();
    let cancel_a = CancellationToken::new();
    let cancel_b = CancellationToken::new();

    let (handle_a, mut events_a) = TailscaleNode::start(
        node_config("node-a"),
        net.transport_for_node(udp_a),
        Arc::clone(&spawner_a) as Arc<dyn NodeTaskSpawner>,
        cancel_a.clone(),
    )
    .expect("start node A");
    let (handle_b, mut events_b) = TailscaleNode::start(
        node_config("node-b"),
        net.transport_for_node(udp_b),
        Arc::clone(&spawner_b) as Arc<dyn NodeTaskSpawner>,
        cancel_b.clone(),
    )
    .expect("start node B");

    let ip4_a = Ipv4Addr::new(100, 64, 0, 1);
    let ip4_b = Ipv4Addr::new(100, 64, 0, 2);
    let ip6_a = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1);
    let ip6_b = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 2);

    wait_for("both nodes Running with IPv4+IPv6 and peer", || {
        let sa = handle_a.snapshot();
        let sb = handle_b.snapshot();
        sa.phase == NodePhase::Running
            && sb.phase == NodePhase::Running
            && sa.connected_derp_regions == vec![1]
            && sb.connected_derp_regions == vec![1]
            && sa.peers.len() == 1
            && sb.peers.len() == 1
            && sa.self_addresses.contains(&IpAddr::V6(ip6_a))
            && sb.self_addresses.contains(&IpAddr::V6(ip6_b))
    })
    .await;

    // 1. Send ICMPv4 Echo Request from Node A -> Node B.
    let ping4 = build_ipv4_icmp_echo_request(ip4_a, ip4_b, 0xCAFE, 1, b"ping-v4-payload");
    handle_a.send_ip(ping4).expect("send ICMPv4 ping");

    let reply4 = recv_matching_event(&mut events_a, "ICMPv4 Echo Reply", |ev| match ev {
        NodeEvent::ReceiveIp { packet, source, .. }
            if source == IpAddr::V4(ip4_b) && packet.first().map(|b| b >> 4) == Some(4) =>
        {
            Some(packet)
        }
        _ => None,
    })
    .await;
    assert_eq!(ones_complement_checksum(&reply4[..20]), 0, "bad IPv4 csum");
    assert_eq!(reply4[8], 64, "expected TTL=64");
    assert_eq!(reply4[9], 1, "expected ICMPv4");
    assert_eq!(&reply4[12..16], &ip4_b.octets());
    assert_eq!(&reply4[16..20], &ip4_a.octets());
    assert_eq!(
        ones_complement_checksum(&reply4[20..]),
        0,
        "bad ICMPv4 csum"
    );
    assert_eq!(reply4[20], 0, "expected Echo Reply type 0");
    assert_eq!(reply4[21], 0, "expected Echo Reply code 0");
    assert_eq!(u16::from_be_bytes([reply4[24], reply4[25]]), 0xCAFE);
    assert_eq!(u16::from_be_bytes([reply4[26], reply4[27]]), 1);
    assert_eq!(&reply4[28..], b"ping-v4-payload");

    // 2. Send ICMPv6 Echo Request from Node A -> Node B.
    let ping6 = build_ipv6_icmp_echo_request(ip6_a, ip6_b, 0xBEEF, 2, b"ping-v6-payload");
    handle_a.send_ip(ping6).expect("send ICMPv6 ping");

    let reply6 = recv_matching_event(&mut events_a, "ICMPv6 Echo Reply", |ev| match ev {
        NodeEvent::ReceiveIp { packet, source, .. }
            if source == IpAddr::V6(ip6_b) && packet.first().map(|b| b >> 4) == Some(6) =>
        {
            Some(packet)
        }
        _ => None,
    })
    .await;
    assert_eq!(reply6[6], 58, "expected ICMPv6");
    assert_eq!(reply6[7], 64, "expected Hop Limit=64");
    assert_eq!(&reply6[8..24], &ip6_b.octets());
    assert_eq!(&reply6[24..40], &ip6_a.octets());
    assert_eq!(reply6[40], 129, "expected ICMPv6 Echo Reply type 129");
    assert_eq!(reply6[41], 0);
    assert_eq!(u16::from_be_bytes([reply6[44], reply6[45]]), 0xBEEF);
    assert_eq!(u16::from_be_bytes([reply6[46], reply6[47]]), 2);
    assert_eq!(&reply6[48..], b"ping-v6-payload");

    let icmp6_len = u16::from_be_bytes([reply6[4], reply6[5]]);
    let mut pseudo = [0u8; 40];
    pseudo[0..16].copy_from_slice(&ip6_b.octets());
    pseudo[16..32].copy_from_slice(&ip6_a.octets());
    pseudo[32..36].copy_from_slice(&u32::from(icmp6_len).to_be_bytes());
    pseudo[39] = 58;
    let mut csum_buf = Vec::with_capacity(40 + reply6.len() - 40);
    csum_buf.extend_from_slice(&pseudo);
    csum_buf.extend_from_slice(&reply6[40..]);
    assert_eq!(ones_complement_checksum(&csum_buf), 0, "bad ICMPv6 csum");

    // 3. Verify Node B never emitted ReceiveIp for the answered Echo Requests.
    while let Ok(ev) = events_b.try_recv() {
        assert!(
            !matches!(ev, NodeEvent::ReceiveIp { .. }),
            "Node B must answer ICMP echo requests internally, got {ev:?}"
        );
    }

    handle_a.request_shutdown();
    handle_b.request_shutdown();
    spawner_a.assert_all_finished(Duration::from_secs(2)).await;
    spawner_b.assert_all_finished(Duration::from_secs(2)).await;
    net.shutdown();
}

#[tokio::test]
async fn initial_stun_probe_resolves_domain_only_derp_and_updates_endpoints() {
    let net = MockControlAndDerpNetwork::new();

    let stun_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 34));
    let stun_addr = SocketAddr::new(stun_ip, 3478);
    let reflexive: SocketAddr = "203.0.113.77:55555".parse().unwrap();

    // Domain-only DERP node (ipv4="none", ipv6="") whose STUN host must be resolved via resolve_host.
    let mut regions = BTreeMap::new();
    regions.insert(
        1,
        Some(DerpRegion {
            region_id: 1,
            region_code: "mock1".to_string(),
            region_name: "Mock DERP 1".to_string(),
            nodes: vec![DerpNode {
                name: "1a".to_string(),
                region_id: 1,
                host_name: "derp1.example".to_string(),
                ipv4: "none".to_string(),
                ipv6: String::new(),
                stun_port: 3478,
                derp_port: 443,
                insecure_for_tests: true,
                ..Default::default()
            }],
            ..Default::default()
        }),
    );
    net.control.set_derp_map(DerpMap {
        regions: Some(regions),
        ..Default::default()
    });
    net.register_host_dns("derp1.example", vec![stun_ip]);

    // Mock STUN server listening on MockUdpRouter at 198.51.100.34:3478.
    let stun_sock = net.udp.bind(stun_addr);
    let stun_shutdown = net.shutdown.clone();
    let stun_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let recv = stun_shutdown
                .run_until_cancelled(stun_sock.recv_from(&mut buf))
                .await;
            let Some(Ok((n, src))) = recv else { break };
            if let Ok(tx_id) = parse_binding_request(&buf[..n]) {
                let resp = build_binding_response(tx_id, reflexive);
                let _ = stun_sock.send_to(&resp, src).await;
            }
        }
    });

    let spawner = TrackingSpawner::new();
    let cancel = CancellationToken::new();
    let (handle, _events) = TailscaleNode::start(
        node_config("node-a"),
        net.transport_for_node("192.0.2.40:41641".parse().unwrap()),
        Arc::clone(&spawner) as Arc<dyn NodeTaskSpawner>,
        cancel.clone(),
    )
    .expect("start node for STUN test");

    let node_key = handle.snapshot().self_node_key;
    wait_for("control server receives STUN reflexive endpoint", || {
        net.control
            .node_endpoints(node_key)
            .iter()
            .any(|ep| ep == "203.0.113.77:55555")
    })
    .await;

    handle.request_shutdown();
    spawner.assert_all_finished(Duration::from_secs(2)).await;
    net.shutdown();
    let _ = stun_task.await;
}

#[tokio::test]
async fn magic_dns_forwards_external_queries_over_udp_and_doh_and_falls_back_to_servfail() {
    let net = MockControlAndDerpNetwork::new();

    // 1. Mock upstream UDP DNS server at 198.51.100.53:53 returning 93.184.216.34.
    let udp_dns_addr: SocketAddr = "198.51.100.53:53".parse().unwrap();
    let udp_dns_ip = Ipv4Addr::new(93, 184, 216, 34);
    let udp_dns_sock = net.udp.bind(udp_dns_addr);
    let udp_dns_shutdown = net.shutdown.clone();
    let udp_dns_task = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        loop {
            let recv = udp_dns_shutdown
                .run_until_cancelled(udp_dns_sock.recv_from(&mut buf))
                .await;
            let Some(Ok((n, src))) = recv else { break };
            let reply = build_dns_a_answer_for_query(&buf[..n], udp_dns_ip);
            let _ = udp_dns_sock.send_to(&reply, src).await;
        }
    });

    // 2. Mock HTTP DoH server at http://doh.example:8053/dns-query returning 203.0.113.9.
    let doh_http_ip = Ipv4Addr::new(203, 0, 113, 9);
    net.register_tcp_handler(
        "doh.example",
        8053,
        Arc::new(move |mut stream| {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 512];
                let head_end;
                loop {
                    let n = stream.read(&mut tmp).await.unwrap();
                    assert!(n > 0);
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        head_end = pos + 4;
                        break;
                    }
                }
                let head = std::str::from_utf8(&buf[..head_end]).unwrap();
                assert!(head.starts_with("POST /dns-query HTTP/1.1\r\n"));
                assert!(head.contains("Content-Type: application/dns-message\r\n"));
                assert!(head.contains("Accept: application/dns-message\r\n"));
                let content_len: usize = head
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                    .unwrap()
                    .split_once(':')
                    .unwrap()
                    .1
                    .trim()
                    .parse()
                    .unwrap();
                let mut body = buf[head_end..].to_vec();
                while body.len() < content_len {
                    let n = stream.read(&mut tmp).await.unwrap();
                    assert!(n > 0);
                    body.extend_from_slice(&tmp[..n]);
                }
                let dns_reply = build_dns_a_answer_for_query(&body[..content_len], doh_http_ip);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                    dns_reply.len()
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
                stream.write_all(&dns_reply).await.unwrap();
                stream.flush().await.unwrap();
            });
        }),
    );

    // 3. Configure split-DNS: udp.example -> UDP resolver; doh.example -> HTTP DoH;
    //    default resolvers empty -> SERVFAIL.
    let mut routes = BTreeMap::new();
    routes.insert(
        "udp.example".to_string(),
        vec![DnsResolver {
            addr: "198.51.100.53".to_string(),
            ..Default::default()
        }],
    );
    routes.insert(
        "doh.example".to_string(),
        vec![DnsResolver {
            addr: "http://doh.example:8053/dns-query".to_string(),
            ..Default::default()
        }],
    );
    net.control.set_dns_config(DnsConfig {
        proxied: true,
        domains: vec!["example.ts.net".to_string()],
        routes,
        ..Default::default()
    });

    let spawner = TrackingSpawner::new();
    let cancel = CancellationToken::new();
    let (handle, mut events) = TailscaleNode::start(
        node_config("node-a"),
        net.transport_for_node("192.0.2.50:41641".parse().unwrap()),
        Arc::clone(&spawner) as Arc<dyn NodeTaskSpawner>,
        cancel.clone(),
    )
    .expect("start node for MagicDNS forward test");

    let ip_a = Ipv4Addr::new(100, 64, 0, 1);
    wait_for("node Running with DNS config", || {
        handle.snapshot().phase == NodePhase::Running
    })
    .await;

    // A. UDP resolver forwarding.
    let q_udp = build_dns_a_query(0x1111, "host.udp.example.");
    handle
        .send_ip(build_ipv4_udp_packet(
            ip_a,
            MAGIC_DNS_IPV4,
            54001,
            53,
            &q_udp,
        ))
        .expect("send UDP external DNS query");
    let reply_udp_pkt = recv_matching_event(&mut events, "UDP MagicDnsReply", |ev| match ev {
        NodeEvent::MagicDnsReply { packet } => Some(packet),
        _ => None,
    })
    .await;
    verify_v4_udp_checksums(&reply_udp_pkt);
    let reply_udp_wire = &reply_udp_pkt[28..];
    assert_eq!(
        u16::from_be_bytes([reply_udp_wire[0], reply_udp_wire[1]]),
        0x1111
    );
    assert_eq!(reply_udp_wire[3] & 0x0F, 0, "expected NOERROR");
    assert_eq!(
        &reply_udp_wire[reply_udp_wire.len() - 4..],
        &udp_dns_ip.octets()
    );

    // B. HTTP DoH resolver forwarding.
    let q_doh = build_dns_a_query(0x2222, "host.doh.example.");
    handle
        .send_ip(build_ipv4_udp_packet(
            ip_a,
            MAGIC_DNS_IPV4,
            54002,
            53,
            &q_doh,
        ))
        .expect("send DoH external DNS query");
    let reply_doh_pkt = recv_matching_event(&mut events, "DoH MagicDnsReply", |ev| match ev {
        NodeEvent::MagicDnsReply { packet } => Some(packet),
        _ => None,
    })
    .await;
    verify_v4_udp_checksums(&reply_doh_pkt);
    let reply_doh_wire = &reply_doh_pkt[28..];
    assert_eq!(
        u16::from_be_bytes([reply_doh_wire[0], reply_doh_wire[1]]),
        0x2222
    );
    assert_eq!(reply_doh_wire[3] & 0x0F, 0, "expected NOERROR");
    assert_eq!(
        &reply_doh_wire[reply_doh_wire.len() - 4..],
        &doh_http_ip.octets()
    );

    // C. No upstream resolvers configured -> SERVFAIL fallback (never hangs).
    let q_unconfigured = build_dns_a_query(0x3333, "no-upstream.example.");
    handle
        .send_ip(build_ipv4_udp_packet(
            ip_a,
            MAGIC_DNS_IPV4,
            54003,
            53,
            &q_unconfigured,
        ))
        .expect("send unconfigured external DNS query");
    let servfail_pkt = recv_matching_event(&mut events, "SERVFAIL MagicDnsReply", |ev| match ev {
        NodeEvent::MagicDnsReply { packet } => Some(packet),
        _ => None,
    })
    .await;
    verify_v4_udp_checksums(&servfail_pkt);
    let sf_wire = &servfail_pkt[28..];
    assert_eq!(u16::from_be_bytes([sf_wire[0], sf_wire[1]]), 0x3333);
    let flags = u16::from_be_bytes([sf_wire[2], sf_wire[3]]);
    assert_ne!(flags & 0x8000, 0, "QR must be 1");
    assert_ne!(flags & 0x0100, 0, "RD must be copied");
    assert_ne!(flags & 0x0080, 0, "RA must be 1");
    assert_eq!(flags & 0x000F, 2, "RCODE must be 2 (SERVFAIL)");
    assert_eq!(u16::from_be_bytes([sf_wire[4], sf_wire[5]]), 1, "QDCOUNT=1");
    assert_eq!(u16::from_be_bytes([sf_wire[6], sf_wire[7]]), 0, "ANCOUNT=0");
    assert_eq!(u16::from_be_bytes([sf_wire[8], sf_wire[9]]), 0, "NSCOUNT=0");
    assert_eq!(
        u16::from_be_bytes([sf_wire[10], sf_wire[11]]),
        0,
        "ARCOUNT=0"
    );
    assert_eq!(&sf_wire[12..], &q_unconfigured[12..]);

    handle.request_shutdown();
    spawner.assert_all_finished(Duration::from_secs(2)).await;
    net.shutdown();
    let _ = udp_dns_task.await;
}

#[tokio::test]
async fn udp_rx_survives_transient_connection_reset() {
    struct FlakyUdpSocket {
        inner: Arc<dyn NodeUdpSocket>,
        injected_error: AtomicBool,
        received_after_error: Arc<AtomicUsize>,
    }

    impl NodeUdpSocket for FlakyUdpSocket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            self.inner.local_addr()
        }

        fn send_to<'a>(
            &'a self,
            buf: &'a [u8],
            target: SocketAddr,
        ) -> BoxFuture<'a, io::Result<usize>> {
            self.inner.send_to(buf, target)
        }

        fn recv_from<'a>(
            &'a self,
            buf: &'a mut [u8],
        ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
            if !self.injected_error.swap(true, Ordering::SeqCst) {
                return Box::pin(async {
                    Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "simulated WSAECONNRESET",
                    ))
                });
            }
            let received = Arc::clone(&self.received_after_error);
            let inner = Arc::clone(&self.inner);
            Box::pin(async move {
                let res = inner.recv_from(buf).await;
                if let Ok((n, _)) = &res {
                    received.fetch_add(*n, Ordering::SeqCst);
                }
                res
            })
        }
    }

    struct FlakyUdpTransport {
        inner: MockNodeTransport,
        received_after_error: Arc<AtomicUsize>,
    }

    impl NodeTransport for FlakyUdpTransport {
        fn dial_tcp<'a>(
            &'a self,
            host: &'a str,
            port: u16,
        ) -> BoxFuture<'a, io::Result<BoxNodeStream>> {
            self.inner.dial_tcp(host, port)
        }

        fn dial_tls<'a>(
            &'a self,
            host: &'a str,
            port: u16,
            sni: &'a str,
            verify_cert: bool,
            cert_pin_sha256: Option<[u8; 32]>,
        ) -> BoxFuture<'a, io::Result<BoxNodeStream>> {
            self.inner
                .dial_tls(host, port, sni, verify_cert, cert_pin_sha256)
        }

        fn open_udp<'a>(
            &'a self,
            bind_port: u16,
        ) -> BoxFuture<'a, io::Result<Arc<dyn NodeUdpSocket>>> {
            Box::pin(async move {
                let inner = self.inner.open_udp(bind_port).await?;
                Ok(Arc::new(FlakyUdpSocket {
                    inner,
                    injected_error: AtomicBool::new(false),
                    received_after_error: Arc::clone(&self.received_after_error),
                }) as Arc<dyn NodeUdpSocket>)
            })
        }

        fn local_interface_ips(&self) -> Vec<IpAddr> {
            self.inner.local_interface_ips()
        }

        fn resolve_host<'a>(
            &'a self,
            host: &'a str,
            port: u16,
        ) -> BoxFuture<'a, io::Result<Vec<SocketAddr>>> {
            self.inner.resolve_host(host, port)
        }
    }

    let net = MockControlAndDerpNetwork::new();
    let spawner = TrackingSpawner::new();
    let cancel = CancellationToken::new();
    let udp_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 90)), 41690);
    let received_after_error = Arc::new(AtomicUsize::new(0));
    let transport = Arc::new(FlakyUdpTransport {
        inner: MockNodeTransport {
            net: Arc::clone(&net),
            udp_addr,
            gateway: None,
            primary_udp_bound: AtomicBool::new(false),
        },
        received_after_error: Arc::clone(&received_after_error),
    });

    let cfg = NodeConfig {
        control_url: parse_control_url("https://control.example").unwrap(),
        auth_key: Some("tskey-auth-udp-resilience".to_string()),
        hostname: "udp-resilient".to_string(),
        state_path: None,
        ephemeral: true,
        exit_node: None,
        exit_node_allow_lan_access: false,
        accept_routes: false,
        advertise_routes: Vec::new(),
        advertise_exit_node: false,
        accept_dns: true,
        enable_portmap: true,
        mtu: DEFAULT_MTU,
        udp_port: 0,
    };

    let (handle, _events) = TailscaleNode::start(
        cfg,
        transport,
        Arc::clone(&spawner) as Arc<dyn NodeTaskSpawner>,
        cancel.clone(),
    )
    .expect("start node");

    wait_for("node Running", || {
        handle.snapshot().phase == NodePhase::Running
    })
    .await;

    // Inject a UDP datagram after the initial ConnectionReset error; if tailscale-udp-rx had
    // exited on ConnectionReset, this datagram would never be received.
    let probe_sender = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 91)), 41691);
    let probe_sock = net.udp.bind(probe_sender);
    let payload = b"tailscale-udp-rx-alive";
    probe_sock
        .send_to(payload, udp_addr)
        .await
        .expect("send UDP probe");

    wait_for("UDP RX continues after ConnectionReset", || {
        received_after_error.load(Ordering::SeqCst) >= payload.len()
    })
    .await;

    handle.request_shutdown();
    spawner.assert_all_finished(Duration::from_secs(2)).await;
    net.shutdown();
}

fn build_two_region_derp_map(
    r1_avoid: bool,
    include_r1: bool,
    stun_ip_903: &str,
    stun_ip_904: &str,
) -> DerpMap {
    let mut regions = BTreeMap::new();
    if include_r1 {
        regions.insert(
            903,
            Some(DerpRegion {
                region_id: 903,
                region_code: "derp903".to_string(),
                region_name: "Custom DERP 903".to_string(),
                avoid: r1_avoid,
                nodes: vec![DerpNode {
                    name: "903a".to_string(),
                    region_id: 903,
                    host_name: "derp903.example".to_string(),
                    ipv4: stun_ip_903.to_string(),
                    stun_port: 3478,
                    derp_port: 443,
                    insecure_for_tests: true,
                    ..Default::default()
                }],
                ..Default::default()
            }),
        );
    } else {
        regions.insert(903, None);
    }
    regions.insert(
        904,
        Some(DerpRegion {
            region_id: 904,
            region_code: "derp904".to_string(),
            region_name: "Custom DERP 904".to_string(),
            nodes: vec![DerpNode {
                name: "904a".to_string(),
                region_id: 904,
                host_name: "derp904.example".to_string(),
                ipv4: stun_ip_904.to_string(),
                stun_port: 3478,
                derp_port: 443,
                insecure_for_tests: true,
                ..Default::default()
            }],
            ..Default::default()
        }),
    );
    DerpMap {
        regions: Some(regions),
        ..Default::default()
    }
}

#[tokio::test]
async fn stale_state_home_derp_903_offline_fails_over_to_904_and_updates_control() {
    let net = MockControlAndDerpNetwork::new();
    let derp_904 = MockDerpServer::new(net.shutdown.clone());
    let d904 = Arc::clone(&derp_904);
    net.register_tls_handler(
        "derp904.example",
        443,
        Arc::new(move |stream| d904.accept(stream)),
    );
    // Region 903 is intentionally offline (unregistered -> ConnectionRefused).
    net.control
        .set_derp_map(build_two_region_derp_map(false, true, "", ""));

    // Persist an existing state file and pre-seed control with stale home_derp = 903.
    let tmp_dir =
        std::env::temp_dir().join(format!("zero-ts-failover-903-904-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let state_path = tmp_dir.join("state.json");
    let (preexisting_state, _) = tailscale::state::NodeState::load_or_create(&state_path).unwrap();
    let node_pub = preexisting_state.node_private.public();
    net.control
        .preseed_node_home_derp(node_pub, "mac-home", 903);

    let spawner = TrackingSpawner::new();
    let cancel = CancellationToken::new();
    let udp_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 93)), 41693);
    let cfg = NodeConfig {
        control_url: parse_control_url("https://control.example").unwrap(),
        auth_key: Some("tskey-auth-stale-state".to_string()),
        hostname: "mac-home".to_string(),
        state_path: Some(state_path.clone()),
        ephemeral: false,
        exit_node: None,
        exit_node_allow_lan_access: false,
        accept_routes: false,
        advertise_routes: Vec::new(),
        advertise_exit_node: false,
        accept_dns: true,
        enable_portmap: true,
        mtu: DEFAULT_MTU,
        udp_port: 0,
    };

    let (handle, _events) = TailscaleNode::start(
        cfg,
        net.transport_for_node(udp_addr),
        Arc::clone(&spawner) as Arc<dyn NodeTaskSpawner>,
        cancel.clone(),
    )
    .expect("start node with stale home_derp=903 state");

    wait_for("node fails over from offline 903 to healthy 904", || {
        let snap = handle.snapshot();
        snap.home_derp == 904
            && snap.connected_derp_regions == vec![904]
            && net.control.node_home_derp(node_pub) == 904
    })
    .await;

    // A subsequent NetMap delta must not revert the healthy 904 home back to offline 903.
    net.control
        .push_derp_map(build_two_region_derp_map(false, true, "", ""));
    tokio::time::sleep(Duration::from_millis(80)).await;
    let snap = handle.snapshot();
    assert_eq!(snap.home_derp, 904);
    assert_eq!(snap.connected_derp_regions, vec![904]);

    handle.request_shutdown();
    spawner.assert_all_finished(Duration::from_secs(2)).await;
    net.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn netcheck_selects_faster_healthy_derp_and_reports_latencies() {
    struct LatencyAwareTransport {
        inner: MockNodeTransport,
        slow_host: String,
        slow_delay: Duration,
    }

    impl NodeTransport for LatencyAwareTransport {
        fn dial_tcp<'a>(
            &'a self,
            host: &'a str,
            port: u16,
        ) -> BoxFuture<'a, io::Result<BoxNodeStream>> {
            self.inner.dial_tcp(host, port)
        }

        fn dial_tls<'a>(
            &'a self,
            host: &'a str,
            port: u16,
            sni: &'a str,
            verify_cert: bool,
            cert_pin_sha256: Option<[u8; 32]>,
        ) -> BoxFuture<'a, io::Result<BoxNodeStream>> {
            let target = if !sni.is_empty() { sni } else { host };
            let delay = if target.eq_ignore_ascii_case(&self.slow_host) {
                Some(self.slow_delay)
            } else {
                None
            };
            let fut = self
                .inner
                .dial_tls(host, port, sni, verify_cert, cert_pin_sha256);
            Box::pin(async move {
                if let Some(delay) = delay {
                    tokio::time::sleep(delay).await;
                }
                fut.await
            })
        }

        fn open_udp<'a>(
            &'a self,
            bind_port: u16,
        ) -> BoxFuture<'a, io::Result<Arc<dyn NodeUdpSocket>>> {
            self.inner.open_udp(bind_port)
        }

        fn local_interface_ips(&self) -> Vec<IpAddr> {
            self.inner.local_interface_ips()
        }

        fn resolve_host<'a>(
            &'a self,
            host: &'a str,
            port: u16,
        ) -> BoxFuture<'a, io::Result<Vec<SocketAddr>>> {
            self.inner.resolve_host(host, port)
        }
    }

    let net = MockControlAndDerpNetwork::new();
    let derp_903 = MockDerpServer::new(net.shutdown.clone());
    let derp_904 = MockDerpServer::new(net.shutdown.clone());
    let d903 = Arc::clone(&derp_903);
    let d904 = Arc::clone(&derp_904);
    net.register_tls_handler(
        "derp903.example",
        443,
        Arc::new(move |stream| d903.accept(stream)),
    );
    net.register_tls_handler(
        "derp904.example",
        443,
        Arc::new(move |stream| d904.accept(stream)),
    );
    net.control
        .set_derp_map(build_two_region_derp_map(false, true, "", ""));

    let spawner = TrackingSpawner::new();
    let cancel = CancellationToken::new();
    let udp_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 94)), 41694);
    let transport = Arc::new(LatencyAwareTransport {
        inner: MockNodeTransport {
            net: Arc::clone(&net),
            udp_addr,
            gateway: None,
            primary_udp_bound: AtomicBool::new(false),
        },
        slow_host: "derp903.example".to_string(),
        slow_delay: Duration::from_millis(120),
    });

    let cfg = NodeConfig {
        control_url: parse_control_url("https://control.example").unwrap(),
        auth_key: Some("tskey-auth-netcheck".to_string()),
        hostname: "netcheck-node".to_string(),
        state_path: None,
        ephemeral: true,
        exit_node: None,
        exit_node_allow_lan_access: false,
        accept_routes: false,
        advertise_routes: Vec::new(),
        advertise_exit_node: false,
        accept_dns: true,
        enable_portmap: true,
        mtu: DEFAULT_MTU,
        udp_port: 0,
    };

    let (handle, _events) = TailscaleNode::start(
        cfg,
        transport,
        Arc::clone(&spawner) as Arc<dyn NodeTaskSpawner>,
        cancel.clone(),
    )
    .expect("start netcheck node");

    let node_key = handle.snapshot().self_node_key;
    wait_for(
        "netcheck switches home DERP to faster 904 and reports latencies",
        || {
            let snap = handle.snapshot();
            let latencies = net.control.node_derp_latencies(node_key);
            snap.home_derp == 904
                && snap.connected_derp_regions.contains(&904)
                && net.control.node_home_derp(node_key) == 904
                && latencies.contains_key("904-v4")
        },
    )
    .await;

    handle.request_shutdown();
    spawner.assert_all_finished(Duration::from_secs(2)).await;
    net.shutdown();
}

#[tokio::test]
async fn derp_map_avoid_and_removal_reselects_home_derp() {
    let net = MockControlAndDerpNetwork::new();
    let derp_903 = MockDerpServer::new(net.shutdown.clone());
    let derp_904 = MockDerpServer::new(net.shutdown.clone());
    let d903 = Arc::clone(&derp_903);
    let d904 = Arc::clone(&derp_904);
    net.register_tls_handler(
        "derp903.example",
        443,
        Arc::new(move |stream| d903.accept(stream)),
    );
    net.register_tls_handler(
        "derp904.example",
        443,
        Arc::new(move |stream| d904.accept(stream)),
    );
    net.control
        .set_derp_map(build_two_region_derp_map(false, true, "", ""));

    let spawner = TrackingSpawner::new();
    let cancel = CancellationToken::new();
    let udp_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 95)), 41695);
    let cfg = NodeConfig {
        control_url: parse_control_url("https://control.example").unwrap(),
        auth_key: Some("tskey-auth-avoid".to_string()),
        hostname: "avoid-node".to_string(),
        state_path: None,
        ephemeral: true,
        exit_node: None,
        exit_node_allow_lan_access: false,
        accept_routes: false,
        advertise_routes: Vec::new(),
        advertise_exit_node: false,
        accept_dns: true,
        enable_portmap: true,
        mtu: DEFAULT_MTU,
        udp_port: 0,
    };

    let (handle, _events) = TailscaleNode::start(
        cfg,
        net.transport_for_node(udp_addr),
        Arc::clone(&spawner) as Arc<dyn NodeTaskSpawner>,
        cancel.clone(),
    )
    .expect("start node");

    let node_key = handle.snapshot().self_node_key;
    wait_for("node connects initially to 903", || {
        let snap = handle.snapshot();
        snap.home_derp == 903 && snap.connected_derp_regions.contains(&903)
    })
    .await;

    // Mark 903 as avoid=true -> must switch to 904 immediately.
    net.control
        .push_derp_map(build_two_region_derp_map(true, true, "", ""));
    wait_for(
        "node switches away from avoid=true region 903 to 904",
        || {
            let snap = handle.snapshot();
            snap.home_derp == 904
                && snap.connected_derp_regions.contains(&904)
                && net.control.node_home_derp(node_key) == 904
        },
    )
    .await;

    // Remove 903 completely -> pool prunes 903 and keeps 904.
    net.control
        .push_derp_map(build_two_region_derp_map(false, false, "", ""));
    wait_for(
        "removed region 903 is pruned from connected regions",
        || {
            let snap = handle.snapshot();
            snap.home_derp == 904 && snap.connected_derp_regions == vec![904]
        },
    )
    .await;

    handle.request_shutdown();
    spawner.assert_all_finished(Duration::from_secs(2)).await;
    net.shutdown();
}

#[tokio::test]
async fn multi_region_stun_fallback_discovers_reflexive_endpoint_when_home_stun_is_dead() {
    let net = MockControlAndDerpNetwork::new();
    let derp_904 = MockDerpServer::new(net.shutdown.clone());
    let d904 = Arc::clone(&derp_904);
    net.register_tls_handler(
        "derp904.example",
        443,
        Arc::new(move |stream| d904.accept(stream)),
    );

    // 903 has an unreachable STUN IP (198.51.100.203:3478); 904 has a live mock STUN server.
    let stun_904_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 204)), 3478);
    let reflexive_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 94)), 54321);
    let stun_sock = net.udp.bind(stun_904_addr);
    let stun_cancel = net.shutdown.clone();
    let stun_task = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        loop {
            let next = stun_cancel
                .run_until_cancelled(stun_sock.recv_from(&mut buf))
                .await;
            let Some(Ok((n, src))) = next else { break };
            if let Ok(tx_id) = parse_binding_request(&buf[..n]) {
                let resp = build_binding_response(tx_id, reflexive_addr);
                let _ = stun_sock.send_to(&resp, src).await;
            }
        }
    });

    net.control.set_derp_map(build_two_region_derp_map(
        false,
        true,
        "198.51.100.203",
        "198.51.100.204",
    ));

    let spawner = TrackingSpawner::new();
    let cancel = CancellationToken::new();
    let udp_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 96)), 41696);
    let cfg = NodeConfig {
        control_url: parse_control_url("https://control.example").unwrap(),
        auth_key: Some("tskey-auth-stun-fallback".to_string()),
        hostname: "stun-fallback-node".to_string(),
        state_path: None,
        ephemeral: true,
        exit_node: None,
        exit_node_allow_lan_access: false,
        accept_routes: false,
        advertise_routes: Vec::new(),
        advertise_exit_node: false,
        accept_dns: true,
        enable_portmap: true,
        mtu: DEFAULT_MTU,
        udp_port: 0,
    };

    let (handle, _events) = TailscaleNode::start(
        cfg,
        net.transport_for_node(udp_addr),
        Arc::clone(&spawner) as Arc<dyn NodeTaskSpawner>,
        cancel.clone(),
    )
    .expect("start stun fallback node");

    let node_key = handle.snapshot().self_node_key;
    wait_for(
        "reflexive endpoint discovered via backup region 904 STUN",
        || {
            net.control
                .node_endpoints(node_key)
                .contains(&reflexive_addr.to_string())
        },
    )
    .await;

    handle.request_shutdown();
    spawner.assert_all_finished(Duration::from_secs(2)).await;
    net.shutdown();
    let _ = stun_task.await;
}

#[tokio::test]
async fn host_network_change_refreshes_local_ips_and_reconnects_derp() {
    struct SwitchingNetworkTransport {
        inner: MockNodeTransport,
        local_ip: Mutex<IpAddr>,
        derp_dials: Arc<AtomicUsize>,
    }

    impl NodeTransport for SwitchingNetworkTransport {
        fn dial_tcp<'a>(
            &'a self,
            host: &'a str,
            port: u16,
        ) -> BoxFuture<'a, io::Result<BoxNodeStream>> {
            self.inner.dial_tcp(host, port)
        }

        fn dial_tls<'a>(
            &'a self,
            host: &'a str,
            port: u16,
            sni: &'a str,
            verify_cert: bool,
            cert_pin_sha256: Option<[u8; 32]>,
        ) -> BoxFuture<'a, io::Result<BoxNodeStream>> {
            let target = if !sni.is_empty() { sni } else { host };
            if target == "derp1.example" {
                self.derp_dials.fetch_add(1, Ordering::SeqCst);
            }
            self.inner
                .dial_tls(host, port, sni, verify_cert, cert_pin_sha256)
        }

        fn open_udp<'a>(
            &'a self,
            bind_port: u16,
        ) -> BoxFuture<'a, io::Result<Arc<dyn NodeUdpSocket>>> {
            self.inner.open_udp(bind_port)
        }

        fn local_interface_ips(&self) -> Vec<IpAddr> {
            vec![*self.local_ip.lock().unwrap()]
        }

        fn resolve_host<'a>(
            &'a self,
            host: &'a str,
            port: u16,
        ) -> BoxFuture<'a, io::Result<Vec<SocketAddr>>> {
            self.inner.resolve_host(host, port)
        }
    }

    let net = MockControlAndDerpNetwork::new();
    let spawner = TrackingSpawner::new();
    let cancel = CancellationToken::new();
    let udp_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 97)), 41697);
    let derp_dials = Arc::new(AtomicUsize::new(0));
    let transport = Arc::new(SwitchingNetworkTransport {
        inner: MockNodeTransport {
            net: Arc::clone(&net),
            udp_addr,
            gateway: None,
            primary_udp_bound: AtomicBool::new(false),
        },
        local_ip: Mutex::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))),
        derp_dials: Arc::clone(&derp_dials),
    });

    let cfg = NodeConfig {
        control_url: parse_control_url("https://control.example").unwrap(),
        auth_key: Some("tskey-auth-netchange".to_string()),
        hostname: "netchange-node".to_string(),
        state_path: None,
        ephemeral: true,
        exit_node: None,
        exit_node_allow_lan_access: false,
        accept_routes: false,
        advertise_routes: Vec::new(),
        advertise_exit_node: false,
        accept_dns: true,
        enable_portmap: true,
        mtu: DEFAULT_MTU,
        udp_port: 0,
    };

    let (handle, _events) = TailscaleNode::start(
        cfg,
        Arc::clone(&transport) as Arc<dyn NodeTransport>,
        Arc::clone(&spawner) as Arc<dyn NodeTaskSpawner>,
        cancel.clone(),
    )
    .expect("start netchange node");

    let node_key = handle.snapshot().self_node_key;
    wait_for("initial local IP advertised and DERP connected", || {
        let snap = handle.snapshot();
        snap.connected_derp_regions == vec![1]
            && net
                .control
                .node_endpoints(node_key)
                .contains(&"198.51.100.10:41697".to_string())
    })
    .await;

    let dials_before = derp_dials.load(Ordering::SeqCst);
    *transport.local_ip.lock().unwrap() = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
    handle.notify_network_change();

    wait_for(
        "network change refreshes local IP and reconnects DERP",
        || {
            let snap = handle.snapshot();
            derp_dials.load(Ordering::SeqCst) > dials_before
                && snap.connected_derp_regions == vec![1]
                && net
                    .control
                    .node_endpoints(node_key)
                    .contains(&"198.51.100.20:41697".to_string())
        },
    )
    .await;

    handle.request_shutdown();
    spawner.assert_all_finished(Duration::from_secs(2)).await;
    net.shutdown();
}

#[tokio::test]
async fn all_derp_regions_offline_backs_off_and_recovers_when_backup_returns() {
    let net = MockControlAndDerpNetwork::new();
    let derp_904 = MockDerpServer::new(net.shutdown.clone());
    // Both 903 and 904 start offline (unregistered in tls_handlers).
    net.control
        .set_derp_map(build_two_region_derp_map(false, true, "", ""));

    let spawner = TrackingSpawner::new();
    let cancel = CancellationToken::new();
    let udp_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 98)), 41698);
    let cfg = NodeConfig {
        control_url: parse_control_url("https://control.example").unwrap(),
        auth_key: Some("tskey-auth-all-offline".to_string()),
        hostname: "all-offline-node".to_string(),
        state_path: None,
        ephemeral: true,
        exit_node: None,
        exit_node_allow_lan_access: false,
        accept_routes: false,
        advertise_routes: Vec::new(),
        advertise_exit_node: false,
        accept_dns: true,
        enable_portmap: true,
        mtu: DEFAULT_MTU,
        udp_port: 0,
    };

    let (handle, _events) = TailscaleNode::start(
        cfg,
        net.transport_for_node(udp_addr),
        Arc::clone(&spawner) as Arc<dyn NodeTaskSpawner>,
        cancel.clone(),
    )
    .expect("start node with all DERPs offline");

    wait_for("node enters Running with no connected DERP yet", || {
        let snap = handle.snapshot();
        snap.phase == NodePhase::Running && snap.connected_derp_regions.is_empty()
    })
    .await;

    // Bring backup region 904 online -> rotating retry picks it up automatically.
    let d904 = Arc::clone(&derp_904);
    net.register_tls_handler(
        "derp904.example",
        443,
        Arc::new(move |stream| d904.accept(stream)),
    );

    let node_key = handle.snapshot().self_node_key;
    wait_for("node recovers onto 904 once 904 comes back online", || {
        let snap = handle.snapshot();
        snap.home_derp == 904
            && snap.connected_derp_regions == vec![904]
            && net.control.node_home_derp(node_key) == 904
    })
    .await;

    handle.request_shutdown();
    spawner.assert_all_finished(Duration::from_secs(2)).await;
    net.shutdown();
}

#[tokio::test]
async fn pcp_portmap_advertises_external_endpoint_and_reports_netinfo_and_snapshot() {
    let net = MockControlAndDerpNetwork::new();
    let gateway_ip = Ipv4Addr::new(192, 168, 50, 1);
    let pcp_sock = net.udp.bind(SocketAddr::new(IpAddr::V4(gateway_ip), 5351));
    let mapped_ext = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 211)), 54321);

    let pcp_cancel = net.shutdown.child_token();
    let pcp_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let next = pcp_cancel
                .run_until_cancelled(pcp_sock.recv_from(&mut buf))
                .await;
            let Some(Ok((n, src))) = next else { break };
            if n >= 60 && buf[0] == 2 && buf[1] == 1 {
                let mut resp = [0u8; 60];
                resp[0] = 2;
                resp[1] = 0x81;
                resp[3] = 0; // SUCCESS
                resp[4..8].copy_from_slice(&7200u32.to_be_bytes());
                resp[24..36].copy_from_slice(&buf[24..36]); // echo nonce
                resp[36] = 17;
                resp[40..42].copy_from_slice(&buf[40..42]);
                resp[42..44].copy_from_slice(&mapped_ext.port().to_be_bytes());
                if let IpAddr::V4(v4) = mapped_ext.ip() {
                    resp[44..60].copy_from_slice(&v4.to_ipv6_mapped().octets());
                }
                let _ = pcp_sock.send_to(&resp, src).await;
            }
        }
    });

    let spawner = TrackingSpawner::new();
    let cancel = CancellationToken::new();
    let udp_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 50, 10)), 41641);
    let cfg = NodeConfig {
        control_url: parse_control_url("https://control.example").unwrap(),
        auth_key: Some("tskey-auth-pcp".to_string()),
        hostname: "pcp-node".to_string(),
        state_path: None,
        ephemeral: true,
        exit_node: None,
        exit_node_allow_lan_access: false,
        accept_routes: false,
        advertise_routes: Vec::new(),
        advertise_exit_node: false,
        accept_dns: true,
        enable_portmap: true,
        mtu: DEFAULT_MTU,
        udp_port: 0,
    };

    let (handle, _events) = TailscaleNode::start(
        cfg,
        net.transport_for_node_with_gateway(udp_addr, gateway_ip),
        Arc::clone(&spawner) as Arc<dyn NodeTaskSpawner>,
        cancel.clone(),
    )
    .expect("start node with PCP gateway");

    let node_key = handle.snapshot().self_node_key;
    wait_for(
        "PCP mapping updates snapshot, endpoints, and NetInfo",
        || {
            let snap = handle.snapshot();
            let ctrl_eps = net.control.node_endpoints(node_key);
            let ctrl_types = net.control.node_endpoint_types(node_key);
            let ctrl_netinfo = net.control.node_net_info(node_key);
            snap.portmap_protocol == Some("pcp")
                && snap.portmap_external_addr == Some(mapped_ext)
                && snap.advertised_endpoints.contains(&mapped_ext.to_string())
                && ctrl_eps.contains(&mapped_ext.to_string())
                && ctrl_types.contains(&ENDPOINT_TYPE_PORTMAPPED)
                && ctrl_netinfo.and_then(|ni| ni.pcp) == Some(true)
        },
    )
    .await;

    handle.request_shutdown();
    spawner.assert_all_finished(Duration::from_secs(2)).await;
    net.shutdown();
    let _ = pcp_task.await;
}

#[tokio::test]
async fn symmetric_nat_detection_reports_mapping_varies_by_dest_ip_to_control_and_snapshot() {
    let net = MockControlAndDerpNetwork::new();
    let derp_903 = MockDerpServer::new(net.shutdown.clone());
    let derp_904 = MockDerpServer::new(net.shutdown.clone());

    let stun_a_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 31)), 3478);
    let stun_b_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 32)), 3478);
    let stun_a = net.udp.bind(stun_a_addr);
    let stun_b = net.udp.bind(stun_b_addr);

    // Two distinct STUN servers return DIFFERENT external ports (symmetric NAT).
    let cancel_a = net.shutdown.child_token();
    let task_a = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let next = cancel_a
                .run_until_cancelled(stun_a.recv_from(&mut buf))
                .await;
            let Some(Ok((n, src))) = next else { break };
            if let Ok(tx_id) = parse_binding_request(&buf[..n]) {
                let mapped = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55)), 41001);
                let _ = stun_a
                    .send_to(&build_binding_response(tx_id, mapped), src)
                    .await;
            }
        }
    });
    let cancel_b = net.shutdown.child_token();
    let task_b = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let next = cancel_b
                .run_until_cancelled(stun_b.recv_from(&mut buf))
                .await;
            let Some(Ok((n, src))) = next else { break };
            if let Ok(tx_id) = parse_binding_request(&buf[..n]) {
                let mapped = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55)), 49002);
                let _ = stun_b
                    .send_to(&build_binding_response(tx_id, mapped), src)
                    .await;
            }
        }
    });

    net.control.set_derp_map(build_two_region_derp_map(
        false,
        true,
        "198.51.100.31",
        "198.51.100.32",
    ));
    let d903 = Arc::clone(&derp_903);
    net.register_tls_handler(
        "derp903.example",
        443,
        Arc::new(move |stream| d903.accept(stream)),
    );
    let d904 = Arc::clone(&derp_904);
    net.register_tls_handler(
        "derp904.example",
        443,
        Arc::new(move |stream| d904.accept(stream)),
    );

    let spawner = TrackingSpawner::new();
    let cancel = CancellationToken::new();
    let udp_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 60, 10)), 41660);
    let cfg = NodeConfig {
        control_url: parse_control_url("https://control.example").unwrap(),
        auth_key: Some("tskey-auth-symnat".to_string()),
        hostname: "symnat-node".to_string(),
        state_path: None,
        ephemeral: true,
        exit_node: None,
        exit_node_allow_lan_access: false,
        accept_routes: false,
        advertise_routes: Vec::new(),
        advertise_exit_node: false,
        accept_dns: true,
        enable_portmap: true,
        mtu: DEFAULT_MTU,
        udp_port: 0,
    };

    let (handle, _events) = TailscaleNode::start(
        cfg,
        net.transport_for_node(udp_addr),
        Arc::clone(&spawner) as Arc<dyn NodeTaskSpawner>,
        cancel.clone(),
    )
    .expect("start node for symmetric NAT detection");

    let node_key = handle.snapshot().self_node_key;
    wait_for("symmetric NAT detected and reported to control", || {
        let snap = handle.snapshot();
        let ctrl_netinfo = net.control.node_net_info(node_key);
        snap.mapping_varies_by_dest_ip == Some(true)
            && ctrl_netinfo.and_then(|ni| ni.mapping_varies_by_dest_ip) == Some(true)
            && !snap.derp_latencies_ms.is_empty()
    })
    .await;

    handle.request_shutdown();
    spawner.assert_all_finished(Duration::from_secs(2)).await;
    net.shutdown();
    let _ = task_a.await;
    let _ = task_b.await;
}

#[tokio::test]
async fn derp_node_falls_back_from_broken_ipv4_to_working_ipv6() {
    let net = MockControlAndDerpNetwork::new();
    let derp_v6 = MockDerpServer::new(net.shutdown.clone());

    let mut regions = BTreeMap::new();
    regions.insert(
        904,
        Some(DerpRegion {
            region_id: 904,
            region_code: "dual".to_string(),
            region_name: "Dual Stack DERP".to_string(),
            nodes: vec![DerpNode {
                name: "904a".to_string(),
                region_id: 904,
                host_name: "derp904-dual.example".to_string(),
                ipv4: "198.51.100.250".to_string(),
                ipv6: "2001:db8::904".to_string(),
                derp_port: 443,
                insecure_for_tests: true,
                ..Default::default()
            }],
            ..Default::default()
        }),
    );
    net.control.set_derp_map(DerpMap {
        regions: Some(regions),
        ..Default::default()
    });

    // Only IPv6 answers; IPv4 ("198.51.100.250") is unregistered -> connection refused.
    let dv6 = Arc::clone(&derp_v6);
    net.register_tls_handler(
        "2001:db8::904",
        443,
        Arc::new(move |stream| dv6.accept(stream)),
    );

    let spawner = TrackingSpawner::new();
    let cancel = CancellationToken::new();
    let udp_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 70, 10)), 41670);
    let cfg = NodeConfig {
        control_url: parse_control_url("https://control.example").unwrap(),
        auth_key: Some("tskey-auth-v6fallback".to_string()),
        hostname: "v6-fallback-node".to_string(),
        state_path: None,
        ephemeral: true,
        exit_node: None,
        exit_node_allow_lan_access: false,
        accept_routes: false,
        advertise_routes: Vec::new(),
        advertise_exit_node: false,
        accept_dns: true,
        enable_portmap: true,
        mtu: DEFAULT_MTU,
        udp_port: 0,
    };

    let (handle, _events) = TailscaleNode::start(
        cfg,
        net.transport_for_node(udp_addr),
        Arc::clone(&spawner) as Arc<dyn NodeTaskSpawner>,
        cancel.clone(),
    )
    .expect("start node with dual-stack DERP");

    wait_for("DERP connects by falling back from IPv4 to IPv6", || {
        let snap = handle.snapshot();
        snap.home_derp == 904 && snap.connected_derp_regions == vec![904]
    })
    .await;

    handle.request_shutdown();
    spawner.assert_all_finished(Duration::from_secs(2)).await;
    net.shutdown();
}

#[tokio::test]
async fn probe_peer_and_wait_returns_fresh_disco_pong_rtt() {
    let net = MockControlAndDerpNetwork::new();

    let spawner_a = TrackingSpawner::new();
    let spawner_b = TrackingSpawner::new();
    let cancel_a = CancellationToken::new();
    let cancel_b = CancellationToken::new();
    let udp_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 111)), 41711);
    let udp_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 112)), 41712);

    let make_cfg = |hostname: &str| NodeConfig {
        control_url: parse_control_url("https://control.example").unwrap(),
        auth_key: Some(format!("tskey-auth-{hostname}")),
        hostname: hostname.to_string(),
        state_path: None,
        ephemeral: true,
        exit_node: None,
        exit_node_allow_lan_access: false,
        accept_routes: false,
        advertise_routes: Vec::new(),
        advertise_exit_node: false,
        accept_dns: true,
        enable_portmap: true,
        mtu: DEFAULT_MTU,
        udp_port: 0,
    };

    let (handle_a, _events_a) = TailscaleNode::start(
        make_cfg("ping-a"),
        net.transport_for_node(udp_a),
        Arc::clone(&spawner_a) as Arc<dyn NodeTaskSpawner>,
        cancel_a.clone(),
    )
    .expect("start ping-a");
    let (handle_b, _events_b) = TailscaleNode::start(
        make_cfg("ping-b"),
        net.transport_for_node(udp_b),
        Arc::clone(&spawner_b) as Arc<dyn NodeTaskSpawner>,
        cancel_b.clone(),
    )
    .expect("start ping-b");

    let key_b = handle_b.snapshot().self_node_key;
    wait_for("node A discovers peer B with endpoint candidates", || {
        let snap = handle_a.snapshot();
        snap.phase == NodePhase::Running
            && snap.connected_derp_regions.contains(&1)
            && snap.peers.iter().any(|p| p.node_key == key_b)
            && handle_b.snapshot().connected_derp_regions.contains(&1)
    })
    .await;

    let (status, fresh_pong, _elapsed) = handle_a
        .probe_peer_and_wait(key_b, Duration::from_secs(2))
        .await
        .expect("probe_peer_and_wait succeeds");
    assert!(fresh_pong, "expected fresh Disco Pong from peer B");
    let peer = status.expect("peer B status present");
    assert!(peer.trusted_direct, "peer B should be trusted direct");
    assert_eq!(peer.best_addr, Some(udp_b));
    assert!(peer.best_addr_latency.is_some());
    assert!(peer.disco_pong_seq >= 1);

    handle_a.request_shutdown();
    handle_b.request_shutdown();
    spawner_a.assert_all_finished(Duration::from_secs(2)).await;
    spawner_b.assert_all_finished(Duration::from_secs(2)).await;
    net.shutdown();
}

#[tokio::test]
async fn pcp_portmap_releases_mapping_on_shutdown_and_respects_disable_flag() {
    // Part 1: enabled portmap establishes a PCP lease and sends lifetime=0 with matching nonce on shutdown.
    let net = MockControlAndDerpNetwork::new();
    let gateway_ip = Ipv4Addr::new(192, 168, 51, 1);
    let pcp_sock = net.udp.bind(SocketAddr::new(IpAddr::V4(gateway_ip), 5351));
    let mapped_ext = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 212)), 54322);

    let mapped_nonce = Arc::new(Mutex::new(None::<[u8; 12]>));
    let released_matching_nonce = Arc::new(AtomicBool::new(false));
    let mapped_nonce_srv = Arc::clone(&mapped_nonce);
    let released_srv = Arc::clone(&released_matching_nonce);
    let pcp_cancel = net.shutdown.child_token();
    let pcp_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let next = pcp_cancel
                .run_until_cancelled(pcp_sock.recv_from(&mut buf))
                .await;
            let Some(Ok((n, src))) = next else { break };
            if n >= 60 && buf[0] == 2 && buf[1] == 1 {
                let lifetime = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&buf[24..36]);
                if lifetime == 0 {
                    if *mapped_nonce_srv.lock().unwrap() == Some(nonce) {
                        released_srv.store(true, Ordering::SeqCst);
                    }
                    continue;
                }
                *mapped_nonce_srv.lock().unwrap() = Some(nonce);
                let mut resp = [0u8; 60];
                resp[0] = 2;
                resp[1] = 0x81;
                resp[3] = 0;
                resp[4..8].copy_from_slice(&7200u32.to_be_bytes());
                resp[24..36].copy_from_slice(&nonce);
                resp[36] = 17;
                resp[40..42].copy_from_slice(&buf[40..42]);
                resp[42..44].copy_from_slice(&mapped_ext.port().to_be_bytes());
                if let IpAddr::V4(v4) = mapped_ext.ip() {
                    resp[44..60].copy_from_slice(&v4.to_ipv6_mapped().octets());
                }
                let _ = pcp_sock.send_to(&resp, src).await;
            }
        }
    });

    let spawner = TrackingSpawner::new();
    let cancel = CancellationToken::new();
    let udp_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 51, 10)), 41642);
    let cfg = node_config("pcp-release-node");
    let (handle, _events) = TailscaleNode::start(
        cfg,
        net.transport_for_node_with_gateway(udp_addr, gateway_ip),
        Arc::clone(&spawner) as Arc<dyn NodeTaskSpawner>,
        cancel.clone(),
    )
    .expect("start node with PCP gateway");

    wait_for("PCP lease established", || {
        let snap = handle.snapshot();
        snap.portmap_protocol == Some("pcp") && snap.portmap_external_addr == Some(mapped_ext)
    })
    .await;

    handle.request_shutdown();
    spawner.assert_all_finished(Duration::from_secs(2)).await;
    wait_for("PCP lifetime=0 release received with exact nonce", || {
        released_matching_nonce.load(Ordering::SeqCst)
    })
    .await;
    net.shutdown();
    let _ = pcp_task.await;

    // Part 2: enable_portmap = false must send zero packets to the LAN gateway.
    let net_off = MockControlAndDerpNetwork::new();
    let gateway_off = Ipv4Addr::new(192, 168, 52, 1);
    let pcp_off_sock = net_off
        .udp
        .bind(SocketAddr::new(IpAddr::V4(gateway_off), 5351));
    let gateway_packets = Arc::new(AtomicUsize::new(0));
    let gateway_packets_srv = Arc::clone(&gateway_packets);
    let off_cancel = net_off.shutdown.child_token();
    let off_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let next = off_cancel
                .run_until_cancelled(pcp_off_sock.recv_from(&mut buf))
                .await;
            let Some(Ok((_n, _src))) = next else { break };
            gateway_packets_srv.fetch_add(1, Ordering::SeqCst);
        }
    });

    let spawner_off = TrackingSpawner::new();
    let cancel_off = CancellationToken::new();
    let mut cfg_off = node_config("pcp-disabled-node");
    cfg_off.enable_portmap = false;
    let udp_off = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 52, 10)), 41643);
    let (handle_off, _events_off) = TailscaleNode::start(
        cfg_off,
        net_off.transport_for_node_with_gateway(udp_off, gateway_off),
        Arc::clone(&spawner_off) as Arc<dyn NodeTaskSpawner>,
        cancel_off,
    )
    .expect("start node with portmap disabled");

    wait_for("node enters Running with portmap disabled", || {
        handle_off.snapshot().phase == NodePhase::Running
    })
    .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        gateway_packets.load(Ordering::SeqCst),
        0,
        "enable_portmap=false must never probe the LAN gateway"
    );
    assert_eq!(handle_off.snapshot().portmap_protocol, None);
    assert_eq!(handle_off.snapshot().portmap_external_addr, None);

    handle_off.request_shutdown();
    spawner_off
        .assert_all_finished(Duration::from_secs(2))
        .await;
    net_off.shutdown();
    let _ = off_task.await;
}

#[tokio::test]
async fn node_key_rotation_aborts_cleanly_when_state_path_persistence_fails() {
    let mut nonce = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut nonce);
    let temp_dir = std::env::temp_dir().join(format!("zero-ts-rotate-fail-{}", hex::encode(nonce)));
    let state_path = temp_dir.join("node.state");
    let (initial_state, created) =
        tailscale::state::NodeState::load_or_create(&state_path).expect("seed state file");
    assert!(created);
    let original_pub = initial_state.node_private.public();

    // Replace the state file with a directory AFTER loading is impossible unless we
    // trigger expiration on first register: instead, create the state file so start()
    // loads it, hold registration until we swap state_path -> directory? Wait: even
    // simpler, start() loads state synchronously BEFORE control_loop connects over TCP,
    // so replacing state_path with a directory immediately after start() or before
    // register fails atomic rename when NodeKeyExpired triggers rotation!
    // To avoid any scheduling race, we block TLS accept until state_path is replaced.
    let net = MockControlAndDerpNetwork::new();
    net.control.set_expire_node_key_once(original_pub);
    let (gate_tx, gate_rx) = tokio::sync::watch::channel(false);
    let ctrl_srv = Arc::clone(&net.control);
    net.register_tls_handler(
        "control.example",
        443,
        Arc::new(move |stream| {
            let srv = Arc::clone(&ctrl_srv);
            let mut rx = gate_rx.clone();
            tokio::spawn(async move {
                let _ = rx.wait_for(|ready| *ready).await;
                srv.accept_http_connection(stream);
            });
        }),
    );

    let spawner = TrackingSpawner::new();
    let cancel = CancellationToken::new();
    let udp_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 53, 10)), 41644);
    let mut cfg = node_config("rotate-fail-node");
    cfg.state_path = Some(state_path.clone());
    let (handle, _events) = TailscaleNode::start(
        cfg,
        net.transport_for_node(udp_addr),
        Arc::clone(&spawner) as Arc<dyn NodeTaskSpawner>,
        cancel,
    )
    .expect("start node with seeded state file");
    assert_eq!(handle.snapshot().self_node_key, original_pub);

    // Replace state_path with a directory so save_atomic cannot persist a rotated key.
    std::fs::remove_file(&state_path).expect("remove seeded state file");
    std::fs::create_dir(&state_path).expect("replace state_path with directory");
    let _ = gate_tx.send(true);

    wait_for("control loop reports state_path persistence error", || {
        handle
            .snapshot()
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("failed to persist rotated node key"))
    })
    .await;

    // Live node key MUST remain the original key, and NO unpersisted rotated key was registered.
    assert_eq!(handle.snapshot().self_node_key, original_pub);
    let attempts = net.control.register_attempts();
    assert!(
        !attempts.is_empty() && attempts.iter().all(|k| *k == original_pub),
        "must never register an unpersisted rotated node key; attempts={attempts:?}"
    );

    handle.request_shutdown();
    spawner.assert_all_finished(Duration::from_secs(2)).await;
    net.shutdown();
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn upnp_and_nat_pmp_portmap_release_on_shutdown_and_network_change() {
    // Part 1: UPnP IGD establishes mapping and sends DeletePortMapping via
    // dial_cleanup_tcp on BOTH network change AND shutdown even when dial_tcp
    // rejects post-cancel dials (matching HostNodeTransport).
    struct CancelAwarePortmapTransport {
        inner: MockNodeTransport,
        cancel: CancellationToken,
    }

    impl NodeTransport for CancelAwarePortmapTransport {
        fn dial_tcp<'a>(
            &'a self,
            host: &'a str,
            port: u16,
        ) -> BoxFuture<'a, io::Result<BoxNodeStream>> {
            if self.cancel.is_cancelled() {
                return Box::pin(async {
                    Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "dial_tcp cancelled on shutdown",
                    ))
                });
            }
            self.inner.dial_tcp(host, port)
        }

        fn dial_cleanup_tcp<'a>(
            &'a self,
            host: &'a str,
            port: u16,
        ) -> BoxFuture<'a, io::Result<BoxNodeStream>> {
            self.inner.dial_tcp(host, port)
        }

        fn dial_tls<'a>(
            &'a self,
            host: &'a str,
            port: u16,
            sni: &'a str,
            verify_cert: bool,
            cert_pin_sha256: Option<[u8; 32]>,
        ) -> BoxFuture<'a, io::Result<BoxNodeStream>> {
            self.inner
                .dial_tls(host, port, sni, verify_cert, cert_pin_sha256)
        }

        fn open_udp<'a>(
            &'a self,
            bind_port: u16,
        ) -> BoxFuture<'a, io::Result<Arc<dyn NodeUdpSocket>>> {
            self.inner.open_udp(bind_port)
        }

        fn local_interface_ips(&self) -> Vec<IpAddr> {
            self.inner.local_interface_ips()
        }

        fn default_gateway(&self) -> Option<Ipv4Addr> {
            self.inner.default_gateway()
        }

        fn resolve_host<'a>(
            &'a self,
            host: &'a str,
            port: u16,
        ) -> BoxFuture<'a, io::Result<Vec<SocketAddr>>> {
            self.inner.resolve_host(host, port)
        }
    }

    let net = MockControlAndDerpNetwork::new();
    let gateway_ip = Ipv4Addr::new(192, 168, 54, 1);
    let ext_ip = Ipv4Addr::new(203, 0, 113, 214);
    let local_port = 41654u16;

    // Reply with immediate error on PCP/NAT-PMP so probe falls through fast to UPnP.
    let pcp_sock = net.udp.bind(SocketAddr::new(IpAddr::V4(gateway_ip), 5351));
    let pcp_cancel = net.shutdown.child_token();
    let pcp_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let next = pcp_cancel
                .run_until_cancelled(pcp_sock.recv_from(&mut buf))
                .await;
            let Some(Ok((n, src))) = next else { break };
            if n >= 60 && buf[0] == 2 {
                // PCP UNSUPP_VERSION error response
                let mut resp = [0u8; 60];
                resp[0] = 2;
                resp[1] = 0x81;
                resp[3] = 1;
                let _ = pcp_sock.send_to(&resp, src).await;
            } else if n >= 2 && buf[0] == 0 {
                // NAT-PMP Unsupported Version / Refused error response
                let mut resp = [0u8; 12];
                resp[0] = 0;
                resp[1] = 128;
                resp[2..4].copy_from_slice(&2u16.to_be_bytes());
                let _ = pcp_sock.send_to(&resp, src).await;
            }
        }
    });

    // Mock SSDP responder on gateway:1900.
    let ssdp_sock = net.udp.bind(SocketAddr::new(IpAddr::V4(gateway_ip), 1900));
    let ssdp_cancel = net.shutdown.child_token();
    let ssdp_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let reply = format!(
            "HTTP/1.1 200 OK\r\nLOCATION: http://{gateway_ip}:5000/rootDesc.xml\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
        );
        loop {
            let next = ssdp_cancel
                .run_until_cancelled(ssdp_sock.recv_from(&mut buf))
                .await;
            let Some(Ok((_n, src))) = next else { break };
            let _ = ssdp_sock.send_to(reply.as_bytes(), src).await;
        }
    });

    // Mock UPnP HTTP server on gateway:5000 handling rootDesc, AddPortMapping, GetExternalIPAddress, DeletePortMapping.
    let delete_count = Arc::new(AtomicUsize::new(0));
    let delete_count_srv = Arc::clone(&delete_count);
    net.register_tcp_handler(
        &gateway_ip.to_string(),
        5000,
        Arc::new(move |mut stream| {
            let deletes = Arc::clone(&delete_count_srv);
            tokio::spawn(async move {
                let mut req_buf = vec![0u8; 4096];
                let n = stream.read(&mut req_buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                let resp = if req_str.starts_with("GET /rootDesc.xml") {
                    let body = "<root><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL></service></serviceList></device></root>";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else if req_str.contains("#AddPortMapping") {
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else if req_str.contains("#GetExternalIPAddress") {
                    let body = format!(
                        "<s:Envelope><s:Body><u:GetExternalIPAddressResponse><NewExternalIPAddress>{ext_ip}</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>"
                    );
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else if req_str.contains("#DeletePortMapping")
                    && req_str.contains(&format!("<NewExternalPort>{local_port}</NewExternalPort>"))
                {
                    deletes.fetch_add(1, Ordering::SeqCst);
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                };
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }),
    );

    let spawner = TrackingSpawner::new();
    let cancel = CancellationToken::new();
    let udp_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 54, 10)), local_port);
    let transport = Arc::new(CancelAwarePortmapTransport {
        inner: MockNodeTransport {
            net: Arc::clone(&net),
            udp_addr,
            gateway: Some(gateway_ip),
            primary_udp_bound: AtomicBool::new(false),
        },
        cancel: cancel.clone(),
    });
    let (handle, _events) = TailscaleNode::start(
        node_config("upnp-release-node"),
        transport,
        Arc::clone(&spawner) as Arc<dyn NodeTaskSpawner>,
        cancel.clone(),
    )
    .expect("start UPnP node");

    wait_for("UPnP mapping established", || {
        let snap = handle.snapshot();
        snap.portmap_protocol == Some("upnp")
            && snap.portmap_external_addr == Some(SocketAddr::new(IpAddr::V4(ext_ip), local_port))
    })
    .await;

    // Trigger network change: must send DeletePortMapping, then re-establish UPnP mapping.
    handle.notify_network_change();
    wait_for("UPnP DeletePortMapping sent on network change", || {
        delete_count.load(Ordering::SeqCst) >= 1
    })
    .await;
    wait_for("UPnP mapping re-established after network change", || {
        let snap = handle.snapshot();
        snap.portmap_protocol == Some("upnp")
            && snap.portmap_external_addr == Some(SocketAddr::new(IpAddr::V4(ext_ip), local_port))
    })
    .await;

    // Trigger shutdown (cancels cancel token FIRST, proving dial_cleanup_tcp succeeds).
    let deletes_before_shutdown = delete_count.load(Ordering::SeqCst);
    cancel.cancel();
    spawner.assert_all_finished(Duration::from_secs(3)).await;
    assert!(
        delete_count.load(Ordering::SeqCst) > deletes_before_shutdown,
        "UPnP DeletePortMapping must be sent via dial_cleanup_tcp during shutdown"
    );

    net.shutdown();
    let _ = pcp_task.await;
    let _ = ssdp_task.await;

    // Part 2: NAT-PMP establishes mapping and sends lifetime=0 on shutdown.
    let net_pmp = MockControlAndDerpNetwork::new();
    let gw_pmp = Ipv4Addr::new(192, 168, 55, 1);
    let pmp_ext_ip = Ipv4Addr::new(203, 0, 113, 215);
    let pmp_ext_port = 54325u16;
    let pmp_sock = net_pmp.udp.bind(SocketAddr::new(IpAddr::V4(gw_pmp), 5351));
    let pmp_released = Arc::new(AtomicBool::new(false));
    let pmp_released_srv = Arc::clone(&pmp_released);
    let pmp_cancel = net_pmp.shutdown.child_token();
    let pmp_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let next = pmp_cancel
                .run_until_cancelled(pmp_sock.recv_from(&mut buf))
                .await;
            let Some(Ok((n, src))) = next else { break };
            if n >= 60 && buf[0] == 2 {
                // Reject PCP so client falls back to NAT-PMP.
                let mut resp = [0u8; 60];
                resp[0] = 2;
                resp[1] = 0x81;
                resp[3] = 1;
                let _ = pmp_sock.send_to(&resp, src).await;
            } else if n == 2 && buf[0] == 0 && buf[1] == 0 {
                // NAT-PMP external IP response
                let mut resp = [0u8; 12];
                resp[0] = 0;
                resp[1] = 128;
                resp[8..12].copy_from_slice(&pmp_ext_ip.octets());
                let _ = pmp_sock.send_to(&resp, src).await;
            } else if n == 12 && buf[0] == 0 && buf[1] == 1 {
                let internal_port = u16::from_be_bytes([buf[4], buf[5]]);
                let lifetime = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
                if lifetime == 0 {
                    pmp_released_srv.store(true, Ordering::SeqCst);
                    continue;
                }
                let mut resp = [0u8; 16];
                resp[0] = 0;
                resp[1] = 129;
                resp[8..10].copy_from_slice(&internal_port.to_be_bytes());
                resp[10..12].copy_from_slice(&pmp_ext_port.to_be_bytes());
                resp[12..16].copy_from_slice(&7200u32.to_be_bytes());
                let _ = pmp_sock.send_to(&resp, src).await;
            }
        }
    });

    let spawner_pmp = TrackingSpawner::new();
    let cancel_pmp = CancellationToken::new();
    let udp_pmp = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 55, 10)), 41655);
    let (handle_pmp, _events_pmp) = TailscaleNode::start(
        node_config("natpmp-release-node"),
        net_pmp.transport_for_node_with_gateway(udp_pmp, gw_pmp),
        Arc::clone(&spawner_pmp) as Arc<dyn NodeTaskSpawner>,
        cancel_pmp,
    )
    .expect("start NAT-PMP node");

    wait_for("NAT-PMP mapping established", || {
        let snap = handle_pmp.snapshot();
        snap.portmap_protocol == Some("nat-pmp")
            && snap.portmap_external_addr
                == Some(SocketAddr::new(IpAddr::V4(pmp_ext_ip), pmp_ext_port))
    })
    .await;

    handle_pmp.request_shutdown();
    spawner_pmp
        .assert_all_finished(Duration::from_secs(2))
        .await;
    wait_for("NAT-PMP lifetime=0 release received", || {
        pmp_released.load(Ordering::SeqCst)
    })
    .await;

    net_pmp.shutdown();
    let _ = pmp_task.await;
}
