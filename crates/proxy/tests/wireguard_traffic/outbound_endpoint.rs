use super::*;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinHandle,
    time::{timeout, Duration},
};
use wireguard::{
    runtime::{PeerTunnel, TunnelAction},
    validation::{validate_outbound, OutboundInput, PeerInput},
};
use zero_engine::EngineHandle;
use zero_proxy::ProxyHandle;
use zero_stack::UserNetworkStack;
use zero_traits::TcpStack;

const WS_UPGRADE_REQUEST: &[u8] = concat!(
    "GET /v1/ws/client HTTP/1.1\r\n",
    "Host: 16.10.1.1:18780\r\n",
    "Connection: Upgrade\r\n",
    "Upgrade: websocket\r\n",
    "Sec-WebSocket-Version: 13\r\n",
    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
    "\r\n",
)
.as_bytes();

const WS_401_BODY: &[u8] = b"unauthorized-body";
const WS_401_RESPONSE: &[u8] = concat!(
    "HTTP/1.1 401 Unauthorized\r\n",
    "Content-Length: 17\r\n",
    "Connection: close\r\n",
    "\r\n",
    "unauthorized-body",
)
.as_bytes();

#[derive(Default)]
struct ObservedPeerInner {
    rx_bytes: AtomicU64,
    rx_packets: AtomicU64,
    tx_bytes: AtomicU64,
    tx_packets: AtomicU64,
}

struct PeerHandle {
    address: SocketAddr,
    observed: Arc<ObservedPeerInner>,
    task: JoinHandle<()>,
}

impl Drop for PeerHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn http_401_peer(
    peer_seed: u8,
    zero_seed: u8,
    peer_ip: &str,
    keepalive_secs: u16,
) -> PeerHandle {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    let private = STANDARD.encode([peer_seed; 32]);
    let client = peer::public(zero_seed);
    let addresses = [peer_ip];
    let allowed = ["0.0.0.0/0"];
    let peers = [PeerInput {
        public_key: &client,
        pre_shared_key: None,
        endpoint: "127.0.0.1:9",
        allowed_ips: &allowed,
        keepalive_secs,
        reserved: &[],
    }];
    let profile = validate_outbound(OutboundInput {
        private_key: &private,
        addresses: &addresses,
        mtu: 1420,
        peers: &peers,
    })
    .unwrap();
    let mut tunnel = PeerTunnel::from_validated(&profile, 0).unwrap();
    let (sender, mut responses) = mpsc::channel(128);
    let (tcp, _) = UserNetworkStack::new(sender, 1380).into_parts();
    let accept_tcp = tcp.clone();
    let http_task = tokio::spawn(async move {
        while let Some((mut stream, _, _)) = accept_tcp.accept().await {
            tokio::spawn(async move {
                let mut req = Vec::new();
                let mut buf = [0u8; 512];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = stream.write_all(WS_401_RESPONSE).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    let observed = Arc::new(ObservedPeerInner::default());
    let obs = observed.clone();
    let task = tokio::spawn(async move {
        let _http = AbortGuard(http_task);
        let mut endpoint: Option<SocketAddr> = None;
        let mut buffer = [0u8; 65535];
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        loop {
            let actions = tokio::select! {
                received = socket.recv_from(&mut buffer) => {
                    let (size, source) = received.unwrap();
                    endpoint = Some(source);
                    tunnel.receive_datagram(Some(source), &buffer[..size]).unwrap()
                }
                response = responses.recv() => {
                    let response = response.unwrap();
                    obs.tx_bytes.fetch_add(response.len() as u64, Ordering::Relaxed);
                    obs.tx_packets.fetch_add(1, Ordering::Relaxed);
                    tunnel.send_ip_packet(&response).unwrap()
                }
                _ = tick.tick(), if endpoint.is_some() => {
                    tunnel.tick().unwrap()
                }
            };
            for action in actions {
                match action {
                    TunnelAction::SendNetwork(bytes) => {
                        if let Some(target) = endpoint {
                            socket.send_to(&bytes, target).await.unwrap();
                        }
                    }
                    TunnelAction::ReceiveIp { packet: inner, .. } => {
                        obs.rx_bytes
                            .fetch_add(inner.len() as u64, Ordering::Relaxed);
                        obs.rx_packets.fetch_add(1, Ordering::Relaxed);
                        tcp.feed(&inner).await;
                    }
                }
            }
        }
    });
    PeerHandle {
        address,
        observed,
        task,
    }
}

struct AbortGuard(JoinHandle<()>);
impl Drop for AbortGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn socks5_http_ws_401(socks_port: u16, target_ip: [u8; 4], target_port: u16) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut auth = [0u8; 2];
    stream.read_exact(&mut auth).await.unwrap();
    assert_eq!(auth, [5, 0]);
    let mut req = vec![5, 1, 0, 1];
    req.extend_from_slice(&target_ip);
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut resp = [0u8; 10];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp[1], 0);
    stream.write_all(WS_UPGRADE_REQUEST).await.unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, WS_401_RESPONSE);
    assert_eq!(WS_401_BODY.len(), 17);
    response
}

fn control_endpoints_json(handle: &ProxyHandle) -> serde_json::Value {
    let req = QueryRequest::Endpoints(EndpointListQuery::default());
    let guard = handle
        .control_endpoint_query(&req)
        .expect("endpoints query recognized")
        .expect("endpoints query succeeded");
    let budget = zero_runtime::configuration::ControlBudget::new(
        zero_runtime::configuration::ControlBudgetLimits::from_runtime(&Default::default()),
    );
    let mut permit = budget
        .reserve(zero_runtime::configuration::ControlCharge::ResponseBytes(0))
        .unwrap();
    let frozen = guard.freeze(&mut permit).unwrap();
    serde_json::to_value(frozen.body()).unwrap()
}

fn control_traffic_stat_json(handle: &ProxyHandle, scope: TrafficScope) -> serde_json::Value {
    let req = QueryRequest::TrafficStat(TrafficGetQuery { scope });
    let guard = handle
        .engine_handle()
        .inner()
        .control_traffic_query(&req)
        .expect("traffic_stat query recognized")
        .expect("traffic_stat query succeeded");
    let budget = zero_runtime::configuration::ControlBudget::new(
        zero_runtime::configuration::ControlBudgetLimits::from_runtime(&Default::default()),
    );
    let mut permit = budget
        .reserve(zero_runtime::configuration::ControlCharge::ResponseBytes(0))
        .unwrap();
    let frozen = guard.freeze(&mut permit).unwrap();
    serde_json::to_value(&frozen).unwrap()
}

fn endpoint_row<'a>(endpoints: &'a serde_json::Value, endpoint_id: &str) -> &'a serde_json::Value {
    endpoints["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["endpoint_id"] == endpoint_id)
        .unwrap_or_else(|| panic!("missing endpoint {endpoint_id} in {endpoints}"))
}

#[tokio::test]
async fn dynamically_applied_bidirectional_and_outbound_only_wireguard_endpoints_account_inner_traffic_once(
) {
    let socks_port = support::free_port();
    let mac_listen_port = support::free_udp_port();
    let peer_mac = http_401_peer(142, 141, "16.10.1.1/32", 1).await;
    let peer_starters = http_401_peer(152, 151, "16.10.2.1/32", 0).await;

    // Start Zero with only SOCKS5 inbound, then add both canonical WireGuard
    // endpoints via apply_config_and_wait (matching live control-plane applies).
    let initial = RuntimeConfig::parse(
        &serde_json::json!({
            "inbounds": [{
                "tag": "socks",
                "listen": { "address": "127.0.0.1", "port": socks_port },
                "protocol": { "type": "socks5" }
            }],
            "route": { "rules": [], "final": { "type": "direct" } }
        })
        .to_string(),
    )
    .unwrap();
    let proxy = Proxy::new(initial).unwrap();
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone());
    let running = support::spawn_engine(proxy.clone());
    support::wait_for_listener(socks_port).await;

    let with_endpoints = |extra_rule: Option<serde_json::Value>| {
        let mut rules = vec![
            serde_json::json!({
                "condition": { "type": "ip", "values": ["16.10.1.1/32"] },
                "action": { "type": "route", "outbound": "MacHome" }
            }),
            serde_json::json!({
                "condition": { "type": "ip", "values": ["16.10.2.1/32"] },
                "action": { "type": "route", "outbound": "Starters" }
            }),
        ];
        if let Some(rule) = extra_rule {
            rules.push(rule);
        }
        RuntimeConfig::parse(
            &serde_json::json!({
                "inbounds": [{
                    "tag": "socks",
                    "listen": { "address": "127.0.0.1", "port": socks_port },
                    "protocol": { "type": "socks5" }
                }],
                "endpoints": [
                    {
                        "tag": "MacHome",
                        "directions": { "inbound": true, "outbound": true },
                        "listen": { "address": "127.0.0.1", "port": mac_listen_port },
                        "protocol": {
                            "type": "wireguard",
                            "private_key": STANDARD.encode([141u8; 32]),
                            "addresses": ["16.10.1.2/32"],
                            "peers": [{
                                "public_key": peer::public(142),
                                "endpoint": peer_mac.address.to_string(),
                                "allowed_ips": ["0.0.0.0/0"],
                                "keepalive_secs": 1
                            }]
                        }
                    },
                    {
                        "tag": "Starters",
                        "directions": { "inbound": false, "outbound": true },
                        "protocol": {
                            "type": "wireguard",
                            "private_key": STANDARD.encode([151u8; 32]),
                            "addresses": ["16.10.2.2/32"],
                            "peers": [{
                                "public_key": peer::public(152),
                                "endpoint": peer_starters.address.to_string(),
                                "allowed_ips": ["0.0.0.0/0"]
                            }]
                        }
                    }
                ],
                "route": { "rules": rules, "final": { "type": "direct" } }
            })
            .to_string(),
        )
        .unwrap()
    };

    handle
        .apply_config_and_wait(with_endpoints(None), Duration::from_secs(10))
        .await
        .unwrap();
    // Second reload retaining both endpoints (mirrors live route/config updates).
    handle
        .apply_config_and_wait(
            with_endpoints(Some(serde_json::json!({
                "condition": { "type": "domain", "values": ["example.invalid"] },
                "action": { "type": "direct" }
            }))),
            Duration::from_secs(10),
        )
        .await
        .unwrap();

    // Wait for WireGuard outer keepalive on MacHome without sending inner traffic.
    let mac_scope = TrafficScope::Endpoint {
        endpoint_id: "endpoint:MacHome".into(),
    };
    let starters_scope = TrafficScope::Endpoint {
        endpoint_id: "endpoint:Starters".into(),
    };
    support::wait_for("MacHome outer handshake/keepalive traffic", || {
        let stat = snapshot(&proxy, mac_scope.clone());
        stat.planes[2].counters.tx_bytes.unwrap_or(0) > 0
            && stat.planes[2].counters.rx_bytes.unwrap_or(0) > 0
    })
    .await;
    // Wait for an explicit keepalive tick (keepalive_secs = 1) and verify inner stays 0.
    let outer_before_keepalive = snapshot(&proxy, mac_scope.clone()).planes[2]
        .counters
        .tx_packets
        .unwrap();
    support::wait_for("MacHome outer keepalive packet emitted", || {
        snapshot(&proxy, mac_scope.clone()).planes[2]
            .counters
            .tx_packets
            .unwrap_or(0)
            > outer_before_keepalive
    })
    .await;

    let baseline_endpoints = control_endpoints_json(&handle);
    let mac_base_row = endpoint_row(&baseline_endpoints, "endpoint:MacHome");
    let starters_base_row = endpoint_row(&baseline_endpoints, "endpoint:Starters");
    assert_eq!(mac_base_row["counters"]["inner_rx_bytes"], 0);
    assert_eq!(mac_base_row["counters"]["inner_tx_bytes"], 0);
    assert_eq!(mac_base_row["counters"]["inner_rx_packets"], 0);
    assert_eq!(mac_base_row["counters"]["inner_tx_packets"], 0);
    assert_eq!(starters_base_row["counters"]["inner_rx_bytes"], 0);
    assert_eq!(starters_base_row["counters"]["inner_tx_bytes"], 0);

    // 1) Bidirectional MacHome: 3x SOCKS5 -> HTTP/1.1 WebSocket upgrade (401 + 17B body).
    for _ in 0..3 {
        socks5_http_ws_401(socks_port, [16, 10, 1, 1], 18780).await;
    }
    support::wait_for("MacHome sessions finished", || {
        snapshot(&proxy, mac_scope.clone())
            .activity
            .active_stream_flows
            == Some(0)
    })
    .await;
    // Allow final TCP FIN/ACK inner packets to finish draining on the wire.
    support::wait_for("MacHome inner counters match peer IP boundary", || {
        let ep = snapshot(&proxy, mac_scope.clone());
        let peer_rx_bytes = peer_mac.observed.rx_bytes.load(Ordering::Relaxed);
        let peer_rx_packets = peer_mac.observed.rx_packets.load(Ordering::Relaxed);
        let peer_tx_bytes = peer_mac.observed.tx_bytes.load(Ordering::Relaxed);
        let peer_tx_packets = peer_mac.observed.tx_packets.load(Ordering::Relaxed);
        peer_rx_bytes > 0
            && peer_tx_bytes > 0
            && ep.planes[1].counters.tx_bytes == Some(peer_rx_bytes)
            && ep.planes[1].counters.tx_packets == Some(peer_rx_packets)
            && ep.planes[1].counters.rx_bytes == Some(peer_tx_bytes)
            && ep.planes[1].counters.rx_packets == Some(peer_tx_packets)
    })
    .await;

    let mac_out = snapshot(
        &proxy,
        TrafficScope::Outbound {
            tag: "MacHome".into(),
        },
    );
    let mac_in = snapshot(
        &proxy,
        TrafficScope::Inbound {
            tag: "endpoint/MacHome".into(),
        },
    );
    let mac_ep = snapshot(&proxy, mac_scope.clone());
    let mac_ep_wire = control_traffic_stat_json(&handle, mac_scope.clone());
    let endpoints_after_mac = control_endpoints_json(&handle);
    let mac_row = endpoint_row(&endpoints_after_mac, "endpoint:MacHome");
    let starters_row_still_zero = endpoint_row(&endpoints_after_mac, "endpoint:Starters");

    // Flow layer reflects exact HTTP request/response payload bytes.
    assert_eq!(
        mac_out.planes[0].counters.tx_bytes,
        Some((WS_UPGRADE_REQUEST.len() * 3) as u64)
    );
    assert_eq!(
        mac_out.planes[0].counters.rx_bytes,
        Some((WS_401_RESPONSE.len() * 3) as u64)
    );
    // Inner layer (IP packets including TCP/IP headers) is strictly larger than Flow.
    assert!(
        mac_out.planes[1].counters.tx_bytes.unwrap() > mac_out.planes[0].counters.tx_bytes.unwrap()
    );
    assert!(
        mac_out.planes[1].counters.rx_bytes.unwrap() > mac_out.planes[0].counters.rx_bytes.unwrap()
    );
    // Endpoint inner matches the exact inner IP packet boundary (counted once,
    // never doubled even when both inbound and outbound roles are enabled).
    assert_eq!(
        mac_ep.planes[1].counters.tx_bytes,
        mac_out.planes[1].counters.tx_bytes
    );
    assert_eq!(
        mac_ep.planes[1].counters.tx_packets,
        mac_out.planes[1].counters.tx_packets
    );
    assert!(
        mac_ep.planes[1].counters.rx_bytes.unwrap() >= mac_out.planes[1].counters.rx_bytes.unwrap()
    );
    assert!(
        mac_ep.planes[1].counters.rx_packets.unwrap()
            >= mac_out.planes[1].counters.rx_packets.unwrap()
    );
    // Control IPC traffic_stat(endpoint) and endpoints snapshot match exactly.
    assert_eq!(
        mac_row["counters"]["inner_rx_bytes"],
        mac_ep_wire["traffic_stat"]["planes"][1]["counters"]["rx_bytes"]
    );
    assert_eq!(
        mac_row["counters"]["inner_tx_bytes"],
        mac_ep_wire["traffic_stat"]["planes"][1]["counters"]["tx_bytes"]
    );
    assert_eq!(
        mac_row["counters"]["inner_rx_packets"],
        mac_ep_wire["traffic_stat"]["planes"][1]["counters"]["rx_packets"]
    );
    assert_eq!(
        mac_row["counters"]["inner_tx_packets"],
        mac_ep_wire["traffic_stat"]["planes"][1]["counters"]["tx_packets"]
    );
    // Cross-check against remote peer's inner IP boundary observation (exact bytes and packets).
    assert_eq!(
        mac_ep.planes[1].counters.tx_bytes,
        Some(peer_mac.observed.rx_bytes.load(Ordering::Relaxed))
    );
    assert_eq!(
        mac_ep.planes[1].counters.tx_packets,
        Some(peer_mac.observed.rx_packets.load(Ordering::Relaxed))
    );
    assert_eq!(
        mac_ep.planes[1].counters.rx_bytes,
        Some(peer_mac.observed.tx_bytes.load(Ordering::Relaxed))
    );
    assert_eq!(
        mac_ep.planes[1].counters.rx_packets,
        Some(peer_mac.observed.tx_packets.load(Ordering::Relaxed))
    );
    // Inbound role saw no active outbound business responses; unrelated Starters remained at baseline.
    assert!(
        mac_in.planes[1].counters.rx_bytes.unwrap() < mac_ep.planes[1].counters.rx_bytes.unwrap()
    );
    assert_eq!(starters_row_still_zero["counters"]["inner_rx_bytes"], 0);
    assert_eq!(starters_row_still_zero["counters"]["inner_tx_bytes"], 0);

    // 2) Outbound-only Starters: 2x SOCKS5 -> HTTP/1.1 WebSocket upgrade (401 + 17B body).
    let mac_ep_before_starters = snapshot(&proxy, mac_scope.clone());
    for _ in 0..2 {
        socks5_http_ws_401(socks_port, [16, 10, 2, 1], 18780).await;
    }
    support::wait_for("Starters sessions finished", || {
        snapshot(&proxy, starters_scope.clone())
            .activity
            .active_stream_flows
            == Some(0)
    })
    .await;
    support::wait_for("Starters inner counters match peer IP boundary", || {
        let ep = snapshot(&proxy, starters_scope.clone());
        let peer_rx_bytes = peer_starters.observed.rx_bytes.load(Ordering::Relaxed);
        let peer_rx_packets = peer_starters.observed.rx_packets.load(Ordering::Relaxed);
        let peer_tx_bytes = peer_starters.observed.tx_bytes.load(Ordering::Relaxed);
        let peer_tx_packets = peer_starters.observed.tx_packets.load(Ordering::Relaxed);
        peer_rx_bytes > 0
            && peer_tx_bytes > 0
            && ep.planes[1].counters.tx_bytes == Some(peer_rx_bytes)
            && ep.planes[1].counters.tx_packets == Some(peer_rx_packets)
            && ep.planes[1].counters.rx_bytes == Some(peer_tx_bytes)
            && ep.planes[1].counters.rx_packets == Some(peer_tx_packets)
    })
    .await;

    let starters_out = snapshot(
        &proxy,
        TrafficScope::Outbound {
            tag: "Starters".into(),
        },
    );
    let starters_ep = snapshot(&proxy, starters_scope.clone());
    let starters_ep_wire = control_traffic_stat_json(&handle, starters_scope.clone());
    let endpoints_after_starters = control_endpoints_json(&handle);
    let starters_row = endpoint_row(&endpoints_after_starters, "endpoint:Starters");
    let mac_ep_after_starters = snapshot(&proxy, mac_scope.clone());

    assert_eq!(
        starters_out.planes[0].counters.tx_bytes,
        Some((WS_UPGRADE_REQUEST.len() * 2) as u64)
    );
    assert_eq!(
        starters_out.planes[0].counters.rx_bytes,
        Some((WS_401_RESPONSE.len() * 2) as u64)
    );
    assert_eq!(
        starters_ep.planes[1].counters.tx_bytes,
        starters_out.planes[1].counters.tx_bytes
    );
    assert_eq!(
        starters_ep.planes[1].counters.tx_packets,
        starters_out.planes[1].counters.tx_packets
    );
    assert!(
        starters_ep.planes[1].counters.rx_bytes.unwrap()
            >= starters_out.planes[1].counters.rx_bytes.unwrap()
    );
    assert!(
        starters_ep.planes[1].counters.rx_packets.unwrap()
            >= starters_out.planes[1].counters.rx_packets.unwrap()
    );
    assert_eq!(
        starters_row["counters"]["inner_rx_bytes"],
        starters_ep_wire["traffic_stat"]["planes"][1]["counters"]["rx_bytes"]
    );
    assert_eq!(
        starters_row["counters"]["inner_tx_bytes"],
        starters_ep_wire["traffic_stat"]["planes"][1]["counters"]["tx_bytes"]
    );
    assert_eq!(
        starters_row["counters"]["inner_rx_packets"],
        starters_ep_wire["traffic_stat"]["planes"][1]["counters"]["rx_packets"]
    );
    assert_eq!(
        starters_row["counters"]["inner_tx_packets"],
        starters_ep_wire["traffic_stat"]["planes"][1]["counters"]["tx_packets"]
    );
    assert_eq!(
        starters_ep.planes[1].counters.tx_bytes,
        Some(peer_starters.observed.rx_bytes.load(Ordering::Relaxed))
    );
    assert_eq!(
        starters_ep.planes[1].counters.tx_packets,
        Some(peer_starters.observed.rx_packets.load(Ordering::Relaxed))
    );
    assert_eq!(
        starters_ep.planes[1].counters.rx_bytes,
        Some(peer_starters.observed.tx_bytes.load(Ordering::Relaxed))
    );
    assert_eq!(
        starters_ep.planes[1].counters.rx_packets,
        Some(peer_starters.observed.tx_packets.load(Ordering::Relaxed))
    );
    // MacHome inner counters must stay completely unchanged while only Starters receives traffic.
    assert_eq!(
        mac_ep_after_starters.planes[1].counters,
        mac_ep_before_starters.planes[1].counters
    );

    running.shutdown().await.unwrap();
}
