use super::*;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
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

const HTTP_200_REQUEST: &[u8] = b"GET /health HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n";
const HTTP_200_RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

#[derive(Default)]
struct PeerStats {
    handshake_inits: AtomicU64,
    keepalives: AtomicU64,
    inner_rx_bytes: AtomicU64,
    inner_tx_bytes: AtomicU64,
}

struct ControllablePeer {
    address: SocketAddr,
    drop_outer: Arc<AtomicBool>,
    stats: Arc<PeerStats>,
    task: JoinHandle<()>,
}

impl Drop for ControllablePeer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_controllable_peer(
    peer_seed: u8,
    zero_seed: u8,
    peer_ip: &str,
    keepalive_secs: u16,
) -> ControllablePeer {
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
                let mut buf = [0u8; 256];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = stream.write_all(HTTP_200_RESPONSE).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    let drop_outer = Arc::new(AtomicBool::new(false));
    let drop_flag = drop_outer.clone();
    let stats = Arc::new(PeerStats::default());
    let stats_bg = stats.clone();
    let task = tokio::spawn(async move {
        let _http = AbortGuard(http_task);
        let mut endpoint: Option<SocketAddr> = None;
        let mut buffer = [0u8; 65535];
        let mut tick = tokio::time::interval(Duration::from_millis(200));
        loop {
            let actions = tokio::select! {
                received = socket.recv_from(&mut buffer) => {
                    let (size, source) = received.unwrap();
                    if drop_flag.load(Ordering::Acquire) {
                        continue;
                    }
                    if size == 148 && buffer[0] == 1 {
                        stats_bg.handshake_inits.fetch_add(1, Ordering::Relaxed);
                    }
                    endpoint = Some(source);
                    let Ok(recv) = tunnel.receive_datagram_with_authentication(Some(source), &buffer[..size]) else {
                        continue;
                    };
                    if recv.authenticated_data && recv.actions.is_empty() {
                        stats_bg.keepalives.fetch_add(1, Ordering::Relaxed);
                    }
                    recv.actions
                }
                response = responses.recv() => {
                    let response = response.unwrap();
                    if drop_flag.load(Ordering::Acquire) {
                        continue;
                    }
                    stats_bg.inner_tx_bytes.fetch_add(response.len() as u64, Ordering::Relaxed);
                    tunnel.send_ip_packet(&response).unwrap()
                }
                _ = tick.tick(), if endpoint.is_some() => {
                    if drop_flag.load(Ordering::Acquire) {
                        continue;
                    }
                    tunnel.tick().unwrap()
                }
            };
            for action in actions {
                match action {
                    TunnelAction::SendNetwork(bytes) => {
                        if !drop_flag.load(Ordering::Acquire) {
                            if let Some(target) = endpoint {
                                socket.send_to(&bytes, target).await.unwrap();
                            }
                        }
                    }
                    TunnelAction::ReceiveIp { packet: inner, .. } => {
                        stats_bg
                            .inner_rx_bytes
                            .fetch_add(inner.len() as u64, Ordering::Relaxed);
                        tcp.feed(&inner).await;
                    }
                }
            }
        }
    });
    ControllablePeer {
        address,
        drop_outer,
        stats,
        task,
    }
}

struct AbortGuard(JoinHandle<()>);
impl Drop for AbortGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn socks5_http_200(socks_port: u16, target_ip: [u8; 4], target_port: u16) -> Vec<u8> {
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
    stream.write_all(HTTP_200_REQUEST).await.unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, HTTP_200_RESPONSE);
    response
}

fn control_health_json(handle: &ProxyHandle) -> serde_json::Value {
    let budget = zero_runtime::configuration::ControlBudget::new(
        zero_runtime::configuration::ControlBudgetLimits::from_runtime(&Default::default()),
    );
    let mut permit = budget
        .reserve(zero_runtime::configuration::ControlCharge::ResponseBytes(0))
        .unwrap();
    let query = handle.control_health_query(&mut permit).unwrap();
    serde_json::to_value(query.body()).unwrap()
}

fn control_endpoint_details_json(handle: &ProxyHandle, endpoint_id: &str) -> serde_json::Value {
    let req = QueryRequest::EndpointDetails(EndpointGetQuery {
        endpoint_id: endpoint_id.into(),
    });
    let guard = handle
        .control_endpoint_query(&req)
        .expect("endpoint_details query recognized")
        .expect("endpoint_details query succeeded");
    let budget = zero_runtime::configuration::ControlBudget::new(
        zero_runtime::configuration::ControlBudgetLimits::from_runtime(&Default::default()),
    );
    let mut permit = budget
        .reserve(zero_runtime::configuration::ControlCharge::ResponseBytes(0))
        .unwrap();
    let frozen = guard.freeze(&mut permit).unwrap();
    serde_json::to_value(frozen.body()).unwrap()
}

fn peer_health(health: &serde_json::Value, peer_index: u64) -> &serde_json::Value {
    health["outbound_devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["tag"] == "MacHome" && row["peer_index"] == peer_index)
        .unwrap_or_else(|| panic!("missing MacHome peer {peer_index} in {health}"))
}

#[tokio::test]
async fn bidirectional_machome_keepalive_health_alignment_and_peer_isolation() {
    let socks_port = support::free_port();
    let mac_listen_port = support::free_udp_port();
    // Hold an actual bound UDP socket for the offline peer so no concurrent
    // test can accidentally bind this port and answer handshakes.
    let _offline_udp_guard = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let offline_udp_port = _offline_udp_guard.local_addr().unwrap().port();

    let peer0 = spawn_controllable_peer(162, 161, "16.10.1.2/32", 1).await;
    let peer1 = spawn_controllable_peer(163, 161, "16.1.1.4/32", 1).await;

    let config = RuntimeConfig::parse(
        &serde_json::json!({
            "inbounds": [{
                "tag": "socks",
                "listen": { "address": "127.0.0.1", "port": socks_port },
                "protocol": { "type": "socks5" }
            }],
            "endpoints": [{
                "tag": "MacHome",
                "directions": { "inbound": true, "outbound": true },
                "listen": { "address": "127.0.0.1", "port": mac_listen_port },
                "protocol": {
                    "type": "wireguard",
                    "private_key": STANDARD.encode([161; 32]),
                    "addresses": ["16.10.1.1/32"],
                    "mtu": 1420,
                    "peers": [
                        {
                            "public_key": peer::public(162),
                            "endpoint": peer0.address.to_string(),
                            "allowed_ips": ["16.10.1.2/32"],
                            "keepalive_secs": 1
                        },
                        {
                            "public_key": peer::public(163),
                            "endpoint": peer1.address.to_string(),
                            "allowed_ips": ["16.1.1.4/32"],
                            "keepalive_secs": 1
                        },
                        {
                            "public_key": peer::public(164),
                            "endpoint": format!("127.0.0.1:{offline_udp_port}"),
                            "allowed_ips": ["16.10.9.9/32"],
                            "keepalive_secs": 0
                        }
                    ]
                }
            }],
            "route": {
                "rules": [],
                "final": { "type": "route", "outbound": "MacHome" }
            }
        })
        .to_string(),
    )
    .unwrap();

    let proxy = Proxy::new(config).unwrap();
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone());
    let running = support::spawn_engine(proxy.clone());
    support::wait_for_listener(socks_port).await;

    // 1. Authenticated 32B keepalives alone promote peer 0 & peer 1 to Reachable
    //    and keep `health` aligned with `endpoint_details`, while peer 2 remains
    //    `awaiting_handshake` and endpoint inner RX/TX stays 0.
    support::wait_for("idle keepalive peers become reachable", || {
        let health = control_health_json(&handle);
        let p0 = peer_health(&health, 0);
        let p1 = peer_health(&health, 1);
        let p2 = peer_health(&health, 2);
        p0["state"] == "reachable"
            && p1["state"] == "reachable"
            && p2["state"] == "awaiting_handshake"
            && peer0.stats.keepalives.load(Ordering::Relaxed) >= 1
            && peer1.stats.keepalives.load(Ordering::Relaxed) >= 1
    })
    .await;

    let health = control_health_json(&handle);
    let details = control_endpoint_details_json(&handle, "endpoint:MacHome");
    let detail_peers = details["details"]["peers"]
        .as_array()
        .unwrap_or_else(|| panic!("missing details.peers in {details}"));
    assert_eq!(detail_peers.len(), 3);
    assert!(peer0.stats.handshake_inits.load(Ordering::Relaxed) >= 1);
    assert!(peer1.stats.handshake_inits.load(Ordering::Relaxed) >= 1);
    for idx in [0usize, 1usize] {
        let h = peer_health(&health, idx as u64);
        let d = &detail_peers[idx];
        assert_eq!(h["state"], "reachable");
        assert_eq!(d["health"]["state"], "reachable");
        assert!(h["last_handshake_age_ms"].as_u64().unwrap() < 10_000);
        assert!(h["last_authenticated_packet_age_ms"].as_u64().unwrap() < 10_000);
        assert!(d["last_authenticated_packet_age_ms"].as_u64().unwrap() < 10_000);
        for diag in [&h["diagnostics"], &d["health"]["diagnostics"]] {
            assert_eq!(diag["timer_phase"], "active");
            assert_eq!(diag["consecutive_failed_rounds"], 0);
            assert_eq!(diag["backoff_active"], false);
            assert!(diag["outer_tx_packets"].as_u64().unwrap() >= 1);
            assert!(diag["authenticated_rx_packets"].as_u64().unwrap() >= 1);
            assert!(diag["last_outer_tx_age_ms"].as_u64().unwrap() < 10_000);
            assert!(diag["last_authenticated_rx_age_ms"].as_u64().unwrap() < 10_000);
        }
    }
    let p2_health = peer_health(&health, 2);
    assert_eq!(p2_health["state"], "awaiting_handshake");
    assert_eq!(p2_health["diagnostics"]["timer_phase"], "active");
    assert_eq!(p2_health["diagnostics"]["outer_tx_packets"], 0);
    assert_eq!(p2_health["diagnostics"]["authenticated_rx_packets"], 0);
    assert!(p2_health["diagnostics"]["last_outer_tx_age_ms"].is_null());
    assert!(detail_peers[2]["last_authenticated_packet_age_ms"].is_null());

    // Keepalives must not inflate inner traffic counters.
    let ep_idle = snapshot(
        &proxy,
        TrafficScope::Endpoint {
            endpoint_id: "endpoint:MacHome".into(),
        },
    );
    assert_eq!(ep_idle.planes[1].counters.rx_bytes.unwrap_or(0), 0);
    assert_eq!(ep_idle.planes[1].counters.tx_bytes.unwrap_or(0), 0);

    // 2. Blocking only peer 0 outer UDP does not affect peer 1 traffic or health.
    peer0.drop_outer.store(true, Ordering::Release);
    socks5_http_200(socks_port, [16, 1, 1, 4], 80).await;
    let health_during_p0_outage = control_health_json(&handle);
    assert_eq!(
        peer_health(&health_during_p0_outage, 1)["state"],
        "reachable"
    );
    assert_eq!(
        peer_health(&health_during_p0_outage, 2)["state"],
        "awaiting_handshake"
    );

    // 3. Restoring peer 0 outer UDP allows peer 0 business traffic immediately and
    //    endpoint inner traffic stays strictly single-counted across both peers.
    peer0.drop_outer.store(false, Ordering::Release);
    socks5_http_200(socks_port, [16, 10, 1, 2], 8000).await;

    support::wait_for("endpoint inner bytes match single-counted peer sum", || {
        let expected_tx = peer0.stats.inner_rx_bytes.load(Ordering::Relaxed)
            + peer1.stats.inner_rx_bytes.load(Ordering::Relaxed);
        let expected_rx = peer0.stats.inner_tx_bytes.load(Ordering::Relaxed)
            + peer1.stats.inner_tx_bytes.load(Ordering::Relaxed);
        let ep = snapshot(
            &proxy,
            TrafficScope::Endpoint {
                endpoint_id: "endpoint:MacHome".into(),
            },
        );
        expected_tx > 0
            && expected_rx > 0
            && ep.planes[1].counters.tx_bytes == Some(expected_tx)
            && ep.planes[1].counters.rx_bytes == Some(expected_rx)
    })
    .await;

    let health_after = control_health_json(&handle);
    assert_eq!(peer_health(&health_after, 0)["state"], "reachable");
    assert_eq!(peer_health(&health_after, 1)["state"], "reachable");
    assert_eq!(peer_health(&health_after, 2)["state"], "awaiting_handshake");

    running.shutdown().await.unwrap();
}
