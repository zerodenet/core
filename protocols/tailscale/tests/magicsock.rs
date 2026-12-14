use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use tailscale::key::{DiscoPrivate, NodePrivate, NodePublic};
use tailscale::magicsock::{
    MagicAction, MagicError, Magicsock, DERP_IDLE_TIMEOUT, HEARTBEAT_INTERVAL, TRUST_UDP_DURATION,
};
use tailscale::netmap::NetMap;
use tailscale::routes::{RouteOptions, RoutePlan};
use tailscale::stun;
use tailscale::tailcfg::{MapResponse, Node, ENDPOINT_TYPE_LOCAL, ENDPOINT_TYPE_STUN};

fn build_ipv4_udp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, body: &[u8]) -> Vec<u8> {
    let udp_len = (8 + body.len()) as u16;
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; usize::from(total_len)];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let mut sum = 0u32;
    let (chunks, _) = pkt[..20].as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    pkt[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());

    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(body);
    pkt
}

struct SimNode {
    sock: Magicsock,
    node_key: NodePublic,
    tail_ip: Ipv4Addr,
    udp_addr: SocketAddr,
}

fn make_node_record(
    id: i64,
    key: NodePublic,
    disco_key: tailscale::key::DiscoPublic,
    ip: Ipv4Addr,
    home_derp: u16,
    endpoints: Vec<String>,
) -> Node {
    Node {
        id,
        name: format!("node-{id}.example.ts.net."),
        key,
        disco_key: Some(disco_key),
        addresses: vec![format!("{ip}/32")],
        home_derp,
        endpoints,
        ..Node::default()
    }
}

fn configure_pair(
    home_derp_a: u16,
    home_derp_b: u16,
    initial_endpoints: bool,
) -> (SimNode, SimNode) {
    let priv_a = NodePrivate::generate();
    let disco_a = DiscoPrivate::generate();
    let priv_b = NodePrivate::generate();
    let disco_b = DiscoPrivate::generate();

    let ip_a = Ipv4Addr::new(100, 64, 0, 1);
    let ip_b = Ipv4Addr::new(100, 64, 0, 2);
    let udp_a: SocketAddr = "198.51.100.1:41641".parse().unwrap();
    let udp_b: SocketAddr = "203.0.113.2:41641".parse().unwrap();

    let mut sock_a = Magicsock::new(&priv_a, disco_a.clone(), 1280).unwrap();
    let mut sock_b = Magicsock::new(&priv_b, disco_b.clone(), 1280).unwrap();
    sock_a.set_home_derp(home_derp_a);
    sock_b.set_home_derp(home_derp_b);
    let _ = sock_a.set_local_endpoints(vec![udp_a]);
    let _ = sock_b.set_local_endpoints(vec![udp_b]);

    let ep_a = if initial_endpoints {
        vec![udp_a.to_string()]
    } else {
        vec![]
    };
    let ep_b = if initial_endpoints {
        vec![udp_b.to_string()]
    } else {
        vec![]
    };

    let rec_a = make_node_record(
        1,
        priv_a.public(),
        disco_a.public(),
        ip_a,
        home_derp_a,
        ep_a,
    );
    let rec_b = make_node_record(
        2,
        priv_b.public(),
        disco_b.public(),
        ip_b,
        home_derp_b,
        ep_b,
    );

    let mut nm_a = NetMap::new();
    nm_a.apply(MapResponse {
        node: Some(rec_a.clone()),
        peers: Some(vec![rec_b.clone()]),
        ..MapResponse::default()
    })
    .unwrap();
    let plan_a = RoutePlan::from_netmap(&nm_a, &RouteOptions::default());
    sock_a.apply_netmap(&nm_a, &plan_a).unwrap();

    let mut nm_b = NetMap::new();
    nm_b.apply(MapResponse {
        node: Some(rec_b),
        peers: Some(vec![rec_a]),
        ..MapResponse::default()
    })
    .unwrap();
    let plan_b = RoutePlan::from_netmap(&nm_b, &RouteOptions::default());
    sock_b.apply_netmap(&nm_b, &plan_b).unwrap();

    (
        SimNode {
            sock: sock_a,
            node_key: priv_a.public(),
            tail_ip: ip_a,
            udp_addr: udp_a,
        },
        SimNode {
            sock: sock_b,
            node_key: priv_b.public(),
            tail_ip: ip_b,
            udp_addr: udp_b,
        },
    )
}

#[derive(Default)]
struct DeliveryStats {
    derp_sent: usize,
    udp_sent: usize,
    received_on_a: Vec<Vec<u8>>,
    received_on_b: Vec<Vec<u8>>,
}

/// Pumps queued actions across simulated DERP and (optionally) UDP networks.
fn pump_network(
    a: &mut SimNode,
    b: &mut SimNode,
    initial_from_a: Vec<MagicAction>,
    initial_from_b: Vec<MagicAction>,
    mut now: Instant,
    allow_udp: bool,
) -> (Instant, DeliveryStats) {
    let mut stats = DeliveryStats::default();
    let mut queue: VecDeque<(bool, MagicAction)> = VecDeque::new();
    for act in initial_from_a {
        queue.push_back((true, act));
    }
    for act in initial_from_b {
        queue.push_back((false, act));
    }

    let mut steps = 0;
    while let Some((from_a, action)) = queue.pop_front() {
        steps += 1;
        assert!(steps < 256, "network pump loop exceeded bound");
        now += Duration::from_millis(2);

        match action {
            MagicAction::SendDerp {
                region_id,
                dst,
                data,
            } => {
                stats.derp_sent += 1;
                if from_a && dst == b.node_key {
                    for next in b.sock.receive_derp(now, region_id, a.node_key, &data) {
                        queue.push_back((false, next));
                    }
                } else if !from_a && dst == a.node_key {
                    for next in a.sock.receive_derp(now, region_id, b.node_key, &data) {
                        queue.push_back((true, next));
                    }
                }
            }
            MagicAction::SendUdp { dst, data } => {
                stats.udp_sent += 1;
                if !allow_udp {
                    continue;
                }
                if from_a && dst == b.udp_addr {
                    for next in b.sock.receive_udp(now, a.udp_addr, &data) {
                        queue.push_back((false, next));
                    }
                } else if !from_a && dst == a.udp_addr {
                    for next in a.sock.receive_udp(now, b.udp_addr, &data) {
                        queue.push_back((true, next));
                    }
                }
            }
            MagicAction::ReceiveIp { packet, .. } => {
                if from_a {
                    stats.received_on_a.push(packet);
                } else {
                    stats.received_on_b.push(packet);
                }
            }
            MagicAction::NeedStunProbe
            | MagicAction::EndpointsChanged { .. }
            | MagicAction::CloseIdleDerp { .. } => {}
        }
    }

    (now, stats)
}

#[test]
fn end_to_end_derp_handshake_then_disco_upgrade_to_direct_udp_and_nat_rebind() {
    let (mut a, mut b) = configure_pair(1, 1, false);
    let t0 = Instant::now();

    // Phase 1: Exchange WireGuard handshake & IP packet over DERP only (UDP blocked).
    let pkt1 = build_ipv4_udp(a.tail_ip, b.tail_ip, 10000, 20000, b"hello-over-derp");
    let acts = a
        .sock
        .send_ip_packet(t0, IpAddr::V4(b.tail_ip), &pkt1)
        .unwrap();
    let (t1, stats1) = pump_network(&mut a, &mut b, acts, vec![], t0, false);

    assert!(
        stats1.derp_sent > 0,
        "expected DERP traffic during initial phase"
    );
    assert_eq!(stats1.received_on_b, vec![pkt1]);
    assert!(!a.sock.peer_snapshot()[0].trusted_direct);
    assert!(!b.sock.peer_snapshot()[0].trusted_direct);

    // Phase 2: Open UDP and send another packet / tick -> CallMeMaybe + Ping/Pong upgrades both peers!
    let t2 = t1 + HEARTBEAT_INTERVAL + Duration::from_secs(3);
    let tick_a = a.sock.tick(t2);
    let tick_b = b.sock.tick(t2);
    let (t3, stats2) = pump_network(&mut a, &mut b, tick_a, tick_b, t2, true);
    assert!(stats2.udp_sent > 0, "expected UDP disco probes");

    let snap_a = a.sock.peer_snapshot();
    let snap_b = b.sock.peer_snapshot();
    assert_eq!(snap_a[0].best_addr, Some(b.udp_addr));
    assert!(snap_a[0].trusted_direct);
    assert_eq!(snap_b[0].best_addr, Some(a.udp_addr));
    assert!(snap_b[0].trusted_direct);

    // Phase 3: Direct UDP-only traffic (ZERO DERP!).
    let pkt2 = build_ipv4_udp(a.tail_ip, b.tail_ip, 10000, 20000, b"direct-udp-fast");
    let direct_acts = a
        .sock
        .send_ip_packet(t3, IpAddr::V4(b.tail_ip), &pkt2)
        .unwrap();
    let (t4, stats3) = pump_network(&mut a, &mut b, direct_acts, vec![], t3, true);
    assert_eq!(stats3.derp_sent, 0, "trusted direct path must not use DERP");
    assert!(stats3.udp_sent > 0);
    assert_eq!(stats3.received_on_b, vec![pkt2]);

    // Phase 4: NAT rebind on Node B -> old port dies, B moves to new port and advertises it.
    let new_udp_b: SocketAddr = "203.0.113.2:55555".parse().unwrap();
    b.udp_addr = new_udp_b;
    let changed = b.sock.set_local_endpoints(vec![new_udp_b]);
    assert!(matches!(
        changed,
        Some(MagicAction::EndpointsChanged { .. })
    ));

    // Advance past TRUST_UDP_DURATION so Node A's trust in old port expires, then B sends traffic.
    let t5 = t4 + TRUST_UDP_DURATION + Duration::from_secs(1);
    let pkt3 = build_ipv4_udp(b.tail_ip, a.tail_ip, 20000, 10000, b"after-nat-rebind");
    let rebind_acts_b = b
        .sock
        .send_ip_packet(t5, IpAddr::V4(a.tail_ip), &pkt3)
        .unwrap();
    let (t6, stats4) = pump_network(&mut a, &mut b, vec![], rebind_acts_b, t5, true);
    assert_eq!(stats4.received_on_a, vec![pkt3]);

    // Node A must have switched best_addr to B's new port and trusted it.
    let snap_a_after = a.sock.peer_snapshot();
    assert_eq!(snap_a_after[0].best_addr, Some(new_udp_b));
    assert!(snap_a_after[0].trusted_direct);

    // Confirm subsequent A->B packet goes directly to new_udp_b with 0 DERP.
    let pkt4 = build_ipv4_udp(a.tail_ip, b.tail_ip, 10000, 20000, b"direct-to-new-port");
    let acts4 = a
        .sock
        .send_ip_packet(t6, IpAddr::V4(b.tail_ip), &pkt4)
        .unwrap();
    let (_, stats5) = pump_network(&mut a, &mut b, acts4, vec![], t6, true);
    assert_eq!(stats5.derp_sent, 0);
    assert_eq!(stats5.received_on_b, vec![pkt4]);
}

#[test]
fn peer_gone_forgets_derp_route_and_dynamic_removal_drops_peer() {
    let (mut a, mut b) = configure_pair(1, 0, false);
    let t0 = Instant::now();

    // Node B has home_derp == 0, but contacts Node A via DERP region 2.
    let pkt_init = build_ipv4_udp(b.tail_ip, a.tail_ip, 1111, 2222, b"via-derp-2");
    // Feed a valid WireGuard initiation from B to A over DERP region 2.
    let b_acts = b
        .sock
        .send_ip_packet(t0, IpAddr::V4(a.tail_ip), &pkt_init)
        .unwrap();
    let wg_init = b_acts
        .into_iter()
        .find_map(|act| match act {
            MagicAction::SendDerp { data, .. } => Some(data),
            _ => None,
        })
        .expect("B emits WG initiation to A's home DERP 1");

    // Simulate receiving it on region 2 so A learns derp_route = 2 for B.
    let reply_acts = a.sock.receive_derp(t0, 2, b.node_key, &wg_init);
    assert!(reply_acts.iter().any(
        |act| matches!(act, MagicAction::SendDerp { region_id: 2, dst, .. } if *dst == b.node_key)
    ));

    // PeerGone on region 2 clears A's learned derp_route.
    a.sock.handle_peer_gone(2, b.node_key);
    let pkt_after = build_ipv4_udp(a.tail_ip, b.tail_ip, 2222, 1111, b"should-not-use-derp-2");
    let after_gone = a
        .sock
        .send_ip_packet(
            t0 + Duration::from_secs(1),
            IpAddr::V4(b.tail_ip),
            &pkt_after,
        )
        .unwrap();
    assert!(!after_gone
        .iter()
        .any(|act| matches!(act, MagicAction::SendDerp { region_id: 2, .. })));

    // Non-home DERP region 2 is reaped after DERP_IDLE_TIMEOUT.
    let idle_acts = a.sock.tick(t0 + DERP_IDLE_TIMEOUT + Duration::from_secs(1));
    assert!(idle_acts
        .iter()
        .any(|act| matches!(act, MagicAction::CloseIdleDerp { region_id: 2 })));
    assert!(!idle_acts
        .iter()
        .any(|act| matches!(act, MagicAction::CloseIdleDerp { region_id: 1 })));

    // Dynamic peer removal removes B cleanly.
    let mut nm_empty = NetMap::new();
    nm_empty
        .apply(MapResponse {
            node: Some(Node {
                id: 1,
                key: a.node_key,
                addresses: vec![format!("{}/32", a.tail_ip)],
                ..Node::default()
            }),
            peers: Some(vec![]),
            ..MapResponse::default()
        })
        .unwrap();
    let empty_plan = RoutePlan::from_netmap(&nm_empty, &RouteOptions::default());
    a.sock.apply_netmap(&nm_empty, &empty_plan).unwrap();

    assert!(a.sock.peer_snapshot().is_empty());
    let err = a
        .sock
        .send_ip_packet(
            t0 + Duration::from_secs(2),
            IpAddr::V4(b.tail_ip),
            &pkt_after,
        )
        .unwrap_err();
    assert_eq!(err, MagicError::UnknownDestination(IpAddr::V4(b.tail_ip)));
    assert!(a
        .sock
        .receive_derp(t0 + Duration::from_secs(2), 1, b.node_key, &wg_init)
        .is_empty());
}

#[test]
fn stun_probe_updates_advertised_endpoints_and_blackhole_exit_fails_closed() {
    let priv_a = NodePrivate::generate();
    let disco_a = DiscoPrivate::generate();
    let mut sock = Magicsock::new(&priv_a, disco_a, 1280).unwrap();

    let local_ep: SocketAddr = "192.168.1.10:41641".parse().unwrap();
    let reflexive_ep: SocketAddr = "203.0.113.55:41641".parse().unwrap();
    let stun_server: SocketAddr = "198.51.100.10:3478".parse().unwrap();

    let first_change = sock.set_local_endpoints(vec![local_ep]);
    assert_eq!(
        first_change,
        Some(MagicAction::EndpointsChanged {
            endpoints: vec![local_ep.to_string()],
            endpoint_types: vec![ENDPOINT_TYPE_LOCAL],
        })
    );

    let now = Instant::now();
    let (tx_id, req) = sock.create_stun_probe(now);
    assert_eq!(stun::parse_binding_request(&req), Ok(tx_id));

    let resp = stun::build_binding_response(tx_id, reflexive_ep);
    let stun_actions = sock.receive_udp(now + Duration::from_millis(15), stun_server, &resp);
    assert_eq!(
        stun_actions,
        vec![MagicAction::EndpointsChanged {
            endpoints: vec![reflexive_ep.to_string(), local_ep.to_string()],
            endpoint_types: vec![ENDPOINT_TYPE_STUN, ENDPOINT_TYPE_LOCAL],
        }]
    );

    // Blackhole exit node returns MagicError::BlackholeExit.
    let mut nm = NetMap::new();
    nm.apply(MapResponse {
        node: Some(Node {
            id: 1,
            key: priv_a.public(),
            addresses: vec!["100.64.0.1/32".to_string()],
            ..Node::default()
        }),
        ..MapResponse::default()
    })
    .unwrap();
    let blackhole_plan = RoutePlan::from_netmap(
        &nm,
        &RouteOptions {
            exit_node: Some("missing-exit".to_string()),
            accept_routes: false,
        },
    );
    assert!(blackhole_plan.blackhole_exit);
    sock.apply_netmap(&nm, &blackhole_plan).unwrap();

    let pkt = build_ipv4_udp(
        Ipv4Addr::new(100, 64, 0, 1),
        Ipv4Addr::new(1, 1, 1, 1),
        12345,
        80,
        b"blocked",
    );
    assert_eq!(
        sock.send_ip_packet(now, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), &pkt),
        Err(MagicError::BlackholeExit)
    );
}

#[test]
fn steady_state_data_packets_keep_snapshot_clean_and_reuse_action_scratch() {
    let (mut a, mut b) = configure_pair(1, 1, false);
    let t0 = Instant::now();

    // Establish WireGuard session and trusted direct UDP path via Disco.
    let warmup = build_ipv4_udp(a.tail_ip, b.tail_ip, 40000, 50000, b"warmup");
    let acts = a
        .sock
        .send_ip_packet(t0, IpAddr::V4(b.tail_ip), &warmup)
        .unwrap();
    let (t1, stats) = pump_network(&mut a, &mut b, acts, vec![], t0, true);
    assert_eq!(stats.received_on_b, vec![warmup]);
    assert!(a.sock.peer_snapshot()[0].trusted_direct);
    assert!(b.sock.peer_snapshot()[0].trusted_direct);

    // State transitions during handshake/disco must have dirtied both snapshots.
    assert!(a.sock.take_snapshot_dirty());
    assert!(b.sock.take_snapshot_dirty());
    assert!(!a.sock.take_snapshot_dirty());
    assert!(!b.sock.take_snapshot_dirty());

    // Batch multiple steady-state data packets into a single reused scratch Vec.
    let mut scratch_a = Vec::with_capacity(16);
    let mut scratch_b = Vec::with_capacity(16);
    let mut expected = Vec::new();
    for i in 0u8..8 {
        let payload = [b'p', b'k', b't', b'-', b'0' + i];
        let pkt = build_ipv4_udp(a.tail_ip, b.tail_ip, 40000 + u16::from(i), 50000, &payload);
        a.sock
            .send_ip_packet_into(t1, IpAddr::V4(b.tail_ip), &pkt, &mut scratch_a)
            .unwrap();
        expected.push(pkt);
    }
    assert_eq!(scratch_a.len(), 8);

    // Deliver all 8 encrypted UDP datagrams into B using a single reused scratch Vec.
    let mut received = Vec::new();
    for act in scratch_a.drain(..) {
        match act {
            MagicAction::SendUdp { data, .. } => {
                b.sock
                    .receive_udp_into(t1, a.udp_addr, &data, &mut scratch_b);
            }
            other => panic!("expected direct UDP action in steady state, got {other:?}"),
        }
    }
    for act in scratch_b.drain(..) {
        match act {
            MagicAction::ReceiveIp { packet, .. } => received.push(packet),
            other => panic!("expected ReceiveIp action in steady state, got {other:?}"),
        }
    }
    assert_eq!(received, expected);

    // Steady-state transport data must NOT dirty snapshot on either peer.
    assert!(!a.sock.take_snapshot_dirty());
    assert!(!b.sock.take_snapshot_dirty());

    // State transitions (network change, STUN, PeerGone) must dirty snapshot immediately.
    let _ = a.sock.handle_network_change(t1 + Duration::from_secs(1));
    assert!(a.sock.take_snapshot_dirty());

    // Receiving a steady-state transport packet over a DERP region first learns derp_route (dirty),
    // then subsequent transport packets on that same DERP region keep snapshot clean.
    let mut derp_buf = Vec::new();
    let derp_pkt1 = build_ipv4_udp(a.tail_ip, b.tail_ip, 41000, 51000, b"derp-1");
    let derp_pkt2 = build_ipv4_udp(a.tail_ip, b.tail_ip, 41001, 51000, b"derp-2");
    let enc1 = a
        .sock
        .send_ip_packet(
            t1 + Duration::from_secs(2),
            IpAddr::V4(b.tail_ip),
            &derp_pkt1,
        )
        .unwrap()
        .into_iter()
        .find_map(|act| match act {
            MagicAction::SendDerp { data, .. } | MagicAction::SendUdp { data, .. } => Some(data),
            _ => None,
        })
        .unwrap();
    let enc2 = a
        .sock
        .send_ip_packet(
            t1 + Duration::from_secs(2),
            IpAddr::V4(b.tail_ip),
            &derp_pkt2,
        )
        .unwrap()
        .into_iter()
        .find_map(|act| match act {
            MagicAction::SendDerp { data, .. } | MagicAction::SendUdp { data, .. } => Some(data),
            _ => None,
        })
        .unwrap();

    b.sock.receive_derp_into(
        t1 + Duration::from_secs(2),
        9,
        a.node_key,
        &enc1,
        &mut derp_buf,
    );
    assert!(
        b.sock.take_snapshot_dirty(),
        "first DERP packet on region 9 learns derp_route"
    );
    derp_buf.clear();

    b.sock.receive_derp_into(
        t1 + Duration::from_secs(2),
        9,
        a.node_key,
        &enc2,
        &mut derp_buf,
    );
    assert!(
        !b.sock.take_snapshot_dirty(),
        "subsequent steady-state DERP data packets on the same region must not dirty snapshot"
    );

    b.sock.handle_peer_gone(9, a.node_key);
    assert!(
        b.sock.take_snapshot_dirty(),
        "PeerGone clearing derp_route must dirty snapshot"
    );
}
