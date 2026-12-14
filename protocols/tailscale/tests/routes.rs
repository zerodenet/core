use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tailscale::key::{DiscoPrivate, NodePrivate};
use tailscale::netmap::NetMap;
use tailscale::routes::{
    is_exit_route, RouteOptions, RoutePlan, TAILSCALE_CGNAT_V4, TAILSCALE_ULA_V6,
};
use tailscale::tailcfg::{MapResponse, Node};
use tailscale::validation::parse_cidr;
use wireguard::validation::IpNetwork;

fn make_self_node() -> Node {
    Node {
        id: 1,
        stable_id: "self-stable".to_string(),
        name: "self.tailnet.ts.net.".to_string(),
        key: NodePrivate::generate().public(),
        disco_key: Some(DiscoPrivate::generate().public()),
        addresses: vec!["100.64.0.1/32".to_string()],
        home_derp: 1,
        ..Node::default()
    }
}

fn make_peer(id: i64, stable_id: &str, name: &str, v4: &str, allowed_ips: Vec<&str>) -> Node {
    Node {
        id,
        stable_id: stable_id.to_string(),
        name: name.to_string(),
        key: NodePrivate::generate().public(),
        disco_key: Some(DiscoPrivate::generate().public()),
        addresses: vec![format!("{v4}/32")],
        allowed_ips: Some(allowed_ips.into_iter().map(str::to_string).collect()),
        home_derp: 1,
        ..Node::default()
    }
}

fn netmap_with_peers(peers: Vec<Node>) -> NetMap {
    let mut nm = NetMap::new();
    nm.apply(MapResponse {
        node: Some(make_self_node()),
        peers: Some(peers),
        ..MapResponse::default()
    })
    .expect("initial netmap applies");
    nm
}

#[test]
fn exit_route_detection_and_constants() {
    assert!(is_exit_route(parse_cidr("0.0.0.0/0").unwrap()));
    assert!(is_exit_route(parse_cidr("::/0").unwrap()));
    assert!(!is_exit_route(TAILSCALE_CGNAT_V4));
    assert!(!is_exit_route(TAILSCALE_ULA_V6));
    assert!(!is_exit_route(parse_cidr("10.0.0.0/8").unwrap()));
}

#[test]
fn select_exit_node_by_stable_id_name_label_and_ip() {
    let exit_a = make_peer(
        10,
        "node-exit-a",
        "Exit-Tokyo.tailnet.ts.net.",
        "100.64.0.10",
        vec!["100.64.0.10/32", "0.0.0.0/0", "::/0", "10.20.0.0/16"],
    );
    let exit_b = make_peer(
        20,
        "node-exit-b",
        "exit-london.tailnet.ts.net.",
        "100.64.0.20",
        vec!["100.64.0.20/32", "0.0.0.0/0"],
    );
    let nm = netmap_with_peers(vec![exit_a, exit_b]);

    for selector in [
        "node-exit-a",
        "exit-tokyo.tailnet.ts.net.",
        "EXIT-TOKYO.tailnet.ts.net",
        "exit-tokyo",
        "100.64.0.10",
    ] {
        let plan = RoutePlan::from_netmap(
            &nm,
            &RouteOptions {
                exit_node: Some(selector.to_string()),
                accept_routes: false,
            },
        );
        assert_eq!(plan.selected_exit_node, Some(10), "selector {selector}");
        assert_eq!(
            plan.selected_exit_node_stable_id.as_deref(),
            Some("node-exit-a")
        );
        assert!(!plan.blackhole_exit);

        let entry_a = plan.peers.iter().find(|p| p.node_id == 10).unwrap();
        let entry_b = plan.peers.iter().find(|p| p.node_id == 20).unwrap();
        assert!(entry_a.is_exit_node);
        assert!(!entry_b.is_exit_node);

        let default_v4 = IpNetwork::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap();
        let default_v6 = IpNetwork::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).unwrap();
        let subnet = IpNetwork::new(IpAddr::V4(Ipv4Addr::new(10, 20, 0, 0)), 16).unwrap();

        assert!(entry_a.allowed_ips.contains(&default_v4));
        assert!(entry_a.allowed_ips.contains(&default_v6));
        assert!(!entry_a.allowed_ips.contains(&subnet));
        assert!(!entry_b.allowed_ips.contains(&default_v4));
    }
}

#[test]
fn accept_routes_toggles_non_exit_subnet_routes() {
    let mut router = make_peer(
        30,
        "subnet-router",
        "router.tailnet.ts.net.",
        "100.64.0.30",
        vec!["100.64.0.30/32", "192.168.50.0/24", "0.0.0.0/0"],
    );
    router.self_node_v4_masq_addr_for_this_peer = Some("100.64.99.1".to_string());
    router.self_node_v6_masq_addr_for_this_peer = Some("fd7a:115c:a1e0::99".to_string());

    let nm = netmap_with_peers(vec![router]);
    let lan = IpNetwork::new(IpAddr::V4(Ipv4Addr::new(192, 168, 50, 0)), 24).unwrap();
    let default_v4 = IpNetwork::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap();

    let without = RoutePlan::from_netmap(
        &nm,
        &RouteOptions {
            exit_node: None,
            accept_routes: false,
        },
    );
    assert!(!without.peers[0].allowed_ips.contains(&lan));
    assert!(!without.peers[0].allowed_ips.contains(&default_v4));
    assert_eq!(
        without.peers[0].self_v4_masq,
        Some(Ipv4Addr::new(100, 64, 99, 1))
    );
    assert_eq!(
        without.peers[0].self_v6_masq,
        Some(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x99))
    );

    let with = RoutePlan::from_netmap(
        &nm,
        &RouteOptions {
            exit_node: None,
            accept_routes: true,
        },
    );
    assert!(with.peers[0].allowed_ips.contains(&lan));
    assert!(!with.peers[0].allowed_ips.contains(&default_v4));
}

#[test]
fn blackhole_when_selected_exit_node_missing_or_ineligible() {
    let mut expired_exit = make_peer(
        40,
        "expired-exit",
        "expired.tailnet.ts.net.",
        "100.64.0.40",
        vec!["100.64.0.40/32", "0.0.0.0/0"],
    );
    expired_exit.expired = true;

    let mut unreachable_peer = make_peer(
        41,
        "no-path",
        "nopath.tailnet.ts.net.",
        "100.64.0.41",
        vec!["100.64.0.41/32", "0.0.0.0/0"],
    );
    unreachable_peer.disco_key = None;
    unreachable_peer.home_derp = 0;

    let mut wg_only_exit = make_peer(
        42,
        "wg-exit",
        "wg.tailnet.ts.net.",
        "100.64.0.42",
        vec!["100.64.0.42/32", "0.0.0.0/0"],
    );
    wg_only_exit.disco_key = None;
    wg_only_exit.home_derp = 0;
    wg_only_exit.is_wireguard_only = true;

    let nm = netmap_with_peers(vec![expired_exit, unreachable_peer, wg_only_exit]);

    let missing_plan = RoutePlan::from_netmap(
        &nm,
        &RouteOptions {
            exit_node: Some("expired-exit".to_string()),
            accept_routes: false,
        },
    );
    assert!(missing_plan.blackhole_exit);
    assert_eq!(missing_plan.selected_exit_node, None);
    // Only the wireguard-only peer is eligible.
    assert_eq!(missing_plan.peers.len(), 1);
    assert_eq!(missing_plan.peers[0].node_id, 42);

    let wg_plan = RoutePlan::from_netmap(
        &nm,
        &RouteOptions {
            exit_node: Some("wg-exit".to_string()),
            accept_routes: false,
        },
    );
    assert!(!wg_plan.blackhole_exit);
    assert_eq!(wg_plan.selected_exit_node, Some(42));
    assert!(wg_plan.peers[0].is_exit_node);
}
