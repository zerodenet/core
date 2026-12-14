use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tailscale::key::{DiscoPublic, NodePublic};
use tailscale::netmap::{NetMap, NetMapError};
use tailscale::tailcfg::{
    DerpMap, DerpRegion, DnsConfig, FilterRule, HomeParams, MapResponse, Node, PeerChange,
    PingRequest,
};

fn node_key(byte: u8) -> NodePublic {
    NodePublic::from_bytes([byte; 32])
}

fn self_node() -> Node {
    Node {
        id: 1,
        stable_id: "self-1".to_string(),
        name: "zero-host.tail1234.ts.net.".to_string(),
        key: node_key(0x01),
        addresses: vec![
            "100.64.0.1/32".to_string(),
            "fd7a:115c:a1e0::1/128".to_string(),
        ],
        derp: "127.3.3.40:7".to_string(),
        ..Node::default()
    }
}

fn peer(id: i64, key_byte: u8) -> Node {
    Node {
        id,
        name: format!("peer{id}.tail1234.ts.net."),
        key: node_key(key_byte),
        addresses: vec![format!("100.64.0.{id}/32")],
        ..Node::default()
    }
}

fn filter_rule(src: &str) -> FilterRule {
    FilterRule {
        src_ips: vec![src.to_string()],
        ..FilterRule::default()
    }
}

#[test]
fn keepalive_and_missing_self_node_enforcement() {
    let mut nm = NetMap::new();
    let ping = PingRequest {
        url: "https://controlplane.tailscale.com/ping".to_string(),
        url_is_noise: true,
        ..PingRequest::default()
    };
    let ka_delta = nm
        .apply(MapResponse {
            keep_alive: true,
            ping_request: Some(ping.clone()),
            ..MapResponse::default()
        })
        .expect("keepalive before self node is allowed");
    assert!(!ka_delta.self_changed);
    assert_eq!(ka_delta.ping_request, Some(ping));
    assert!(nm.self_node().is_none());

    let err = nm
        .apply(MapResponse::default())
        .expect_err("missing self node");
    assert_eq!(err, NetMapError::MissingSelfNode);
}

#[test]
fn node_normalization_and_basic_accessors() {
    let mut nm = NetMap::new();
    let mut p2 = peer(2, 0x02);
    p2.allowed_ips = Some(vec!["0.0.0.0/0".to_string()]);
    p2.unsigned_peer_api_only = true;
    p2.home_derp = 3;
    p2.derp = "127.3.3.40:9".to_string();

    let delta = nm
        .apply(MapResponse {
            node: Some(self_node()),
            peers: Some(vec![p2]),
            domain: Some("tail1234.ts.net".to_string()),
            dns_config: Some(DnsConfig {
                proxied: true,
                ..DnsConfig::default()
            }),
            ..MapResponse::default()
        })
        .expect("initial apply");

    assert!(delta.self_changed);
    assert!(delta.peers_changed);
    assert!(delta.dns_changed);

    let me = nm.self_node().expect("self node");
    assert_eq!(me.home_derp, 7);
    assert_eq!(me.allowed_ips.as_ref(), Some(&me.addresses));
    assert_eq!(
        nm.self_addresses(),
        vec![
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            IpAddr::V6("fd7a:115c:a1e0::1".parse::<Ipv6Addr>().unwrap()),
        ]
    );
    assert_eq!(nm.magic_dns_suffix().as_deref(), Some("tail1234.ts.net"));
    assert_eq!(nm.dns_config().map(|d| d.proxied), Some(true));

    let fetched = nm.peer_by_id(2).expect("peer 2");
    assert_eq!(fetched.home_derp, 3);
    assert_eq!(fetched.allowed_ips.as_ref(), Some(&fetched.addresses));
    assert_eq!(nm.peer_by_key(&node_key(0x02)).map(|p| p.id), Some(2));
    assert_eq!(nm.peers().len(), 1);
}

#[test]
fn peer_delta_ordering_and_full_replace_precedence() {
    let mut nm = NetMap::new();
    nm.apply(MapResponse {
        node: Some(self_node()),
        peers: Some(vec![peer(2, 0x02), peer(3, 0x03)]),
        ..MapResponse::default()
    })
    .expect("init");

    // Full Peers replaces everything and ignores PeersRemoved/PeersChanged/Patch in same message.
    nm.apply(MapResponse {
        peers: Some(vec![peer(4, 0x04)]),
        peers_removed: vec![4],
        peers_changed: vec![peer(5, 0x05)],
        online_change: BTreeMap::from([(4, false)]),
        ..MapResponse::default()
    })
    .expect("full replace");
    assert_eq!(nm.peers().len(), 1);
    assert!(nm.peer_by_id(4).is_some());
    assert_eq!(nm.peer_by_id(4).unwrap().online, None);
    assert!(nm.peer_by_id(5).is_none());

    // Incremental delta: remove 4, upsert 4 + 6, seen/online changes, then patch 4 and unknown 99.
    let new_disco = DiscoPublic::from_bytes([0xaa; 32]);
    let delta = nm
        .apply(MapResponse {
            peers_removed: vec![4],
            peers_changed: vec![peer(4, 0x44), peer(6, 0x06)],
            peer_seen_change: BTreeMap::from([(4, true), (6, false)]),
            online_change: BTreeMap::from([(4, true), (6, false)]),
            peers_changed_patch: vec![
                PeerChange {
                    node_id: 4,
                    derp_region: 12,
                    cap: 151,
                    endpoints: Some(vec!["198.51.100.4:41641".to_string()]),
                    disco_key: Some(new_disco),
                    ..PeerChange::default()
                },
                PeerChange {
                    node_id: 99,
                    derp_region: 5,
                    ..PeerChange::default()
                },
            ],
            ..MapResponse::default()
        })
        .expect("incremental delta");

    assert!(delta.peers_changed);
    assert!(nm.peer_by_id(99).is_none());

    let p4 = nm.peer_by_id(4).expect("peer 4");
    assert_eq!(p4.key, node_key(0x44));
    assert_eq!(p4.home_derp, 12);
    assert_eq!(p4.cap, 151);
    assert_eq!(p4.endpoints, vec!["198.51.100.4:41641"]);
    assert_eq!(p4.disco_key, Some(new_disco));
    assert_eq!(p4.online, Some(true));
    assert!(p4.last_seen.is_some());

    let p6 = nm.peer_by_id(6).expect("peer 6");
    assert_eq!(p6.online, Some(false));
    assert_eq!(p6.last_seen, None);

    // Clear last_seen via peer_seen_change=false.
    nm.apply(MapResponse {
        peer_seen_change: BTreeMap::from([(4, false)]),
        ..MapResponse::default()
    })
    .expect("clear last_seen");
    assert_eq!(nm.peer_by_id(4).unwrap().last_seen, None);
}

#[test]
fn derp_map_merge_preserves_omitted_sections_and_drops_null_regions() {
    let mut nm = NetMap::new();
    let region1 = DerpRegion {
        region_id: 1,
        region_code: "nyc".to_string(),
        ..DerpRegion::default()
    };
    let mut initial_regions = BTreeMap::new();
    initial_regions.insert(1, Some(region1.clone()));
    initial_regions.insert(2, None);

    nm.apply(MapResponse {
        node: Some(self_node()),
        derp_map: Some(DerpMap {
            home_params: Some(HomeParams {
                region_score: BTreeMap::from([(1, 0.8)]),
            }),
            regions: Some(initial_regions),
            omit_default_regions: false,
        }),
        ..MapResponse::default()
    })
    .expect("init derp");

    let regions = nm.derp_map().regions.as_ref().expect("regions");
    assert_eq!(regions.len(), 1);
    assert!(regions.contains_key(&1));
    assert!(!regions.contains_key(&2));

    // Update HomeParams only (Regions == None keeps old regions).
    nm.apply(MapResponse {
        derp_map: Some(DerpMap {
            home_params: Some(HomeParams {
                region_score: BTreeMap::from([(1, 0.5)]),
            }),
            regions: None,
            omit_default_regions: false,
        }),
        ..MapResponse::default()
    })
    .expect("update home params");

    assert_eq!(nm.derp_map().regions.as_ref().map(BTreeMap::len), Some(1));
    assert_eq!(
        nm.derp_map()
            .home_params
            .as_ref()
            .and_then(|hp| hp.region_score.get(&1)),
        Some(&0.5)
    );

    // Update Regions only (HomeParams == None keeps old HomeParams).
    let region3 = DerpRegion {
        region_id: 3,
        region_code: "sfo".to_string(),
        ..DerpRegion::default()
    };
    nm.apply(MapResponse {
        derp_map: Some(DerpMap {
            home_params: None,
            regions: Some(BTreeMap::from([(3, Some(region3))])),
            omit_default_regions: true,
        }),
        ..MapResponse::default()
    })
    .expect("update regions");

    assert!(nm.derp_map().home_params.is_some());
    assert!(nm.derp_map().omit_default_regions);
    let updated_regions = nm.derp_map().regions.as_ref().expect("updated regions");
    assert_eq!(updated_regions.len(), 1);
    assert!(updated_regions.contains_key(&3));
}

#[test]
fn packet_filter_merge_sorting_deletion_and_wildcard_clear() {
    let mut nm = NetMap::new();
    nm.apply(MapResponse {
        node: Some(self_node()),
        ..MapResponse::default()
    })
    .expect("init");
    assert_eq!(nm.effective_packet_filter(), None);

    // Explicit empty PacketFilter => Some(empty) (deny all).
    nm.apply(MapResponse {
        packet_filter: Some(Vec::new()),
        ..MapResponse::default()
    })
    .expect("empty packet filter");
    assert_eq!(nm.effective_packet_filter(), Some(Vec::new()));

    // Set base + named filters and verify key-sorted concatenation: "a", "base", "z".
    nm.apply(MapResponse {
        packet_filter: Some(vec![filter_rule("100.64.0.2")]),
        packet_filters: Some(BTreeMap::from([
            ("z".to_string(), Some(vec![filter_rule("100.64.0.9")])),
            ("a".to_string(), Some(vec![filter_rule("100.64.0.1")])),
        ])),
        ..MapResponse::default()
    })
    .expect("add filters");
    let srcs: Vec<&str> = nm
        .effective_packet_filter()
        .expect("has filter")
        .into_iter()
        .map(|r| r.src_ips[0].as_str())
        .collect();
    assert_eq!(srcs, vec!["100.64.0.1", "100.64.0.2", "100.64.0.9"]);

    // Delete single key "a".
    nm.apply(MapResponse {
        packet_filters: Some(BTreeMap::from([("a".to_string(), None)])),
        ..MapResponse::default()
    })
    .expect("delete a");
    let srcs: Vec<&str> = nm
        .effective_packet_filter()
        .expect("has filter")
        .into_iter()
        .map(|r| r.src_ips[0].as_str())
        .collect();
    assert_eq!(srcs, vec!["100.64.0.2", "100.64.0.9"]);

    // Wildcard "*" -> None clears everything.
    nm.apply(MapResponse {
        packet_filters: Some(BTreeMap::from([("*".to_string(), None)])),
        ..MapResponse::default()
    })
    .expect("wildcard clear");
    assert_eq!(nm.effective_packet_filter(), Some(Vec::new()));
}
