use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tailscale::dns::{
    is_magic_dns_address, DnsDecision, MagicDnsTable, MAGIC_DNS_IPV4, MAGIC_DNS_IPV6,
};
use tailscale::key::NodePrivate;
use tailscale::netmap::NetMap;
use tailscale::tailcfg::{DnsConfig, DnsRecord, DnsResolver, Hostinfo, MapResponse, Node, Service};

fn build_dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in name.trim_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    out
}

fn response_rcode(resp: &[u8]) -> u16 {
    u16::from_be_bytes([resp[2], resp[3]]) & 0x000F
}

fn response_ancount(resp: &[u8]) -> u16 {
    u16::from_be_bytes([resp[6], resp[7]])
}

fn make_sample_netmap(want_peer_aaaa: bool) -> NetMap {
    let mut cap_map = BTreeMap::new();
    if want_peer_aaaa {
        cap_map.insert("magicdns-peer-aaaa".to_string(), vec![]);
    }

    let self_node = Node {
        id: 1,
        name: "laptop.example.ts.net.".to_string(),
        key: NodePrivate::generate().public(),
        addresses: vec![
            "100.64.0.1/32".to_string(),
            "fd7a:115c:a1e0::1/128".to_string(),
        ],
        cap_map,
        ..Node::default()
    };

    let peer_alice = Node {
        id: 2,
        name: "alice.example.ts.net.".to_string(),
        key: NodePrivate::generate().public(),
        addresses: vec![
            "100.64.0.2/32".to_string(),
            "fd7a:115c:a1e0::2/128".to_string(),
        ],
        ..Node::default()
    };

    let peer_exit = Node {
        id: 3,
        stable_id: "exit-node-1".to_string(),
        name: "exit.example.ts.net.".to_string(),
        key: NodePrivate::generate().public(),
        addresses: vec![
            "100.64.0.3/32".to_string(),
            "fd7a:115c:a1e0::3/128".to_string(),
        ],
        cap: 100,
        hostinfo: Some(Hostinfo {
            services: vec![
                Service {
                    proto: "peerapi4".to_string(),
                    port: 41642,
                    description: String::new(),
                },
                Service {
                    proto: "peerapi6".to_string(),
                    port: 41643,
                    description: String::new(),
                },
            ],
            ..Hostinfo::default()
        }),
        ..Node::default()
    };

    let mut routes = BTreeMap::new();
    routes.insert(
        "corp.internal".to_string(),
        vec![DnsResolver {
            addr: "10.0.0.53".to_string(),
            ..DnsResolver::default()
        }],
    );
    routes.insert("localonly.internal".to_string(), vec![]);

    let dns_config = DnsConfig {
        proxied: true,
        domains: vec!["example.ts.net".to_string()],
        resolvers: vec![DnsResolver {
            addr: "1.1.1.1".to_string(),
            ..DnsResolver::default()
        }],
        routes,
        extra_records: vec![
            DnsRecord {
                name: "app.example.ts.net.".to_string(),
                record_type: "A".to_string(),
                value: "100.64.1.50".to_string(),
            },
            DnsRecord {
                name: "app.example.ts.net.".to_string(),
                record_type: "AAAA".to_string(),
                value: "fd7a:115c:a1e0::50".to_string(),
            },
            DnsRecord {
                name: "app.example.ts.net.".to_string(),
                record_type: "TXT".to_string(),
                value: "ignored".to_string(),
            },
        ],
        ..DnsConfig::default()
    };

    let mut nm = NetMap::new();
    nm.apply(MapResponse {
        node: Some(self_node),
        peers: Some(vec![peer_alice, peer_exit]),
        dns_config: Some(dns_config),
        ..MapResponse::default()
    })
    .unwrap();
    nm
}

#[test]
fn magic_dns_addresses_and_host_lookup() {
    assert!(is_magic_dns_address(IpAddr::V4(MAGIC_DNS_IPV4)));
    assert!(is_magic_dns_address(IpAddr::V6(MAGIC_DNS_IPV6)));
    assert!(!MagicDnsTable::is_magic_dns_address(IpAddr::V4(
        Ipv4Addr::new(100, 64, 0, 1)
    )));

    // Without magicdns-peer-aaaa, dual-stack peers drop AAAA.
    let nm_no_aaaa = make_sample_netmap(false);
    let table = MagicDnsTable::from_netmap(&nm_no_aaaa, None);
    assert_eq!(table.magic_dns_suffix(), Some("example.ts.net"));
    assert_eq!(
        table.resolve_name("alice"),
        Some(vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2))])
    );
    assert_eq!(
        table.resolve_name("app.example.ts.net"),
        Some(vec![
            IpAddr::V4(Ipv4Addr::new(100, 64, 1, 50)),
            IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x50)),
        ])
    );

    // With magicdns-peer-aaaa, both A and AAAA are returned.
    let nm_aaaa = make_sample_netmap(true);
    let table_aaaa = MagicDnsTable::from_netmap(&nm_aaaa, None);
    assert_eq!(
        table_aaaa.resolve_name("ALICE.EXAMPLE.TS.NET."),
        Some(vec![
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)),
            IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 2)),
        ])
    );
}

#[test]
fn wire_queries_answer_a_aaaa_ptr_nxdomain_notimp_and_split_dns() {
    let nm = make_sample_netmap(false);
    let table = MagicDnsTable::from_netmap(&nm, None);

    // A query for alice -> NOERROR with 1 answer containing 100.64.0.2.
    let q_a = build_dns_query(0x1234, "alice.example.ts.net", 1);
    let DnsDecision::Answered(resp_a) = table.handle_query(&q_a).unwrap() else {
        panic!("expected local answer");
    };
    assert_eq!(response_rcode(&resp_a), 0);
    assert_eq!(response_ancount(&resp_a), 1);
    assert_eq!(&resp_a[resp_a.len() - 4..], &[100, 64, 0, 2]);

    // AAAA query for alice (no AAAA since peer-aaaa disabled) -> NOERROR with 0 answers.
    let q_aaaa = build_dns_query(0x1235, "alice.example.ts.net", 28);
    let DnsDecision::Answered(resp_aaaa) = table.handle_query(&q_aaaa).unwrap() else {
        panic!("expected empty NOERROR answer");
    };
    assert_eq!(response_rcode(&resp_aaaa), 0);
    assert_eq!(response_ancount(&resp_aaaa), 0);

    // PTR query for 100.64.0.2 -> alice.example.ts.net.
    let q_ptr = build_dns_query(0x1236, "2.0.64.100.in-addr.arpa", 12);
    let DnsDecision::Answered(resp_ptr) = table.handle_query(&q_ptr).unwrap() else {
        panic!("expected local PTR answer");
    };
    assert_eq!(response_rcode(&resp_ptr), 0);
    assert_eq!(response_ancount(&resp_ptr), 1);
    assert_eq!(
        table.resolve_ptr(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2))),
        Some("alice.example.ts.net.")
    );

    // IPv6 PTR lookup for fd7a:115c:a1e0::2.
    let q_ptr6 = build_dns_query(
        0x1237,
        "2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa",
        12,
    );
    let DnsDecision::Answered(resp_ptr6) = table.handle_query(&q_ptr6).unwrap() else {
        panic!("expected local IPv6 PTR answer");
    };
    assert_eq!(response_rcode(&resp_ptr6), 0);
    assert_eq!(response_ancount(&resp_ptr6), 1);

    // Unknown Tailscale host -> NXDOMAIN.
    let q_missing = build_dns_query(0x1238, "ghost.example.ts.net", 1);
    let DnsDecision::Answered(resp_missing) = table.handle_query(&q_missing).unwrap() else {
        panic!("expected NXDOMAIN");
    };
    assert_eq!(response_rcode(&resp_missing), 3);

    // .onion -> NXDOMAIN; NS/SOA/AXFR/HINFO -> NOTIMP.
    let q_onion = build_dns_query(0x1239, "example.onion", 1);
    let DnsDecision::Answered(resp_onion) = table.handle_query(&q_onion).unwrap() else {
        panic!("expected NXDOMAIN for .onion");
    };
    assert_eq!(response_rcode(&resp_onion), 3);

    for qtype in [2u16, 6, 13, 252] {
        let q = build_dns_query(0x1240, "alice.example.ts.net", qtype);
        let DnsDecision::Answered(resp) = table.handle_query(&q).unwrap() else {
            panic!("expected NOTIMP for qtype {qtype}");
        };
        assert_eq!(response_rcode(&resp), 4);
    }

    // Split DNS forwarding vs empty-route local NXDOMAIN.
    let q_corp = build_dns_query(0x1241, "db.corp.internal", 1);
    let DnsDecision::Forward(corp_resolvers) = table.handle_query(&q_corp).unwrap() else {
        panic!("expected split DNS forward");
    };
    assert_eq!(corp_resolvers.len(), 1);
    assert_eq!(corp_resolvers[0].addr, "10.0.0.53");

    let q_localonly = build_dns_query(0x1242, "foo.localonly.internal", 1);
    let DnsDecision::Answered(resp_lo) = table.handle_query(&q_localonly).unwrap() else {
        panic!("expected local NXDOMAIN for empty route");
    };
    assert_eq!(response_rcode(&resp_lo), 3);
}

#[test]
fn exit_node_doh_resolver_selected_for_external_queries() {
    let nm = make_sample_netmap(false);
    let table = MagicDnsTable::from_netmap(&nm, Some(3));

    let q_ext = build_dns_query(0x9999, "www.rust-lang.org", 1);
    let DnsDecision::Forward(resolvers) = table.handle_query(&q_ext).unwrap() else {
        panic!("expected forward decision");
    };
    assert_eq!(resolvers.len(), 1);
    assert_eq!(resolvers[0].addr, "http://100.64.0.3:41642/dns-query");
}
