#![cfg(feature = "udp")]

use std::collections::BTreeMap;
use std::time::Duration;

use zero_config::{
    DnsAnswerConfig, DnsConfig, DnsDispatchRuleConfig, DnsServerConfig, RuleConditionConfig,
};
use zero_traits::IpAddress;

#[tokio::test]
async fn dispatch_queries_only_the_selected_backend() {
    let selected = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind selected DNS backend");
    let selected_port = selected.local_addr().unwrap().port();
    let selected_task = tokio::spawn(async move {
        for _ in 0..2 {
            let mut query = [0_u8; 512];
            let (size, peer) = selected.recv_from(&mut query).await.expect("receive query");
            let response = zero_dns::udp::build_dns_response(
                &query[..size],
                &[IpAddress::V4([203, 0, 113, 33])],
            );
            selected
                .send_to(&response, peer)
                .await
                .expect("send selected response");
        }
    });

    let unrelated = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind unrelated DNS backend");
    let unrelated_port = unrelated.local_addr().unwrap().port();
    let unrelated_task = tokio::spawn(async move {
        let mut query = [0_u8; 512];
        tokio::time::timeout(Duration::from_millis(500), unrelated.recv_from(&mut query))
            .await
            .is_ok()
    });

    let config = DnsConfig {
        servers: BTreeMap::from([
            (
                "private".to_owned(),
                DnsServerConfig::Udp {
                    host: "127.0.0.1".to_owned(),
                    port: selected_port,
                    bootstrap: Vec::new(),
                    detour: None,
                },
            ),
            (
                "public".to_owned(),
                DnsServerConfig::Udp {
                    host: "127.0.0.1".to_owned(),
                    port: unrelated_port,
                    bootstrap: Vec::new(),
                    detour: None,
                },
            ),
        ]),
        default_server: "public".to_owned(),
        dispatch: vec![DnsDispatchRuleConfig {
            condition: RuleConditionConfig::Domain {
                values: vec!["internal.example".to_owned()],
            },
            server: "private".to_owned(),
            rcode: None,
        }],
        hosts: Default::default(),
        cache: None,
        reverse_mapping: None,
        answer: DnsAnswerConfig::Real,
        policy: Default::default(),
    };
    let dns = zero_dns::DnsSystem::build(Some(&config)).expect("build DNS system");

    let addresses = dns
        .resolve_real("api.internal.example")
        .await
        .expect("resolve through selected backend");
    assert_eq!(addresses, vec![IpAddress::V4([203, 0, 113, 33])]);
    selected_task.await.expect("selected backend task");
    assert!(
        !unrelated_task.await.expect("unrelated backend task"),
        "DNS query leaked to an unrelated backend"
    );
}

#[tokio::test]
async fn dns_hosts_rcode_and_edns0_client_subnet_work_end_to_end() {
    let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind upstream DNS backend");
    let upstream_port = upstream.local_addr().unwrap().port();
    let captured_ecs = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let captured_ecs_server = std::sync::Arc::clone(&captured_ecs);
    let server_task = tokio::spawn(async move {
        for _ in 0..2 {
            let mut query = [0_u8; 512];
            let Ok(Ok((size, peer))) =
                tokio::time::timeout(Duration::from_secs(2), upstream.recv_from(&mut query)).await
            else {
                break;
            };
            captured_ecs_server
                .lock()
                .await
                .push(query[..size].to_vec());
            let response = zero_dns::udp::build_dns_response(
                &query[..size],
                &[IpAddress::V4([198, 51, 100, 77])],
            );
            upstream.send_to(&response, peer).await.unwrap();
        }
    });

    let config = DnsConfig {
        servers: BTreeMap::from([(
            "primary".to_owned(),
            DnsServerConfig::Udp {
                host: "127.0.0.1".to_owned(),
                port: upstream_port,
                bootstrap: Vec::new(),
                detour: None,
            },
        )]),
        default_server: "primary".to_owned(),
        dispatch: vec![
            DnsDispatchRuleConfig {
                condition: RuleConditionConfig::Domain {
                    values: vec!["ads.example".to_owned()],
                },
                server: String::new(),
                rcode: Some(zero_config::DnsRcodeConfig::NxDomain),
            },
            DnsDispatchRuleConfig {
                condition: RuleConditionConfig::Domain {
                    values: vec!["refused.example".to_owned()],
                },
                server: String::new(),
                rcode: Some(zero_config::DnsRcodeConfig::Refused),
            },
        ],
        hosts: BTreeMap::from([(
            "Static.Local.".to_owned(),
            vec!["192.168.50.10".parse().unwrap()],
        )]),
        cache: None,
        reverse_mapping: None,
        answer: DnsAnswerConfig::FakeIp {
            cidr: "198.18.0.0/15".to_owned(),
            ipv6_cidr: None,
            ttl_seconds: 60,
            max_entries: None,
            exclude_domains: Vec::new(),
        },
        policy: zero_config::DnsPolicyConfig {
            client_subnet: Some("203.0.113.42/24".parse().unwrap()),
            ..Default::default()
        },
    };
    let dns = zero_dns::DnsSystem::build(Some(&config)).expect("build DNS system");

    // 1. Static hosts override both internal resolve and wire UDP queries (even with Fake-IP enabled).
    let host_ips = dns
        .resolve_real("static.local")
        .await
        .expect("resolve host");
    assert_eq!(host_ips, vec![IpAddress::V4([192, 168, 50, 10])]);
    let host_query = build_test_query("static.local", 1);
    let host_wire = dns.answer_udp_query(&host_query).await.unwrap();
    assert_eq!(host_wire[3] & 0x0f, 0, "expected NOERROR for static host");
    assert_eq!(u16::from_be_bytes([host_wire[6], host_wire[7]]), 1);

    // 2. Dispatch RCODE rules return NXDOMAIN / REFUSED even when Fake-IP is active.
    let nx_err = dns.resolve_real("tracker.ads.example").await.unwrap_err();
    assert_eq!(nx_err.kind(), std::io::ErrorKind::NotFound);
    let nx_query = build_test_query("tracker.ads.example", 1);
    let nx_wire = dns.answer_udp_query(&nx_query).await.unwrap();
    assert_eq!(nx_wire[3] & 0x0f, 3, "expected NXDOMAIN");

    let refused_err = dns.resolve_real("bad.refused.example").await.unwrap_err();
    assert_eq!(refused_err.kind(), std::io::ErrorKind::PermissionDenied);
    let refused_query = build_test_query("bad.refused.example", 1);
    let refused_wire = dns.answer_udp_query(&refused_query).await.unwrap();
    assert_eq!(refused_wire[3] & 0x0f, 5, "expected REFUSED");

    // 3. Upstream real query carries RFC 7871 EDNS0 Client Subnet option (203.0.113.0/24).
    let resolved = dns.resolve_real("cdn.example").await.unwrap();
    assert_eq!(resolved, vec![IpAddress::V4([198, 51, 100, 77])]);
    server_task.await.unwrap();

    let packets = captured_ecs.lock().await;
    assert!(!packets.is_empty(), "expected upstream DNS query");
    // Expected ECS option payload: code=0x0008, len=0x0007, family=0x0001, src=24, scope=0, addr=203.0.113
    let expected_ecs: &[u8] = &[0x00, 0x08, 0x00, 0x07, 0x00, 0x01, 24, 0, 203, 0, 113];
    assert!(
        packets.iter().all(|packet| packet
            .windows(expected_ecs.len())
            .any(|w| w == expected_ecs)),
        "outgoing DNS query must contain RFC 7871 ECS option for 203.0.113.0/24"
    );
}

fn build_test_query(domain: &str, qtype: u16) -> Vec<u8> {
    let mut query = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label in domain.trim_end_matches('.').split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&qtype.to_be_bytes());
    query.extend_from_slice(&1_u16.to_be_bytes());
    query
}
