#![cfg(feature = "udp")]

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use zero_config::{
    DnsAddressFamilyPolicy, DnsAnswerConfig, DnsCacheConfig, DnsConfig, DnsDispatchRuleConfig,
    DnsPolicyConfig, DnsRcodeConfig, DnsServerConfig, RuleConditionConfig,
};
use zero_dns::{DnsLookupRecordType, DnsQueryRole, DnsSelectionSource};
use zero_traits::IpAddress;

fn udp_server(port: u16, detour: Option<&str>) -> DnsServerConfig {
    DnsServerConfig::Udp {
        host: "127.0.0.1".to_owned(),
        port,
        bootstrap: Vec::new(),
        detour: detour.map(str::to_owned),
    }
}

async fn spawn_udp_responder(
    count: usize,
    answers: Vec<IpAddress>,
    rcode: Option<u8>,
) -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind mock DNS UDP socket");
    let port = socket.local_addr().unwrap().port();
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = seen.clone();
    let task = tokio::spawn(async move {
        for _ in 0..count {
            let mut request = [0_u8; 512];
            let Ok(Ok((size, peer))) =
                tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut request)).await
            else {
                break;
            };
            counter.fetch_add(1, Ordering::AcqRel);
            let mut response = zero_dns::udp::build_dns_response(&request[..size], &answers);
            if let Some(code) = rcode {
                response[3] = (response[3] & 0xF0) | (code & 0x0F);
            }
            socket
                .send_to(&response, peer)
                .await
                .expect("send DNS response");
        }
    });
    (port, seen, task)
}

#[tokio::test]
async fn resolve_traced_distinguishes_cache_miss_cache_hit_and_record_types() {
    let v4 = IpAddress::V4([198, 51, 100, 10]);
    let v6 = IpAddress::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10]);
    let (port, seen, task) = spawn_udp_responder(2, vec![v4, v6], None).await;

    let dns = zero_dns::DnsSystem::build(Some(&DnsConfig {
        servers: BTreeMap::from([("primary".to_owned(), udp_server(port, None))]),
        default_server: "primary".to_owned(),
        dispatch: Vec::new(),
        hosts: BTreeMap::new(),
        cache: Some(DnsCacheConfig {
            max_entries: 32,
            max_ttl_seconds: Some(60),
        }),
        reverse_mapping: None,
        answer: DnsAnswerConfig::Real,
        policy: DnsPolicyConfig {
            address_family: DnsAddressFamilyPolicy::PreferIpv4,
            ..Default::default()
        },
    }))
    .expect("build DNS system");

    // 1. Query A only: misses cache and queries upstream once.
    let miss_a = dns
        .resolve_traced(
            "dual.example",
            DnsQueryRole::Default,
            Some(DnsLookupRecordType::A),
        )
        .await
        .expect("traced A lookup");
    assert!(!miss_a.cache_hit);
    assert_eq!(miss_a.selection_source, DnsSelectionSource::Default);
    assert_eq!(miss_a.matched_dispatch_index, None);
    assert_eq!(miss_a.selected_server.as_deref(), Some("primary"));
    assert_eq!(miss_a.effective_outbound.as_deref(), Some("direct"));
    assert!(!miss_a.fallback_used);
    assert_eq!(miss_a.resolved_addresses, vec![v4]);
    assert_eq!(miss_a.attempts.len(), 1);
    assert_eq!(miss_a.attempts[0].query_type, Some("A"));
    assert!(miss_a.attempts[0].success);
    assert_eq!(miss_a.error, None);

    // 2. Repeat A only: hits cache, returns empty attempts, keeps server/outbound attribution.
    let hit_a = dns
        .resolve_traced(
            "dual.example",
            DnsQueryRole::Default,
            Some(DnsLookupRecordType::A),
        )
        .await
        .expect("cached A lookup");
    assert!(hit_a.cache_hit);
    assert_eq!(hit_a.selection_source, DnsSelectionSource::Default);
    assert_eq!(hit_a.selected_server.as_deref(), Some("primary"));
    assert_eq!(hit_a.effective_outbound.as_deref(), Some("direct"));
    assert_eq!(hit_a.resolved_addresses, vec![v4]);
    assert!(hit_a.attempts.is_empty());

    // 3. Query BOTH: A hits cache, AAAA queries upstream => cache_hit is false and only AAAA attempt is recorded.
    let mixed_both = dns
        .resolve_traced(
            "dual.example",
            DnsQueryRole::Default,
            Some(DnsLookupRecordType::Both),
        )
        .await
        .expect("mixed BOTH lookup");
    assert!(!mixed_both.cache_hit);
    assert_eq!(mixed_both.resolved_addresses, vec![v4, v6]);
    assert_eq!(mixed_both.attempts.len(), 1);
    assert_eq!(mixed_both.attempts[0].query_type, Some("AAAA"));

    // 4. Repeat BOTH: both A and AAAA hit cache.
    let hit_both = dns
        .resolve_traced(
            "dual.example",
            DnsQueryRole::Default,
            Some(DnsLookupRecordType::Both),
        )
        .await
        .expect("cached BOTH lookup");
    assert!(hit_both.cache_hit);
    assert_eq!(hit_both.resolved_addresses, vec![v4, v6]);
    assert!(hit_both.attempts.is_empty());

    assert_eq!(seen.load(Ordering::Acquire), 2);
    task.await.unwrap();
}

#[tokio::test]
async fn resolve_traced_reports_hosts_dispatch_synthetic_rcode_default_fallback_and_fake_ip() {
    let v4_dispatch = IpAddress::V4([10, 20, 30, 40]);
    let v4_fallback = IpAddress::V4([198, 51, 100, 99]);
    let (dispatch_port, _, dispatch_task) = spawn_udp_responder(1, vec![v4_dispatch], None).await;
    let dead_primary = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind silent primary socket");
    let dead_primary_port = dead_primary.local_addr().unwrap().port();
    let (fallback_port, _, fallback_task) = spawn_udp_responder(1, vec![v4_fallback], None).await;

    let dns = zero_dns::DnsSystem::build(Some(&DnsConfig {
        servers: BTreeMap::from([
            ("primary".to_owned(), udp_server(dead_primary_port, None)),
            ("fallback".to_owned(), udp_server(fallback_port, None)),
            ("corp".to_owned(), udp_server(dispatch_port, None)),
        ]),
        default_server: "primary".to_owned(),
        dispatch: vec![
            DnsDispatchRuleConfig {
                condition: RuleConditionConfig::Domain {
                    values: vec!["blocked.example".to_owned()],
                },
                server: String::new(),
                rcode: Some(DnsRcodeConfig::NxDomain),
            },
            DnsDispatchRuleConfig {
                condition: RuleConditionConfig::Domain {
                    values: vec!["corp.internal".to_owned()],
                },
                server: "corp".to_owned(),
                rcode: None,
            },
        ],
        hosts: BTreeMap::from([(
            "static.example".to_owned(),
            vec![IpAddr::from([192, 0, 2, 7])],
        )]),
        cache: None,
        reverse_mapping: None,
        answer: DnsAnswerConfig::Real,
        policy: DnsPolicyConfig {
            timeout_ms: 80,
            fallback_servers: vec!["fallback".to_owned()],
            address_family: DnsAddressFamilyPolicy::Ipv4Only,
            ..Default::default()
        },
    }))
    .expect("build DNS system");

    // Hosts hit.
    let hosts = dns
        .resolve_traced("static.example", DnsQueryRole::Default, None)
        .await
        .expect("hosts trace");
    assert_eq!(hosts.selection_source, DnsSelectionSource::Hosts);
    assert_eq!(hosts.matched_dispatch_index, None);
    assert_eq!(hosts.selected_server, None);
    assert_eq!(
        hosts.resolved_addresses,
        vec![IpAddress::V4([192, 0, 2, 7])]
    );
    assert!(hosts.attempts.is_empty());

    // Synthetic RCODE hit at dispatch[0].
    let synthetic = dns
        .resolve_traced("blocked.example", DnsQueryRole::Default, None)
        .await
        .expect("synthetic rcode trace");
    assert_eq!(
        synthetic.selection_source,
        DnsSelectionSource::SyntheticRcode
    );
    assert_eq!(synthetic.matched_dispatch_index, Some(0));
    assert_eq!(synthetic.error_code, Some("nxdomain"));
    assert!(synthetic.error.is_some());
    assert!(synthetic.attempts.is_empty());

    // Explicit dispatch[1] hit.
    let dispatched = dns
        .resolve_traced("api.corp.internal", DnsQueryRole::Default, None)
        .await
        .expect("dispatch trace");
    assert_eq!(dispatched.selection_source, DnsSelectionSource::Dispatch);
    assert_eq!(dispatched.matched_dispatch_index, Some(1));
    assert_eq!(dispatched.selected_server.as_deref(), Some("corp"));
    assert_eq!(dispatched.effective_outbound.as_deref(), Some("direct"));
    assert!(!dispatched.fallback_used);
    assert_eq!(dispatched.resolved_addresses, vec![v4_dispatch]);
    assert_eq!(dispatched.attempts.len(), 1);
    assert_eq!(dispatched.attempts[0].server_tag, "corp");

    // Default server times out and falls back to fallback_servers[0].
    let fallback = dns
        .resolve_traced("public.example", DnsQueryRole::Default, None)
        .await
        .expect("fallback trace");
    assert_eq!(fallback.selection_source, DnsSelectionSource::Default);
    assert_eq!(fallback.matched_dispatch_index, None);
    assert_eq!(fallback.selected_server.as_deref(), Some("fallback"));
    assert_eq!(fallback.effective_outbound.as_deref(), Some("direct"));
    assert!(fallback.fallback_used);
    assert_eq!(fallback.resolved_addresses, vec![v4_fallback]);
    assert_eq!(fallback.attempts.len(), 2);
    assert_eq!(fallback.attempts[0].server_tag, "primary");
    assert!(!fallback.attempts[0].success);
    assert_eq!(fallback.attempts[1].server_tag, "fallback");
    assert!(fallback.attempts[1].success);

    drop(dead_primary);
    dispatch_task.await.unwrap();
    fallback_task.await.unwrap();

    // Fake-IP attribution.
    let fake_dns = zero_dns::DnsSystem::build(Some(&DnsConfig {
        servers: BTreeMap::from([("primary".to_owned(), udp_server(9, None))]),
        default_server: "primary".to_owned(),
        dispatch: Vec::new(),
        hosts: BTreeMap::new(),
        cache: None,
        reverse_mapping: None,
        answer: DnsAnswerConfig::FakeIp {
            cidr: "198.18.0.0/24".to_owned(),
            ipv6_cidr: None,
            ttl_seconds: 60,
            max_entries: Some(16),
            exclude_domains: Vec::new(),
        },
        policy: DnsPolicyConfig::default(),
    }))
    .expect("build fake-ip DNS");
    let fake = fake_dns
        .resolve_traced(
            "fake.example",
            DnsQueryRole::Default,
            Some(DnsLookupRecordType::A),
        )
        .await
        .expect("fake-ip trace");
    assert_eq!(fake.selection_source, DnsSelectionSource::FakeIp);
    assert_eq!(fake.resolved_addresses.len(), 1);
    assert!(!fake.cache_hit);
    assert!(fake.attempts.is_empty());
}

#[tokio::test]
async fn explicit_dispatch_failure_does_not_leak_to_global_fallback_and_preserves_evidence() {
    let silent_corp = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind silent corp DNS");
    let corp_port = silent_corp.local_addr().unwrap().port();
    let (public_port, public_seen, public_task) =
        spawn_udp_responder(1, vec![IpAddress::V4([1, 1, 1, 1])], None).await;
    let (nx_port, _, nx_task) = spawn_udp_responder(1, Vec::new(), Some(3)).await;

    let dns = zero_dns::DnsSystem::build(Some(&DnsConfig {
        servers: BTreeMap::from([
            ("public".to_owned(), udp_server(public_port, None)),
            ("corp".to_owned(), udp_server(corp_port, None)),
            ("nx".to_owned(), udp_server(nx_port, None)),
        ]),
        default_server: "public".to_owned(),
        dispatch: vec![
            DnsDispatchRuleConfig {
                condition: RuleConditionConfig::Domain {
                    values: vec!["corp.internal".to_owned()],
                },
                server: "corp".to_owned(),
                rcode: None,
            },
            DnsDispatchRuleConfig {
                condition: RuleConditionConfig::Domain {
                    values: vec!["missing.internal".to_owned()],
                },
                server: "nx".to_owned(),
                rcode: None,
            },
        ],
        hosts: BTreeMap::new(),
        cache: None,
        reverse_mapping: None,
        answer: DnsAnswerConfig::Real,
        policy: DnsPolicyConfig {
            timeout_ms: 80,
            fallback_servers: vec!["public".to_owned()],
            address_family: DnsAddressFamilyPolicy::Ipv4Only,
            ..Default::default()
        },
    }))
    .expect("build DNS system");

    // 1. Timeout on explicit dispatch[0]: must fail without touching global fallback `public`.
    let failed = dns
        .resolve_traced("db.corp.internal", DnsQueryRole::Default, None)
        .await
        .expect("traced timeout failure");
    assert_eq!(failed.selection_source, DnsSelectionSource::Dispatch);
    assert_eq!(failed.matched_dispatch_index, Some(0));
    assert_eq!(failed.selected_server.as_deref(), Some("corp"));
    assert_eq!(failed.effective_outbound.as_deref(), Some("direct"));
    assert!(!failed.fallback_used);
    assert_eq!(failed.error_code, Some("timed_out"));
    assert!(failed.error.is_some());
    assert_eq!(failed.attempts.len(), 1);
    assert_eq!(failed.attempts[0].server_tag, "corp");
    assert_eq!(failed.attempts[0].outbound, "direct");
    assert!(!failed.attempts[0].success);
    assert!(failed.attempts[0].failure_reason.is_some());
    assert_eq!(
        public_seen.load(Ordering::Acquire),
        0,
        "explicit dispatch failure must not fall back to global fallback_servers"
    );

    // 2. NXDOMAIN on explicit dispatch[1]: preserves attempt and reports `nxdomain`.
    let nx = dns
        .resolve_traced("ghost.missing.internal", DnsQueryRole::Default, None)
        .await
        .expect("traced nxdomain failure");
    assert_eq!(nx.selection_source, DnsSelectionSource::Dispatch);
    assert_eq!(nx.matched_dispatch_index, Some(1));
    assert_eq!(nx.selected_server.as_deref(), Some("nx"));
    assert_eq!(nx.error_code, Some("nxdomain"));
    assert_eq!(nx.attempts.len(), 1);
    assert_eq!(nx.attempts[0].server_tag, "nx");
    assert!(nx.attempts[0].success);

    drop(silent_corp);
    public_task.abort();
    nx_task.await.unwrap();
}
