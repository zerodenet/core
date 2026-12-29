#![cfg(feature = "udp")]

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zero_config::{
    DnsAddressFamilyPolicy, DnsAnswerConfig, DnsCacheConfig, DnsConfig, DnsPolicyConfig,
    DnsServerConfig,
};
use zero_traits::IpAddress;

#[path = "wire/address_family_support.rs"]
mod address_family_support;
use address_family_support::*;

#[derive(Debug, Clone)]
struct RecordingDnsConnector {
    calls: Arc<Mutex<Vec<(String, SocketAddr)>>>,
}

impl zero_dns::DnsOutboundConnector for RecordingDnsConnector {
    fn connect(
        &self,
        outbound: String,
        endpoint: SocketAddr,
    ) -> zero_dns::DnsOutboundConnectFuture {
        let calls = self.calls.clone();
        Box::pin(async move {
            calls.lock().unwrap().push((outbound, endpoint));
            zero_platform_tokio::TokioSocket::connect_addr(endpoint)
                .await
                .map(zero_platform_tokio::TcpRelayStream::from)
        })
    }
}

#[derive(Debug, Default)]
struct DatagramDnsConnector {
    calls: Mutex<Vec<(String, SocketAddr)>>,
}

impl zero_dns::DnsOutboundConnector for DatagramDnsConnector {
    fn connect(&self, _: String, _: SocketAddr) -> zero_dns::DnsOutboundConnectFuture {
        panic!("DNS-over-TCP should not be used for a complete UDP response")
    }

    fn exchange_datagram(
        &self,
        outbound: String,
        endpoint: SocketAddr,
        query: Vec<u8>,
    ) -> zero_dns::DnsOutboundDatagramFuture {
        self.calls.lock().unwrap().push((outbound, endpoint));
        Box::pin(async move {
            Ok(zero_dns::udp::build_dns_response(
                &query,
                &[IpAddress::V4([192, 0, 2, 54])],
            ))
        })
    }
}

fn query(domain: &str, query_type: u16, edns_size: Option<u16>) -> Vec<u8> {
    let mut query = vec![
        0x42,
        0x17,
        0x01,
        0x00,
        0x00,
        0x01,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        u8::from(edns_size.is_some()),
    ];
    for label in domain.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&query_type.to_be_bytes());
    query.extend_from_slice(&1_u16.to_be_bytes());
    if let Some(size) = edns_size {
        query.push(0);
        query.extend_from_slice(&41_u16.to_be_bytes());
        query.extend_from_slice(&size.to_be_bytes());
        query.extend_from_slice(&0_u32.to_be_bytes());
        query.extend_from_slice(&0_u16.to_be_bytes());
    }
    query
}

fn response_header(query: &[u8], answer_count: u16, rcode: u8, truncated: bool) -> Vec<u8> {
    zero_dns::udp::parse_dns_question(query).expect("parse question");
    let question_end = question_end(query);
    let mut response = Vec::new();
    response.extend_from_slice(&query[..2]);
    response.push(0x81 | if truncated { 0x02 } else { 0 });
    response.push(0x80 | rcode);
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&answer_count.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query[12..question_end]);
    response
}

fn question_end(message: &[u8]) -> usize {
    let mut offset = 12;
    while message[offset] != 0 {
        offset += usize::from(message[offset]) + 1;
    }
    offset + 5
}

fn append_record(response: &mut Vec<u8>, record_type: u16, ttl: u32, data: &[u8]) {
    response.extend_from_slice(&[0xc0, 0x0c]);
    response.extend_from_slice(&record_type.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&ttl.to_be_bytes());
    response.extend_from_slice(&(data.len() as u16).to_be_bytes());
    response.extend_from_slice(data);
}

fn config(port: u16, answer: DnsAnswerConfig) -> DnsConfig {
    DnsConfig {
        servers: BTreeMap::from([(
            "local".to_owned(),
            DnsServerConfig::Udp {
                host: "127.0.0.1".to_owned(),
                port,
                bootstrap: Vec::new(),
                detour: None,
            },
        )]),
        default_server: "local".to_owned(),
        dispatch: Vec::new(),
        hosts: Default::default(),
        cache: None,
        reverse_mapping: None,
        answer,
        policy: Default::default(),
    }
}

#[tokio::test]
async fn udp_server_detour_uses_dns_over_tcp_and_reports_outbound() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind DNS TCP server");
    let endpoint = listener.local_addr().expect("DNS TCP endpoint");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept DNS TCP");
        let size = stream.read_u16().await.expect("read DNS query size") as usize;
        let mut request = vec![0_u8; size];
        stream
            .read_exact(&mut request)
            .await
            .expect("read DNS query");
        let response =
            zero_dns::udp::build_dns_response(&request, &[IpAddress::V4([192, 0, 2, 53])]);
        stream
            .write_u16(response.len() as u16)
            .await
            .expect("write DNS response size");
        stream
            .write_all(&response)
            .await
            .expect("write DNS response");
    });

    let mut config = config(endpoint.port(), DnsAnswerConfig::Real);
    config.servers.insert(
        "local".to_owned(),
        DnsServerConfig::Udp {
            host: endpoint.ip().to_string(),
            port: endpoint.port(),
            bootstrap: Vec::new(),
            detour: Some("proxy".to_owned()),
        },
    );
    config.policy.node_server = Some("local".to_owned());
    let dns = zero_dns::DnsSystem::build(Some(&config)).expect("build detoured DNS");
    let calls = Arc::new(Mutex::new(Vec::new()));
    dns.set_outbound_connector(Arc::new(RecordingDnsConnector {
        calls: calls.clone(),
    }));

    assert_eq!(
        dns.resolve_real_type("detour.example", 1).await.unwrap(),
        vec![IpAddress::V4([192, 0, 2, 53])]
    );
    assert_eq!(
        calls.lock().unwrap().as_slice(),
        &[("proxy".to_owned(), endpoint)]
    );
    let attempts = dns.recent_query_attempts("detour.example", zero_dns::DnsQueryRole::Default, 1);
    assert_eq!(attempts[0].outbound, "proxy");
    server.await.unwrap();
}

#[tokio::test]
async fn udp_server_detour_uses_datagram_capability_when_available() {
    let endpoint: SocketAddr = "192.0.2.53:53".parse().unwrap();
    let mut config = config(endpoint.port(), DnsAnswerConfig::Real);
    config.servers.insert(
        "local".to_owned(),
        DnsServerConfig::Udp {
            host: endpoint.ip().to_string(),
            port: endpoint.port(),
            bootstrap: Vec::new(),
            detour: Some("wg".to_owned()),
        },
    );
    let dns = zero_dns::DnsSystem::build(Some(&config)).unwrap();
    let connector = Arc::new(DatagramDnsConnector::default());
    dns.set_outbound_connector(connector.clone());

    assert_eq!(
        dns.resolve_real_type("internal.example", 1).await.unwrap(),
        vec![IpAddress::V4([192, 0, 2, 54])]
    );
    assert_eq!(
        connector.calls.lock().unwrap().as_slice(),
        &[("wg".into(), endpoint)]
    );
}

#[tokio::test]
async fn address_resolution_queries_a_and_aaaa_independently() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind DNS");
    let port = socket.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut queries = Vec::new();
        for _ in 0..2 {
            let mut request = [0_u8; 4096];
            let (size, peer) = socket.recv_from(&mut request).await.unwrap();
            queries.push((request[..size].to_vec(), peer));
        }
        for (request, peer) in queries {
            let question = zero_dns::udp::parse_dns_question(&request).unwrap();
            let address = match question.query_type {
                1 => IpAddress::V4([192, 0, 2, 9]),
                28 => IpAddress::V6(Ipv4Addr::new(192, 0, 2, 9).to_ipv6_mapped().octets()),
                other => panic!("unexpected query type {other}"),
            };
            let response = zero_dns::udp::build_dns_response(&request, &[address]);
            socket.send_to(&response, peer).await.unwrap();
        }
    });
    let dns = zero_dns::DnsSystem::build(Some(&config(port, DnsAnswerConfig::Real))).unwrap();

    let addresses = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        dns.resolve_real("dual.example"),
    )
    .await
    .expect("A and AAAA lookups should run concurrently")
    .unwrap();

    assert_eq!(addresses.len(), 2);
    assert!(matches!(addresses[0], IpAddress::V4(_)));
    assert!(matches!(addresses[1], IpAddress::V6(_)));
    server.await.unwrap();
}

#[tokio::test]
async fn dns_policy_times_out_primary_and_uses_explicit_fallback() {
    let primary = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind primary DNS");
    let primary_port = primary.local_addr().unwrap().port();
    let primary_task = tokio::spawn(async move {
        let mut request = [0_u8; 4096];
        let _ = primary.recv_from(&mut request).await.unwrap();
    });

    let fallback = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind fallback DNS");
    let fallback_port = fallback.local_addr().unwrap().port();
    let fallback_task = tokio::spawn(async move {
        let mut request = [0_u8; 4096];
        let (size, peer) = fallback.recv_from(&mut request).await.unwrap();
        let response =
            zero_dns::udp::build_dns_response(&request[..size], &[IpAddress::V4([192, 0, 2, 44])]);
        fallback.send_to(&response, peer).await.unwrap();
    });

    let dns = zero_dns::DnsSystem::build(Some(&DnsConfig {
        servers: BTreeMap::from([
            (
                "primary".to_owned(),
                DnsServerConfig::Udp {
                    host: "127.0.0.1".to_owned(),
                    port: primary_port,
                    bootstrap: Vec::new(),
                    detour: None,
                },
            ),
            (
                "fallback".to_owned(),
                DnsServerConfig::Udp {
                    host: "127.0.0.1".to_owned(),
                    port: fallback_port,
                    bootstrap: Vec::new(),
                    detour: None,
                },
            ),
        ]),
        default_server: "primary".to_owned(),
        dispatch: Vec::new(),
        hosts: Default::default(),
        cache: None,
        reverse_mapping: None,
        answer: DnsAnswerConfig::Real,
        policy: DnsPolicyConfig {
            timeout_ms: 50,
            fallback_servers: vec!["fallback".to_owned()],
            address_family: DnsAddressFamilyPolicy::Ipv4Only,
            ..Default::default()
        },
    }))
    .unwrap();

    let addresses = dns.resolve_real("fallback.example").await.unwrap();
    assert_eq!(addresses, vec![IpAddress::V4([192, 0, 2, 44])]);
    primary_task.await.unwrap();
    fallback_task.await.unwrap();
}

#[tokio::test]
async fn dns_roles_use_isolated_primary_servers() {
    async fn server(address: IpAddress) -> (u16, tokio::task::JoinHandle<()>) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind role DNS");
        let port = socket.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let mut request = [0_u8; 4096];
            let (size, peer) = socket.recv_from(&mut request).await.unwrap();
            let response = zero_dns::udp::build_dns_response(&request[..size], &[address]);
            socket.send_to(&response, peer).await.unwrap();
        });
        (port, task)
    }

    let (default_port, default_task) = server(IpAddress::V4([192, 0, 2, 10])).await;
    let (direct_port, direct_task) = server(IpAddress::V4([192, 0, 2, 20])).await;
    let (node_port, node_task) = server(IpAddress::V4([192, 0, 2, 30])).await;
    let udp = |port| DnsServerConfig::Udp {
        host: "127.0.0.1".to_owned(),
        port,
        bootstrap: Vec::new(),
        detour: None,
    };
    let dns = zero_dns::DnsSystem::build(Some(&DnsConfig {
        servers: BTreeMap::from([
            ("default".to_owned(), udp(default_port)),
            ("direct".to_owned(), udp(direct_port)),
            ("node".to_owned(), udp(node_port)),
        ]),
        default_server: "default".to_owned(),
        dispatch: Vec::new(),
        hosts: Default::default(),
        cache: None,
        reverse_mapping: None,
        answer: DnsAnswerConfig::Real,
        policy: DnsPolicyConfig {
            node_server: Some("node".to_owned()),
            direct_server: Some("direct".to_owned()),
            address_family: DnsAddressFamilyPolicy::Ipv4Only,
            ..Default::default()
        },
    }))
    .unwrap();

    assert_eq!(
        dns.resolve_real("role.example").await.unwrap(),
        vec![IpAddress::V4([192, 0, 2, 10])]
    );
    assert_eq!(
        dns.resolve_direct("role.example").await.unwrap(),
        vec![IpAddress::V4([192, 0, 2, 20])]
    );
    assert_eq!(
        dns.resolve_node("role.example").await.unwrap(),
        vec![IpAddress::V4([192, 0, 2, 30])]
    );
    default_task.await.unwrap();
    direct_task.await.unwrap();
    node_task.await.unwrap();
}

#[tokio::test]
async fn rejected_address_response_advances_to_fallback() {
    let primary = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind primary DNS");
    let primary_port = primary.local_addr().unwrap().port();
    let primary_task = tokio::spawn(async move {
        let mut request = [0_u8; 4096];
        let (size, peer) = primary.recv_from(&mut request).await.unwrap();
        let response =
            zero_dns::udp::build_dns_response(&request[..size], &[IpAddress::V4([203, 0, 113, 9])]);
        primary.send_to(&response, peer).await.unwrap();
    });
    let fallback = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind fallback DNS");
    let fallback_port = fallback.local_addr().unwrap().port();
    let fallback_task = tokio::spawn(async move {
        let mut request = [0_u8; 4096];
        let (size, peer) = fallback.recv_from(&mut request).await.unwrap();
        let response =
            zero_dns::udp::build_dns_response(&request[..size], &[IpAddress::V4([192, 0, 2, 44])]);
        fallback.send_to(&response, peer).await.unwrap();
    });
    let udp = |port| DnsServerConfig::Udp {
        host: "127.0.0.1".to_owned(),
        port,
        bootstrap: Vec::new(),
        detour: None,
    };
    let dns = zero_dns::DnsSystem::build(Some(&DnsConfig {
        servers: BTreeMap::from([
            ("primary".to_owned(), udp(primary_port)),
            ("fallback".to_owned(), udp(fallback_port)),
        ]),
        default_server: "primary".to_owned(),
        dispatch: Vec::new(),
        hosts: Default::default(),
        cache: None,
        reverse_mapping: None,
        answer: DnsAnswerConfig::Real,
        policy: DnsPolicyConfig {
            fallback_servers: vec!["fallback".to_owned()],
            reject_address_cidrs: vec!["203.0.113.0/24".parse().unwrap()],
            address_family: DnsAddressFamilyPolicy::Ipv4Only,
            ..Default::default()
        },
    }))
    .unwrap();

    assert_eq!(
        dns.resolve_real("filtered.example").await.unwrap(),
        vec![IpAddress::V4([192, 0, 2, 44])]
    );
    let attempts =
        dns.recent_query_attempts("filtered.example", zero_dns::DnsQueryRole::Default, 8);
    assert_eq!(attempts.len(), 2);
    assert!(attempts[0].success);
    assert_eq!(attempts[0].server_tag, "fallback");
    assert!(!attempts[1].success);
    assert_eq!(attempts[1].server_tag, "primary");
    assert!(attempts[1]
        .failure_reason
        .as_deref()
        .is_some_and(|error| error.contains("rejected address")));
    primary_task.await.unwrap();
    fallback_task.await.unwrap();
}

#[tokio::test]
async fn dns_address_family_policy_controls_queries_and_result_order() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind DNS");
    let port = socket.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let mut request = [0_u8; 4096];
            let (size, peer) = socket.recv_from(&mut request).await.unwrap();
            let question = zero_dns::udp::parse_dns_question(&request[..size]).unwrap();
            let address = match question.query_type {
                1 => IpAddress::V4([192, 0, 2, 55]),
                28 => IpAddress::V6([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 55]),
                other => panic!("unexpected query type {other}"),
            };
            let response = zero_dns::udp::build_dns_response(&request[..size], &[address]);
            socket.send_to(&response, peer).await.unwrap();
        }
    });
    let mut config = config(port, DnsAnswerConfig::Real);
    config.policy.address_family = DnsAddressFamilyPolicy::PreferIpv6;
    let dns = zero_dns::DnsSystem::build(Some(&config)).unwrap();

    let addresses = dns.resolve_real("prefer-v6.example").await.unwrap();
    assert!(matches!(addresses[0], IpAddress::V6(_)));
    assert!(matches!(addresses[1], IpAddress::V4(_)));
    server.await.unwrap();
}

#[tokio::test]
async fn intercepted_only_modes_return_nodata_without_querying_upstream() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut request = [0_u8; 4096];
        assert!(
            tokio::time::timeout(Duration::from_millis(150), socket.recv_from(&mut request))
                .await
                .is_err(),
            "a disabled address-family query reached the upstream resolver"
        );
    });

    let mut ipv4 = config(port, DnsAnswerConfig::Real);
    ipv4.policy.address_family = DnsAddressFamilyPolicy::Ipv4Only;
    let ipv4 = zero_dns::DnsSystem::build(Some(&ipv4)).unwrap();
    let aaaa = ipv4
        .answer_udp_query(&query("only-v4.example", 28, None))
        .await
        .unwrap();

    let mut ipv6 = config(port, DnsAnswerConfig::Real);
    ipv6.policy.address_family = DnsAddressFamilyPolicy::Ipv6Only;
    let ipv6 = zero_dns::DnsSystem::build(Some(&ipv6)).unwrap();
    let a = ipv6
        .answer_udp_query(&query("only-v6.example", 1, None))
        .await
        .unwrap();

    for response in [&aaaa, &a] {
        assert_eq!(response[3] & 0x0f, 0);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
    }
    server.await.unwrap();
}

#[tokio::test]
async fn fake_ip_synthesis_obeys_the_intercepted_answer_family_policy() {
    let fake_config = |policy| DnsConfig {
        servers: BTreeMap::from([("system".to_owned(), DnsServerConfig::System)]),
        default_server: "system".to_owned(),
        dispatch: Vec::new(),
        hosts: Default::default(),
        cache: None,
        reverse_mapping: None,
        answer: DnsAnswerConfig::FakeIp {
            cidr: "198.18.0.0/15".to_owned(),
            ipv6_cidr: Some("fd00::/120".to_owned()),
            ttl_seconds: 90,
            max_entries: Some(32),
            exclude_domains: Vec::new(),
        },
        policy: DnsPolicyConfig {
            address_family: policy,
            ..Default::default()
        },
    };

    let ipv4 =
        zero_dns::DnsSystem::build(Some(&fake_config(DnsAddressFamilyPolicy::Ipv4Only))).unwrap();
    let ipv4_a = ipv4
        .answer_udp_query(&query("fake-v4.example", 1, None))
        .await
        .unwrap();
    let ipv4_aaaa = ipv4
        .answer_udp_query(&query("fake-v4.example", 28, None))
        .await
        .unwrap();
    assert_eq!(u16::from_be_bytes([ipv4_a[6], ipv4_a[7]]), 1);
    assert_eq!(u16::from_be_bytes([ipv4_aaaa[6], ipv4_aaaa[7]]), 0);

    let ipv6 =
        zero_dns::DnsSystem::build(Some(&fake_config(DnsAddressFamilyPolicy::Ipv6Only))).unwrap();
    let ipv6_a = ipv6
        .answer_udp_query(&query("fake-v6.example", 1, None))
        .await
        .unwrap();
    let ipv6_aaaa = ipv6
        .answer_udp_query(&query("fake-v6.example", 28, None))
        .await
        .unwrap();
    assert_eq!(u16::from_be_bytes([ipv6_a[6], ipv6_a[7]]), 0);
    assert_eq!(u16::from_be_bytes([ipv6_aaaa[6], ipv6_aaaa[7]]), 1);
}

#[tokio::test]
async fn service_binding_hints_and_glue_obey_only_family_policies() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        for _ in 0..3 {
            let mut request = [0_u8; 4096];
            let (size, peer) = socket.recv_from(&mut request).await.unwrap();
            let response = service_binding_response(&request[..size], &[]);
            socket.send_to(&response, peer).await.unwrap();
        }
    });

    let mut ipv4 = config(port, DnsAnswerConfig::Real);
    ipv4.policy.address_family = DnsAddressFamilyPolicy::Ipv4Only;
    let ipv4 = zero_dns::DnsSystem::build(Some(&ipv4)).unwrap();
    let svcb = ipv4
        .answer_udp_query(&query("svc-v4.example", 64, None))
        .await
        .unwrap();
    let records = response_records(&svcb);
    assert_eq!(
        records.iter().map(|record| record.0).collect::<Vec<_>>(),
        [64, 1, 65_280]
    );
    let params = service_binding_params(&records[0].1);
    assert!(params.iter().any(|param| param.0 == 4));
    assert!(!params.iter().any(|param| param.0 == 6));
    assert!(params.iter().any(|param| param.0 >= 65_280));
    assert!(records[2].1.iter().all(|byte| *byte == 0));

    let mut ipv6 = config(port, DnsAnswerConfig::Real);
    ipv6.policy.address_family = DnsAddressFamilyPolicy::Ipv6Only;
    let ipv6 = zero_dns::DnsSystem::build(Some(&ipv6)).unwrap();
    let https = ipv6
        .answer_udp_query(&query("svc-v6.example", 65, None))
        .await
        .unwrap();
    let records = response_records(&https);
    assert_eq!(
        records.iter().map(|record| record.0).collect::<Vec<_>>(),
        [65, 65_280, 28]
    );
    let params = service_binding_params(&records[0].1);
    assert!(!params.iter().any(|param| param.0 == 4));
    assert!(params.iter().any(|param| param.0 == 6));
    assert!(params.iter().any(|param| param.0 >= 65_280));
    assert!(records[1].1.iter().all(|byte| *byte == 0));

    let preferred = zero_dns::DnsSystem::build(Some(&config(port, DnsAnswerConfig::Real))).unwrap();
    let preferred = preferred
        .answer_udp_query(&query("svc-preferred.example", 65, None))
        .await
        .unwrap();
    let records = response_records(&preferred);
    assert_eq!(
        records.iter().map(|record| record.0).collect::<Vec<_>>(),
        [65, 1, 28]
    );
    let params = service_binding_params(&records[0].1);
    assert!(params.iter().any(|param| param.0 == 4));
    assert!(params.iter().any(|param| param.0 == 6));
    server.await.unwrap();
}

#[tokio::test]
async fn fake_ip_service_binding_strips_real_addresses_and_caches_the_filtered_reply() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let mut request = [0_u8; 4096];
            let (size, peer) = socket.recv_from(&mut request).await.unwrap();
            let response = service_binding_response(&request[..size], &[]);
            socket.send_to(&response, peer).await.unwrap();
        }
        let mut unexpected = [0_u8; 4096];
        assert!(
            tokio::time::timeout(
                Duration::from_millis(150),
                socket.recv_from(&mut unexpected)
            )
            .await
            .is_err(),
            "the filtered Fake-IP response was not replayed from cache"
        );
    });
    let mut fake = config(
        port,
        DnsAnswerConfig::FakeIp {
            cidr: "198.18.0.0/15".to_owned(),
            ipv6_cidr: Some("fd00::/120".to_owned()),
            ttl_seconds: 90,
            max_entries: Some(32),
            exclude_domains: vec!["excluded.example".to_owned()],
        },
    );
    fake.cache = Some(DnsCacheConfig {
        max_entries: 8,
        max_ttl_seconds: Some(60),
    });
    let dns = zero_dns::DnsSystem::build(Some(&fake)).unwrap();

    let first_query = query("synthetic.example", 65, Some(1232));
    let mut cached_query = first_query.clone();
    cached_query[..2].copy_from_slice(&0x7711_u16.to_be_bytes());
    let first = dns.answer_udp_query(&first_query).await.unwrap();
    let cached = dns.answer_udp_query(&cached_query).await.unwrap();
    let records = response_records(&first);
    assert_eq!(
        records.iter().map(|record| record.0).collect::<Vec<_>>(),
        [65, 65_280, 65_280]
    );
    let params = service_binding_params(&records[0].1);
    assert!(!params.iter().any(|param| matches!(param.0, 4 | 6)));
    assert_eq!(&first[2..], &cached[2..]);
    assert_eq!(&cached[..2], &cached_query[..2]);

    let excluded = dns
        .answer_udp_query(&query("excluded.example", 65, None))
        .await
        .unwrap();
    let records = response_records(&excluded);
    assert_eq!(
        records.iter().map(|record| record.0).collect::<Vec<_>>(),
        [65, 1, 28]
    );
    let params = service_binding_params(&records[0].1);
    assert!(params.iter().any(|param| param.0 == 4));
    assert!(params.iter().any(|param| param.0 == 6));
    server.await.unwrap();
}

#[tokio::test]
async fn mandatory_disallowed_service_binding_hint_is_failed_closed() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut request = [0_u8; 4096];
        let (size, peer) = socket.recv_from(&mut request).await.unwrap();
        let response = service_binding_response(&request[..size], &[6]);
        socket.send_to(&response, peer).await.unwrap();
    });
    let mut config = config(port, DnsAnswerConfig::Real);
    config.policy.address_family = DnsAddressFamilyPolicy::Ipv4Only;
    let dns = zero_dns::DnsSystem::build(Some(&config)).unwrap();

    let response = dns
        .answer_udp_query(&query("mandatory.example", 65, None))
        .await
        .unwrap();
    let records = response_records(&response);
    assert_eq!(records[0].0, 65_280);
    assert_eq!(response[3] & 0x0f, 0);
    server.await.unwrap();
}

#[tokio::test]
async fn malformed_service_binding_hint_returns_servfail_under_policy_filtering() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut request = [0_u8; 4096];
        let (size, peer) = socket.recv_from(&mut request).await.unwrap();
        let mut response = response_header(&request[..size], 1, 0, false);
        let mut data = vec![0, 1, 0];
        data.extend_from_slice(&4_u16.to_be_bytes());
        data.extend_from_slice(&3_u16.to_be_bytes());
        data.extend_from_slice(&[192, 0, 2]);
        append_record(&mut response, 65, 120, &data);
        socket.send_to(&response, peer).await.unwrap();
    });
    let mut config = config(port, DnsAnswerConfig::Real);
    config.policy.address_family = DnsAddressFamilyPolicy::Ipv6Only;
    let dns = zero_dns::DnsSystem::build(Some(&config)).unwrap();

    let response = dns
        .answer_udp_query(&query("malformed.example", 65, None))
        .await
        .unwrap();
    assert_eq!(response[3] & 0x0f, 2);
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
    server.await.unwrap();
}

#[tokio::test]
async fn udp_and_tcp_interception_apply_the_same_service_binding_policy() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let mut request = [0_u8; 4096];
            let (size, peer) = socket.recv_from(&mut request).await.unwrap();
            let response = service_binding_response(&request[..size], &[]);
            socket.send_to(&response, peer).await.unwrap();
        }
    });
    let mut config = config(port, DnsAnswerConfig::Real);
    config.policy.address_family = DnsAddressFamilyPolicy::Ipv4Only;
    let dns = zero_dns::DnsSystem::build(Some(&config)).unwrap();
    let request = query("parity.example", 65, Some(1232));

    let udp = dns.answer_udp_query(&request).await.unwrap();
    let tcp = dns.answer_tcp_query(&request).await.unwrap();

    assert_eq!(udp, tcp);
    assert!(!service_binding_params(&response_records(&udp)[0].1)
        .iter()
        .any(|param| param.0 == 6));
    server.await.unwrap();
}

#[tokio::test]
async fn fake_ip_returns_a_and_explicit_aaaa_nodata() {
    let dns = zero_dns::DnsSystem::build(Some(&DnsConfig {
        servers: BTreeMap::from([("system".to_owned(), DnsServerConfig::System)]),
        default_server: "system".to_owned(),
        dispatch: Vec::new(),
        hosts: Default::default(),
        cache: None,
        reverse_mapping: None,
        answer: DnsAnswerConfig::FakeIp {
            cidr: "198.18.0.0/15".to_owned(),
            ipv6_cidr: None,
            ttl_seconds: 90,
            max_entries: Some(32),
            exclude_domains: Vec::new(),
        },
        policy: Default::default(),
    }))
    .unwrap();

    let a = dns
        .answer_udp_query(&query("fake.example", 1, None))
        .await
        .unwrap();
    let aaaa = dns
        .answer_udp_query(&query("fake.example", 28, None))
        .await
        .unwrap();

    assert_eq!(u16::from_be_bytes([a[6], a[7]]), 1);
    assert_eq!(u16::from_be_bytes([aaaa[6], aaaa[7]]), 0);
    assert_eq!(aaaa[3] & 0x0f, 0);
}

#[tokio::test]
async fn dual_stack_fake_ip_answers_aaaa_and_supports_reverse_lookup() {
    let dns = zero_dns::DnsSystem::build(Some(&DnsConfig {
        servers: BTreeMap::from([("system".to_owned(), DnsServerConfig::System)]),
        default_server: "system".to_owned(),
        dispatch: Vec::new(),
        hosts: Default::default(),
        cache: None,
        reverse_mapping: None,
        answer: DnsAnswerConfig::FakeIp {
            cidr: "198.18.0.0/15".to_owned(),
            ipv6_cidr: Some("fd00::/120".to_owned()),
            ttl_seconds: 90,
            max_entries: Some(32),
            exclude_domains: Vec::new(),
        },
        policy: Default::default(),
    }))
    .unwrap();

    let response = dns
        .answer_udp_query(&query("dual-fake.example", 28, None))
        .await
        .unwrap();
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
    let address_offset = response.len() - 16;
    let mut octets = [0_u8; 16];
    octets.copy_from_slice(&response[address_offset..]);
    assert_eq!(
        dns.lookup_fake_ip(&IpAddress::V6(octets)).await.as_deref(),
        Some("dual-fake.example")
    );
    assert_eq!(dns.fake_ip_stats().await.unwrap().live_mappings, 1);
}

#[tokio::test]
async fn non_address_records_and_rcodes_are_forwarded_unchanged() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        for index in 0..2 {
            let mut request = [0_u8; 4096];
            let (size, peer) = socket.recv_from(&mut request).await.unwrap();
            let request = &request[..size];
            let response = if index == 0 {
                let mut response = response_header(request, 1, 0, false);
                append_record(&mut response, 5, 123, &[5, b'a', b'l', b'i', b'a', b's', 0]);
                response
            } else {
                response_header(request, 0, 3, false)
            };
            socket.send_to(&response, peer).await.unwrap();
        }
    });
    let dns = zero_dns::DnsSystem::build(Some(&config(port, DnsAnswerConfig::Real))).unwrap();

    let cname_query = query("cname.example", 5, Some(1232));
    let cname = dns.answer_udp_query(&cname_query).await.unwrap();
    let nxdomain_query = query("missing.example", 16, None);
    let nxdomain = dns.answer_udp_query(&nxdomain_query).await.unwrap();

    assert_eq!(u16::from_be_bytes([cname[6], cname[7]]), 1);
    assert!(cname
        .windows(7)
        .any(|bytes| bytes == [5, b'a', b'l', b'i', b'a', b's', 0]));
    assert_eq!(nxdomain[3] & 0x0f, 3);
    server.await.unwrap();
}

#[tokio::test]
async fn oversized_udp_response_is_truncated_but_tcp_answer_is_complete() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let mut request = [0_u8; 4096];
            let (size, peer) = socket.recv_from(&mut request).await.unwrap();
            let request = &request[..size];
            let mut response = response_header(request, 4, 0, false);
            let data = vec![b'x'; 250];
            for _ in 0..4 {
                append_record(&mut response, 16, 300, &data);
            }
            socket.send_to(&response, peer).await.unwrap();
        }
    });
    let dns = zero_dns::DnsSystem::build(Some(&config(port, DnsAnswerConfig::Real))).unwrap();
    let request = query("large.example", 16, None);

    let udp = dns.answer_udp_query(&request).await.unwrap();
    let tcp = dns.answer_tcp_query(&request).await.unwrap();

    assert!(udp.len() <= 512);
    assert_ne!(udp[2] & 0x02, 0);
    assert!(tcp.len() > 1000);
    assert_eq!(tcp[2] & 0x02, 0);
    server.await.unwrap();
}

#[tokio::test]
async fn truncated_upstream_udp_response_falls_back_to_tcp() {
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let udp = tokio::net::UdpSocket::bind(("127.0.0.1", port))
        .await
        .unwrap();
    let udp_server = tokio::spawn(async move {
        let mut request = [0_u8; 4096];
        let (size, peer) = udp.recv_from(&mut request).await.unwrap();
        let response = response_header(&request[..size], 0, 0, true);
        udp.send_to(&response, peer).await.unwrap();
    });
    let tcp_server = tokio::spawn(async move {
        let (mut stream, _) = tcp.accept().await.unwrap();
        let size = stream.read_u16().await.unwrap() as usize;
        let mut request = vec![0_u8; size];
        stream.read_exact(&mut request).await.unwrap();
        let response =
            zero_dns::udp::build_dns_response(&request, &[IpAddress::V4([203, 0, 113, 44])]);
        stream.write_u16(response.len() as u16).await.unwrap();
        stream.write_all(&response).await.unwrap();
    });
    let dns = zero_dns::DnsSystem::build(Some(&config(port, DnsAnswerConfig::Real))).unwrap();

    let addresses = dns.resolve_real_type("fallback.example", 1).await.unwrap();

    assert_eq!(addresses, vec![IpAddress::V4([203, 0, 113, 44])]);
    udp_server.await.unwrap();
    tcp_server.await.unwrap();
}

#[tokio::test]
async fn mismatched_transaction_id_is_ignored() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut request = [0_u8; 4096];
        let (size, peer) = socket.recv_from(&mut request).await.unwrap();
        let request = &request[..size];
        let mut wrong =
            zero_dns::udp::build_dns_response(request, &[IpAddress::V4([192, 0, 2, 1])]);
        wrong[1] ^= 1;
        socket.send_to(&wrong, peer).await.unwrap();
        let valid = zero_dns::udp::build_dns_response(request, &[IpAddress::V4([192, 0, 2, 2])]);
        socket.send_to(&valid, peer).await.unwrap();
    });
    let dns = zero_dns::DnsSystem::build(Some(&config(port, DnsAnswerConfig::Real))).unwrap();

    assert_eq!(
        dns.resolve_real_type("id.example", 1).await.unwrap(),
        vec![IpAddress::V4([192, 0, 2, 2])]
    );
    server.await.unwrap();
}

#[tokio::test]
async fn direct_ipv4_resolution_queries_only_a_records() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut request = [0_u8; 4096];
        let (size, peer) = socket.recv_from(&mut request).await.unwrap();
        let request = &request[..size];
        let query_type_offset = question_end(request) - 4;
        assert_eq!(
            u16::from_be_bytes([request[query_type_offset], request[query_type_offset + 1]]),
            1
        );
        let response =
            zero_dns::udp::build_dns_response(request, &[IpAddress::V4([198, 51, 100, 7])]);
        socket.send_to(&response, peer).await.unwrap();
        let mut unexpected = [0_u8; 4096];
        assert!(
            tokio::time::timeout(
                Duration::from_millis(100),
                socket.recv_from(&mut unexpected)
            )
            .await
            .is_err(),
            "IPv4 fallback unexpectedly emitted an additional AAAA query"
        );
    });
    let dns = zero_dns::DnsSystem::build(Some(&config(port, DnsAnswerConfig::Real))).unwrap();

    assert_eq!(
        dns.resolve_direct_ipv4("fallback.example").await.unwrap(),
        vec![IpAddress::V4([198, 51, 100, 7])]
    );
    server.await.unwrap();
}

#[tokio::test]
async fn concurrent_real_resolutions_share_one_backend_query() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut request = [0_u8; 4096];
        let (size, peer) = socket.recv_from(&mut request).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let response =
            zero_dns::udp::build_dns_response(&request[..size], &[IpAddress::V4([203, 0, 113, 9])]);
        socket.send_to(&response, peer).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), socket.recv_from(&mut request))
                .await
                .is_err(),
            "coalesced resolution emitted more than one backend query"
        );
    });
    let dns =
        Arc::new(zero_dns::DnsSystem::build(Some(&config(port, DnsAnswerConfig::Real))).unwrap());
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let dns = Arc::clone(&dns);
        tasks.push(tokio::spawn(async move {
            dns.resolve_real_type("coalesced.example", 1).await
        }));
    }
    for task in tasks {
        assert_eq!(
            task.await.unwrap().unwrap(),
            vec![IpAddress::V4([203, 0, 113, 9])]
        );
    }
    server.await.unwrap();
}

#[tokio::test]
async fn concurrent_wire_queries_share_backend_work_and_keep_transaction_ids() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut request = [0_u8; 4096];
        let (size, peer) = socket.recv_from(&mut request).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let response = zero_dns::udp::build_dns_response(
            &request[..size],
            &[IpAddress::V4([203, 0, 113, 10])],
        );
        socket.send_to(&response, peer).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), socket.recv_from(&mut request))
                .await
                .is_err(),
            "coalesced wire queries emitted more than one backend query"
        );
    });
    let dns =
        Arc::new(zero_dns::DnsSystem::build(Some(&config(port, DnsAnswerConfig::Real))).unwrap());
    let mut tasks = Vec::new();
    for id in 1_u16..=16 {
        let dns = Arc::clone(&dns);
        let mut request = query("wire-coalesced.example", 1, Some(1232));
        request[..2].copy_from_slice(&id.to_be_bytes());
        tasks.push(tokio::spawn(async move {
            let response = dns.answer_udp_query(&request).await.unwrap();
            (id, response)
        }));
    }
    for task in tasks {
        let (id, response) = task.await.unwrap();
        assert_eq!(&response[..2], &id.to_be_bytes());
        assert_eq!(&response[response.len() - 4..], &[203, 0, 113, 10]);
    }
    server.await.unwrap();
}

#[tokio::test]
async fn failed_resolution_is_briefly_negative_cached() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut request = [0_u8; 4096];
        let (size, peer) = socket.recv_from(&mut request).await.unwrap();
        let response = response_header(&request[..size], 0, 2, false);
        socket.send_to(&response, peer).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), socket.recv_from(&mut request))
                .await
                .is_err(),
            "negative-cached failure emitted another backend query"
        );
    });
    let dns = zero_dns::DnsSystem::build(Some(&config(port, DnsAnswerConfig::Real))).unwrap();

    for _ in 0..2 {
        assert!(dns.resolve_real_type("negative.example", 1).await.is_err());
    }
    server.await.unwrap();
}

#[tokio::test]
async fn empty_a_answer_is_briefly_negative_cached_for_direct_fallback() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut request = [0_u8; 4096];
        let (size, peer) = socket.recv_from(&mut request).await.unwrap();
        let response = response_header(&request[..size], 0, 0, false);
        socket.send_to(&response, peer).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), socket.recv_from(&mut request))
                .await
                .is_err(),
            "negative-cached empty A answer emitted another backend query"
        );
    });
    let dns = zero_dns::DnsSystem::build(Some(&config(port, DnsAnswerConfig::Real))).unwrap();

    for _ in 0..2 {
        let error = dns
            .resolve_direct_ipv4("only-aaaa.example")
            .await
            .expect_err("empty A answer must not resolve a direct fallback target");
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    }
    server.await.unwrap();
}

#[tokio::test]
async fn raw_response_cache_preserves_records_and_rewrites_transaction_id() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut request = [0_u8; 4096];
        let (size, peer) = socket.recv_from(&mut request).await.unwrap();
        let mut response = response_header(&request[..size], 1, 0, false);
        append_record(&mut response, 65, 120, &[0, 1, 0, 0, 0, 0]);
        socket.send_to(&response, peer).await.unwrap();
    });
    let mut config = config(port, DnsAnswerConfig::Real);
    config.cache = Some(DnsCacheConfig {
        max_entries: 8,
        max_ttl_seconds: Some(60),
    });
    let dns = zero_dns::DnsSystem::build(Some(&config)).unwrap();
    let first_query = query("https.example", 65, Some(1232));
    let mut second_query = first_query.clone();
    second_query[..2].copy_from_slice(&0x9911_u16.to_be_bytes());

    let first = dns.answer_udp_query(&first_query).await.unwrap();
    let second = dns.answer_udp_query(&second_query).await.unwrap();

    assert_eq!(&first[..2], &first_query[..2]);
    assert_eq!(&second[..2], &second_query[..2]);
    assert_eq!(&first[2..], &second[2..]);
    server.await.unwrap();
}

#[tokio::test]
async fn fake_ip_exclusion_forwards_real_a_and_aaaa() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let mut request = [0_u8; 4096];
            let (size, peer) = socket.recv_from(&mut request).await.unwrap();
            let request = &request[..size];
            let question = zero_dns::udp::parse_dns_question(request).unwrap();
            let address = if question.query_type == 1 {
                IpAddress::V4([203, 0, 113, 8])
            } else {
                IpAddress::V6([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8])
            };
            let response = zero_dns::udp::build_dns_response(request, &[address]);
            socket.send_to(&response, peer).await.unwrap();
        }
    });
    let dns = zero_dns::DnsSystem::build(Some(&config(
        port,
        DnsAnswerConfig::FakeIp {
            cidr: "198.18.0.0/15".to_owned(),
            ipv6_cidr: None,
            ttl_seconds: 60,
            max_entries: Some(16),
            exclude_domains: vec!["*.real.example".to_owned()],
        },
    )))
    .unwrap();

    let a = dns
        .answer_udp_query(&query("api.real.example", 1, None))
        .await
        .unwrap();
    let aaaa = dns
        .answer_udp_query(&query("api.real.example", 28, None))
        .await
        .unwrap();

    assert_eq!(&a[a.len() - 4..], &[203, 0, 113, 8]);
    assert_eq!(u16::from_be_bytes([aaaa[6], aaaa[7]]), 1);
    assert!(dns
        .lookup_fake_ip_domain("api.real.example")
        .await
        .is_none());
    server.await.unwrap();
}

#[path = "wire/comparison.rs"]
mod comparison;
