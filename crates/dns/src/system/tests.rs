use super::*;
#[path = "tests/ownership.rs"]
mod ownership;

#[tokio::test]
async fn mapped_system_candidates_are_normalized_only_for_strict_business_families() {
    let resolver = TokioSystemResolver::default();
    let domain = "::ffff:127.0.0.1";
    let mapped = IpAddress::V6(domain.parse::<std::net::Ipv6Addr>().unwrap().octets());
    assert_eq!(
        resolver
            .resolve_type(domain, crate::message::TYPE_AAAA, AddressFamily::Auto)
            .await
            .unwrap(),
        vec![mapped]
    );
    assert_eq!(
        resolver
            .resolve_type(domain, crate::message::TYPE_A, AddressFamily::OnlyIpv4)
            .await
            .unwrap(),
        vec![IpAddress::V4([127, 0, 0, 1])]
    );
    assert_eq!(
        resolver
            .resolve_type(domain, crate::message::TYPE_AAAA, AddressFamily::OnlyIpv6)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
}

#[cfg(unix)]
#[tokio::test]
async fn protected_mode_rejects_system_dns_fail_closed() {
    use std::sync::Arc;
    use zero_platform_tokio::{EgressInterfaceControl, RawSocketDescriptor, SocketProtector};

    struct OkProtector;
    impl SocketProtector for OkProtector {
        fn protect_fd(&self, _fd: RawSocketDescriptor) -> io::Result<()> {
            Ok(())
        }
    }

    let egress = EgressInterfaceControl::default();
    egress
        .set_socket_protector(Some(Arc::new(OkProtector)))
        .unwrap();

    // 1. Direct TokioSystemResolver rejects non-localhost queries fail-closed.
    let direct = TokioSystemResolver::with_egress(egress.clone());
    let err = direct.resolve("example.com").await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("SocketProtector"));
    // localhost remains handled locally without OS DNS I/O.
    assert!(!direct.resolve("localhost").await.unwrap().is_empty());

    // 2. Unconfigured DnsSystem (implicit system backend) rejects fail-closed.
    let implicit = crate::DnsSystem::build_with_egress(None, egress.clone()).unwrap();
    let err = implicit.resolve_real("example.com").await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("SocketProtector"));

    // 3. Configured DnsServerConfig::System backend rejects fail-closed.
    let config = zero_config::DnsConfig {
        servers: std::collections::BTreeMap::from([(
            "sys".to_owned(),
            zero_config::DnsServerConfig::System,
        )]),
        default_server: "sys".to_owned(),
        dispatch: Vec::new(),
        hosts: Default::default(),
        cache: None,
        reverse_mapping: None,
        answer: Default::default(),
        policy: Default::default(),
    };
    let configured = crate::DnsSystem::build_with_egress(Some(&config), egress).unwrap();
    let err = configured.resolve_real("example.com").await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("SocketProtector"));
}

#[cfg(feature = "udp")]
#[tokio::test]
async fn network_change_invalidates_real_ip_reverse_mapping_without_clearing_fake_ip() {
    use tokio::net::UdpSocket;
    use zero_platform_tokio::EgressInterfaceControl;

    let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_addr = dns_sock.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut buf = [0_u8; 1500];
        loop {
            let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await else {
                break;
            };
            let resp =
                crate::udp::build_dns_response(&buf[..n], &[IpAddress::V4([192, 168, 50, 9])]);
            let _ = dns_sock.send_to(&resp, peer).await;
        }
    });

    let config = zero_config::DnsConfig {
        servers: std::collections::BTreeMap::from([(
            "udp".to_owned(),
            zero_config::DnsServerConfig::Udp {
                host: "127.0.0.1".to_owned(),
                port: dns_addr.port(),
                bootstrap: Vec::new(),
                detour: None,
            },
        )]),
        default_server: "udp".to_owned(),
        dispatch: Vec::new(),
        hosts: Default::default(),
        cache: None,
        reverse_mapping: Some(zero_config::DnsReverseMappingConfig {
            max_entries: 64,
            max_domains_per_address: 4,
            max_ttl_seconds: 300,
        }),
        answer: zero_config::DnsAnswerConfig::FakeIp {
            cidr: "198.18.0.0/16".to_owned(),
            ipv6_cidr: None,
            ttl_seconds: 300,
            max_entries: Some(64),
            exclude_domains: Vec::new(),
        },
        policy: zero_config::DnsPolicyConfig {
            address_family: zero_config::DnsAddressFamilyPolicy::Ipv4Only,
            timeout_ms: 2_000,
            ..Default::default()
        },
    };

    let egress = EgressInterfaceControl::default();
    let dns = crate::DnsSystem::build_with_egress(Some(&config), egress.clone()).unwrap();

    // Allocate a Fake-IP mapping.
    let fake_ips = dns.resolve("app.example").await.unwrap();
    assert_eq!(fake_ips.len(), 1);
    let fake_ip = fake_ips[0];
    assert_eq!(
        dns.lookup_fake_ip(&fake_ip).await.as_deref(),
        Some("app.example")
    );

    // Resolve real IP so reverse mapping records 192.168.50.9 -> intranet.example.
    let real_ips = dns.resolve_real("intranet.example").await.unwrap();
    let real_ip = real_ips[0];
    assert_eq!(
        dns.lookup_real_ip(&real_ip).await,
        crate::RealIpReverseLookup::Resolved("intranet.example".to_owned())
    );

    // Simulate mobile Wi-Fi <-> cellular handoff: real-IP reverse lookup must
    // miss stale network entries, while Fake-IP mapping must remain intact.
    egress.invalidate_network();
    assert_eq!(
        dns.lookup_real_ip(&real_ip).await,
        crate::RealIpReverseLookup::Missing
    );
    assert_eq!(
        dns.lookup_fake_ip(&fake_ip).await.as_deref(),
        Some("app.example")
    );

    server.abort();
}
