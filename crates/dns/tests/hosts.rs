use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use zero_dns::{DnsLookupRecordType, DnsQueryRole, DnsSelectionSource, DnsSystem};
use zero_traits::{AddressFamily, DnsResolver, IpAddress};

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn v6_loopback() -> IpAddr {
    IpAddr::V6(Ipv6Addr::LOCALHOST)
}

#[tokio::test]
async fn system_mode_resolves_top_level_hosts_across_all_paths_and_wildcards() {
    let hosts = BTreeMap::from([
        (
            "App.Internal.".to_owned(),
            vec![v4(10, 0, 0, 5), v6_loopback()],
        ),
        ("*.corp.internal".to_owned(), vec![v4(10, 1, 0, 1)]),
        ("*.dev.corp.internal".to_owned(), vec![v4(10, 2, 0, 1)]),
        ("v6only.internal".to_owned(), vec![v6_loopback()]),
    ]);
    let dns = DnsSystem::build_with_hosts(None, &hosts).expect("build system DNS with hosts");

    let expected_dual = vec![
        IpAddress::V4([10, 0, 0, 5]),
        IpAddress::V6(Ipv6Addr::LOCALHOST.octets()),
    ];
    assert_eq!(dns.resolve("app.internal").await.unwrap(), expected_dual);
    assert_eq!(
        dns.resolve_real("APP.INTERNAL.").await.unwrap(),
        expected_dual
    );
    assert_eq!(
        dns.resolve_direct("app.internal").await.unwrap(),
        expected_dual
    );
    let (first, early) = tokio::sync::oneshot::channel();
    let staged = dns
        .resolve_direct_staged("APP.INTERNAL.", first)
        .await
        .unwrap();
    assert!(
        early.await.is_err(),
        "static hosts complete without wire staging"
    );
    assert_eq!(staged.selection_source, DnsSelectionSource::Hosts);
    assert_eq!(staged.query_role, DnsQueryRole::Direct);
    assert_eq!(staged.resolved_addresses, expected_dual);
    assert!(staged.attempts.is_empty());
    assert_eq!(
        dns.resolve_node("app.internal").await.unwrap(),
        expected_dual
    );
    assert_eq!(
        dns.resolve_direct_ipv4("app.internal").await.unwrap(),
        vec![IpAddress::V4([10, 0, 0, 5])]
    );
    assert_eq!(
        dns.resolve_direct_with_family("app.internal", AddressFamily::OnlyIpv4)
            .await
            .unwrap(),
        vec![IpAddress::V4([10, 0, 0, 5])]
    );
    assert_eq!(
        dns.resolve_direct_with_family("app.internal", AddressFamily::OnlyIpv6)
            .await
            .unwrap(),
        vec![IpAddress::V6(Ipv6Addr::LOCALHOST.octets())]
    );
    assert_eq!(
        dns.resolve_real_type("app.internal", 1).await.unwrap(),
        vec![IpAddress::V4([10, 0, 0, 5])]
    );
    assert_eq!(
        dns.resolve_real_type("app.internal", 28).await.unwrap(),
        vec![IpAddress::V6(Ipv6Addr::LOCALHOST.octets())]
    );
    assert!(dns.resolve_direct_ipv4("v6only.internal").await.is_err());

    // Wildcard matching & longest-suffix precedence; apex does not match `*.suffix`.
    assert_eq!(
        dns.resolve("api.corp.internal").await.unwrap(),
        vec![IpAddress::V4([10, 1, 0, 1])]
    );
    assert_eq!(
        dns.resolve("a.b.corp.internal").await.unwrap(),
        vec![IpAddress::V4([10, 1, 0, 1])]
    );
    assert_eq!(
        dns.resolve("svc.dev.corp.internal").await.unwrap(),
        vec![IpAddress::V4([10, 2, 0, 1])]
    );

    // Traced diagnostics in system mode report `hosts` attribution accurately.
    let trace_a = dns
        .resolve_traced(
            "app.internal",
            DnsQueryRole::Default,
            Some(DnsLookupRecordType::A),
        )
        .await
        .unwrap();
    assert_eq!(trace_a.selection_source, DnsSelectionSource::Hosts);
    assert!(!trace_a.cache_hit);
    assert!(trace_a.attempts.is_empty());
    assert_eq!(
        trace_a.resolved_addresses,
        vec![IpAddress::V4([10, 0, 0, 5])]
    );

    let trace_both = dns
        .resolve_traced(
            "svc.dev.corp.internal",
            DnsQueryRole::Default,
            Some(DnsLookupRecordType::Both),
        )
        .await
        .unwrap();
    assert_eq!(trace_both.selection_source, DnsSelectionSource::Hosts);
    assert_eq!(
        trace_both.resolved_addresses,
        vec![IpAddress::V4([10, 2, 0, 1])]
    );

    // Wire UDP DNS query also resolves static hosts in System mode.
    let mut query = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label in "app.internal".split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
    let reply = dns.answer_udp_query(&query).await.unwrap();
    assert_eq!(reply[3] & 0x0f, 0, "expected NOERROR for static host");
    assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 1);
    assert_eq!(&reply[reply.len() - 4..], &[10, 0, 0, 5]);
}

#[tokio::test]
async fn system_mode_hot_reloads_hosts_in_place() {
    let initial = BTreeMap::from([("first.zero.invalid".to_owned(), vec![v4(10, 0, 0, 1)])]);
    let dns = DnsSystem::build_with_hosts(None, &initial).unwrap();
    assert_eq!(
        dns.resolve("first.zero.invalid").await.unwrap(),
        vec![IpAddress::V4([10, 0, 0, 1])]
    );

    let updated = BTreeMap::from([
        ("first.zero.invalid".to_owned(), vec![v4(10, 0, 0, 2)]),
        ("second.zero.invalid".to_owned(), vec![v4(10, 0, 0, 3)]),
    ]);
    dns.reload_with_hosts(None, &updated)
        .expect("reload top-level hosts in system mode");
    assert_eq!(
        dns.resolve("first.zero.invalid").await.unwrap(),
        vec![IpAddress::V4([10, 0, 0, 2])]
    );
    assert_eq!(
        dns.resolve("second.zero.invalid").await.unwrap(),
        vec![IpAddress::V4([10, 0, 0, 3])]
    );
}

#[cfg(unix)]
#[tokio::test]
async fn staged_direct_does_not_bypass_the_system_dns_protector_gate() {
    use std::{io, sync::Arc};
    use zero_platform_tokio::{EgressInterfaceControl, RawSocketDescriptor, SocketProtector};

    struct Reject;
    impl SocketProtector for Reject {
        fn protect_fd(&self, _: RawSocketDescriptor) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "test protector",
            ))
        }
    }
    let egress = EgressInterfaceControl::default();
    egress.set_socket_protector(Some(Arc::new(Reject))).unwrap();
    let dns = DnsSystem::build_with_egress(None, egress).unwrap();
    let (first, early) = tokio::sync::oneshot::channel();
    let trace = dns
        .resolve_direct_staged("guarded.invalid", first)
        .await
        .unwrap();
    assert!(early.await.is_err());
    assert_eq!(trace.selection_source, DnsSelectionSource::System);
    assert_eq!(trace.error_code, Some("refused"));
    assert!(trace.error.unwrap().contains("SocketProtector"));
    assert!(trace.attempts.is_empty());
}
