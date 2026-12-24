use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use zero_stack::packet;

use super::{probe, IcmpEchoRelay};

#[test]
fn direct_echo_claim_rejects_non_echo_icmp_packets() {
    let ipv4 = echo_request_v4();
    assert!(IcmpEchoRelay::accepts_direct_echo(&ipv4));
    let mut timestamp_request = ipv4;
    timestamp_request[20] = 13;
    timestamp_request[22..24].fill(0);
    let checksum = packet::checksum(&timestamp_request[20..]);
    timestamp_request[22..24].copy_from_slice(&checksum.to_be_bytes());
    assert!(!IcmpEchoRelay::accepts_direct_echo(&timestamp_request));

    let ipv6 = echo_request_v6();
    assert!(IcmpEchoRelay::accepts_direct_echo(&ipv6));
    let mut echo_reply = ipv6;
    echo_reply[40] = 129;
    assert!(!IcmpEchoRelay::accepts_direct_echo(&echo_reply));
}

#[tokio::test]
#[ignore = "requires live ICMP sockets"]
async fn direct_icmp_echo_probe_returns_real_ipv4_and_ipv6_loopback_replies() {
    let ipv4 = echo_request_v4();
    let reply = probe(&ipv4, 1_420, None)
        .await
        .expect("IPv4 probe I/O")
        .expect("IPv4 echo reply");
    assert_eq!(&reply[12..16], &Ipv4Addr::LOCALHOST.octets());
    assert_eq!(&reply[16..20], &[10, 0, 0, 2]);
    assert_eq!(reply[20], 0);

    let ipv6 = echo_request_v6();
    let reply = probe(&ipv6, 1_420, None)
        .await
        .expect("IPv6 probe I/O")
        .expect("IPv6 echo reply");
    assert_eq!(&reply[8..24], &Ipv6Addr::LOCALHOST.octets());
    assert_eq!(
        &reply[24..40],
        &"fd00::2".parse::<Ipv6Addr>().unwrap().octets()
    );
    assert_eq!(reply[40], 129);
}

fn echo_request_v4() -> Vec<u8> {
    let mut packet = vec![0_u8; 28];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&28_u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = packet::IPPROTO_ICMP;
    packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
    packet[16..20].copy_from_slice(&Ipv4Addr::LOCALHOST.octets());
    packet[20] = 8;
    let icmp_checksum = packet::checksum(&packet[20..]);
    packet[22..24].copy_from_slice(&icmp_checksum.to_be_bytes());
    let ip_checksum = packet::checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
    packet
}

fn echo_request_v6() -> Vec<u8> {
    let source = "fd00::2".parse::<Ipv6Addr>().unwrap();
    let destination = Ipv6Addr::LOCALHOST;
    let mut packet = vec![0_u8; 48];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&8_u16.to_be_bytes());
    packet[6] = packet::IPPROTO_ICMPV6;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());
    packet[40] = 128;
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&source.octets());
    pseudo.extend_from_slice(&destination.octets());
    pseudo.extend_from_slice(&8_u32.to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, packet::IPPROTO_ICMPV6]);
    pseudo.extend_from_slice(&packet[40..]);
    let checksum = packet::checksum(&pseudo);
    packet[42..44].copy_from_slice(&checksum.to_be_bytes());
    assert!(packet::parse_icmp_echo_request(&packet).is_some());
    assert_eq!(
        packet::ip_destination(&packet),
        Some(IpAddr::V6(destination))
    );
    packet
}

#[tokio::test]
async fn owned_echo_without_native_authority_is_rejected_before_any_socket_acquisition() {
    let error = super::probe::owned(&echo_request_v4(), 1_420, None, None, None, None, 64)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
}

#[test]
fn icmp_egress_fails_closed_when_tun_active_without_underlay_and_allows_loopback() {
    let config = zero_config::RuntimeConfig::parse(
        r#"{"route": {"rules": [], "final": {"type": "direct"}}}"#,
    )
    .expect("parse direct config");
    let proxy = crate::runtime::Proxy::new(config).expect("create proxy");
    let egress = proxy.egress_interface_control();
    egress.replace_tunnel_addresses(["10.0.0.1".parse().unwrap(), "fd00::1".parse().unwrap()]);
    egress.mark_unavailable_for(false, "physical_link_lost");
    egress.mark_unavailable_for(true, "no_default_route");

    let route = crate::runtime::route_runtime::InboundRouteRuntimeFactory::new(
        crate::runtime::route_runtime::SharedIngressRuntimeServices::new(
            proxy.tcp_runtime_services(),
        ),
        "icmp-test".into(),
    );

    let v4_err = route
        .icmp_egress(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)))
        .expect_err("public IPv4 ICMP probe must fail closed when IPv4 underlay is unavailable");
    assert_eq!(v4_err.kind(), std::io::ErrorKind::NotConnected);

    let v6_err = route
        .icmp_egress("2001:db8::1".parse().unwrap())
        .expect_err("public IPv6 ICMP probe must fail closed when IPv6 underlay is unavailable");
    assert_eq!(v6_err.kind(), std::io::ErrorKind::NotConnected);

    assert!(
        route
            .icmp_egress(IpAddr::V4(Ipv4Addr::LOCALHOST))
            .expect("IPv4 loopback ICMP probe must remain allowed")
            .is_none(),
        "loopback ICMP probe should stay unbound"
    );
    assert!(
        route
            .icmp_egress(IpAddr::V6(Ipv6Addr::LOCALHOST))
            .expect("IPv6 loopback ICMP probe must remain allowed")
            .is_none(),
        "IPv6 loopback ICMP probe should stay unbound"
    );

    // Before TUN addresses are published, configured per-family physical
    // underlay is selected fail-safely without depending on host IPv6 routes.
    egress.clear();
    egress.replace_for(
        false,
        Some(zero_platform_tokio::EgressInterface::new("eth-v4", 7).expect("valid v4 egress")),
    );
    egress.replace_for(
        true,
        Some(zero_platform_tokio::EgressInterface::new("eth-v6", 11).expect("valid v6 egress")),
    );
    assert_eq!(
        route
            .icmp_egress(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)))
            .expect("configured IPv4 physical egress should be selected")
            .as_ref()
            .map(|iface| iface.name()),
        Some("eth-v4")
    );
    assert_eq!(
        route
            .icmp_egress("2001:db8::1".parse().unwrap())
            .expect("configured IPv6 physical egress should be selected")
            .as_ref()
            .map(|iface| iface.name()),
        Some("eth-v6")
    );
}
