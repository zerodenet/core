use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use zero_core::MacAddress;
use zero_platform_tokio::{lookup_neighbor_mac, parse_proc_net_arp_line};

#[test]
fn proc_net_arp_parser_extracts_valid_entries_and_rejects_incomplete_rows() {
    let target = Ipv4Addr::new(192, 168, 1, 50);
    let complete = "192.168.1.50     0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0";
    assert_eq!(
        parse_proc_net_arp_line(complete, target),
        MacAddress::parse("aa:bb:cc:dd:ee:ff")
    );

    // Incomplete entry (flags == 0x0) must be ignored.
    let incomplete = "192.168.1.50     0x1         0x0         00:00:00:00:00:00     *        eth0";
    assert_eq!(parse_proc_net_arp_line(incomplete, target), None);

    // Broadcast / zero MACs must be ignored even if flags are non-zero.
    let broadcast = "192.168.1.50     0x1         0x2         ff:ff:ff:ff:ff:ff     *        eth0";
    assert_eq!(parse_proc_net_arp_line(broadcast, target), None);

    // Non-matching IP returns None.
    assert_eq!(
        parse_proc_net_arp_line(complete, Ipv4Addr::new(192, 168, 1, 51)),
        None
    );
}

#[test]
fn neighbor_mac_lookup_short_circuits_non_neighbor_addresses() {
    assert_eq!(lookup_neighbor_mac(IpAddr::V4(Ipv4Addr::LOCALHOST)), None);
    assert_eq!(lookup_neighbor_mac(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), None);
    assert_eq!(
        lookup_neighbor_mac(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1))),
        None
    );
    assert_eq!(lookup_neighbor_mac(IpAddr::V6(Ipv6Addr::LOCALHOST)), None);
    assert_eq!(lookup_neighbor_mac(IpAddr::V6(Ipv6Addr::UNSPECIFIED)), None);

    // Smoke-test real OS table lookup against an unallocated RFC 5737 documentation IP.
    let _ = lookup_neighbor_mac(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)));
}
