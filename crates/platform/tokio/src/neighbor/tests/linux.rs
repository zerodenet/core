use super::*;

#[test]
fn neighbor_dump_uses_linux_wire_layout() {
    assert_eq!(size_of::<NeighDumpRequest>(), 28);
    assert_eq!(std::mem::offset_of!(NeighDumpRequest, ndm), 16);
    // Construct the bytes independently of the Rust header. No socket needed.
    for (ip, destination) in [
        ("192.0.2.1", vec![192, 0, 2, 1]),
        (
            "2001:db8::1",
            "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets().to_vec(),
        ),
    ] {
        let target: IpAddr = ip.parse().unwrap();
        let mut msg = vec![0; 12];
        msg[0] = if target.is_ipv4() { 2 } else { 10 };
        msg[8..10].copy_from_slice(&2_u16.to_ne_bytes()); // NUD_REACHABLE
        msg.extend_from_slice(&(4 + destination.len() as u16).to_ne_bytes());
        msg.extend_from_slice(&1_u16.to_ne_bytes()); // NDA_DST
        msg.extend_from_slice(&destination);
        msg.extend_from_slice(&10_u16.to_ne_bytes());
        msg.extend_from_slice(&2_u16.to_ne_bytes()); // NDA_LLADDR
        let mac = [2, 3, 4, 5, 6, 7];
        msg.extend_from_slice(&mac);
        assert_eq!(
            parse_neigh_msg(&msg, target),
            Some((2, MacAddress::new(mac)))
        );
        assert_eq!(parse_neigh_msg(&msg[..11], target), None);
        assert_eq!(parse_neigh_msg(&msg[..msg.len() - 1], target), None);
        msg[8..10].copy_from_slice(&4_u16.to_ne_bytes()); // NUD_STALE
        assert_eq!(
            parse_neigh_msg(&msg, target),
            Some((1, MacAddress::new(mac)))
        );
        msg[8..10].copy_from_slice(&32_u16.to_ne_bytes()); // NUD_FAILED
        assert_eq!(parse_neigh_msg(&msg, target), None);
    }
}
