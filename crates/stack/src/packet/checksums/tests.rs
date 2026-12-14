use super::*;

fn joined_reference(prefix: &[u8], data: &[u8]) -> u16 {
    let bytes: Vec<_> = prefix.iter().chain(data).copied().collect();
    let mut sum = 0_u32;
    for pair in bytes.chunks(2) {
        sum += u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[test]
fn borrowed_transport_checksums_match_joined_reference_for_odd_even_and_maximum_packets() {
    let source4 = Ipv4Addr::new(192, 0, 2, 1);
    let destination4 = Ipv4Addr::new(198, 51, 100, 7);
    let source6 = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
    let destination6 = "2001:db8::7".parse::<Ipv6Addr>().unwrap();
    for length in [0, 1, 2, 31, 512, 1_279, 65_515] {
        let data: Vec<_> = (0..length).map(|i| (i * 37 + 11) as u8).collect();
        for protocol in [IPPROTO_TCP, IPPROTO_UDP, super::super::IPPROTO_ICMPV6] {
            let mut prefix4 = Vec::from(source4.octets());
            prefix4.extend(destination4.octets());
            prefix4.extend([0, protocol]);
            prefix4.extend((length as u16).to_be_bytes());
            assert_eq!(
                transport_checksum_v4(&source4, &destination4, protocol, &data),
                joined_reference(&prefix4, &data)
            );
            let mut prefix6 = Vec::from(source6.octets());
            prefix6.extend(destination6.octets());
            prefix6.extend((length as u32).to_be_bytes());
            prefix6.extend([0, 0, 0, protocol]);
            assert_eq!(
                transport_checksum_v6(&source6, &destination6, protocol, &data),
                joined_reference(&prefix6, &data)
            );
        }
    }
}

#[test]
fn udp_computed_zero_is_still_transmitted_as_all_ones() {
    let source4 = Ipv4Addr::new(192, 0, 2, 1);
    let destination4 = Ipv4Addr::new(198, 51, 100, 7);
    let source6 = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
    let destination6 = "2001:db8::7".parse::<Ipv6Addr>().unwrap();
    let mut udp = [0; 10];
    let compensation = transport_checksum_v4(&source4, &destination4, IPPROTO_UDP, &udp);
    udp[8..].copy_from_slice(&compensation.to_be_bytes());
    assert_eq!(
        transport_checksum_v4(&source4, &destination4, IPPROTO_UDP, &udp),
        0
    );
    assert_eq!(udp_checksum_v4(&source4, &destination4, &udp), 0xffff);
    udp[8..].fill(0);
    let compensation = transport_checksum_v6(&source6, &destination6, IPPROTO_UDP, &udp);
    udp[8..].copy_from_slice(&compensation.to_be_bytes());
    assert_eq!(
        transport_checksum_v6(&source6, &destination6, IPPROTO_UDP, &udp),
        0
    );
    assert_eq!(udp_checksum_v6(&source6, &destination6, &udp), 0xffff);
}

#[test]
fn checksum_matches_rfc1071_vector_and_odd_byte_padding() {
    assert_eq!(checksum(&[0, 1, 0xf2, 3, 0xf4, 0xf5, 0xf6, 0xf7]), 0x220d);
    assert_eq!(checksum(&[0x12]), 0xedff);
    assert_eq!(
        checksum(&[0xff; 65_535]),
        joined_reference(&[], &[0xff; 65_535])
    );
}

#[test]
fn checksum_matches_reference_across_every_chunk_alignment_boundary() {
    for length in 0..=129 {
        let data: Vec<u8> = (0..length).map(|i| ((i * 53 + 17) & 0xff) as u8).collect();
        assert_eq!(
            checksum(&data),
            joined_reference(&[], &data),
            "mismatch at length {length}"
        );
    }
}

#[test]
fn advance_ip_hop_incremental_checksum_matches_full_recompute_across_all_ttls() {
    let mut base = [0_u8; 20];
    base[0] = 0x45;
    base[2..4].copy_from_slice(&20_u16.to_be_bytes());
    base[9] = IPPROTO_TCP;
    base[12..16].copy_from_slice(&[10, 0, 0, 1]);
    base[16..20].copy_from_slice(&[198, 51, 100, 2]);
    for id in [0_u16, 0xfe00, 0xfeff, 0xff00, 0xffff] {
        base[4..6].copy_from_slice(&id.to_be_bytes());
        for ttl in 2_u8..=255 {
            let mut pkt = base;
            pkt[8] = ttl;
            pkt[10..12].fill(0);
            let initial = checksum(&pkt);
            pkt[10..12].copy_from_slice(&initial.to_be_bytes());
            assert!(super::super::advance_ip_hop(&mut pkt));
            assert_eq!(pkt[8], ttl - 1);
            let mut expected = pkt;
            expected[10..12].fill(0);
            let recomputed = checksum(&expected);
            assert_eq!(
                u16::from_be_bytes([pkt[10], pkt[11]]),
                recomputed,
                "incremental checksum mismatch for id={id:#06x} ttl={ttl}"
            );
            assert_eq!(checksum(&pkt), 0);
        }
    }
}

#[test]
fn update_tcp_timestamps_incremental_checksum_matches_full_recompute_for_v4_v6_and_alignments() {
    use super::super::{restore_ip_hop, update_tcp_timestamps, TcpPacketSpec};
    use std::net::IpAddr;

    let payload: Vec<u8> = (0..1377).map(|i| ((i * 29 + 5) & 0xff) as u8).collect();
    for (src, dst) in [
        (
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        ),
        (
            IpAddr::V6("2001:db8::2".parse::<Ipv6Addr>().unwrap()),
            IpAddr::V6("2001:db8::9".parse::<Ipv6Addr>().unwrap()),
        ),
    ] {
        for (mss, sack) in [(None, false), (Some(1460), true)] {
            let spec = TcpPacketSpec {
                source: src,
                destination: dst,
                source_port: 44321,
                destination_port: 443,
                sequence: 0x0102_0304,
                acknowledgment: 0x0506_0708,
                flags: 0x18,
                window: 65535,
                mss,
                window_scale: None,
                sack_permitted: sack,
                timestamps: Some((100, 200)),
                sack_blocks: &[],
                payload: &payload,
            };
            let mut pkt = vec![0_u8; spec.length().unwrap()];
            spec.write_into(&mut pkt).unwrap();
            assert!(update_tcp_timestamps(&mut pkt, 0xdead_beef, 0xcafe_babe));

            let mut expected = vec![0_u8; spec.length().unwrap()];
            let mut updated_spec = spec;
            updated_spec.timestamps = Some((0xdead_beef, 0xcafe_babe));
            updated_spec.write_into(&mut expected).unwrap();
            assert_eq!(pkt, expected);

            if src.is_ipv4() {
                assert!(super::super::advance_ip_hop(&mut pkt));
                assert!(restore_ip_hop(&mut pkt, 64));
                assert_eq!(pkt[..20], expected[..20]);
            }
        }
    }
}
