//! Tests for raw IP/TCP/UDP packet parsing, building, and checksums.
//!
//! Migrated from the inline `#[cfg(test)] mod tests` in
//! `crates/stack/src/packet.rs`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use zero_stack::packet::{
    build_tcp, build_tcp_spec, build_tcp_with_mss, build_tcp_with_options, build_udp, checksum,
    ip_protocol, parse_tcp, parse_udp, tcp_flags, tcp_mss, tcp_options, tcp_sack_permitted,
    tcp_timestamps, tcp_window, tcp_window_scale, update_tcp_timestamps, TcpPacketSpec,
    IPPROTO_TCP, IPPROTO_UDP,
};

#[test]
fn hop_rollback_restores_ipv4_options_and_ipv6_packet_in_place() {
    for (source, destination) in [("10.0.0.2", "10.0.0.1"), ("fd00::2", "fd00::1")] {
        let mut packet = build_udp(
            source.parse().unwrap(),
            destination.parse().unwrap(),
            40000,
            53,
            b"unchanged",
        );
        if packet[0] >> 4 == 4 {
            packet.splice(20..20, [1, 1, 1, 0]);
            packet[0] = 0x46;
            let len = packet.len() as u16;
            packet[2..4].copy_from_slice(&len.to_be_bytes());
            packet[10..12].fill(0);
            let sum = checksum(&packet[..24]);
            packet[10..12].copy_from_slice(&sum.to_be_bytes());
        }
        let original = packet.clone();
        let pointer = packet.as_ptr();
        let hop = zero_stack::packet::ip_hop_limit(&packet).unwrap();
        assert!(zero_stack::packet::advance_ip_hop(&mut packet));
        assert_eq!(zero_stack::packet::ip_hop_limit(&packet), Some(hop - 1));
        assert!(zero_stack::packet::restore_ip_hop(&mut packet, hop));
        assert_eq!(packet.as_ptr(), pointer);
        assert_eq!(packet, original);
    }
    assert!(!zero_stack::packet::restore_ip_hop(&mut [], 64));
}

#[test]
fn parse_tcp_roundtrip_v4() {
    let p = build_tcp(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
        12345,
        443,
        100,
        0,
        tcp_flags::SYN,
        b"",
    );
    let t = parse_tcp(&p).expect("parse tcp v4");
    assert!(t.syn);
    assert_eq!(t.seq, 100);
    assert_eq!(t.src.port, 12345);
    assert_eq!(t.dst.port, 443);
}

#[test]
fn parse_tcp_roundtrip_v6() {
    let s = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
    let d = Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0x6810, 0x1);
    let p = build_tcp(
        IpAddr::V6(s),
        IpAddr::V6(d),
        54321,
        443,
        500,
        0,
        tcp_flags::SYN,
        b"",
    );
    let t = parse_tcp(&p).expect("parse tcp v6");
    assert!(t.syn);
    assert_eq!(t.seq, 500);
}

#[test]
fn parses_peer_mss_from_syn_options() {
    let packet = build_tcp_with_mss(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
        12_345,
        443,
        100,
        0,
        tcp_flags::SYN,
        1_280,
    );
    assert_eq!(zero_stack::packet::tcp_mss(&packet), Some(1_280));
}

#[test]
fn parse_udp_roundtrip_v4() {
    let p = build_udp(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        12345,
        53,
        b"dns query",
    );
    let u = parse_udp(&p).expect("parse udp v4");
    assert_eq!(u.dst.port, 53);
    assert_eq!(u.payload, b"dns query");
}

#[test]
fn parse_udp_roundtrip_v6() {
    let s = Ipv6Addr::LOCALHOST;
    let d = Ipv6Addr::LOCALHOST;
    let p = build_udp(IpAddr::V6(s), IpAddr::V6(d), 1, 53, b"dns");
    let u = parse_udp(&p).expect("parse udp v6");
    assert_eq!(u.dst.port, 53);
    assert_eq!(u.payload, b"dns");
}

#[test]
fn ip_protocol_detect() {
    let tcp = build_tcp(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1,
        80,
        0,
        0,
        tcp_flags::SYN,
        b"",
    );
    assert_eq!(ip_protocol(&tcp), Some(IPPROTO_TCP));

    let udp = build_udp(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1,
        53,
        b"x",
    );
    assert_eq!(ip_protocol(&udp), Some(IPPROTO_UDP));
}

#[test]
fn checksum_ip_header_known() {
    // Build a minimal valid IPv4 header and verify checksum is non-zero.
    let mut hdr = [0u8; 20];
    hdr[0] = 0x45;
    hdr[2] = 0;
    hdr[3] = 20; // total length
    hdr[8] = 64;
    hdr[9] = 6; // TCP
    hdr[12..16].copy_from_slice(&[192, 168, 1, 1]);
    hdr[16..20].copy_from_slice(&[10, 0, 0, 1]);
    let c = checksum(&hdr);
    assert_ne!(c, 0);
}

#[test]
fn rejects_truncated_and_inconsistent_ip_lengths() {
    assert!(parse_tcp(&[0x45; 19]).is_none());

    let mut tcp = build_tcp(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1,
        80,
        0,
        0,
        tcp_flags::SYN,
        b"",
    );
    tcp[2..4].copy_from_slice(&u16::MAX.to_be_bytes());
    assert!(parse_tcp(&tcp).is_none());
}

#[test]
fn rejects_invalid_transport_header_lengths() {
    let mut tcp = build_tcp(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1,
        80,
        0,
        0,
        tcp_flags::SYN,
        b"",
    );
    tcp[32] = 0x40;
    assert!(parse_tcp(&tcp).is_none());

    let mut udp = build_udp(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1,
        53,
        b"payload",
    );
    udp[24..26].copy_from_slice(&7u16.to_be_bytes());
    assert!(parse_udp(&udp).is_none());
}

#[test]
fn parses_ipv6_tcp_after_hop_by_hop_options() {
    let source = Ipv6Addr::LOCALHOST;
    let destination = Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0x6810, 1);
    let tcp = build_tcp(
        IpAddr::V6(source),
        IpAddr::V6(destination),
        12_345,
        443,
        500,
        0,
        tcp_flags::ACK,
        b"hello",
    );
    let mut packet = Vec::with_capacity(tcp.len() + 8);
    packet.extend_from_slice(&tcp[..40]);
    packet.extend_from_slice(&[IPPROTO_TCP, 0, 0, 0, 0, 0, 0, 0]);
    packet.extend_from_slice(&tcp[40..]);
    packet[6] = 0;
    let payload_length = u16::from_be_bytes([packet[4], packet[5]]) + 8;
    packet[4..6].copy_from_slice(&payload_length.to_be_bytes());

    assert_eq!(ip_protocol(&packet), Some(IPPROTO_TCP));
    assert_eq!(
        parse_tcp(&packet).map(|tcp| tcp.payload),
        Some(&b"hello"[..])
    );
}

#[test]
fn rejects_ip_fragments_without_reassembly() {
    let mut ipv4 = build_tcp(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        12_345,
        443,
        500,
        0,
        tcp_flags::ACK,
        b"fragment",
    );
    ipv4[6..8].copy_from_slice(&0x2000_u16.to_be_bytes());
    assert_eq!(ip_protocol(&ipv4), None);
    assert!(parse_tcp(&ipv4).is_none());

    let tcp = build_tcp(
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        12_345,
        443,
        500,
        0,
        tcp_flags::ACK,
        b"fragment",
    );
    let mut ipv6 = Vec::with_capacity(tcp.len() + 8);
    ipv6.extend_from_slice(&tcp[..40]);
    ipv6.extend_from_slice(&[IPPROTO_TCP, 0, 0, 1, 0, 0, 0, 1]);
    ipv6.extend_from_slice(&tcp[40..]);
    ipv6[6] = 44;
    let payload_length = u16::from_be_bytes([ipv6[4], ipv6[5]]) + 8;
    ipv6[4..6].copy_from_slice(&payload_length.to_be_bytes());
    assert_eq!(ip_protocol(&ipv6), None);
    assert!(parse_tcp(&ipv6).is_none());
}

#[test]
fn tcp_window_scale_option_roundtrips_and_clamps_to_rfc7323_max() {
    let syn_v4 = build_tcp_with_options(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        41_000,
        443,
        100,
        0,
        tcp_flags::SYN,
        Some(1400),
        65_535,
        Some(7),
    );
    assert_eq!(tcp_mss(&syn_v4), Some(1400));
    assert_eq!(tcp_window_scale(&syn_v4), Some(7));
    assert_eq!(tcp_window(&syn_v4), Some(65_535));
    assert!(parse_tcp(&syn_v4).is_some_and(|tcp| tcp.syn));

    let syn_v6_clamped = build_tcp_with_options(
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        41_001,
        443,
        200,
        0,
        tcp_flags::SYN,
        None,
        32_768,
        Some(20),
    );
    assert_eq!(tcp_mss(&syn_v6_clamped), None);
    assert_eq!(
        tcp_window_scale(&syn_v6_clamped),
        Some(14),
        "RFC 7323 caps Window Scale shift count at 14"
    );
}

#[test]
fn tcp_sack_and_timestamp_options_roundtrip_and_respect_40_byte_budget() {
    let syn = build_tcp_spec(TcpPacketSpec {
        source: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        destination: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        source_port: 41_100,
        destination_port: 443,
        sequence: 1000,
        acknowledgment: 0,
        flags: tcp_flags::SYN,
        window: 65_535,
        mss: Some(1380),
        window_scale: Some(3),
        sack_permitted: true,
        timestamps: Some((12_345, 0)),
        sack_blocks: &[],
        payload: &[],
    });
    // 20 IPv4 + 20 TCP base + 20 aligned options (MSS 4 + SACK-Perm 2 + TS 10 + NOP 1 + WS 3).
    assert_eq!(syn.len(), 60);
    let opts = tcp_options(&syn);
    assert_eq!(opts.mss, Some(1380));
    assert_eq!(opts.window_scale, Some(3));
    assert!(opts.sack_permitted && tcp_sack_permitted(&syn));
    assert_eq!(opts.timestamps, Some((12_345, 0)));
    assert_eq!(tcp_timestamps(&syn), Some((12_345, 0)));

    // With Timestamps (12 bytes), TCP's 40-byte option space fits at most 3 SACK blocks.
    let four_blocks = [(10, 20), (30, 40), (50, 60), (70, 80)];
    let mut ack_with_ts = build_tcp_spec(TcpPacketSpec {
        source: IpAddr::V6(Ipv6Addr::LOCALHOST),
        destination: IpAddr::V6(Ipv6Addr::LOCALHOST),
        source_port: 41_101,
        destination_port: 443,
        sequence: 2000,
        acknowledgment: 5,
        flags: tcp_flags::ACK,
        window: 8192,
        mss: None,
        window_scale: None,
        sack_permitted: false,
        timestamps: Some((99_000, 88_000)),
        sack_blocks: &four_blocks,
        payload: &[],
    });
    assert_eq!(parse_tcp(&ack_with_ts).unwrap().data_off, 60);
    let opts = tcp_options(&ack_with_ts);
    assert_eq!(opts.timestamps, Some((99_000, 88_000)));
    assert_eq!(opts.sack_blocks(), &four_blocks[..3]);

    // In-place timestamp refresh updates TSval/TSecr while keeping checksum valid.
    assert!(update_tcp_timestamps(&mut ack_with_ts, 99_555, 88_777));
    assert_eq!(tcp_timestamps(&ack_with_ts), Some((99_555, 88_777)));
    assert_eq!(tcp_options(&ack_with_ts).sack_blocks(), &four_blocks[..3]);

    // Without Timestamps, all 4 SACK blocks fit (36 option bytes).
    let ack_no_ts = build_tcp_spec(TcpPacketSpec {
        source: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        destination: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        source_port: 41_102,
        destination_port: 443,
        sequence: 2000,
        acknowledgment: 5,
        flags: tcp_flags::ACK,
        window: 8192,
        mss: None,
        window_scale: None,
        sack_permitted: false,
        timestamps: None,
        sack_blocks: &four_blocks,
        payload: &[],
    });
    assert_eq!(parse_tcp(&ack_no_ts).unwrap().data_off, 56);
    assert_eq!(tcp_options(&ack_no_ts).sack_blocks(), &four_blocks);
}
