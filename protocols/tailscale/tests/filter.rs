use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use tailscale::filter::{
    extract_ip_endpoints, rewrite_source_ip, FilterVerdict, PacketFilter, UDP_FLOW_TTL,
};
use tailscale::tailcfg::{FilterRule, NetPortRange, PortRange};
use tailscale::validation::parse_cidr;

fn ones_complement_checksum(chunks: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    let mut carry_byte: Option<u8> = None;
    for slice in chunks {
        let mut idx = 0;
        if let Some(prev) = carry_byte.take() {
            if let Some(&first) = slice.first() {
                sum += u32::from(u16::from_be_bytes([prev, first]));
                idx = 1;
            } else {
                carry_byte = Some(prev);
                continue;
            }
        }
        let rest = &slice[idx..];
        let (pairs, remainder) = rest.as_chunks::<2>();
        for pair in pairs {
            sum += u32::from(u16::from_be_bytes(*pair));
        }
        if let Some(&rem) = remainder.first() {
            carry_byte = Some(rem);
        }
    }
    if let Some(rem) = carry_byte {
        sum += u32::from(rem) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut pkt = vec![0u8; 20 + payload.len()];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = proto;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let hdr_csum = ones_complement_checksum(&[&pkt[..20]]);
    pkt[10..12].copy_from_slice(&hdr_csum.to_be_bytes());
    pkt[20..].copy_from_slice(payload);
    pkt
}

fn build_ipv4_tcp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, flags: u8) -> Vec<u8> {
    let mut tcp = vec![0u8; 24];
    tcp[0..2].copy_from_slice(&sport.to_be_bytes());
    tcp[2..4].copy_from_slice(&dport.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = flags;
    tcp[20..24].copy_from_slice(b"test");
    let pseudo = build_v4_pseudo(src, dst, 6, tcp.len() as u16);
    let csum = ones_complement_checksum(&[&pseudo, &tcp]);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    build_ipv4_packet(src, dst, 6, &tcp)
}

fn build_ipv4_udp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, body: &[u8]) -> Vec<u8> {
    let len = (8 + body.len()) as u16;
    let mut udp = vec![0u8; usize::from(len)];
    udp[0..2].copy_from_slice(&sport.to_be_bytes());
    udp[2..4].copy_from_slice(&dport.to_be_bytes());
    udp[4..6].copy_from_slice(&len.to_be_bytes());
    udp[8..].copy_from_slice(body);
    let pseudo = build_v4_pseudo(src, dst, 17, len);
    let mut csum = ones_complement_checksum(&[&pseudo, &udp]);
    if csum == 0 {
        csum = 0xFFFF;
    }
    udp[6..8].copy_from_slice(&csum.to_be_bytes());
    build_ipv4_packet(src, dst, 17, &udp)
}

fn build_ipv4_icmp(src: Ipv4Addr, dst: Ipv4Addr, icmp_type: u8, icmp_code: u8) -> Vec<u8> {
    let mut icmp = vec![0u8; 8];
    icmp[0] = icmp_type;
    icmp[1] = icmp_code;
    let csum = ones_complement_checksum(&[&icmp]);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    build_ipv4_packet(src, dst, 1, &icmp)
}

fn build_ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, payload: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0u8; 40 + payload.len()];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    pkt[6] = proto;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    pkt[40..].copy_from_slice(payload);
    pkt
}

fn build_v4_pseudo(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, len: u16) -> [u8; 12] {
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src.octets());
    pseudo[4..8].copy_from_slice(&dst.octets());
    pseudo[9] = proto;
    pseudo[10..12].copy_from_slice(&len.to_be_bytes());
    pseudo
}

fn build_v6_pseudo(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, len: u32) -> [u8; 40] {
    let mut pseudo = [0u8; 40];
    pseudo[0..16].copy_from_slice(&src.octets());
    pseudo[16..32].copy_from_slice(&dst.octets());
    pseudo[32..36].copy_from_slice(&len.to_be_bytes());
    pseudo[39] = proto;
    pseudo
}

#[test]
fn empty_filter_denies_unsolicited_but_allows_return_and_tsmp() {
    let self_ip = Ipv4Addr::new(100, 64, 0, 1);
    let peer_ip = Ipv4Addr::new(100, 64, 0, 2);
    let now = Instant::now();

    let mut filter = PacketFilter::new(vec![IpAddr::V4(self_ip)], vec![], Some(&[]));

    // TCP SYN denied; TCP SYN+ACK and ACK allowed.
    let syn = build_ipv4_tcp(peer_ip, self_ip, 50000, 443, 0x02);
    let syn_ack = build_ipv4_tcp(peer_ip, self_ip, 50000, 443, 0x12);
    let ack = build_ipv4_tcp(peer_ip, self_ip, 50000, 443, 0x10);
    assert_eq!(filter.check_inbound(now, &syn), FilterVerdict::Drop);
    assert_eq!(filter.check_inbound(now, &syn_ack), FilterVerdict::Accept);
    assert_eq!(filter.check_inbound(now, &ack), FilterVerdict::Accept);

    // ICMP echo request denied; echo reply & unreachable allowed.
    let echo_req = build_ipv4_icmp(peer_ip, self_ip, 8, 0);
    let echo_rep = build_ipv4_icmp(peer_ip, self_ip, 0, 0);
    let unreach = build_ipv4_icmp(peer_ip, self_ip, 3, 1);
    assert_eq!(filter.check_inbound(now, &echo_req), FilterVerdict::Drop);
    assert_eq!(filter.check_inbound(now, &echo_rep), FilterVerdict::Accept);
    assert_eq!(filter.check_inbound(now, &unreach), FilterVerdict::Accept);

    // TSMP (proto 99) always accepted for local dst.
    let tsmp = build_ipv4_packet(peer_ip, self_ip, 99, b"tsmp-ping");
    assert_eq!(filter.check_inbound(now, &tsmp), FilterVerdict::Accept);

    // Non-local destination always dropped, even for TSMP.
    let other_dst = build_ipv4_packet(peer_ip, Ipv4Addr::new(100, 64, 0, 99), 99, b"tsmp");
    assert_eq!(filter.check_inbound(now, &other_dst), FilterVerdict::Drop);
}

#[test]
fn udp_outbound_flow_auto_allows_return_until_expiry() {
    let self_ip = Ipv4Addr::new(100, 64, 0, 1);
    let peer_ip = Ipv4Addr::new(100, 64, 0, 2);
    let t0 = Instant::now();

    let mut filter = PacketFilter::new(vec![IpAddr::V4(self_ip)], vec![], None);

    let outbound = build_ipv4_udp(self_ip, peer_ip, 40000, 53, b"query");
    let inbound = build_ipv4_udp(peer_ip, self_ip, 53, 40000, b"reply");
    let wrong_port = build_ipv4_udp(peer_ip, self_ip, 53, 40001, b"spoof");

    assert_eq!(filter.check_inbound(t0, &inbound), FilterVerdict::Drop);

    filter.record_outbound(t0, &outbound);
    assert_eq!(
        filter.check_inbound(t0 + Duration::from_secs(10), &inbound),
        FilterVerdict::Accept
    );
    assert_eq!(
        filter.check_inbound(t0 + Duration::from_secs(10), &wrong_port),
        FilterVerdict::Drop
    );

    // Expired after UDP_FLOW_TTL since last touch.
    assert_eq!(
        filter.check_inbound(
            t0 + Duration::from_secs(10) + UDP_FLOW_TTL + Duration::from_secs(1),
            &inbound
        ),
        FilterVerdict::Drop
    );
}

#[test]
fn acl_rules_match_ranges_cidrs_icmp_and_reject_legacy_bits() {
    let self_ip = Ipv4Addr::new(100, 64, 0, 1);
    let peer_ip = Ipv4Addr::new(100, 64, 0, 15);
    let blocked_peer = Ipv4Addr::new(100, 64, 0, 50);
    let now = Instant::now();

    let rules = vec![FilterRule {
        src_ips: vec![
            "cap:ignore-me".to_string(),
            "100.64.0.10-100.64.0.20".to_string(),
        ],
        dst_ports: vec![NetPortRange {
            ip: "100.64.0.0/24".to_string(),
            ports: PortRange {
                first: 8000,
                last: 8080,
            },
        }],
        ip_proto: vec![],
        ..FilterRule::default()
    }];

    let mut filter = PacketFilter::new(
        vec![IpAddr::V4(self_ip)],
        vec![parse_cidr("10.0.0.0/24").unwrap()],
        Some(&rules),
    );

    let ok_syn = build_ipv4_tcp(peer_ip, self_ip, 12345, 8080, 0x02);
    let bad_port = build_ipv4_tcp(peer_ip, self_ip, 12345, 9000, 0x02);
    let bad_src = build_ipv4_tcp(blocked_peer, self_ip, 12345, 8080, 0x02);
    let ok_icmp = build_ipv4_icmp(peer_ip, self_ip, 8, 0);

    assert_eq!(filter.check_inbound(now, &ok_syn), FilterVerdict::Accept);
    assert_eq!(filter.check_inbound(now, &bad_port), FilterVerdict::Drop);
    assert_eq!(filter.check_inbound(now, &bad_src), FilterVerdict::Drop);
    assert_eq!(filter.check_inbound(now, &ok_icmp), FilterVerdict::Accept);

    // Legacy SrcBits rejects the entire filter.
    let legacy_rules = vec![FilterRule {
        src_ips: vec!["*".to_string()],
        dst_ports: vec![NetPortRange {
            ip: "*".to_string(),
            ports: PortRange {
                first: 0,
                last: 65535,
            },
        }],
        src_bits: Some(serde_json::json!([32])),
        ..FilterRule::default()
    }];
    let mut rejected = PacketFilter::new(vec![IpAddr::V4(self_ip)], vec![], Some(&legacy_rules));
    assert_eq!(rejected.rule_count(), 0);
    assert_eq!(rejected.check_inbound(now, &ok_syn), FilterVerdict::Drop);
}

#[test]
fn snat_rewrite_updates_ipv4_and_ipv6_checksums_accurately() {
    let old_v4 = Ipv4Addr::new(100, 64, 0, 1);
    let new_v4 = Ipv4Addr::new(100, 64, 10, 5);
    let dst_v4 = Ipv4Addr::new(100, 64, 0, 2);

    // IPv4 TCP
    let mut v4_tcp = build_ipv4_tcp(old_v4, dst_v4, 43210, 80, 0x02);
    assert_eq!(
        extract_ip_endpoints(&v4_tcp),
        Some((IpAddr::V4(old_v4), IpAddr::V4(dst_v4)))
    );
    assert!(rewrite_source_ip(&mut v4_tcp, IpAddr::V4(new_v4)));
    assert_eq!(
        extract_ip_endpoints(&v4_tcp),
        Some((IpAddr::V4(new_v4), IpAddr::V4(dst_v4)))
    );
    assert_eq!(ones_complement_checksum(&[&v4_tcp[..20]]), 0);
    let expected_v4_tcp = build_ipv4_tcp(new_v4, dst_v4, 43210, 80, 0x02);
    assert_eq!(v4_tcp, expected_v4_tcp);

    // IPv4 UDP
    let mut v4_udp = build_ipv4_udp(old_v4, dst_v4, 5555, 53, b"hello-tailscale");
    assert!(rewrite_source_ip(&mut v4_udp, IpAddr::V4(new_v4)));
    let expected_v4_udp = build_ipv4_udp(new_v4, dst_v4, 5555, 53, b"hello-tailscale");
    assert_eq!(v4_udp, expected_v4_udp);

    // IPv6 UDP + ICMPv6
    let old_v6 = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1);
    let new_v6 = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 99);
    let dst_v6 = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 2);

    let mut icmp6 = vec![128, 0, 0, 0, 0x12, 0x34, 0x00, 0x01, b'o', b'k'];
    let pseudo_old = build_v6_pseudo(old_v6, dst_v6, 58, icmp6.len() as u32);
    let csum_old = ones_complement_checksum(&[&pseudo_old, &icmp6]);
    icmp6[2..4].copy_from_slice(&csum_old.to_be_bytes());
    let mut v6_icmp = build_ipv6_packet(old_v6, dst_v6, 58, &icmp6);
    assert!(rewrite_source_ip(&mut v6_icmp, IpAddr::V6(new_v6)));

    let mut expected_icmp6 = vec![128, 0, 0, 0, 0x12, 0x34, 0x00, 0x01, b'o', b'k'];
    let pseudo_new = build_v6_pseudo(new_v6, dst_v6, 58, expected_icmp6.len() as u32);
    let csum_new = ones_complement_checksum(&[&pseudo_new, &expected_icmp6]);
    expected_icmp6[2..4].copy_from_slice(&csum_new.to_be_bytes());
    let expected_v6 = build_ipv6_packet(new_v6, dst_v6, 58, &expected_icmp6);
    assert_eq!(v6_icmp, expected_v6);
}
