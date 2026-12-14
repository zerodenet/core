//! IPv4/IPv6 + UDP interception and reply packet synthesis for MagicDNS.
//!
//! Intercepts outbound UDP packets addressed to `100.100.100.100:53` or
//! `[fd7a:115c:a1e0::53]:53` and builds standards-compliant IP + UDP reply
//! packets with valid IPv4 header and UDP pseudo-header checksums.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::dns::{MAGIC_DNS_IPV4, MAGIC_DNS_IPV6};

const PROTO_UDP: u8 = 17;
const DNS_PORT: u16 = 53;
const IPV4_HEADER_LEN: usize = 20;
const IPV6_HEADER_LEN: usize = 40;
const UDP_HEADER_LEN: usize = 8;

/// Parsed outbound MagicDNS UDP query packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MagicDnsQuery<'a> {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dns_payload: &'a [u8],
}

/// Extracts a MagicDNS UDP query if `packet` is a non-fragmented IPv4/IPv6 UDP
/// datagram addressed to `MAGIC_DNS_IPV4:53` or `MAGIC_DNS_IPV6:53`.
pub(crate) fn parse_magic_dns_query(packet: &[u8]) -> Option<MagicDnsQuery<'_>> {
    let version = packet.first()? >> 4;
    match version {
        4 => parse_v4_dns_query(packet),
        6 => parse_v6_dns_query(packet),
        _ => None,
    }
}

fn parse_v4_dns_query(packet: &[u8]) -> Option<MagicDnsQuery<'_>> {
    if packet.len() < IPV4_HEADER_LEN + UDP_HEADER_LEN {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0F) * 4;
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if ihl < IPV4_HEADER_LEN || total_len < ihl + UDP_HEADER_LEN || packet.len() < total_len {
        return None;
    }
    let frag_flags_and_offset = u16::from_be_bytes([packet[6], packet[7]]);
    let frag_offset = frag_flags_and_offset & 0x1FFF;
    let more_frags = (frag_flags_and_offset & 0x2000) != 0;
    if frag_offset != 0 || more_frags || packet[9] != PROTO_UDP {
        return None;
    }

    let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    if dst != MAGIC_DNS_IPV4 {
        return None;
    }

    let udp = &packet[ihl..total_len];
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if dst_port != DNS_PORT || udp_len < UDP_HEADER_LEN || udp_len > udp.len() {
        return None;
    }

    Some(MagicDnsQuery {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        src_port,
        dns_payload: &udp[UDP_HEADER_LEN..udp_len],
    })
}

fn parse_v6_dns_query(packet: &[u8]) -> Option<MagicDnsQuery<'_>> {
    if packet.len() < IPV6_HEADER_LEN + UDP_HEADER_LEN {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let total_len = IPV6_HEADER_LEN + payload_len;
    if payload_len < UDP_HEADER_LEN || packet.len() < total_len || packet[6] != PROTO_UDP {
        return None;
    }

    let mut src_bytes = [0u8; 16];
    let mut dst_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&packet[8..24]);
    dst_bytes.copy_from_slice(&packet[24..40]);
    let src = Ipv6Addr::from(src_bytes);
    let dst = Ipv6Addr::from(dst_bytes);
    if dst != MAGIC_DNS_IPV6 {
        return None;
    }

    let udp = &packet[IPV6_HEADER_LEN..total_len];
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if dst_port != DNS_PORT || udp_len < UDP_HEADER_LEN || udp_len > udp.len() {
        return None;
    }

    Some(MagicDnsQuery {
        src_ip: IpAddr::V6(src),
        dst_ip: IpAddr::V6(dst),
        src_port,
        dns_payload: &udp[UDP_HEADER_LEN..udp_len],
    })
}

/// Synthesizes a complete IPv4/IPv6 + UDP response packet swapping source and
/// destination addresses and ports, with valid IP and UDP checksums.
pub(crate) fn build_magic_dns_reply(
    query: &MagicDnsQuery<'_>,
    dns_reply: &[u8],
) -> Option<Vec<u8>> {
    match (query.dst_ip, query.src_ip) {
        (IpAddr::V4(src_v4), IpAddr::V4(dst_v4)) => {
            build_v4_udp_packet(src_v4, dst_v4, DNS_PORT, query.src_port, dns_reply)
        }
        (IpAddr::V6(src_v6), IpAddr::V6(dst_v6)) => {
            build_v6_udp_packet(src_v6, dst_v6, DNS_PORT, query.src_port, dns_reply)
        }
        _ => None,
    }
}

fn build_v4_udp_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = u16::try_from(UDP_HEADER_LEN.checked_add(payload.len())?).ok()?;
    let total_len = u16::try_from(IPV4_HEADER_LEN.checked_add(usize::from(udp_len))?).ok()?;

    let mut pkt = Vec::with_capacity(usize::from(total_len));
    // IPv4 header (20 bytes)
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes()); // Identification
    pkt.extend_from_slice(&0x4000u16.to_be_bytes()); // DF
    pkt.push(64); // TTL
    pkt.push(PROTO_UDP);
    pkt.extend_from_slice(&0u16.to_be_bytes()); // Header checksum placeholder
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());

    let ip_csum = finalize_checksum(checksum_add(0, &pkt[..IPV4_HEADER_LEN]));
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // UDP header (8 bytes) + payload
    let udp_start = pkt.len();
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes()); // UDP checksum placeholder
    pkt.extend_from_slice(payload);

    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src.octets());
    pseudo[4..8].copy_from_slice(&dst.octets());
    pseudo[8] = 0;
    pseudo[9] = PROTO_UDP;
    pseudo[10..12].copy_from_slice(&udp_len.to_be_bytes());

    let sum = checksum_add(checksum_add(0, &pseudo), &pkt[udp_start..]);
    let mut udp_csum = finalize_checksum(sum);
    if udp_csum == 0 {
        udp_csum = 0xFFFF;
    }
    pkt[udp_start + 6..udp_start + 8].copy_from_slice(&udp_csum.to_be_bytes());
    Some(pkt)
}

fn build_v6_udp_packet(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = u16::try_from(UDP_HEADER_LEN.checked_add(payload.len())?).ok()?;
    let total_len = IPV6_HEADER_LEN.checked_add(usize::from(udp_len))?;

    let mut pkt = Vec::with_capacity(total_len);
    // IPv6 header (40 bytes)
    pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.push(PROTO_UDP);
    pkt.push(64); // Hop limit
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());

    // UDP header (8 bytes) + payload
    let udp_start = pkt.len();
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes()); // UDP checksum placeholder
    pkt.extend_from_slice(payload);

    let mut pseudo = [0u8; 40];
    pseudo[0..16].copy_from_slice(&src.octets());
    pseudo[16..32].copy_from_slice(&dst.octets());
    pseudo[32..36].copy_from_slice(&u32::from(udp_len).to_be_bytes());
    pseudo[39] = PROTO_UDP;

    let sum = checksum_add(checksum_add(0, &pseudo), &pkt[udp_start..]);
    let mut udp_csum = finalize_checksum(sum);
    if udp_csum == 0 {
        udp_csum = 0xFFFF;
    }
    pkt[udp_start + 6..udp_start + 8].copy_from_slice(&udp_csum.to_be_bytes());
    Some(pkt)
}

fn checksum_add(mut sum: u32, data: &[u8]) -> u32 {
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(&rem) = remainder.first() {
        sum += u32::from(rem) << 8;
    }
    sum
}

fn finalize_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}
