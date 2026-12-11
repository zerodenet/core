//! IP packet parsing and SNAT source-rewriting helpers for [`PacketFilter`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const PROTO_ICMPV4: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_IPV6_FRAGMENT: u8 = 44;
pub const PROTO_ICMPV6: u8 = 58;
pub const PROTO_TSMP: u8 = 99;
pub const PROTO_SCTP: u8 = 132;

const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_ACK: u8 = 0x10;

/// Parsed IP + transport header fields needed by the inbound/outbound filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ParsedIpPacket {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub is_non_initial_fragment: bool,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: u8,
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub has_transport_header: bool,
}

impl ParsedIpPacket {
    /// Reports whether this is a TCP SYN without ACK (new connection initiation).
    pub fn is_tcp_syn(&self) -> bool {
        self.proto == PROTO_TCP
            && self.has_transport_header
            && (self.tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == TCP_FLAG_SYN
    }

    /// Reports whether this is an ICMPv4 or ICMPv6 Echo Reply.
    pub fn is_icmp_echo_reply(&self) -> bool {
        if !self.has_transport_header {
            return false;
        }
        match self.proto {
            PROTO_ICMPV4 => self.icmp_type == 0 && self.icmp_code == 0,
            PROTO_ICMPV6 => self.icmp_type == 129 && self.icmp_code == 0,
            _ => false,
        }
    }

    /// Reports whether this is an ICMPv4 or ICMPv6 Error packet.
    pub fn is_icmp_error(&self) -> bool {
        if !self.has_transport_header {
            return false;
        }
        match self.proto {
            PROTO_ICMPV4 => matches!(self.icmp_type, 3 | 11 | 12),
            PROTO_ICMPV6 => matches!(self.icmp_type, 1..=4),
            _ => false,
        }
    }
}

/// Extracts `(src_ip, dst_ip)` from an IPv4 or IPv6 packet header.
pub fn extract_ip_endpoints(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    let version = packet.first()? >> 4;
    match version {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = usize::from(packet[0] & 0x0F) * 4;
            if ihl < 20 || packet.len() < ihl {
                return None;
            }
            let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
            let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            Some((IpAddr::V4(src), IpAddr::V4(dst)))
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let mut src_bytes = [0u8; 16];
            let mut dst_bytes = [0u8; 16];
            src_bytes.copy_from_slice(&packet[8..24]);
            dst_bytes.copy_from_slice(&packet[24..40]);
            Some((
                IpAddr::V6(Ipv6Addr::from(src_bytes)),
                IpAddr::V6(Ipv6Addr::from(dst_bytes)),
            ))
        }
        _ => None,
    }
}

/// Rewrites the source IP address of an IPv4 or IPv6 packet in place (SNAT),
/// updating the IPv4 header checksum and TCP/UDP/ICMPv6 pseudo-header checksums.
///
/// Returns `false` if the packet is malformed or the address family does not match.
pub fn rewrite_source_ip(packet: &mut [u8], new_src: IpAddr) -> bool {
    let Some(&first) = packet.first() else {
        return false;
    };
    match (first >> 4, new_src) {
        (4, IpAddr::V4(new_v4)) => rewrite_v4_source(packet, new_v4),
        (6, IpAddr::V6(new_v6)) => rewrite_v6_source(packet, new_v6),
        _ => false,
    }
}

fn rewrite_v4_source(packet: &mut [u8], new_v4: Ipv4Addr) -> bool {
    if packet.len() < 20 {
        return false;
    }
    let ihl = usize::from(packet[0] & 0x0F) * 4;
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if ihl < 20 || total_len < ihl || packet.len() < total_len {
        return false;
    }

    let old_src = [packet[12], packet[13], packet[14], packet[15]];
    let new_src = new_v4.octets();
    if old_src == new_src {
        return true;
    }

    packet[12..16].copy_from_slice(&new_src);
    packet[10] = 0;
    packet[11] = 0;
    let hdr_csum = internet_checksum(&packet[..ihl]);
    packet[10..12].copy_from_slice(&hdr_csum.to_be_bytes());

    let frag_offset = u16::from_be_bytes([packet[6], packet[7]]) & 0x1FFF;
    if frag_offset == 0 {
        let proto = packet[9];
        update_transport_checksum(
            &mut packet[ihl..total_len],
            proto,
            &old_src,
            &new_src,
            false,
        );
    }
    true
}

fn rewrite_v6_source(packet: &mut [u8], new_v6: Ipv6Addr) -> bool {
    if packet.len() < 40 {
        return false;
    }
    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let total_len = 40 + payload_len;
    if packet.len() < total_len {
        return false;
    }

    let mut old_src = [0u8; 16];
    old_src.copy_from_slice(&packet[8..24]);
    let new_src = new_v6.octets();
    if old_src == new_src {
        return true;
    }

    packet[8..24].copy_from_slice(&new_src);

    let mut proto = packet[6];
    let mut sub_offset = 40;
    let mut non_initial_fragment = false;
    if proto == PROTO_IPV6_FRAGMENT {
        if total_len < 48 {
            return true;
        }
        proto = packet[40];
        let frag_offset = u16::from_be_bytes([packet[42], packet[43]]) >> 3;
        non_initial_fragment = frag_offset != 0;
        sub_offset = 48;
    }

    if !non_initial_fragment {
        update_transport_checksum(
            &mut packet[sub_offset..total_len],
            proto,
            &old_src,
            &new_src,
            true,
        );
    }
    true
}

fn update_transport_checksum(sub: &mut [u8], proto: u8, old_ip: &[u8], new_ip: &[u8], is_v6: bool) {
    match proto {
        PROTO_TCP if sub.len() >= 20 => {
            let old = u16::from_be_bytes([sub[16], sub[17]]);
            let updated = incremental_checksum(old, old_ip, new_ip, false);
            sub[16..18].copy_from_slice(&updated.to_be_bytes());
        }
        PROTO_UDP if sub.len() >= 8 => {
            let old = u16::from_be_bytes([sub[6], sub[7]]);
            if old != 0 || is_v6 {
                let updated = incremental_checksum(old, old_ip, new_ip, true);
                sub[6..8].copy_from_slice(&updated.to_be_bytes());
            }
        }
        PROTO_ICMPV6 if is_v6 && sub.len() >= 4 => {
            let old = u16::from_be_bytes([sub[2], sub[3]]);
            let updated = incremental_checksum(old, old_ip, new_ip, false);
            sub[2..4].copy_from_slice(&updated.to_be_bytes());
        }
        _ => {}
    }
}

/// RFC 1071 16-bit one's complement checksum.
fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(&rem) = remainder.first() {
        sum += u32::from(rem) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// RFC 1624 incremental checksum update replacing `old_bytes` with `new_bytes`.
fn incremental_checksum(old_csum: u16, old_bytes: &[u8], new_bytes: &[u8], is_udp: bool) -> u16 {
    let mut sum = u32::from(!old_csum);
    let (old_chunks, _) = old_bytes.as_chunks::<2>();
    let (new_chunks, _) = new_bytes.as_chunks::<2>();
    for (o, n) in old_chunks.iter().zip(new_chunks.iter()) {
        let old_word = u16::from_be_bytes(*o);
        let new_word = u16::from_be_bytes(*n);
        sum += u32::from(!old_word);
        sum += u32::from(new_word);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let updated = !(sum as u16);
    if is_udp && updated == 0 {
        0xFFFF
    } else {
        updated
    }
}

pub(crate) fn parse_ip_packet(packet: &[u8]) -> Option<ParsedIpPacket> {
    let version = packet.first()? >> 4;
    match version {
        4 => parse_ipv4(packet),
        6 => parse_ipv6(packet),
        _ => None,
    }
}

fn parse_ipv4(packet: &[u8]) -> Option<ParsedIpPacket> {
    if packet.len() < 20 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0F) * 4;
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if ihl < 20 || total_len < ihl || packet.len() < total_len {
        return None;
    }

    let frag_offset = u16::from_be_bytes([packet[6], packet[7]]) & 0x1FFF;
    let more_frags = (packet[6] & 0x20) != 0;
    let proto = packet[9];
    let src = IpAddr::V4(Ipv4Addr::new(
        packet[12], packet[13], packet[14], packet[15],
    ));
    let dst = IpAddr::V4(Ipv4Addr::new(
        packet[16], packet[17], packet[18], packet[19],
    ));

    if frag_offset != 0 {
        return Some(ParsedIpPacket {
            src,
            dst,
            proto,
            is_non_initial_fragment: true,
            src_port: 0,
            dst_port: 0,
            tcp_flags: 0,
            icmp_type: 0,
            icmp_code: 0,
            has_transport_header: false,
        });
    }

    if proto == PROTO_TSMP && more_frags {
        return None;
    }

    Some(parse_transport(src, dst, proto, &packet[ihl..total_len]))
}

fn parse_ipv6(packet: &[u8]) -> Option<ParsedIpPacket> {
    if packet.len() < 40 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let total_len = 40 + payload_len;
    if packet.len() < total_len {
        return None;
    }

    let mut src_bytes = [0u8; 16];
    let mut dst_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&packet[8..24]);
    dst_bytes.copy_from_slice(&packet[24..40]);
    let src = IpAddr::V6(Ipv6Addr::from(src_bytes));
    let dst = IpAddr::V6(Ipv6Addr::from(dst_bytes));

    let mut proto = packet[6];
    let mut sub_offset = 40;
    if proto == PROTO_IPV6_FRAGMENT {
        if total_len < 48 {
            return None;
        }
        proto = packet[40];
        let frag_offset = u16::from_be_bytes([packet[42], packet[43]]) >> 3;
        let more_frags = (packet[43] & 0x01) != 0;
        if frag_offset != 0 {
            return Some(ParsedIpPacket {
                src,
                dst,
                proto,
                is_non_initial_fragment: true,
                src_port: 0,
                dst_port: 0,
                tcp_flags: 0,
                icmp_type: 0,
                icmp_code: 0,
                has_transport_header: false,
            });
        }
        if proto == PROTO_TSMP && more_frags {
            return None;
        }
        sub_offset = 48;
    }

    Some(parse_transport(
        src,
        dst,
        proto,
        &packet[sub_offset..total_len],
    ))
}

fn parse_transport(src: IpAddr, dst: IpAddr, proto: u8, sub: &[u8]) -> ParsedIpPacket {
    let mut parsed = ParsedIpPacket {
        src,
        dst,
        proto,
        is_non_initial_fragment: false,
        src_port: 0,
        dst_port: 0,
        tcp_flags: 0,
        icmp_type: 0,
        icmp_code: 0,
        has_transport_header: false,
    };

    match proto {
        PROTO_TCP if sub.len() >= 20 => {
            parsed.src_port = u16::from_be_bytes([sub[0], sub[1]]);
            parsed.dst_port = u16::from_be_bytes([sub[2], sub[3]]);
            parsed.tcp_flags = sub[13];
            parsed.has_transport_header = true;
        }
        PROTO_UDP if sub.len() >= 8 => {
            parsed.src_port = u16::from_be_bytes([sub[0], sub[1]]);
            parsed.dst_port = u16::from_be_bytes([sub[2], sub[3]]);
            parsed.has_transport_header = true;
        }
        PROTO_SCTP if sub.len() >= 12 => {
            parsed.src_port = u16::from_be_bytes([sub[0], sub[1]]);
            parsed.dst_port = u16::from_be_bytes([sub[2], sub[3]]);
            parsed.has_transport_header = true;
        }
        PROTO_ICMPV4 | PROTO_ICMPV6 if sub.len() >= 8 => {
            parsed.icmp_type = sub[0];
            parsed.icmp_code = sub[1];
            parsed.has_transport_header = true;
        }
        PROTO_TSMP if !sub.is_empty() => {
            parsed.has_transport_header = true;
        }
        _ => {}
    }

    parsed
}
