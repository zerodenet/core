//! Inbound ICMPv4 and ICMPv6 Echo Request responder for [`NodeDriver`](super::driver::NodeDriver).
//!
//! Answers ICMPv4 Echo Requests (type 8, code 0) and ICMPv6 Echo Requests
//! (type 128, code 0) addressed to any of the node's local Tailscale IPs with
//! standards-compliant Echo Replies (type 0 / type 129) and valid checksums.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const PROTO_ICMPV4: u8 = 1;
const PROTO_ICMPV6: u8 = 58;

const IPV4_MIN_HEADER_LEN: usize = 20;
const IPV6_HEADER_LEN: usize = 40;
const ICMP_MIN_LEN: usize = 8;

const ICMPV4_ECHO_REQUEST: u8 = 8;
const ICMPV4_ECHO_REPLY: u8 = 0;
const ICMPV6_ECHO_REQUEST: u8 = 128;
const ICMPV6_ECHO_REPLY: u8 = 129;
const DEFAULT_TTL_OR_HOP_LIMIT: u8 = 64;

/// Fast-path pre-check that rejects non-ICMP packets before locking `self_addresses`.
pub(crate) fn is_icmp_echo_candidate(packet: &[u8]) -> bool {
    let Some(&first) = packet.first() else {
        return false;
    };
    match first >> 4 {
        4 => packet.len() >= IPV4_MIN_HEADER_LEN + ICMP_MIN_LEN && packet[9] == PROTO_ICMPV4,
        6 => packet.len() >= IPV6_HEADER_LEN + ICMP_MIN_LEN && packet[6] == PROTO_ICMPV6,
        _ => false,
    }
}

/// Builds an ICMPv4 or ICMPv6 Echo Reply if `packet` is a non-fragmented Echo
/// Request addressed to one of `self_addresses`.
pub(crate) fn build_icmp_echo_reply(packet: &[u8], self_addresses: &[IpAddr]) -> Option<Vec<u8>> {
    let version = packet.first()? >> 4;
    match version {
        4 => build_icmpv4_echo_reply(packet, self_addresses),
        6 => build_icmpv6_echo_reply(packet, self_addresses),
        _ => None,
    }
}

fn build_icmpv4_echo_reply(packet: &[u8], self_addresses: &[IpAddr]) -> Option<Vec<u8>> {
    if packet.len() < IPV4_MIN_HEADER_LEN + ICMP_MIN_LEN {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0F) * 4;
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if ihl < IPV4_MIN_HEADER_LEN || total_len < ihl + ICMP_MIN_LEN || packet.len() < total_len {
        return None;
    }

    let frag_flags_and_offset = u16::from_be_bytes([packet[6], packet[7]]);
    if (frag_flags_and_offset & 0x3FFF) != 0 || packet[9] != PROTO_ICMPV4 {
        return None;
    }

    let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    if !self_addresses.contains(&IpAddr::V4(dst)) {
        return None;
    }

    let icmp = &packet[ihl..total_len];
    if icmp[0] != ICMPV4_ECHO_REQUEST || icmp[1] != 0 {
        return None;
    }

    // Build a clean 20-byte IPv4 header (stripping any IPv4 options).
    let reply_total_len = u16::try_from(IPV4_MIN_HEADER_LEN.checked_add(icmp.len())?).ok()?;
    let mut reply = Vec::with_capacity(usize::from(reply_total_len));
    reply.push(0x45);
    reply.push(packet[1]);
    reply.extend_from_slice(&reply_total_len.to_be_bytes());
    reply.extend_from_slice(&packet[4..6]);
    reply.extend_from_slice(&0x4000u16.to_be_bytes()); // DF, offset 0
    reply.push(DEFAULT_TTL_OR_HOP_LIMIT);
    reply.push(PROTO_ICMPV4);
    reply.extend_from_slice(&0u16.to_be_bytes()); // IPv4 header checksum placeholder
    reply.extend_from_slice(&dst.octets());
    reply.extend_from_slice(&src.octets());

    let ip_csum = finalize_checksum(checksum_add(0, &reply[..IPV4_MIN_HEADER_LEN]));
    reply[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let icmp_start = reply.len();
    reply.extend_from_slice(icmp);
    reply[icmp_start] = ICMPV4_ECHO_REPLY;
    reply[icmp_start + 1] = 0;
    reply[icmp_start + 2] = 0;
    reply[icmp_start + 3] = 0;

    let icmp_csum = finalize_checksum(checksum_add(0, &reply[icmp_start..]));
    reply[icmp_start + 2..icmp_start + 4].copy_from_slice(&icmp_csum.to_be_bytes());
    Some(reply)
}

fn build_icmpv6_echo_reply(packet: &[u8], self_addresses: &[IpAddr]) -> Option<Vec<u8>> {
    if packet.len() < IPV6_HEADER_LEN + ICMP_MIN_LEN {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let total_len = IPV6_HEADER_LEN.checked_add(payload_len)?;
    if payload_len < ICMP_MIN_LEN || packet.len() < total_len || packet[6] != PROTO_ICMPV6 {
        return None;
    }

    let mut src_bytes = [0u8; 16];
    let mut dst_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&packet[8..24]);
    dst_bytes.copy_from_slice(&packet[24..40]);
    let dst = Ipv6Addr::from(dst_bytes);
    if !self_addresses.contains(&IpAddr::V6(dst)) {
        return None;
    }

    let icmp = &packet[IPV6_HEADER_LEN..total_len];
    if icmp[0] != ICMPV6_ECHO_REQUEST || icmp[1] != 0 {
        return None;
    }

    let mut reply = packet[..total_len].to_vec();
    reply[7] = DEFAULT_TTL_OR_HOP_LIMIT;
    reply[8..24].copy_from_slice(&dst_bytes);
    reply[24..40].copy_from_slice(&src_bytes);
    reply[IPV6_HEADER_LEN] = ICMPV6_ECHO_REPLY;
    reply[IPV6_HEADER_LEN + 1] = 0;
    reply[IPV6_HEADER_LEN + 2] = 0;
    reply[IPV6_HEADER_LEN + 3] = 0;

    let mut pseudo = [0u8; 40];
    pseudo[0..16].copy_from_slice(&dst_bytes);
    pseudo[16..32].copy_from_slice(&src_bytes);
    pseudo[32..36].copy_from_slice(&(payload_len as u32).to_be_bytes());
    pseudo[39] = PROTO_ICMPV6;

    let sum = checksum_add(checksum_add(0, &pseudo), &reply[IPV6_HEADER_LEN..]);
    let icmp_csum = finalize_checksum(sum);
    reply[IPV6_HEADER_LEN + 2..IPV6_HEADER_LEN + 4].copy_from_slice(&icmp_csum.to_be_bytes());
    Some(reply)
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
