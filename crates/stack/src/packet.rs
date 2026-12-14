//! Raw IP/TCP/UDP packet parsing, building, and checksums.
//!
//! All functions operate on byte slices and are pure (no I/O).
//! Used by both the TCP and UDP stack implementations.

mod build;
pub use build::{TcpPacketSpec, UdpPacketSpec};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

mod checksums;
pub use checksums::checksum;
use checksums::{
    tcp_checksum_v4, tcp_checksum_v6, udp_checksum_v4, udp_checksum_v6, update_checksum_incremental,
};
mod fragment;
mod icmp;
mod identity;
pub use fragment::{
    fragment_forwarded_packet, fragment_ip_packet, fragment_ip_packet_accounted,
    fragment_ip_packet_batch, fragment_ip_packet_buffer, fragment_ip_packet_owned,
    fragment_ip_packet_prepaid, fragment_packet_lengths, ipv4_fragmentation_allowed,
    parse_ip_fragment, rebuild_fragmented_packet, write_packet_fragments, FragmentKey,
    PacketFragmentFailure, ParsedIpFragment,
};
pub use icmp::{
    build_icmp_echo_probe, build_icmp_echo_reply, build_icmp_echo_tunnel_probe,
    build_icmp_echo_unreachable_response, build_icmp_mtu_error_response, build_icmp_mtu_response,
    build_icmp_response, build_icmp_time_exceeded_response, build_local_icmp_echo_reply,
    build_udp_unreachable_response, echo_response_key, parse_icmp_echo_reply,
    parse_icmp_echo_request, parse_icmp_error, restore_echo_response, restore_echo_response_into,
    translate_echo_request, translate_echo_request_into, write_icmp_echo_probe, IcmpEchoPacketSpec,
    IcmpEchoReply, IcmpEchoRequest, IcmpErrorKind, IcmpErrorSpec, ParsedIcmpError,
};
pub use identity::{packet_conversation_key, packet_return_key, PacketConversationKey};

// ── Protocol numbers ──────────────────────────────────────────────────

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_ICMPV6: u8 = 58;

// ── Endpoint types ────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub port: u16,
}

// ── Parsed packet types ───────────────────────────────────────────────

pub struct ParsedTcp<'a> {
    pub src: Endpoint,
    pub dst: Endpoint,
    pub seq: u32,
    pub ack: u32,
    pub syn: bool,
    pub ack_flag: bool,
    pub fin: bool,
    pub rst: bool,
    pub psh: bool,
    pub data_off: u16,
    pub payload: &'a [u8],
}

pub struct ParsedUdp<'a> {
    pub src: Endpoint,
    pub dst: Endpoint,
    pub payload: &'a [u8],
}

// ── Parsing ───────────────────────────────────────────────────────────

/// Determine the transport protocol of a raw IP packet.
pub fn ip_protocol(packet: &[u8]) -> Option<u8> {
    transport_header(packet).map(|header| header.protocol)
}

/// Destination of a complete IPv4/IPv6 packet, independent of its transport.
pub fn ip_destination(packet: &[u8]) -> Option<IpAddr> {
    parse_ip(packet).map(|(_, destination, _, _)| destination)
}

/// Source of a complete IPv4/IPv6 packet, including fragmented packets.
pub fn ip_source(packet: &[u8]) -> Option<IpAddr> {
    parse_ip(packet).map(|(source, _, _, _)| source)
}

pub fn ip_hop_limit(packet: &[u8]) -> Option<u8> {
    parse_ip(packet)?;
    match packet[0] >> 4 {
        4 => Some(packet[8]),
        6 => Some(packet[7]),
        _ => None,
    }
}

/// Advance an IP packet through one L3 hop while preserving its payload.
/// Returns false for malformed packets or an exhausted TTL/Hop Limit.
pub fn advance_ip_hop(packet: &mut [u8]) -> bool {
    let Some((_, _, header_len, _)) = parse_ip(packet) else {
        return false;
    };
    match packet[0] >> 4 {
        4 if packet[8] > 1 && checksum(&packet[..header_len]) == 0 => {
            packet[8] -= 1;
            // RFC 1624 incremental update for TTL decrement (-0x0100 in network order).
            let old = u32::from(u16::from_be_bytes([packet[10], packet[11]]));
            let sum = old + 0x0100;
            let updated = ((sum & 0xffff) + (sum >> 16)) as u16;
            let updated = if updated == 0xffff { 0 } else { updated };
            packet[10..12].copy_from_slice(&updated.to_be_bytes());
            true
        }
        6 if packet[7] > 1 => {
            packet[7] -= 1;
            true
        }
        _ => false,
    }
}

/// Undo a successfully advanced hop after downstream admission failed.
/// Only the hop field and IPv4 header checksum change; payload stays in place.
pub fn restore_ip_hop(packet: &mut [u8], hop: u8) -> bool {
    let Some((_, _, _, _)) = parse_ip(packet) else {
        return false;
    };
    match packet[0] >> 4 {
        4 => {
            let old_word = [packet[8], packet[9]];
            let new_word = [hop, packet[9]];
            packet[8] = hop;
            let old_csum = u16::from_be_bytes([packet[10], packet[11]]);
            let updated = update_checksum_incremental(old_csum, &old_word, &new_word);
            packet[10..12].copy_from_slice(&updated.to_be_bytes());
            true
        }
        6 => {
            packet[7] = hop;
            true
        }
        _ => false,
    }
}

/// Return the advertised TCP receive window from a complete IP packet.
pub fn tcp_window(packet: &[u8]) -> Option<u16> {
    let transport = transport_header(packet)?;
    if transport.protocol != IPPROTO_TCP || transport.end < transport.offset + 20 {
        return None;
    }
    Some(u16::from_be_bytes([
        packet[transport.offset + 14],
        packet[transport.offset + 15],
    ]))
}

/// Parsed TCP header options (single-pass, zero heap allocation).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpOptions {
    pub mss: Option<u16>,
    pub window_scale: Option<u8>,
    pub sack_permitted: bool,
    pub timestamps: Option<(u32, u32)>,
    sack_blocks: [(u32, u32); 4],
    sack_block_count: usize,
}

impl TcpOptions {
    /// Selective Acknowledgement `(left_edge, right_edge)` blocks (RFC 2018), up to 4.
    pub fn sack_blocks(&self) -> &[(u32, u32)] {
        &self.sack_blocks[..self.sack_block_count]
    }
}

/// Parse MSS, Window Scale, SACK-Permitted, SACK blocks, and Timestamps from a
/// complete IP + TCP packet in a single zero-allocation pass.
pub fn tcp_options(packet: &[u8]) -> TcpOptions {
    let Some(transport) = transport_header(packet) else {
        return TcpOptions::default();
    };
    if transport.protocol != IPPROTO_TCP || transport.end < transport.offset + 20 {
        return TcpOptions::default();
    }
    let data_offset = usize::from((packet[transport.offset + 12] >> 4) & 0x0f) * 4;
    if data_offset <= 20 || transport.offset + data_offset > transport.end {
        return TcpOptions::default();
    }
    parse_tcp_options(&packet[transport.offset + 20..transport.offset + data_offset])
}

/// Return the MSS advertised in a TCP packet, when present.
pub fn tcp_mss(packet: &[u8]) -> Option<u16> {
    tcp_options(packet).mss
}

/// Return the RFC 7323 Window Scale shift count (clamped to 14) from a TCP
/// packet's options, when present.
pub fn tcp_window_scale(packet: &[u8]) -> Option<u8> {
    tcp_options(packet).window_scale
}

/// Return whether RFC 2018 SACK-Permitted is advertised in a TCP packet.
pub fn tcp_sack_permitted(packet: &[u8]) -> bool {
    tcp_options(packet).sack_permitted
}

/// Return the RFC 7323 `(TSval, TSecr)` timestamps from a TCP packet, when present.
pub fn tcp_timestamps(packet: &[u8]) -> Option<(u32, u32)> {
    tcp_options(packet).timestamps
}

/// Refresh an existing RFC 7323 Timestamp option `(TSval, TSecr)` in place on a
/// mutable IP + TCP packet and recompute its TCP checksum.
pub fn update_tcp_timestamps(packet: &mut [u8], tsval: u32, tsecr: u32) -> bool {
    let Some(transport) = transport_header(packet) else {
        return false;
    };
    if transport.protocol != IPPROTO_TCP || transport.end < transport.offset + 20 {
        return false;
    }
    let data_offset = usize::from((packet[transport.offset + 12] >> 4) & 0x0f) * 4;
    if data_offset <= 20 || transport.offset + data_offset > transport.end {
        return false;
    }
    let tcp_offset = transport.offset;
    let opt_start = tcp_offset + 20;
    let opt_end = tcp_offset + data_offset;
    let mut pos = opt_start;
    let mut ts_pos = None;
    while pos < opt_end {
        match packet[pos] {
            0 => break,
            1 => pos += 1,
            8 if pos + 10 <= opt_end && packet[pos + 1] == 10 => {
                ts_pos = Some(pos + 2);
                break;
            }
            _ if pos + 2 <= opt_end => {
                let len = packet[pos + 1] as usize;
                if len < 2 || pos + len > opt_end {
                    break;
                }
                pos += len;
            }
            _ => break,
        }
    }
    let Some(ts_abs) = ts_pos else {
        return false;
    };
    // Align the 8-byte timestamp field to a 2-byte boundary relative to tcp_offset
    // (8 bytes when even-aligned, 10 bytes when odd-aligned) and apply O(1) RFC 1624 update.
    let rel_start = (ts_abs - tcp_offset) & !1;
    let rel_end = ((ts_abs + 8 - tcp_offset) + 1) & !1;
    let win_start = tcp_offset + rel_start;
    let win_end = tcp_offset + rel_end;
    let mut old_window = [0_u8; 10];
    let win_len = win_end - win_start;
    old_window[..win_len].copy_from_slice(&packet[win_start..win_end]);
    packet[ts_abs..ts_abs + 4].copy_from_slice(&tsval.to_be_bytes());
    packet[ts_abs + 4..ts_abs + 8].copy_from_slice(&tsecr.to_be_bytes());
    let old_csum = u16::from_be_bytes([packet[tcp_offset + 16], packet[tcp_offset + 17]]);
    let sum = update_checksum_incremental(
        old_csum,
        &old_window[..win_len],
        &packet[win_start..win_end],
    );
    packet[tcp_offset + 16..tcp_offset + 18].copy_from_slice(&sum.to_be_bytes());
    true
}

/// Parse an IPv4/IPv6 + TCP packet.
pub fn parse_tcp(packet: &[u8]) -> Option<ParsedTcp<'_>> {
    let transport = transport_header(packet)?;
    if transport.protocol != IPPROTO_TCP || transport.end < transport.offset + 20 {
        return None;
    }
    let h = &packet[transport.offset..];
    let src_port = u16::from_be_bytes([h[0], h[1]]);
    let dst_port = u16::from_be_bytes([h[2], h[3]]);
    let seq = u16::from_be_bytes([h[4], h[5]]);
    let seq = (seq as u32) << 16 | u16::from_be_bytes([h[6], h[7]]) as u32;
    let ack = u16::from_be_bytes([h[8], h[9]]);
    let ack = (ack as u32) << 16 | u16::from_be_bytes([h[10], h[11]]) as u32;
    let data_off = ((h[12] >> 4) & 0x0f) as u16 * 4;
    if data_off < 20 || transport.offset + data_off as usize > transport.end {
        return None;
    }
    let flags = h[13];
    let payload_start = transport.offset + data_off as usize;
    let payload = &packet[payload_start..transport.end];

    Some(ParsedTcp {
        src: Endpoint {
            ip: transport.src,
            port: src_port,
        },
        dst: Endpoint {
            ip: transport.dst,
            port: dst_port,
        },
        seq,
        ack,
        syn: (flags & 0x02) != 0,
        ack_flag: (flags & 0x10) != 0,
        fin: (flags & 0x01) != 0,
        rst: (flags & 0x04) != 0,
        psh: (flags & 0x08) != 0,
        data_off,
        payload,
    })
}

fn parse_tcp_options(options: &[u8]) -> TcpOptions {
    let mut parsed = TcpOptions::default();
    let mut offset = 0;
    while offset < options.len() {
        match options[offset] {
            0 => break,
            1 => offset += 1,
            2 if offset + 4 <= options.len() && options[offset + 1] == 4 => {
                parsed.mss = Some(u16::from_be_bytes([
                    options[offset + 2],
                    options[offset + 3],
                ]));
                offset += 4;
            }
            3 if offset + 3 <= options.len() && options[offset + 1] == 3 => {
                parsed.window_scale = Some(options[offset + 2].min(14));
                offset += 3;
            }
            4 if offset + 2 <= options.len() && options[offset + 1] == 2 => {
                parsed.sack_permitted = true;
                offset += 2;
            }
            5 if offset + 2 <= options.len() => {
                let length = options[offset + 1] as usize;
                if length < 2 || offset + length > options.len() {
                    break;
                }
                if length >= 10 && (length - 2).is_multiple_of(8) {
                    let blocks = (length - 2) / 8;
                    for idx in 0..blocks {
                        if parsed.sack_block_count >= parsed.sack_blocks.len() {
                            break;
                        }
                        let base = offset + 2 + idx * 8;
                        let left = u32::from_be_bytes([
                            options[base],
                            options[base + 1],
                            options[base + 2],
                            options[base + 3],
                        ]);
                        let right = u32::from_be_bytes([
                            options[base + 4],
                            options[base + 5],
                            options[base + 6],
                            options[base + 7],
                        ]);
                        parsed.sack_blocks[parsed.sack_block_count] = (left, right);
                        parsed.sack_block_count += 1;
                    }
                }
                offset += length;
            }
            8 if offset + 10 <= options.len() && options[offset + 1] == 10 => {
                let tsval = u32::from_be_bytes([
                    options[offset + 2],
                    options[offset + 3],
                    options[offset + 4],
                    options[offset + 5],
                ]);
                let tsecr = u32::from_be_bytes([
                    options[offset + 6],
                    options[offset + 7],
                    options[offset + 8],
                    options[offset + 9],
                ]);
                parsed.timestamps = Some((tsval, tsecr));
                offset += 10;
            }
            _ if offset + 2 <= options.len() => {
                let length = options[offset + 1] as usize;
                if length < 2 || offset + length > options.len() {
                    break;
                }
                offset += length;
            }
            _ => break,
        }
    }
    parsed
}

/// Parse an IPv4/IPv6 + UDP packet.
pub fn parse_udp(packet: &[u8]) -> Option<ParsedUdp<'_>> {
    let transport = transport_header(packet)?;
    if transport.protocol != IPPROTO_UDP {
        return None;
    }
    if transport.end < transport.offset + 8 {
        return None;
    }
    let h = &packet[transport.offset..];
    let src_port = u16::from_be_bytes([h[0], h[1]]);
    let dst_port = u16::from_be_bytes([h[2], h[3]]);
    let udp_len = u16::from_be_bytes([h[4], h[5]]) as usize;
    if udp_len < 8 || transport.offset + udp_len > transport.end {
        return None;
    }
    let payload_start = transport.offset + 8;
    let payload_end = (transport.offset + udp_len).min(transport.end);
    let payload = &packet[payload_start..payload_end];

    Some(ParsedUdp {
        src: Endpoint {
            ip: transport.src,
            port: src_port,
        },
        dst: Endpoint {
            ip: transport.dst,
            port: dst_port,
        },
        payload,
    })
}

/// Parse IP header, returning (src, dst, header_len, total_len).
fn parse_ip(packet: &[u8]) -> Option<(IpAddr, IpAddr, usize, Option<usize>)> {
    if packet.is_empty() {
        return None;
    }
    match packet[0] >> 4 {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = (packet[0] & 0x0f) as usize * 4;
            let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if ihl < 20 || ihl > packet.len() || total < ihl || total > packet.len() {
                return None;
            }
            let src = IpAddr::V4(Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            ));
            let dst = IpAddr::V4(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            ));
            Some((src, dst, ihl, Some(total)))
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let mut s = [0u8; 16];
            s.copy_from_slice(&packet[8..24]);
            let mut d = [0u8; 16];
            d.copy_from_slice(&packet[24..40]);
            let src = IpAddr::V6(Ipv6Addr::from(s));
            let dst = IpAddr::V6(Ipv6Addr::from(d));
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            if 40 + payload_len > packet.len() {
                return None;
            }
            Some((src, dst, 40, Some(40 + payload_len)))
        }
        _ => None,
    }
}

struct TransportHeader {
    src: IpAddr,
    dst: IpAddr,
    offset: usize,
    end: usize,
    protocol: u8,
}

fn transport_header(packet: &[u8]) -> Option<TransportHeader> {
    let (src, dst, ip_header_length, total_length) = parse_ip(packet)?;
    let end = total_length.unwrap_or(packet.len()).min(packet.len());
    transport_from_header(packet, src, dst, ip_header_length, end, false)
}
// A truncated ICMP quote advertises the full original datagram length. Inspect
// exactly the quoted bytes without allocating a normalized private copy.
fn quoted_transport_header(packet: &[u8]) -> Option<TransportHeader> {
    u16::try_from(packet.len()).ok()?;
    let (src, dst, header) = match packet.first()? >> 4 {
        4 if packet.len() >= 20 => {
            let header = usize::from(packet[0] & 15) * 4;
            if header < 20 || header > packet.len() {
                return None;
            }
            (
                IpAddr::V4(Ipv4Addr::new(
                    packet[12], packet[13], packet[14], packet[15],
                )),
                IpAddr::V4(Ipv4Addr::new(
                    packet[16], packet[17], packet[18], packet[19],
                )),
                header,
            )
        }
        6 if packet.len() >= 40 => {
            let mut src = [0; 16];
            src.copy_from_slice(&packet[8..24]);
            let mut dst = [0; 16];
            dst.copy_from_slice(&packet[24..40]);
            (
                IpAddr::V6(Ipv6Addr::from(src)),
                IpAddr::V6(Ipv6Addr::from(dst)),
                40,
            )
        }
        _ => return None,
    };
    transport_from_header(packet, src, dst, header, packet.len(), true)
}
fn transport_from_header(
    packet: &[u8],
    src: IpAddr,
    dst: IpAddr,
    ip_header_length: usize,
    end: usize,
    quoted: bool,
) -> Option<TransportHeader> {
    if src.is_ipv4() {
        let fragment = u16::from_be_bytes([packet[6], packet[7]]);
        if fragment & if quoted { 0x1fff } else { 0x3fff } != 0 {
            return None;
        }
        return Some(TransportHeader {
            src,
            dst,
            offset: ip_header_length,
            end,
            protocol: packet[9],
        });
    }

    let mut protocol = packet[6];
    let mut offset = ip_header_length;
    for _ in 0..8 {
        let extension_length = match protocol {
            // Hop-by-hop, routing, and destination options.
            0 | 43 | 60 => {
                if offset + 2 > end {
                    return None;
                }
                (usize::from(packet[offset + 1]) + 1) * 8
            }
            // Fragment header. Atomic fragments can be inspected without reassembly.
            44 => {
                if offset + 8 > end {
                    return None;
                }
                let fragment = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
                if fragment & 0xfff9 != 0 {
                    return None;
                }
                8
            }
            // Authentication header.
            51 => {
                if offset + 2 > end {
                    return None;
                }
                (usize::from(packet[offset + 1]) + 2) * 4
            }
            // ESP payload cannot be inspected by this stack.
            50 => return None,
            _ => {
                return Some(TransportHeader {
                    src,
                    dst,
                    offset,
                    end,
                    protocol,
                });
            }
        };
        if extension_length == 0 || offset + extension_length > end {
            return None;
        }
        protocol = packet[offset];
        offset += extension_length;
    }
    None
}

// ── Building ──────────────────────────────────────────────────────────

/// TCP flags.
pub mod tcp_flags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
}

/// Build an IPv4/IPv6 + TCP packet with correct checksums.
#[allow(clippy::too_many_arguments)]
pub fn build_tcp(
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    build_tcp_with_window(src, dst, sport, dport, seq, ack, flags, u16::MAX, payload)
}

/// Build an IPv4/IPv6 + TCP packet with an explicit advertised receive window.
#[allow(clippy::too_many_arguments)]
pub fn build_tcp_with_window(
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let specification = TcpPacketSpec {
        source: src,
        destination: dst,
        source_port: sport,
        destination_port: dport,
        sequence: seq,
        acknowledgment: ack,
        flags,
        window,
        mss: None,
        window_scale: None,
        sack_permitted: false,
        timestamps: None,
        sack_blocks: &[],
        payload,
    };
    let Ok(length) = specification.length() else {
        return Vec::new();
    };
    let mut packet = vec![0; length];
    specification
        .write_into(&mut packet)
        .expect("same computed TCP packet length");
    packet
}

/// Build an IPv4/IPv6 + TCP packet with MSS option (for SYN-ACK).
///
/// Adds a single TCP option: MSS (kind=2, length=4, value=mss).
/// The TCP data offset is adjusted to 24 bytes (20 base + 4 option).
#[allow(clippy::too_many_arguments)]
pub fn build_tcp_with_mss(
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    mss: u16,
) -> Vec<u8> {
    build_tcp_with_mss_and_window(src, dst, sport, dport, seq, ack, flags, mss, u16::MAX)
}

/// Build a SYN packet with MSS and an explicit advertised receive window.
#[allow(clippy::too_many_arguments)]
pub fn build_tcp_with_mss_and_window(
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    mss: u16,
    window: u16,
) -> Vec<u8> {
    build_tcp_with_options(
        src,
        dst,
        sport,
        dport,
        seq,
        ack,
        flags,
        Some(mss),
        window,
        None,
    )
}

/// Build a SYN/SYN-ACK packet with optional MSS and RFC 7323 Window Scale options.
#[allow(clippy::too_many_arguments)]
pub fn build_tcp_with_options(
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    mss: Option<u16>,
    window: u16,
    window_scale: Option<u8>,
) -> Vec<u8> {
    let specification = TcpPacketSpec {
        source: src,
        destination: dst,
        source_port: sport,
        destination_port: dport,
        sequence: seq,
        acknowledgment: ack,
        flags,
        window,
        mss,
        window_scale,
        sack_permitted: false,
        timestamps: None,
        sack_blocks: &[],
        payload: &[],
    };
    let Ok(length) = specification.length() else {
        return Vec::new();
    };
    let mut packet = vec![0; length];
    specification
        .write_into(&mut packet)
        .expect("same computed TCP options packet length");
    packet
}

/// Build an IPv4/IPv6 + TCP packet from an explicit [`TcpPacketSpec`].
pub fn build_tcp_spec(specification: TcpPacketSpec<'_>) -> Vec<u8> {
    let Ok(length) = specification.length() else {
        return Vec::new();
    };
    let mut packet = vec![0; length];
    specification
        .write_into(&mut packet)
        .expect("same computed TCP spec length");
    packet
}

/// Build an IPv4/IPv6 + UDP packet with correct checksums.
pub fn build_udp(src: IpAddr, dst: IpAddr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let specification = UdpPacketSpec {
        source: src,
        destination: dst,
        source_port: sport,
        destination_port: dport,
        payload,
    };
    let Ok(length) = specification.length() else {
        return Vec::new();
    };
    let mut packet = vec![0; length];
    specification
        .write_into(&mut packet)
        .expect("same computed UDP packet length");
    packet
}
