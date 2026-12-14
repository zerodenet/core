//! Minimal RFC 1035 DNS wire parser and response encoder for MagicDNS.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_HINFO: u16 = 13;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_AXFR: u16 = 252;

pub const CLASS_IN: u16 = 1;

pub const RCODE_NOERROR: u16 = 0;
pub const RCODE_NXDOMAIN: u16 = 3;
pub const RCODE_NOTIMP: u16 = 4;

const DEFAULT_TTL_SECS: u32 = 600;
const DNS_HEADER_LEN: usize = 12;
const MAX_COMPRESSION_JUMPS: usize = 16;

/// Errors returned while decoding a wire DNS query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsError {
    /// Packet is shorter than the 12-byte DNS header.
    ShortHeader,
    /// DNS QR flag indicates a response rather than a query.
    NotQuery,
    /// DNS header has `QDCOUNT == 0`.
    NoQuestion,
    /// QNAME labels are malformed, out of bounds, or exceed RFC 1035 limits.
    MalformedName,
    /// QNAME compression pointers loop or exceed the hop limit.
    CompressionLoop,
    /// Packet ended before QTYPE and QCLASS could be read.
    TruncatedQuestion,
}

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ShortHeader => f.write_str("DNS packet is shorter than 12-byte header"),
            Self::NotQuery => f.write_str("DNS packet is a response, not a query"),
            Self::NoQuestion => f.write_str("DNS query has no questions"),
            Self::MalformedName => f.write_str("DNS question contains a malformed domain name"),
            Self::CompressionLoop => f.write_str("DNS domain name compression pointer loop"),
            Self::TruncatedQuestion => f.write_str("DNS question is truncated"),
        }
    }
}

impl std::error::Error for DnsError {}

/// Decoded DNS query header and first question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedQuery {
    pub id: u16,
    pub opcode: u8,
    pub rd: bool,
    /// Canonical lowercase FQDN ending with `.` (or `.` for root).
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
}

/// Answer resource record payload for response encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AnswerRdata<'a> {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ptr(&'a str),
}

pub(crate) fn parse_query(packet: &[u8]) -> Result<ParsedQuery, DnsError> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(DnsError::ShortHeader);
    }

    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) != 0 {
        return Err(DnsError::NotQuery);
    }
    let opcode = ((flags >> 11) & 0x0F) as u8;
    let rd = (flags & 0x0100) != 0;

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return Err(DnsError::NoQuestion);
    }

    let (qname, next_offset) = decode_name(packet, DNS_HEADER_LEN)?;
    if next_offset + 4 > packet.len() {
        return Err(DnsError::TruncatedQuestion);
    }
    let qtype = u16::from_be_bytes([packet[next_offset], packet[next_offset + 1]]);
    let qclass = u16::from_be_bytes([packet[next_offset + 2], packet[next_offset + 3]]);

    Ok(ParsedQuery {
        id,
        opcode,
        rd,
        qname,
        qtype,
        qclass,
    })
}

pub(crate) fn build_response(
    query: &ParsedQuery,
    rcode: u16,
    answers: &[AnswerRdata<'_>],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + answers.len() * 32);

    // Flags: QR=1, AA=1, copy RD, RA=1, set RCODE.
    let mut flags: u16 = 0x8000 | 0x0400 | 0x0080 | (rcode & 0x000F);
    flags |= u16::from(query.opcode & 0x0F) << 11;
    if query.rd {
        flags |= 0x0100;
    }

    out.extend_from_slice(&query.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    encode_name(&query.qname, &mut out);
    out.extend_from_slice(&query.qtype.to_be_bytes());
    out.extend_from_slice(&query.qclass.to_be_bytes());

    for answer in answers {
        // Compression pointer to question QNAME at byte offset 12.
        out.extend_from_slice(&[0xC0, DNS_HEADER_LEN as u8]);
        match answer {
            AnswerRdata::A(v4) => {
                out.extend_from_slice(&TYPE_A.to_be_bytes());
                out.extend_from_slice(&CLASS_IN.to_be_bytes());
                out.extend_from_slice(&DEFAULT_TTL_SECS.to_be_bytes());
                out.extend_from_slice(&4u16.to_be_bytes());
                out.extend_from_slice(&v4.octets());
            }
            AnswerRdata::Aaaa(v6) => {
                out.extend_from_slice(&TYPE_AAAA.to_be_bytes());
                out.extend_from_slice(&CLASS_IN.to_be_bytes());
                out.extend_from_slice(&DEFAULT_TTL_SECS.to_be_bytes());
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&v6.octets());
            }
            AnswerRdata::Ptr(target) => {
                let mut rdata = Vec::with_capacity(target.len() + 2);
                encode_name(target, &mut rdata);
                out.extend_from_slice(&TYPE_PTR.to_be_bytes());
                out.extend_from_slice(&CLASS_IN.to_be_bytes());
                out.extend_from_slice(&DEFAULT_TTL_SECS.to_be_bytes());
                out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                out.extend_from_slice(&rdata);
            }
        }
    }

    out
}

fn decode_name(packet: &[u8], start: usize) -> Result<(String, usize), DnsError> {
    let mut labels = Vec::new();
    let mut cursor = start;
    let mut end_offset = None;
    let mut jumps = 0usize;
    let mut total_wire_len = 0usize;

    loop {
        if cursor >= packet.len() {
            return Err(DnsError::MalformedName);
        }
        let len_byte = packet[cursor];
        match len_byte & 0xC0 {
            0x00 => {
                if len_byte == 0 {
                    if end_offset.is_none() {
                        end_offset = Some(cursor + 1);
                    }
                    break;
                }
                let label_len = usize::from(len_byte);
                total_wire_len += 1 + label_len;
                if total_wire_len > 254 {
                    return Err(DnsError::MalformedName);
                }
                let label_start = cursor + 1;
                let label_end = label_start + label_len;
                if label_end > packet.len() {
                    return Err(DnsError::MalformedName);
                }
                let label = std::str::from_utf8(&packet[label_start..label_end])
                    .map_err(|_| DnsError::MalformedName)?;
                labels.push(label.to_ascii_lowercase());
                cursor = label_end;
            }
            0xC0 => {
                if cursor + 1 >= packet.len() {
                    return Err(DnsError::MalformedName);
                }
                let ptr = usize::from(u16::from_be_bytes([len_byte & 0x3F, packet[cursor + 1]]));
                if ptr >= packet.len() {
                    return Err(DnsError::MalformedName);
                }
                if end_offset.is_none() {
                    end_offset = Some(cursor + 2);
                }
                jumps += 1;
                if jumps > MAX_COMPRESSION_JUMPS {
                    return Err(DnsError::CompressionLoop);
                }
                cursor = ptr;
            }
            _ => return Err(DnsError::MalformedName),
        }
    }

    let fqdn = if labels.is_empty() {
        ".".to_string()
    } else {
        let mut s = labels.join(".");
        s.push('.');
        s
    };
    Ok((fqdn, end_offset.unwrap_or(cursor)))
}

fn encode_name(fqdn: &str, out: &mut Vec<u8>) {
    let trimmed = fqdn.trim_matches('.');
    if !trimmed.is_empty() {
        for label in trimmed.split('.') {
            if label.is_empty() || label.len() > 63 {
                continue;
            }
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
}

/// Parses an `in-addr.arpa.` or `ip6.arpa.` FQDN into its IP address.
pub(crate) fn parse_arpa_ip(qname: &str) -> Option<IpAddr> {
    if let Some(prefix) = qname.strip_suffix(".in-addr.arpa.") {
        let parts: Vec<&str> = prefix.split('.').collect();
        if parts.len() != 4 {
            return None;
        }
        let d: u8 = parts[0].parse().ok()?;
        let c: u8 = parts[1].parse().ok()?;
        let b: u8 = parts[2].parse().ok()?;
        let a: u8 = parts[3].parse().ok()?;
        return Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d)));
    }

    if let Some(prefix) = qname.strip_suffix(".ip6.arpa.") {
        let parts: Vec<&str> = prefix.split('.').collect();
        if parts.len() != 32 {
            return None;
        }
        let mut octets = [0u8; 16];
        for (i, byte) in octets.iter_mut().enumerate() {
            let hi_nibble = parse_hex_nibble(parts[31 - i * 2])?;
            let lo_nibble = parse_hex_nibble(parts[30 - i * 2])?;
            *byte = (hi_nibble << 4) | lo_nibble;
        }
        return Some(IpAddr::V6(Ipv6Addr::from(octets)));
    }

    None
}

fn parse_hex_nibble(label: &str) -> Option<u8> {
    if label.len() != 1 {
        return None;
    }
    let b = label.as_bytes()[0];
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
