//! Minimal STUN Binding request/response codec matching Tailscale `net/stun`.
//!
//! Used by magicsock/netcheck to discover reflexive UDP endpoints over the same
//! UDP socket that carries WireGuard and disco traffic.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use rand::RngCore;

/// RFC 5389 STUN magic cookie (`0x2112A442`).
pub const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

/// STUN Binding Request message type (`0x0001`).
pub const STUN_BINDING_REQUEST: u16 = 0x0001;

/// STUN Binding Success Response message type (`0x0101`).
pub const STUN_BINDING_RESPONSE: u16 = 0x0101;

/// STUN `MAPPED-ADDRESS` attribute type (`0x0001`).
pub const ATTR_MAPPED_ADDRESS: u16 = 0x0001;

/// STUN `XOR-MAPPED-ADDRESS` attribute type (`0x0020`).
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Non-standard `XOR-MAPPED-ADDRESS` comprehension-optional variant (`0x8020`).
pub const ATTR_XOR_MAPPED_ADDRESS_ALT: u16 = 0x8020;

/// STUN `SOFTWARE` attribute type (`0x8022`).
pub const ATTR_SOFTWARE: u16 = 0x8022;

/// STUN `FINGERPRINT` attribute type (`0x8028`).
pub const ATTR_FINGERPRINT: u16 = 0x8028;

/// RFC 5389 FINGERPRINT XOR mask (`"STUN"` in ASCII).
pub const FINGERPRINT_XOR: u32 = 0x5354_554E;

/// Tailscale STUN `SOFTWARE` attribute value (8 bytes, no padding required).
pub const SOFTWARE_TAILNODE: &[u8] = b"tailnode";

/// Fixed STUN header length in bytes.
pub const HEADER_LEN: usize = 20;

/// Fixed length of a Tailscale STUN Binding Request (`20B header + 12B SOFTWARE + 8B FINGERPRINT`).
pub const BINDING_REQUEST_LEN: usize = 40;

const XOR_PORT_MASK: u16 = 0x2112;
const FINGERPRINT_ATTR_LEN: usize = 8;
const FAMILY_IPV4: u8 = 0x01;
const FAMILY_IPV6: u8 = 0x02;

/// 12-byte STUN transaction ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TxId(pub [u8; 12]);

impl TxId {
    /// Generates a cryptographically random 12-byte transaction ID.
    pub fn random() -> Self {
        let mut id = [0u8; 12];
        rand::rng().fill_bytes(&mut id);
        Self(id)
    }

    /// Returns the raw 12-byte transaction ID.
    pub const fn as_bytes(&self) -> &[u8; 12] {
        &self.0
    }
}

/// Errors produced when parsing STUN packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StunError {
    /// Packet does not have a valid STUN header / magic cookie.
    NotStun,
    /// Packet is a STUN message, but not a Binding Success Response (`0x0101`).
    NotBindingResponse,
    /// Packet is a STUN message, but not a Binding Request (`0x0001`).
    NotBindingRequest,
    /// STUN attribute framing or address encoding is malformed.
    MalformedAttributes,
    /// Binding response contained neither `XOR-MAPPED-ADDRESS` nor `MAPPED-ADDRESS`.
    MissingAddress,
    /// Binding request did not advertise the `"tailnode"` SOFTWARE attribute.
    WrongSoftware,
    /// Binding request did not end with a `FINGERPRINT` attribute.
    MissingFingerprint,
    /// Binding request `FINGERPRINT` CRC-32 mismatch.
    InvalidFingerprint,
}

impl fmt::Display for StunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotStun => f.write_str("packet is not a STUN message"),
            Self::NotBindingResponse => {
                f.write_str("STUN packet is not a binding success response")
            }
            Self::NotBindingRequest => f.write_str("STUN packet is not a binding request"),
            Self::MalformedAttributes => f.write_str("STUN packet has malformed attributes"),
            Self::MissingAddress => f.write_str("STUN response missing mapped address attribute"),
            Self::WrongSoftware => f.write_str("STUN request missing tailnode software attribute"),
            Self::MissingFingerprint => f.write_str("STUN request did not end with fingerprint"),
            Self::InvalidFingerprint => f.write_str("STUN request fingerprint mismatch"),
        }
    }
}

impl std::error::Error for StunError {}

fn has_stun_header(buf: &[u8]) -> bool {
    buf.len() >= HEADER_LEN && (buf[0] & 0xC0) == 0 && buf[4..8] == STUN_MAGIC_COOKIE
}

/// Reports whether `buf` matches a Tailscale UDP-demuxed STUN Binding packet.
///
/// Matches `len >= 20 && (buf[0] & 0xC0) == 0 && buf[4..8] == STUN_MAGIC_COOKIE && buf[1] == 0x01`.
pub fn is_stun_packet(buf: &[u8]) -> bool {
    has_stun_header(buf) && buf[1] == 0x01
}

/// Builds a 40-byte Tailscale STUN Binding Request with `SOFTWARE="tailnode"`
/// and RFC 5389 `FINGERPRINT` attributes.
pub fn build_binding_request(tx_id: TxId) -> [u8; BINDING_REQUEST_LEN] {
    let mut buf = [0u8; BINDING_REQUEST_LEN];

    // 20-byte STUN header: type (0x0001), body length (20), magic cookie, TxID.
    buf[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    buf[2..4].copy_from_slice(&(20u16).to_be_bytes());
    buf[4..8].copy_from_slice(&STUN_MAGIC_COOKIE);
    buf[8..20].copy_from_slice(&tx_id.0);

    // 12-byte SOFTWARE attribute: type (0x8022), length (8), "tailnode".
    buf[20..22].copy_from_slice(&ATTR_SOFTWARE.to_be_bytes());
    buf[22..24].copy_from_slice(&(SOFTWARE_TAILNODE.len() as u16).to_be_bytes());
    buf[24..32].copy_from_slice(SOFTWARE_TAILNODE);

    // 8-byte FINGERPRINT attribute: type (0x8028), length (4), crc32 ^ 0x5354554E.
    let fp = crc32fast::hash(&buf[..32]) ^ FINGERPRINT_XOR;
    buf[32..34].copy_from_slice(&ATTR_FINGERPRINT.to_be_bytes());
    buf[34..36].copy_from_slice(&(4u16).to_be_bytes());
    buf[36..40].copy_from_slice(&fp.to_be_bytes());

    buf
}

/// Parses and validates a Tailscale STUN Binding Request.
pub fn parse_binding_request(buf: &[u8]) -> Result<TxId, StunError> {
    if !has_stun_header(buf) {
        return Err(StunError::NotStun);
    }
    if u16::from_be_bytes([buf[0], buf[1]]) != STUN_BINDING_REQUEST {
        return Err(StunError::NotBindingRequest);
    }
    let attrs_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let body = &buf[HEADER_LEN..];
    if attrs_len != body.len() {
        return Err(StunError::MalformedAttributes);
    }

    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&buf[8..20]);

    let mut software_ok = false;
    let mut last_attr = 0u16;
    let mut got_fp = None;

    for_each_attr(body, |attr_type, value| {
        last_attr = attr_type;
        if attr_type == ATTR_SOFTWARE && value == SOFTWARE_TAILNODE {
            software_ok = true;
        }
        if attr_type == ATTR_FINGERPRINT && value.len() == 4 {
            got_fp = Some(u32::from_be_bytes([value[0], value[1], value[2], value[3]]));
        }
        Ok(())
    })?;

    if !software_ok {
        return Err(StunError::WrongSoftware);
    }
    if last_attr != ATTR_FINGERPRINT {
        return Err(StunError::MissingFingerprint);
    }
    let got_fp = got_fp.ok_or(StunError::MalformedAttributes)?;
    let prefix_len = buf
        .len()
        .checked_sub(FINGERPRINT_ATTR_LEN)
        .ok_or(StunError::MalformedAttributes)?;
    let want_fp = crc32fast::hash(&buf[..prefix_len]) ^ FINGERPRINT_XOR;
    if got_fp != want_fp {
        return Err(StunError::InvalidFingerprint);
    }

    Ok(TxId(tx_id))
}

/// Parses a STUN Binding Success Response, extracting the transaction ID and
/// reflexive socket address.
///
/// Prefers `XOR-MAPPED-ADDRESS` (`0x0020` / `0x8020`) and falls back to
/// `MAPPED-ADDRESS` (`0x0001`). IPv4-mapped IPv6 addresses are unmapped to IPv4.
pub fn parse_binding_response(buf: &[u8]) -> Result<(TxId, SocketAddr), StunError> {
    if !has_stun_header(buf) {
        return Err(StunError::NotStun);
    }
    if u16::from_be_bytes([buf[0], buf[1]]) != STUN_BINDING_RESPONSE {
        return Err(StunError::NotBindingResponse);
    }

    let mut tx_bytes = [0u8; 12];
    tx_bytes.copy_from_slice(&buf[8..20]);
    let tx_id = TxId(tx_bytes);

    let attrs_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let body = &buf[HEADER_LEN..];
    if attrs_len > body.len() {
        return Err(StunError::MalformedAttributes);
    }
    // Trim trailing bytes beyond the STUN header's declared length, matching upstream.
    let attrs = &body[..attrs_len];

    let mut xor_addr = None;
    let mut fallback_addr = None;

    for_each_attr(attrs, |attr_type, value| {
        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS | ATTR_XOR_MAPPED_ADDRESS_ALT => {
                xor_addr = Some(parse_xor_mapped_address(tx_id, value)?);
            }
            ATTR_MAPPED_ADDRESS => {
                fallback_addr = Some(parse_mapped_address(value)?);
            }
            _ => {}
        }
        Ok(())
    })?;

    let addr = xor_addr
        .or(fallback_addr)
        .ok_or(StunError::MissingAddress)?;
    Ok((tx_id, addr))
}

/// Builds a STUN Binding Success Response carrying an `XOR-MAPPED-ADDRESS` attribute.
pub fn build_binding_response(tx_id: TxId, addr: SocketAddr) -> Vec<u8> {
    let (family, raw_ip): (u8, &[u8]) = match &addr {
        SocketAddr::V4(v4) => (FAMILY_IPV4, &v4.ip().octets()[..]),
        SocketAddr::V6(v6) => (FAMILY_IPV6, &v6.ip().octets()[..]),
    };
    let mut ip_bytes = [0u8; 16];
    let addr_len = raw_ip.len();
    ip_bytes[..addr_len].copy_from_slice(raw_ip);

    let attr_value_len = 4 + addr_len;
    let attrs_len = 4 + attr_value_len;

    let mut out = Vec::with_capacity(HEADER_LEN + attrs_len);
    out.extend_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
    out.extend_from_slice(&(attrs_len as u16).to_be_bytes());
    out.extend_from_slice(&STUN_MAGIC_COOKIE);
    out.extend_from_slice(&tx_id.0);

    out.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    out.extend_from_slice(&(attr_value_len as u16).to_be_bytes());
    out.push(0x00);
    out.push(family);
    out.extend_from_slice(&(addr.port() ^ XOR_PORT_MASK).to_be_bytes());

    for (idx, byte) in ip_bytes[..addr_len].iter().copied().enumerate() {
        let mask = if idx < STUN_MAGIC_COOKIE.len() {
            STUN_MAGIC_COOKIE[idx]
        } else {
            tx_id.0[idx - STUN_MAGIC_COOKIE.len()]
        };
        out.push(byte ^ mask);
    }

    out
}

fn for_each_attr(
    mut buf: &[u8],
    mut f: impl FnMut(u16, &[u8]) -> Result<(), StunError>,
) -> Result<(), StunError> {
    while !buf.is_empty() {
        if buf.len() < 4 {
            return Err(StunError::MalformedAttributes);
        }
        let attr_type = u16::from_be_bytes([buf[0], buf[1]]);
        let attr_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        let padded_len = (attr_len + 3) & !3;
        buf = &buf[4..];
        if padded_len > buf.len() {
            return Err(StunError::MalformedAttributes);
        }
        f(attr_type, &buf[..attr_len])?;
        buf = &buf[padded_len..];
    }
    Ok(())
}

fn parse_xor_mapped_address(tx_id: TxId, value: &[u8]) -> Result<SocketAddr, StunError> {
    if value.len() < 4 {
        return Err(StunError::MalformedAttributes);
    }
    let family = value[1];
    let port = u16::from_be_bytes([value[2], value[3]]) ^ XOR_PORT_MASK;
    let addr_field = &value[4..];

    match family {
        FAMILY_IPV4 => {
            if addr_field.len() < 4 {
                return Err(StunError::MalformedAttributes);
            }
            let mut octets = [0u8; 4];
            for i in 0..4 {
                octets[i] = addr_field[i] ^ STUN_MAGIC_COOKIE[i];
            }
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        FAMILY_IPV6 => {
            if addr_field.len() < 16 {
                return Err(StunError::MalformedAttributes);
            }
            let mut octets = [0u8; 16];
            for i in 0..16 {
                let mask = if i < 4 {
                    STUN_MAGIC_COOKIE[i]
                } else {
                    tx_id.0[i - 4]
                };
                octets[i] = addr_field[i] ^ mask;
            }
            Ok(SocketAddr::new(unmap_v6(Ipv6Addr::from(octets)), port))
        }
        _ => Err(StunError::MalformedAttributes),
    }
}

fn parse_mapped_address(value: &[u8]) -> Result<SocketAddr, StunError> {
    if value.len() < 4 {
        return Err(StunError::MalformedAttributes);
    }
    let family = value[1];
    let port = u16::from_be_bytes([value[2], value[3]]);
    let addr_field = &value[4..];

    match family {
        FAMILY_IPV4 => {
            if addr_field.len() < 4 {
                return Err(StunError::MalformedAttributes);
            }
            let octets = [addr_field[0], addr_field[1], addr_field[2], addr_field[3]];
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        FAMILY_IPV6 => {
            if addr_field.len() < 16 {
                return Err(StunError::MalformedAttributes);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&addr_field[..16]);
            Ok(SocketAddr::new(unmap_v6(Ipv6Addr::from(octets)), port))
        }
        _ => Err(StunError::MalformedAttributes),
    }
}

fn unmap_v6(addr: Ipv6Addr) -> IpAddr {
    match addr.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(addr),
    }
}
