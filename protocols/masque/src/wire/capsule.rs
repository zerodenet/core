//! RFC 9297 §3.2 & RFC 9484 §4.6 HTTP Capsule framing.

use crate::wire::varint::{self, VarIntError};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// RFC 9297 `DATAGRAM` capsule type (`0x00`).
pub const CAPSULE_DATAGRAM: u64 = 0x00;
/// RFC 9484 `ADDRESS_ASSIGN` capsule type (`0x01`).
pub const CAPSULE_ADDRESS_ASSIGN: u64 = 0x01;
/// RFC 9484 `ADDRESS_REQUEST` capsule type (`0x02`).
pub const CAPSULE_ADDRESS_REQUEST: u64 = 0x02;
/// RFC 9484 `ROUTE_ADVERTISEMENT` capsule type (`0x03`).
pub const CAPSULE_ROUTE_ADVERTISEMENT: u64 = 0x03;

/// Maximum single capsule payload size accepted by decoder (128 KiB).
pub const MAX_CAPSULE_PAYLOAD: usize = 128 * 1024;

/// RFC 9484 §4.7.1 assigned address entry in `ADDRESS_ASSIGN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AssignedAddress {
    pub request_id: u64,
    pub ip: IpAddr,
    pub prefix_len: u8,
}

/// RFC 9484 §4.7.2 requested address entry in `ADDRESS_REQUEST`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestedAddress {
    pub request_id: u64,
    pub ip: IpAddr,
    pub prefix_len: u8,
}

/// RFC 9484 §4.7.3 IP address range route entry in `ROUTE_ADVERTISEMENT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpRoute {
    pub start_ip: IpAddr,
    pub end_ip: IpAddr,
    /// IP protocol number (`0` means any protocol).
    pub ip_proto: u8,
}

impl IpRoute {
    /// Default IPv4 route (`0.0.0.0..=255.255.255.255`, any protocol).
    pub const fn default_v4() -> Self {
        Self {
            start_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            end_ip: IpAddr::V4(Ipv4Addr::BROADCAST),
            ip_proto: 0,
        }
    }

    /// Default IPv6 route (`::..=ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff`, any protocol).
    pub const fn default_v6() -> Self {
        Self {
            start_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            end_ip: IpAddr::V6(Ipv6Addr::from_bits(u128::MAX)),
            ip_proto: 0,
        }
    }
}

/// Decoded RFC 9297 / RFC 9484 HTTP Capsule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Capsule {
    Datagram { context_id: u64, payload: Vec<u8> },
    AddressAssign(Vec<AssignedAddress>),
    AddressRequest(Vec<RequestedAddress>),
    RouteAdvertisement(Vec<IpRoute>),
    Unknown { capsule_type: u64, payload: Vec<u8> },
}

/// Errors encountered while encoding or decoding HTTP Capsules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapsuleError {
    VarInt(VarIntError),
    TooLarge(usize),
    InvalidIpVersion(u8),
    InvalidPrefixLen { ip_version: u8, prefix_len: u8 },
    InvalidRouteRange,
    AddressFamilyMismatch,
    Malformed(&'static str),
}

impl From<VarIntError> for CapsuleError {
    fn from(err: VarIntError) -> Self {
        Self::VarInt(err)
    }
}

impl fmt::Display for CapsuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VarInt(e) => write!(f, "capsule varint error: {e}"),
            Self::TooLarge(len) => write!(f, "capsule payload exceeds limit: {len} bytes"),
            Self::InvalidIpVersion(v) => write!(f, "capsule has invalid IP version: {v}"),
            Self::InvalidPrefixLen {
                ip_version,
                prefix_len,
            } => write!(
                f,
                "capsule has invalid IPv{ip_version} prefix length: {prefix_len}"
            ),
            Self::InvalidRouteRange => f.write_str("capsule route start_ip exceeds end_ip"),
            Self::AddressFamilyMismatch => {
                f.write_str("capsule route start_ip and end_ip address families differ")
            }
            Self::Malformed(msg) => write!(f, "malformed capsule: {msg}"),
        }
    }
}

impl std::error::Error for CapsuleError {}

fn validate_prefix(ip: IpAddr, prefix_len: u8) -> Result<(), CapsuleError> {
    match ip {
        IpAddr::V4(_) if prefix_len <= 32 => Ok(()),
        IpAddr::V6(_) if prefix_len <= 128 => Ok(()),
        IpAddr::V4(_) => Err(CapsuleError::InvalidPrefixLen {
            ip_version: 4,
            prefix_len,
        }),
        IpAddr::V6(_) => Err(CapsuleError::InvalidPrefixLen {
            ip_version: 6,
            prefix_len,
        }),
    }
}

fn encode_ip_entry(
    request_id: u64,
    ip: IpAddr,
    prefix_len: u8,
    out: &mut Vec<u8>,
) -> Result<(), CapsuleError> {
    validate_prefix(ip, prefix_len)?;
    varint::encode(request_id, out)?;
    match ip {
        IpAddr::V4(v4) => {
            out.push(4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.push(prefix_len);
    Ok(())
}

fn decode_ip_entry(buf: &[u8]) -> Result<(u64, IpAddr, u8, usize), CapsuleError> {
    let (request_id, mut pos) = varint::decode(buf)?;
    let Some(&ver) = buf.get(pos) else {
        return Err(CapsuleError::Malformed("truncated ip version"));
    };
    pos += 1;
    let ip = match ver {
        4 => {
            if buf.len() < pos + 4 + 1 {
                return Err(CapsuleError::Malformed("truncated ipv4 address entry"));
            }
            let octets: [u8; 4] = buf[pos..pos + 4].try_into().unwrap();
            pos += 4;
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        6 => {
            if buf.len() < pos + 16 + 1 {
                return Err(CapsuleError::Malformed("truncated ipv6 address entry"));
            }
            let octets: [u8; 16] = buf[pos..pos + 16].try_into().unwrap();
            pos += 16;
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        other => return Err(CapsuleError::InvalidIpVersion(other)),
    };
    let prefix_len = buf[pos];
    pos += 1;
    validate_prefix(ip, prefix_len)?;
    Ok((request_id, ip, prefix_len, pos))
}

/// Encode `capsule` in RFC 9297 `[varint(type)][varint(len)][value]` form into `out`.
pub fn encode_capsule(capsule: &Capsule, out: &mut Vec<u8>) -> Result<(), CapsuleError> {
    let (capsule_type, value) = match capsule {
        Capsule::Datagram {
            context_id,
            payload,
        } => {
            let mut val = Vec::with_capacity(8 + payload.len());
            varint::encode(*context_id, &mut val)?;
            val.extend_from_slice(payload);
            (CAPSULE_DATAGRAM, val)
        }
        Capsule::AddressAssign(entries) => {
            let mut val = Vec::with_capacity(entries.len() * 20);
            for entry in entries {
                encode_ip_entry(entry.request_id, entry.ip, entry.prefix_len, &mut val)?;
            }
            (CAPSULE_ADDRESS_ASSIGN, val)
        }
        Capsule::AddressRequest(entries) => {
            let mut val = Vec::with_capacity(entries.len() * 20);
            for entry in entries {
                encode_ip_entry(entry.request_id, entry.ip, entry.prefix_len, &mut val)?;
            }
            (CAPSULE_ADDRESS_REQUEST, val)
        }
        Capsule::RouteAdvertisement(routes) => {
            let mut val = Vec::with_capacity(routes.len() * 34);
            for route in routes {
                match (route.start_ip, route.end_ip) {
                    (IpAddr::V4(start), IpAddr::V4(end)) => {
                        if u32::from(start) > u32::from(end) {
                            return Err(CapsuleError::InvalidRouteRange);
                        }
                        val.push(4);
                        val.extend_from_slice(&start.octets());
                        val.extend_from_slice(&end.octets());
                        val.push(route.ip_proto);
                    }
                    (IpAddr::V6(start), IpAddr::V6(end)) => {
                        if u128::from(start) > u128::from(end) {
                            return Err(CapsuleError::InvalidRouteRange);
                        }
                        val.push(6);
                        val.extend_from_slice(&start.octets());
                        val.extend_from_slice(&end.octets());
                        val.push(route.ip_proto);
                    }
                    _ => return Err(CapsuleError::AddressFamilyMismatch),
                }
            }
            (CAPSULE_ROUTE_ADVERTISEMENT, val)
        }
        Capsule::Unknown {
            capsule_type,
            payload,
        } => (*capsule_type, payload.clone()),
    };

    varint::encode(capsule_type, out)?;
    varint::encode(value.len() as u64, out)?;
    out.extend_from_slice(&value);
    Ok(())
}

/// Attempt to decode one complete capsule from `buf`.
///
/// Returns `Ok(None)` when `buf` does not yet hold the complete capsule
/// (so callers can accumulate bytes across multiple HTTP/3 `DATA` frames).
/// Returns `Ok(Some((capsule, consumed)))` on success.
pub fn decode_capsule(buf: &[u8]) -> Result<Option<(Capsule, usize)>, CapsuleError> {
    let (capsule_type, n1) = match varint::decode(buf) {
        Ok(res) => res,
        Err(VarIntError::Truncated) => return Ok(None),
        Err(e) => return Err(CapsuleError::VarInt(e)),
    };
    let (len_u64, n2) = match varint::decode(&buf[n1..]) {
        Ok(res) => res,
        Err(VarIntError::Truncated) => return Ok(None),
        Err(e) => return Err(CapsuleError::VarInt(e)),
    };
    let payload_len = usize::try_from(len_u64).map_err(|_| CapsuleError::TooLarge(usize::MAX))?;
    if payload_len > MAX_CAPSULE_PAYLOAD {
        return Err(CapsuleError::TooLarge(payload_len));
    }
    let header_len = n1 + n2;
    if buf.len() < header_len + payload_len {
        return Ok(None);
    }
    let body = &buf[header_len..header_len + payload_len];
    let capsule = match capsule_type {
        CAPSULE_DATAGRAM => {
            let (context_id, cn) = varint::decode(body)?;
            Capsule::Datagram {
                context_id,
                payload: body[cn..].to_vec(),
            }
        }
        CAPSULE_ADDRESS_ASSIGN => {
            let mut entries = Vec::new();
            let mut pos = 0;
            while pos < body.len() {
                let (request_id, ip, prefix_len, consumed) = decode_ip_entry(&body[pos..])?;
                entries.push(AssignedAddress {
                    request_id,
                    ip,
                    prefix_len,
                });
                pos += consumed;
            }
            Capsule::AddressAssign(entries)
        }
        CAPSULE_ADDRESS_REQUEST => {
            let mut entries = Vec::new();
            let mut pos = 0;
            while pos < body.len() {
                let (request_id, ip, prefix_len, consumed) = decode_ip_entry(&body[pos..])?;
                entries.push(RequestedAddress {
                    request_id,
                    ip,
                    prefix_len,
                });
                pos += consumed;
            }
            Capsule::AddressRequest(entries)
        }
        CAPSULE_ROUTE_ADVERTISEMENT => {
            let mut routes = Vec::new();
            let mut pos = 0;
            while pos < body.len() {
                let ver = body[pos];
                pos += 1;
                let (start_ip, end_ip) = match ver {
                    4 => {
                        if body.len() < pos + 4 + 4 + 1 {
                            return Err(CapsuleError::Malformed("truncated ipv4 route entry"));
                        }
                        let start =
                            Ipv4Addr::from(<[u8; 4]>::try_from(&body[pos..pos + 4]).unwrap());
                        pos += 4;
                        let end = Ipv4Addr::from(<[u8; 4]>::try_from(&body[pos..pos + 4]).unwrap());
                        pos += 4;
                        if u32::from(start) > u32::from(end) {
                            return Err(CapsuleError::InvalidRouteRange);
                        }
                        (IpAddr::V4(start), IpAddr::V4(end))
                    }
                    6 => {
                        if body.len() < pos + 16 + 16 + 1 {
                            return Err(CapsuleError::Malformed("truncated ipv6 route entry"));
                        }
                        let start =
                            Ipv6Addr::from(<[u8; 16]>::try_from(&body[pos..pos + 16]).unwrap());
                        pos += 16;
                        let end =
                            Ipv6Addr::from(<[u8; 16]>::try_from(&body[pos..pos + 16]).unwrap());
                        pos += 16;
                        if u128::from(start) > u128::from(end) {
                            return Err(CapsuleError::InvalidRouteRange);
                        }
                        (IpAddr::V6(start), IpAddr::V6(end))
                    }
                    other => return Err(CapsuleError::InvalidIpVersion(other)),
                };
                let ip_proto = body[pos];
                pos += 1;
                routes.push(IpRoute {
                    start_ip,
                    end_ip,
                    ip_proto,
                });
            }
            Capsule::RouteAdvertisement(routes)
        }
        other => Capsule::Unknown {
            capsule_type: other,
            payload: body.to_vec(),
        },
    };
    Ok(Some((capsule, header_len + payload_len)))
}

/// Convenience helper: encode a single capsule into a freshly allocated `Vec<u8>`.
pub fn encode_capsule_vec(capsule: &Capsule) -> Result<Vec<u8>, CapsuleError> {
    let mut out = Vec::new();
    encode_capsule(capsule, &mut out)?;
    Ok(out)
}
