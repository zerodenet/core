//! Lightweight MASQUE configuration validation and domain enums.
//!
//! Compiled under the `validation` feature without pulling runtime or async
//! dependencies.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Canonical protocol identifier.
pub const PROTOCOL_NAME: &str = "masque";

/// Default ALPN protocol identifier for MASQUE over HTTP/3.
pub const DEFAULT_ALPN: &str = "h3";

/// Default RFC 9298 `CONNECT-UDP` URI template.
pub const DEFAULT_UDP_URI_TEMPLATE: &str = "/.well-known/masque/udp/{target_host}/{target_port}/";

/// Default RFC 9484 `CONNECT-IP` URI template.
pub const DEFAULT_IP_URI_TEMPLATE: &str = "/.well-known/masque/ip/{target}/{ipproto}/";

/// Default IPv4 CIDR pool for inbound `CONNECT-IP` address assignment.
pub const DEFAULT_CONNECT_IP_POOL_V4: &str = "10.199.0.0/24";

/// Default IPv6 CIDR pool for inbound `CONNECT-IP` address assignment.
pub const DEFAULT_CONNECT_IP_POOL_V6: &str = "fd00:199::/64";

/// Minimum valid `CONNECT-IP` tunnel MTU (RFC 791 IPv4 minimum).
pub const MIN_MTU: u16 = 576;

/// Default `CONNECT-IP` tunnel MTU (IPv6 minimum safe MTU).
pub const DEFAULT_MTU: u16 = 1280;

/// Maximum valid tunnel MTU.
pub const MAX_MTU: u16 = 65535;

/// Default QUIC maximum idle timeout in seconds.
pub const DEFAULT_MAX_IDLE_TIME_SECS: u64 = 30;

/// Default inbound HTTP/3 control handshake timeout in seconds.
pub const DEFAULT_AUTH_TIMEOUT_SECS: u64 = 5;

/// Default inbound stream negotiation timeout in seconds.
pub const DEFAULT_NEGOTIATION_TIMEOUT_SECS: u64 = 5;

/// Default QUIC send window (`16 MiB`).
pub const DEFAULT_SEND_WINDOW: u64 = 16 * 1024 * 1024;

/// Default QUIC per-stream receive window (`8 MiB`).
pub const DEFAULT_STREAM_RECEIVE_WINDOW: u64 = 8 * 1024 * 1024;

const MAX_IDLE_TIME_SECS: u64 = 3600;
const MAX_TIMEOUT_SECS: u64 = 300;
const MAX_ALPN_BYTES: usize = 255;
const MAX_URI_TEMPLATE_BYTES: usize = 1024;
const MAX_AUTH_TOKEN_BYTES: usize = 4096;

/// Operational tunneling mode for a MASQUE endpoint.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MasqueMode {
    /// RFC 9298 `CONNECT-UDP` only.
    ConnectUdp,
    /// RFC 9484 `CONNECT-IP` only.
    ConnectIp,
    /// Both `CONNECT-UDP` (UDP datagrams) and `CONNECT-IP` (TCP/IP tunneling).
    #[default]
    Both,
}

impl MasqueMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConnectUdp => "connect-udp",
            Self::ConnectIp => "connect-ip",
            Self::Both => "both",
        }
    }

    pub const fn supports_udp(self) -> bool {
        matches!(self, Self::ConnectUdp | Self::Both)
    }

    pub const fn supports_ip(self) -> bool {
        matches!(self, Self::ConnectIp | Self::Both)
    }
}

impl fmt::Display for MasqueMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MasqueMode {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_mode(s)
    }
}

/// QUIC congestion control algorithm supported by MASQUE.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CongestionControl {
    #[default]
    Cubic,
    NewReno,
    Bbr,
}

impl CongestionControl {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cubic => "cubic",
            Self::NewReno => "new_reno",
            Self::Bbr => "bbr",
        }
    }
}

impl fmt::Display for CongestionControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CongestionControl {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_congestion_control(s)
    }
}

/// Parsed IPv4 or IPv6 CIDR prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpCidr {
    pub network: IpAddr,
    pub prefix_len: u8,
}

impl IpCidr {
    /// Returns the masked network base address.
    pub fn base_addr(self) -> IpAddr {
        match self.network {
            IpAddr::V4(v4) => {
                let mask = ipv4_mask(self.prefix_len);
                IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
            }
            IpAddr::V6(v6) => {
                let mask = ipv6_mask(self.prefix_len);
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
            }
        }
    }

    /// Returns whether `ip` falls inside this CIDR prefix.
    pub fn contains(self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(candidate)) => {
                let mask = ipv4_mask(self.prefix_len);
                (u32::from(net) & mask) == (u32::from(candidate) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(candidate)) => {
                let mask = ipv6_mask(self.prefix_len);
                (u128::from(net) & mask) == (u128::from(candidate) & mask)
            }
            _ => false,
        }
    }
}

fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

/// Parse a MASQUE tunneling mode (`connect-udp`, `connect-ip`, `both`).
pub fn parse_mode(s: &str) -> Result<MasqueMode, &'static str> {
    if s.eq_ignore_ascii_case("connect-udp")
        || s.eq_ignore_ascii_case("connect_udp")
        || s.eq_ignore_ascii_case("udp")
    {
        Ok(MasqueMode::ConnectUdp)
    } else if s.eq_ignore_ascii_case("connect-ip")
        || s.eq_ignore_ascii_case("connect_ip")
        || s.eq_ignore_ascii_case("ip")
    {
        Ok(MasqueMode::ConnectIp)
    } else if s.eq_ignore_ascii_case("both") || s.eq_ignore_ascii_case("dual") {
        Ok(MasqueMode::Both)
    } else {
        Err("masque mode must be one of: connect-udp, connect-ip, both")
    }
}

/// Validate a MASQUE tunneling mode string.
pub fn validate_mode(s: &str) -> Result<(), &'static str> {
    parse_mode(s).map(|_| ())
}

/// Parse a QUIC congestion control name (`cubic`, `new_reno`/`newreno`, `bbr`).
pub fn parse_congestion_control(s: &str) -> Result<CongestionControl, &'static str> {
    if s.eq_ignore_ascii_case("cubic") {
        Ok(CongestionControl::Cubic)
    } else if s.eq_ignore_ascii_case("new_reno") || s.eq_ignore_ascii_case("newreno") {
        Ok(CongestionControl::NewReno)
    } else if s.eq_ignore_ascii_case("bbr") {
        Ok(CongestionControl::Bbr)
    } else {
        Err("masque congestion_control must be one of: cubic, new_reno, bbr")
    }
}

/// Validate a QUIC congestion control name.
pub fn validate_congestion_control(s: &str) -> Result<(), &'static str> {
    parse_congestion_control(s).map(|_| ())
}

/// Validate an RFC 6570 URI template path used by MASQUE.
///
/// The template must start with `/`, contain no whitespace or ASCII control
/// characters, and have well-formed non-empty RFC 6570 `{...}` placeholders.
pub fn validate_uri_template(template: &str) -> Result<(), &'static str> {
    if template.is_empty() {
        return Err("masque uri_template must not be empty");
    }
    if template.len() > MAX_URI_TEMPLATE_BYTES {
        return Err("masque uri_template exceeds maximum length (1024 bytes)");
    }
    if !template.starts_with('/') {
        return Err("masque uri_template must start with '/'");
    }
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b <= 0x20 || b >= 0x7f {
            return Err("masque uri_template must contain printable ASCII without whitespace");
        }
        if b == b'}' {
            return Err("masque uri_template contains unmatched '}'");
        }
        if b == b'{' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != b'}' {
                if bytes[end] == b'{' {
                    return Err("masque uri_template contains nested '{'");
                }
                end += 1;
            }
            if end >= bytes.len() {
                return Err("masque uri_template contains unclosed '{'");
            }
            let expr = &template[start..end];
            validate_rfc6570_expression(expr)?;
            i = end + 1;
            continue;
        }
        i += 1;
    }
    Ok(())
}

fn validate_rfc6570_expression(expr: &str) -> Result<(), &'static str> {
    if expr.is_empty() {
        return Err("masque uri_template placeholder must not be empty");
    }
    let body = match expr.as_bytes()[0] {
        b'+' | b'#' | b'.' | b'/' | b';' | b'?' | b'&' => &expr[1..],
        _ => expr,
    };
    if body.is_empty() {
        return Err("masque uri_template placeholder has operator without variables");
    }
    for varspec in body.split(',') {
        if varspec.is_empty() {
            return Err("masque uri_template placeholder contains empty variable name");
        }
        let varname = if let Some(stripped) = varspec.strip_suffix('*') {
            stripped
        } else if let Some((name, max_len)) = varspec.split_once(':') {
            if max_len.is_empty()
                || max_len.len() > 4
                || !max_len.bytes().all(|b| b.is_ascii_digit())
                || max_len.starts_with('0')
            {
                return Err("masque uri_template placeholder has invalid prefix length");
            }
            name
        } else {
            varspec
        };
        if varname.is_empty() {
            return Err("masque uri_template placeholder contains empty variable name");
        }
        let valid_name = varname
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.');
        if !valid_name {
            return Err("masque uri_template placeholder contains invalid variable character");
        }
    }
    Ok(())
}

/// Parse an IPv4 or IPv6 CIDR string with a non-empty prefix length.
pub fn parse_cidr(cidr: &str) -> Result<IpCidr, &'static str> {
    let Some((ip_str, prefix_str)) = cidr.split_once('/') else {
        return Err("masque cidr must use '<ip>/<prefix_len>' format");
    };
    if ip_str.is_empty() || prefix_str.is_empty() {
        return Err("masque cidr ip and prefix_len must not be empty");
    }
    let ip: IpAddr = ip_str
        .parse()
        .map_err(|_| "masque cidr contains invalid IP address")?;
    let prefix_len: u8 = prefix_str
        .parse()
        .map_err(|_| "masque cidr contains invalid prefix length")?;
    let max_prefix = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix_len == 0 || prefix_len > max_prefix {
        return Err("masque cidr prefix length out of valid range");
    }
    Ok(IpCidr {
        network: ip,
        prefix_len,
    })
}

/// Validate a non-empty list of IPv4/IPv6 CIDR strings for `CONNECT-IP` address pools.
pub fn validate_cidr_pool(cidrs: &[String]) -> Result<(), &'static str> {
    if cidrs.is_empty() {
        return Err("masque cidr_pool must contain at least one CIDR");
    }
    for cidr in cidrs {
        parse_cidr(cidr)?;
    }
    Ok(())
}

/// Validate a MASQUE Bearer authentication token.
pub fn validate_auth_token(token: &str) -> Result<(), &'static str> {
    if token.is_empty() {
        return Err("masque auth_token must not be empty");
    }
    if token.len() > MAX_AUTH_TOKEN_BYTES {
        return Err("masque auth_token exceeds maximum length (4096 bytes)");
    }
    if !token.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err("masque auth_token must contain visible ASCII without whitespace");
    }
    Ok(())
}

/// Validate `CONNECT-IP` tunnel MTU (`576..=65535`).
pub fn validate_mtu(mtu: u16) -> Result<(), &'static str> {
    if mtu < MIN_MTU {
        return Err("masque mtu must be between 576 and 65535");
    }
    Ok(())
}

/// Validate QUIC max idle timeout in seconds (`1..=3600`).
pub fn validate_max_idle_time(secs: u64) -> Result<(), &'static str> {
    if secs == 0 || secs > MAX_IDLE_TIME_SECS {
        return Err("masque max_idle_time must be between 1 and 3600 seconds");
    }
    Ok(())
}

/// Validate handshake/negotiation timeout in seconds (`1..=300`).
pub fn validate_timeout(secs: u64) -> Result<(), &'static str> {
    if secs == 0 || secs > MAX_TIMEOUT_SECS {
        return Err("masque timeout must be between 1 and 300 seconds");
    }
    Ok(())
}

/// Validate ALPN protocol list (empty list is allowed and defaults to `["h3"]`).
pub fn validate_alpn(alpn: &[String]) -> Result<(), &'static str> {
    for proto in alpn {
        if proto.is_empty() || proto.len() > MAX_ALPN_BYTES {
            return Err("masque alpn entries must be between 1 and 255 bytes");
        }
    }
    Ok(())
}
