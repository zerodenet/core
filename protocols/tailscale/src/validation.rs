//! Dependency-light (`no_std` + `alloc`) validation for Tailscale endpoints.
//!
//! Consumed by `zero-config` under the `validation` feature without pulling in
//! async runtimes, TLS, or cryptography dependencies.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::str::FromStr;

/// Default Tailscale coordination server URL.
pub const DEFAULT_CONTROL_URL: &str = "https://controlplane.tailscale.com";

/// Default Tailscale tunnel MTU (`net/tstun/mtu.go`).
pub const DEFAULT_MTU: u16 = 1280;

/// Minimum supported Tailscale tunnel MTU (IPv6 minimum).
pub const MIN_MTU: u16 = 1280;

/// Maximum supported Tailscale tunnel MTU.
pub const MAX_MTU: u16 = 65488;

/// Raw configuration inputs for validating a Tailscale endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointInput<'a> {
    pub control_url: &'a str,
    pub auth_key: Option<&'a str>,
    pub hostname: Option<&'a str>,
    pub state_path: Option<&'a str>,
    pub ephemeral: bool,
    pub exit_node: Option<&'a str>,
    pub exit_node_allow_lan_access: bool,
    pub accept_routes: bool,
    pub advertise_routes: &'a [&'a str],
    pub advertise_exit_node: bool,
    pub accept_dns: bool,
    pub enable_portmap: bool,
    pub mtu: u16,
    pub udp_port: u16,
}

impl Default for EndpointInput<'static> {
    fn default() -> Self {
        Self {
            control_url: DEFAULT_CONTROL_URL,
            auth_key: None,
            hostname: None,
            state_path: None,
            ephemeral: false,
            exit_node: None,
            exit_node_allow_lan_access: false,
            accept_routes: false,
            advertise_routes: &[],
            advertise_exit_node: false,
            accept_dns: true,
            enable_portmap: true,
            mtu: DEFAULT_MTU,
            udp_port: 0,
        }
    }
}

/// An IPv4 or IPv6 CIDR prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IpPrefix {
    pub address: IpAddr,
    pub prefix_len: u8,
}

impl IpPrefix {
    /// Parses a CIDR string such as `"100.64.0.0/10"` or `"fd7a:115c:a1e0::/48"`.
    pub fn parse(input: &str) -> Result<Self, ValidationError> {
        parse_cidr(input)
    }

    /// Returns the masked network address with all host bits cleared.
    pub fn network_address(&self) -> IpAddr {
        match self.address {
            IpAddr::V4(v4) => {
                if self.prefix_len == 0 {
                    IpAddr::V4(Ipv4Addr::from(0u32))
                } else {
                    let mask = !0u32 << (32 - self.prefix_len);
                    IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
                }
            }
            IpAddr::V6(v6) => {
                if self.prefix_len == 0 {
                    IpAddr::V6(Ipv6Addr::from(0u128))
                } else {
                    let mask = !0u128 << (128 - self.prefix_len);
                    IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
                }
            }
        }
    }

    /// Returns this prefix with all host bits cleared.
    pub fn canonical(&self) -> Self {
        Self {
            address: self.network_address(),
            prefix_len: self.prefix_len,
        }
    }

    /// Returns true if `addr` belongs to this prefix.
    pub fn contains(&self, addr: IpAddr) -> bool {
        match (self.address, addr) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = !0u32 << (32 - self.prefix_len);
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = !0u128 << (128 - self.prefix_len);
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

impl fmt::Display for IpPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix_len)
    }
}

impl FromStr for IpPrefix {
    type Err = ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_cidr(s)
    }
}

/// Parses an IPv4 or IPv6 CIDR prefix.
pub fn parse_cidr(input: &str) -> Result<IpPrefix, ValidationError> {
    let (addr_str, len_str) = input.split_once('/').ok_or(ValidationError::InvalidCidr)?;
    if len_str.is_empty() || len_str.contains('/') || !len_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ValidationError::InvalidCidr);
    }
    let address: IpAddr = addr_str.parse().map_err(|_| ValidationError::InvalidCidr)?;
    let prefix_len: u8 = len_str.parse().map_err(|_| ValidationError::InvalidCidr)?;
    let max_bits = match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix_len > max_bits {
        return Err(ValidationError::InvalidCidr);
    }
    Ok(IpPrefix {
        address,
        prefix_len,
    })
}

/// Parsed and normalized Tailscale control server URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedControlUrl {
    pub scheme_https: bool,
    pub host: String,
    pub port: Option<u16>,
    pub base_path: String,
}

impl ParsedControlUrl {
    /// Returns the explicit port or the scheme's default (`443` for HTTPS, `80` for HTTP).
    pub fn effective_port(&self) -> u16 {
        self.port
            .unwrap_or(if self.scheme_https { 443 } else { 80 })
    }

    /// Formats the host and optional explicit port for HTTP `Host` / `:authority` headers.
    pub fn authority(&self) -> String {
        let host_part = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match self.port {
            Some(port) => format!("{host_part}:{port}"),
            None => host_part,
        }
    }
}

impl fmt::Display for ParsedControlUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = if self.scheme_https { "https" } else { "http" };
        write!(f, "{scheme}://{}{}", self.authority(), self.base_path)
    }
}

/// Parses and validates a control URL (`http://` or `https://`).
pub fn parse_control_url(url: &str) -> Result<ParsedControlUrl, ValidationError> {
    if url.is_empty() || contains_whitespace_or_control(url) {
        return Err(ValidationError::InvalidControlUrl);
    }

    let (scheme_https, rest) = if url.len() >= 8 && url[..8].eq_ignore_ascii_case("https://") {
        (true, &url[8..])
    } else if url.len() >= 7 && url[..7].eq_ignore_ascii_case("http://") {
        (false, &url[7..])
    } else {
        return Err(ValidationError::InvalidControlUrl);
    };

    if rest.contains('?') || rest.contains('#') {
        return Err(ValidationError::InvalidControlUrl);
    }

    let (authority, raw_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };

    if authority.is_empty() || authority.contains('@') {
        return Err(ValidationError::InvalidControlUrl);
    }

    let (host, port) = parse_authority(authority)?;
    let base_path = raw_path.trim_end_matches('/').to_string();

    Ok(ParsedControlUrl {
        scheme_https,
        host,
        port,
        base_path,
    })
}

fn parse_authority(authority: &str) -> Result<(String, Option<u16>), ValidationError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or(ValidationError::InvalidControlUrl)?;
        let inner = &after_open[..close];
        let _: Ipv6Addr = inner
            .parse()
            .map_err(|_| ValidationError::InvalidControlUrl)?;
        let trailing = &after_open[close + 1..];
        let port = parse_optional_port(trailing)?;
        return Ok((inner.to_ascii_lowercase(), port));
    }

    if authority.contains('[') || authority.contains(']') {
        return Err(ValidationError::InvalidControlUrl);
    }

    let (host_str, port) = match authority.find(':') {
        Some(idx) => {
            let host_part = &authority[..idx];
            let port_part = &authority[idx..];
            (host_part, parse_optional_port(port_part)?)
        }
        None => (authority, None),
    };

    if !is_valid_url_host(host_str) {
        return Err(ValidationError::InvalidControlUrl);
    }

    Ok((host_str.to_ascii_lowercase(), port))
}

fn parse_optional_port(trailing: &str) -> Result<Option<u16>, ValidationError> {
    if trailing.is_empty() {
        return Ok(None);
    }
    let port_str = trailing
        .strip_prefix(':')
        .ok_or(ValidationError::InvalidControlUrl)?;
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ValidationError::InvalidControlUrl);
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| ValidationError::InvalidControlUrl)?;
    if port == 0 {
        return Err(ValidationError::InvalidControlUrl);
    }
    Ok(Some(port))
}

fn is_valid_url_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() {
        return false;
    }
    for label in trimmed.split('.') {
        if !is_valid_dns_label(label) {
            return false;
        }
    }
    true
}

fn is_valid_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

fn contains_whitespace_or_control(text: &str) -> bool {
    text.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Validated and normalized Tailscale endpoint configuration.
#[derive(Clone, PartialEq, Eq)]
pub struct ValidatedEndpoint {
    pub control_url: ParsedControlUrl,
    pub auth_key: Option<String>,
    pub hostname: Option<String>,
    pub state_path: Option<String>,
    pub ephemeral: bool,
    pub exit_node: Option<String>,
    pub exit_node_allow_lan_access: bool,
    pub accept_routes: bool,
    pub advertise_routes: Vec<IpPrefix>,
    pub advertise_exit_node: bool,
    pub accept_dns: bool,
    pub enable_portmap: bool,
    pub mtu: u16,
    pub udp_port: u16,
}

impl fmt::Debug for ValidatedEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedEndpoint")
            .field("control_url", &self.control_url)
            .field("auth_key", &self.auth_key.as_ref().map(|_| "[REDACTED]"))
            .field("hostname", &self.hostname)
            .field("state_path", &self.state_path)
            .field("ephemeral", &self.ephemeral)
            .field("exit_node", &self.exit_node)
            .field(
                "exit_node_allow_lan_access",
                &self.exit_node_allow_lan_access,
            )
            .field("accept_routes", &self.accept_routes)
            .field("advertise_routes", &self.advertise_routes)
            .field("advertise_exit_node", &self.advertise_exit_node)
            .field("accept_dns", &self.accept_dns)
            .field("enable_portmap", &self.enable_portmap)
            .field("mtu", &self.mtu)
            .field("udp_port", &self.udp_port)
            .finish()
    }
}

/// Errors produced when validating Tailscale endpoint settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    InvalidControlUrl,
    InvalidAuthKey,
    UnsupportedTailnetLockAuthKey,
    MissingAuthOrState,
    InvalidStatePath,
    InvalidHostname,
    InvalidMtu(u16),
    InvalidCidr,
    DuplicateAdvertiseRoute,
    InvalidExitNode,
    ConflictingExitNode,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidControlUrl => f.write_str(
                "control_url must be a valid http:// or https:// URL without userinfo, query, or fragment",
            ),
            Self::InvalidAuthKey => {
                f.write_str("auth_key must be non-empty and contain no whitespace or control characters")
            }
            Self::UnsupportedTailnetLockAuthKey => {
                f.write_str("tailnet-lock wrapped auth keys containing '--TL' are not supported")
            }
            Self::MissingAuthOrState => {
                f.write_str("at least one of auth_key or state_path must be configured")
            }
            Self::InvalidStatePath => {
                f.write_str("state_path must be non-empty and contain no NUL bytes")
            }
            Self::InvalidHostname => {
                f.write_str("hostname must be a valid DNS label (1..=63 ASCII alphanumeric or '-', not starting or ending with '-')")
            }
            Self::InvalidMtu(mtu) => {
                write!(f, "mtu {mtu} must be in {MIN_MTU}..={MAX_MTU}")
            }
            Self::InvalidCidr => f.write_str("invalid IPv4/IPv6 CIDR prefix"),
            Self::DuplicateAdvertiseRoute => {
                f.write_str("advertise_routes contains duplicate prefixes")
            }
            Self::InvalidExitNode => {
                f.write_str("exit_node must be non-empty and contain no whitespace or control characters")
            }
            Self::ConflictingExitNode => {
                f.write_str("exit_node cannot be set when advertise_exit_node is enabled")
            }
        }
    }
}

impl core::error::Error for ValidationError {}

/// Validates a Tailscale endpoint configuration and returns normalized values.
pub fn validate_endpoint(input: &EndpointInput<'_>) -> Result<ValidatedEndpoint, ValidationError> {
    let control_url = parse_control_url(input.control_url)?;

    let auth_key = match input.auth_key {
        Some(key) => {
            if key.is_empty() || contains_whitespace_or_control(key) {
                return Err(ValidationError::InvalidAuthKey);
            }
            if key.contains("--TL") {
                return Err(ValidationError::UnsupportedTailnetLockAuthKey);
            }
            Some(key.to_string())
        }
        None => None,
    };

    let state_path = match input.state_path {
        Some(path) => {
            if path.is_empty() || path.contains('\0') {
                return Err(ValidationError::InvalidStatePath);
            }
            Some(path.to_string())
        }
        None => None,
    };

    if auth_key.is_none() && state_path.is_none() {
        return Err(ValidationError::MissingAuthOrState);
    }

    let hostname = match input.hostname {
        Some(name) => {
            if !is_valid_dns_label(name) {
                return Err(ValidationError::InvalidHostname);
            }
            Some(name.to_string())
        }
        None => None,
    };

    if !(MIN_MTU..=MAX_MTU).contains(&input.mtu) {
        return Err(ValidationError::InvalidMtu(input.mtu));
    }

    let mut advertise_routes = Vec::with_capacity(input.advertise_routes.len());
    for raw in input.advertise_routes {
        let prefix = parse_cidr(raw)?.canonical();
        if advertise_routes.contains(&prefix) {
            return Err(ValidationError::DuplicateAdvertiseRoute);
        }
        advertise_routes.push(prefix);
    }

    let exit_node = match input.exit_node {
        Some(node) => {
            if node.is_empty() || contains_whitespace_or_control(node) {
                return Err(ValidationError::InvalidExitNode);
            }
            if input.advertise_exit_node {
                return Err(ValidationError::ConflictingExitNode);
            }
            Some(node.to_string())
        }
        None => None,
    };

    Ok(ValidatedEndpoint {
        control_url,
        auth_key,
        hostname,
        state_path,
        ephemeral: input.ephemeral,
        exit_node,
        exit_node_allow_lan_access: input.exit_node_allow_lan_access,
        accept_routes: input.accept_routes,
        advertise_routes,
        advertise_exit_node: input.advertise_exit_node,
        accept_dns: input.accept_dns,
        enable_portmap: input.enable_portmap,
        mtu: input.mtu,
        udp_port: input.udp_port,
    })
}
