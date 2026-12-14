use alloc::string::{String, ToString};
use core::net::{IpAddr, Ipv6Addr, SocketAddr};

/// Parse a bare IP literal or a single bracketed IPv6 literal.
///
/// Hostnames are deliberately left unresolved. Brackets are only valid around
/// IPv6, and malformed/nested brackets must not be silently stripped.
pub fn parse_ip_literal(host: &str) -> Option<IpAddr> {
    if let Some(host) = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
    {
        host.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
    } else {
        host.parse().ok()
    }
}

/// Construct an IP socket endpoint without composing an ambiguous IPv6 string.
pub fn socket_addr(host: &str, port: u16) -> Option<SocketAddr> {
    parse_ip_literal(host).map(|ip| SocketAddr::new(ip, port))
}

/// Format an endpoint for APIs that take text, preserving hostname support.
pub fn format_socket_addr(host: &str, port: u16) -> String {
    match socket_addr(host, port) {
        Some(address) => address.to_string(),
        None => alloc::format!("{host}:{port}"),
    }
}

/// Whether two listen hosts can claim the same port on a supported OS.
///
/// IPv4-mapped IPv6 addresses are equivalent to their IPv4 address. IPv6
/// wildcard sockets may also claim IPv4 ports with the OS's default dual-stack
/// policy, so wildcard overlap is rejected conservatively and portably.
/// Hostname aliases are not resolved during configuration validation.
pub fn listen_hosts_overlap(a: &str, b: &str) -> bool {
    if a.eq_ignore_ascii_case(b) {
        return true;
    }
    match (parse_ip_literal(a), parse_ip_literal(b)) {
        (Some(a), Some(b)) => {
            let a = a.to_canonical();
            let b = b.to_canonical();
            a == b
                || ((a.is_unspecified() || b.is_unspecified()) && a.is_ipv4() == b.is_ipv4())
                || (a.is_ipv6() && a.is_unspecified())
                || (b.is_ipv6() && b.is_unspecified())
        }
        _ => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Address {
    Domain(String),
    Ipv4([u8; 4]),
    Ipv6([u8; 16]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressFamily {
    Domain,
    Ipv4,
    Ipv6,
}

impl Address {
    /// Construct an `Address` from a typed `IpAddr`.
    pub const fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::Ipv4(v4.octets()),
            IpAddr::V6(v6) => Self::Ipv6(v6.octets()),
        }
    }

    /// Construct an `Address` from a host string, strictly recognizing bare
    /// IPv4, bare IPv6, and single-bracketed IPv6 literals via
    /// [`parse_ip_literal`]. Ambiguous or malformed strings (leading zeros,
    /// trailing dot, whitespace, ports, shortened IPv4, nested brackets, zone
    /// IDs, and ordinary hostnames) remain `Address::Domain`.
    pub fn from_host(host: String) -> Self {
        match parse_ip_literal(&host) {
            Some(ip) => Self::from_ip(ip),
            None => Self::Domain(host),
        }
    }

    /// Normalize `Address::Domain` carrying a strict IP literal into
    /// `Address::Ipv4` or `Address::Ipv6`.
    pub fn normalize_ip_literal(self) -> Self {
        match self {
            Self::Domain(host) => Self::from_host(host),
            other => other,
        }
    }

    /// In-place equivalent of [`Self::normalize_ip_literal`].
    pub fn normalize_ip_literal_in_place(&mut self) {
        if let Self::Domain(host) = self {
            if let Some(ip) = parse_ip_literal(host) {
                *self = Self::from_ip(ip);
            }
        }
    }

    /// Return the IP address represented by `Ipv4`, `Ipv6`, or a `Domain`
    /// carrying a strict IP literal.
    pub fn as_ip_literal(&self) -> Option<IpAddr> {
        match self {
            Self::Ipv4(bytes) => Some(IpAddr::V4((*bytes).into())),
            Self::Ipv6(bytes) => Some(IpAddr::V6((*bytes).into())),
            Self::Domain(host) => parse_ip_literal(host),
        }
    }

    pub fn family(&self) -> AddressFamily {
        match self {
            Self::Domain(_) => AddressFamily::Domain,
            Self::Ipv4(_) => AddressFamily::Ipv4,
            Self::Ipv6(_) => AddressFamily::Ipv6,
        }
    }
}

/// IEEE 802 48-bit MAC address (`xx:xx:xx:xx:xx:xx`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacAddress(pub [u8; 6]);

impl MacAddress {
    pub const fn new(octets: [u8; 6]) -> Self {
        Self(octets)
    }

    pub const fn octets(self) -> [u8; 6] {
        self.0
    }

    pub const fn is_zero(self) -> bool {
        matches!(self.0, [0, 0, 0, 0, 0, 0])
    }

    pub const fn is_broadcast(self) -> bool {
        matches!(self.0, [0xff, 0xff, 0xff, 0xff, 0xff, 0xff])
    }

    /// Parse a canonical 6-octet hex MAC address separated uniformly by `:` or `-`.
    ///
    /// Examples: `"aa:bb:cc:dd:ee:ff"`, `"AA-BB-CC-DD-EE-FF"`.
    pub fn parse(raw: &str) -> Option<Self> {
        let bytes = raw.trim().as_bytes();
        if bytes.len() != 17 {
            return None;
        }
        let sep = bytes[2];
        if sep != b':' && sep != b'-' {
            return None;
        }
        let mut octets = [0u8; 6];
        for (index, slot) in octets.iter_mut().enumerate() {
            let offset = index * 3;
            if index > 0 && bytes[offset - 1] != sep {
                return None;
            }
            let hi = hex_nibble(bytes[offset])?;
            let lo = hex_nibble(bytes[offset + 1])?;
            *slot = (hi << 4) | lo;
        }
        Some(Self(octets))
    }
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

impl core::fmt::Display for MacAddress {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseMacAddressError;

impl core::fmt::Display for ParseMacAddressError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid MAC address (expected 6 hex octets separated by `:` or `-`)")
    }
}

impl core::str::FromStr for MacAddress {
    type Err = ParseMacAddressError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or(ParseMacAddressError)
    }
}
