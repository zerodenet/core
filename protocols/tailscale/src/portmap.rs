//! Sans-IO codecs for LAN router port-mapping protocols:
//! PCP (RFC 6887), NAT-PMP (RFC 6886), and UPnP IGD (SSDP + SOAP).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

/// Well-known UDP port shared by PCP (RFC 6887) and NAT-PMP (RFC 6886).
pub const PCP_NAT_PMP_PORT: u16 = 5351;

/// Well-known SSDP multicast endpoint for UPnP IGD discovery.
pub const SSDP_MULTICAST_ADDR: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900));

/// Default requested mapping lease lifetime in seconds (2 hours, matching upstream).
pub const DEFAULT_MAPPING_LIFETIME_SECS: u32 = 7200;

/// Protocol that successfully provisioned a LAN port mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortmapProtocol {
    Pcp,
    NatPmp,
    Upnp,
}

impl PortmapProtocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pcp => "pcp",
            Self::NatPmp => "nat-pmp",
            Self::Upnp => "upnp",
        }
    }
}

/// A live external UDP mapping obtained from a gateway router.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortmapMapping {
    pub protocol: PortmapProtocol,
    pub external_addr: SocketAddr,
    pub lifetime: Duration,
}

/// Protocol-specific material required to explicitly release/unmap an active
/// gateway port mapping on shutdown or network change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortmapLeaseDetails {
    Pcp {
        nonce: [u8; 12],
    },
    NatPmp,
    Upnp {
        control_host: String,
        control_port: u16,
        control_path: String,
        service_type: String,
    },
}

/// Active gateway lease tracked by the Tailscale driver for explicit cleanup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortmapLease {
    pub gateway: Ipv4Addr,
    pub local_ip: Ipv4Addr,
    pub local_port: u16,
    pub external_port: u16,
    pub details: PortmapLeaseDetails,
}

/// Wire parsing error for PCP / NAT-PMP / UPnP responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortmapError {
    Truncated,
    InvalidVersion(u8),
    UnexpectedOpcode(u8),
    NonceMismatch,
    GatewayError(u16),
    InvalidAddress,
}

impl fmt::Display for PortmapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("portmap response truncated"),
            Self::InvalidVersion(v) => write!(f, "unexpected portmap version {v}"),
            Self::UnexpectedOpcode(op) => write!(f, "unexpected portmap opcode {op:#x}"),
            Self::NonceMismatch => f.write_str("PCP mapping nonce mismatch"),
            Self::GatewayError(code) => write!(f, "gateway returned portmap error code {code}"),
            Self::InvalidAddress => f.write_str("gateway returned invalid external address"),
        }
    }
}

impl std::error::Error for PortmapError {}

// ---------------------------------------------------------------------------
// NAT-PMP (RFC 6886)
// ---------------------------------------------------------------------------

/// Builds a 2-byte NAT-PMP External Address Request (version 0, opcode 0).
pub fn build_nat_pmp_external_ip_request() -> [u8; 2] {
    [0, 0]
}

/// Parses a 12-byte NAT-PMP External Address Response.
pub fn parse_nat_pmp_external_ip_response(buf: &[u8]) -> Result<Ipv4Addr, PortmapError> {
    if buf.len() < 12 {
        return Err(PortmapError::Truncated);
    }
    if buf[0] != 0 {
        return Err(PortmapError::InvalidVersion(buf[0]));
    }
    if buf[1] != 128 {
        return Err(PortmapError::UnexpectedOpcode(buf[1]));
    }
    let result = u16::from_be_bytes([buf[2], buf[3]]);
    if result != 0 {
        return Err(PortmapError::GatewayError(result));
    }
    let ip = Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]);
    if ip.is_unspecified() || ip.is_loopback() {
        return Err(PortmapError::InvalidAddress);
    }
    Ok(ip)
}

/// Builds a 12-byte NAT-PMP UDP Mapping Request (version 0, opcode 1).
pub fn build_nat_pmp_udp_map_request(
    internal_port: u16,
    suggested_external_port: u16,
    lifetime_secs: u32,
) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0] = 0; // version 0
    out[1] = 1; // opcode 1 = MAP UDP
    out[4..6].copy_from_slice(&internal_port.to_be_bytes());
    out[6..8].copy_from_slice(&suggested_external_port.to_be_bytes());
    out[8..12].copy_from_slice(&lifetime_secs.to_be_bytes());
    out
}

/// Parses a 16-byte NAT-PMP UDP Mapping Response into `(internal_port, external_port, lifetime_secs)`.
pub fn parse_nat_pmp_udp_map_response(buf: &[u8]) -> Result<(u16, u16, u32), PortmapError> {
    if buf.len() < 16 {
        return Err(PortmapError::Truncated);
    }
    if buf[0] != 0 {
        return Err(PortmapError::InvalidVersion(buf[0]));
    }
    if buf[1] != 129 {
        return Err(PortmapError::UnexpectedOpcode(buf[1]));
    }
    let result = u16::from_be_bytes([buf[2], buf[3]]);
    if result != 0 {
        return Err(PortmapError::GatewayError(result));
    }
    let internal_port = u16::from_be_bytes([buf[8], buf[9]]);
    let external_port = u16::from_be_bytes([buf[10], buf[11]]);
    let lifetime = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
    if external_port == 0 {
        return Err(PortmapError::InvalidAddress);
    }
    Ok((internal_port, external_port, lifetime))
}

// ---------------------------------------------------------------------------
// PCP (RFC 6887)
// ---------------------------------------------------------------------------

/// Builds a 60-byte PCP v2 UDP MAP request for `client_ip:internal_port`.
pub fn build_pcp_udp_map_request(
    nonce: [u8; 12],
    client_ip: Ipv4Addr,
    internal_port: u16,
    suggested_external_port: u16,
    lifetime_secs: u32,
) -> [u8; 60] {
    let mut out = [0u8; 60];
    // 24-byte PCP common request header
    out[0] = 2; // version 2
    out[1] = 1; // R=0, opcode=1 (MAP)
    out[4..8].copy_from_slice(&lifetime_secs.to_be_bytes());
    let mapped = client_ip.to_ipv6_mapped().octets();
    out[8..24].copy_from_slice(&mapped);

    // 36-byte MAP opcode payload
    out[24..36].copy_from_slice(&nonce);
    out[36] = 17; // UDP protocol number
    out[40..42].copy_from_slice(&internal_port.to_be_bytes());
    out[42..44].copy_from_slice(&suggested_external_port.to_be_bytes());
    // Suggested external IP left as IPv4-mapped unspecified ::ffff:0.0.0.0
    out[44..60].copy_from_slice(&Ipv4Addr::UNSPECIFIED.to_ipv6_mapped().octets());
    out
}

/// Parses a 60-byte PCP v2 UDP MAP response, verifying `expected_nonce`,
/// and returns `(external_addr, lifetime_secs)`.
pub fn parse_pcp_udp_map_response(
    buf: &[u8],
    expected_nonce: &[u8; 12],
) -> Result<(SocketAddr, u32), PortmapError> {
    if buf.len() < 60 {
        return Err(PortmapError::Truncated);
    }
    if buf[0] != 2 {
        return Err(PortmapError::InvalidVersion(buf[0]));
    }
    if buf[1] != 0x81 {
        return Err(PortmapError::UnexpectedOpcode(buf[1]));
    }
    let result_code = buf[3];
    if result_code != 0 {
        return Err(PortmapError::GatewayError(u16::from(result_code)));
    }
    let lifetime = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if &buf[24..36] != expected_nonce {
        return Err(PortmapError::NonceMismatch);
    }
    let external_port = u16::from_be_bytes([buf[42], buf[43]]);
    if external_port == 0 {
        return Err(PortmapError::InvalidAddress);
    }
    let mut ip_bytes = [0u8; 16];
    ip_bytes.copy_from_slice(&buf[44..60]);
    let v6 = Ipv6Addr::from(ip_bytes);
    let ip = match v6.to_ipv4_mapped() {
        Some(v4) => {
            if v4.is_unspecified() || v4.is_loopback() {
                return Err(PortmapError::InvalidAddress);
            }
            IpAddr::V4(v4)
        }
        None => {
            if v6.is_unspecified() || v6.is_loopback() {
                return Err(PortmapError::InvalidAddress);
            }
            IpAddr::V6(v6)
        }
    };
    Ok((SocketAddr::new(ip, external_port), lifetime))
}

// ---------------------------------------------------------------------------
// UPnP IGD (SSDP + XML + SOAP)
// ---------------------------------------------------------------------------

/// Builds an SSDP `M-SEARCH` datagram for UPnP Internet Gateway Devices.
pub fn build_ssdp_msearch(search_target: &str) -> Vec<u8> {
    format!(
        "M-SEARCH * HTTP/1.1\r\n\
         HOST: 239.255.255.250:1900\r\n\
         MAN: \"ssdp:discover\"\r\n\
         MX: 1\r\n\
         ST: {search_target}\r\n\
         \r\n"
    )
    .into_bytes()
}

/// Extracts the `Location:` URL from an SSDP HTTP response.
pub fn parse_ssdp_location(response: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(response).ok()?;
    for line in text.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("location") {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Parses an `http://host[:port][/path]` URL into `(host, port, path)`.
pub fn parse_http_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return None;
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped.find(']')?;
        let host = &stripped[..end];
        let after = &stripped[end + 1..];
        let port = if let Some(port_str) = after.strip_prefix(':') {
            port_str.parse::<u16>().ok()?
        } else if after.is_empty() {
            80
        } else {
            return None;
        };
        (host.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_string(), p.parse::<u16>().ok()?)
    } else {
        (authority.to_string(), 80)
    };
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host, port, path.to_string()))
}

/// Extracts `(service_type, resolved_control_url)` for WANIPConnection / WANPPPConnection
/// from a UPnP IGD root device XML document.
pub fn extract_igd_control_url(xml: &str, base_url: &str) -> Option<(String, String)> {
    const WANTED_SERVICES: [&str; 3] = [
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ];

    let mut pos = 0;
    while let Some(start_rel) = xml[pos..].find("<service>") {
        let block_start = pos + start_rel;
        let Some(end_rel) = xml[block_start..].find("</service>") else {
            break;
        };
        let block = &xml[block_start..block_start + end_rel];
        pos = block_start + end_rel + "</service>".len();

        let Some(svc_type) = extract_xml_tag(block, "serviceType") else {
            continue;
        };
        if !WANTED_SERVICES
            .iter()
            .any(|w| w.eq_ignore_ascii_case(svc_type))
        {
            continue;
        }
        let Some(ctrl_url) = extract_xml_tag(block, "controlURL") else {
            continue;
        };
        let resolved = resolve_relative_http_url(base_url, ctrl_url)?;
        return Some((svc_type.to_string(), resolved));
    }
    None
}

/// Builds an HTTP/1.1 SOAP `AddPortMapping` request for UPnP IGD.
pub fn build_upnp_add_port_mapping_request(
    host_header: &str,
    path: &str,
    service_type: &str,
    local_ip: Ipv4Addr,
    internal_port: u16,
    external_port: u16,
    lease_secs: u32,
) -> Vec<u8> {
    let body = format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body>\
         <u:AddPortMapping xmlns:u=\"{service_type}\">\
         <NewRemoteHost></NewRemoteHost>\
         <NewExternalPort>{external_port}</NewExternalPort>\
         <NewProtocol>UDP</NewProtocol>\
         <NewInternalPort>{internal_port}</NewInternalPort>\
         <NewInternalClient>{local_ip}</NewInternalClient>\
         <NewEnabled>1</NewEnabled>\
         <NewPortMappingDescription>zero-tailscale</NewPortMappingDescription>\
         <NewLeaseDuration>{lease_secs}</NewLeaseDuration>\
         </u:AddPortMapping>\
         </s:Body></s:Envelope>"
    );
    format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Content-Type: text/xml; charset=\"utf-8\"\r\n\
         SOAPACTION: \"{service_type}#AddPortMapping\"\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len()
    )
    .into_bytes()
}

/// Builds an HTTP/1.1 SOAP `DeletePortMapping` request for UPnP IGD cleanup.
pub fn build_upnp_delete_port_mapping_request(
    host_header: &str,
    path: &str,
    service_type: &str,
    external_port: u16,
) -> Vec<u8> {
    let body = format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body>\
         <u:DeletePortMapping xmlns:u=\"{service_type}\">\
         <NewRemoteHost></NewRemoteHost>\
         <NewExternalPort>{external_port}</NewExternalPort>\
         <NewProtocol>UDP</NewProtocol>\
         </u:DeletePortMapping>\
         </s:Body></s:Envelope>"
    );
    format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Content-Type: text/xml; charset=\"utf-8\"\r\n\
         SOAPACTION: \"{service_type}#DeletePortMapping\"\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len()
    )
    .into_bytes()
}

/// Builds an HTTP/1.1 SOAP `GetExternalIPAddress` request for UPnP IGD.
pub fn build_upnp_get_external_ip_request(
    host_header: &str,
    path: &str,
    service_type: &str,
) -> Vec<u8> {
    let body = format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body>\
         <u:GetExternalIPAddress xmlns:u=\"{service_type}\"/>\
         </s:Body></s:Envelope>"
    );
    format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Content-Type: text/xml; charset=\"utf-8\"\r\n\
         SOAPACTION: \"{service_type}#GetExternalIPAddress\"\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len()
    )
    .into_bytes()
}

/// Parses `<NewExternalIPAddress>...</NewExternalIPAddress>` from a UPnP SOAP reply.
pub fn parse_upnp_external_ip_response(body: &str) -> Option<Ipv4Addr> {
    let raw = extract_xml_tag(body, "NewExternalIPAddress")?;
    let ip: Ipv4Addr = raw.parse().ok()?;
    (!ip.is_unspecified() && !ip.is_loopback()).then_some(ip)
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    let value = xml[start..start + end].trim();
    (!value.is_empty()).then_some(value)
}

fn resolve_relative_http_url(base_url: &str, relative: &str) -> Option<String> {
    if relative.starts_with("http://") {
        return Some(relative.to_string());
    }
    let (host, port, base_path) = parse_http_url(base_url)?;
    let authority = if port == 80 {
        host
    } else {
        format!("{host}:{port}")
    };
    if relative.starts_with('/') {
        Some(format!("http://{authority}{relative}"))
    } else {
        let dir = match base_path.rfind('/') {
            Some(idx) => &base_path[..=idx],
            None => "/",
        };
        Some(format!("http://{authority}{dir}{relative}"))
    }
}
