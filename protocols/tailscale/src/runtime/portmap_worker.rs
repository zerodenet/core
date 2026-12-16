//! Single-task async LAN port-mapping prober (PCP -> NAT-PMP -> UPnP IGD).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zero_platform_tokio::contract::CancellationToken;

use crate::portmap::{
    build_nat_pmp_external_ip_request, build_nat_pmp_udp_map_request, build_pcp_udp_map_request,
    build_ssdp_msearch, build_upnp_add_port_mapping_request,
    build_upnp_delete_port_mapping_request, build_upnp_get_external_ip_request,
    extract_igd_control_url, parse_http_url, parse_nat_pmp_external_ip_response,
    parse_nat_pmp_udp_map_response, parse_pcp_udp_map_response, parse_ssdp_location,
    parse_upnp_external_ip_response, PortmapLease, PortmapLeaseDetails, PortmapMapping,
    PortmapProtocol, DEFAULT_MAPPING_LIFETIME_SECS, PCP_NAT_PMP_PORT, SSDP_MULTICAST_ADDR,
};

use super::transport::{NodeTransport, NodeUdpSocket};

const UDP_PROBE_TIMEOUT: Duration = Duration::from_millis(1200);
const SSDP_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
const UPNP_HTTP_TIMEOUT: Duration = Duration::from_secs(3);
const RELEASE_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_UPNP_HTTP_BYTES: usize = 64 * 1024;
const MIN_RENEW_LIFETIME_SECS: u32 = 120;

/// Result of a single port-mapping probe cycle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PortmapOutcome {
    pub mapping: Option<PortmapMapping>,
    pub lease: Option<PortmapLease>,
    pub pcp_supported: Option<bool>,
    pub pmp_supported: Option<bool>,
    pub upnp_supported: Option<bool>,
}

/// Attempts PCP, NAT-PMP, and UPnP IGD port mapping against `gateway` for
/// `(local_ip, local_port)`.
pub(crate) async fn probe_portmap(
    gateway: Ipv4Addr,
    local_ip: Ipv4Addr,
    local_port: u16,
    transport: Arc<dyn NodeTransport>,
    cancel: CancellationToken,
) -> PortmapOutcome {
    let mut outcome = PortmapOutcome::default();
    if local_port == 0 || gateway.is_unspecified() || local_ip.is_unspecified() {
        return outcome;
    }

    let Some(Ok(sock)) = cancel.run_until_cancelled(transport.open_udp(0)).await else {
        return outcome;
    };

    // 1. PCP (RFC 6887)
    if let Some((mapping, lease)) =
        try_pcp(sock.as_ref(), gateway, local_ip, local_port, &cancel).await
    {
        outcome.pcp_supported = Some(true);
        outcome.mapping = Some(mapping);
        outcome.lease = Some(lease);
        return outcome;
    }
    if cancel.is_cancelled() {
        return outcome;
    }
    outcome.pcp_supported = Some(false);

    // 2. NAT-PMP (RFC 6886)
    if let Some((mapping, lease)) =
        try_nat_pmp(sock.as_ref(), gateway, local_ip, local_port, &cancel).await
    {
        outcome.pmp_supported = Some(true);
        outcome.mapping = Some(mapping);
        outcome.lease = Some(lease);
        return outcome;
    }
    if cancel.is_cancelled() {
        return outcome;
    }
    outcome.pmp_supported = Some(false);

    // 3. UPnP IGD (SSDP + SOAP)
    if let Some((mapping, lease)) = try_upnp(
        sock.as_ref(),
        transport.as_ref(),
        gateway,
        local_ip,
        local_port,
        &cancel,
    )
    .await
    {
        outcome.upnp_supported = Some(true);
        outcome.mapping = Some(mapping);
        outcome.lease = Some(lease);
        return outcome;
    }
    if !cancel.is_cancelled() {
        outcome.upnp_supported = Some(false);
    }
    outcome
}

/// Best-effort bounded cleanup of an active LAN port mapping (PCP `lifetime=0`,
/// NAT-PMP `lifetime=0`, or UPnP `DeletePortMapping`) on shutdown or roam.
pub(crate) async fn release_portmap(
    lease: &PortmapLease,
    udp_socket: Option<&dyn NodeUdpSocket>,
    transport: Arc<dyn NodeTransport>,
) {
    let target = SocketAddr::new(IpAddr::V4(lease.gateway), PCP_NAT_PMP_PORT);
    match &lease.details {
        PortmapLeaseDetails::Pcp { nonce } => {
            let req = build_pcp_udp_map_request(
                *nonce,
                lease.local_ip,
                lease.local_port,
                lease.external_port,
                0,
            );
            if let Some(sock) = udp_socket {
                let _ = tokio::time::timeout(RELEASE_TIMEOUT, sock.send_to(&req, target)).await;
            } else if let Ok(Ok(sock)) =
                tokio::time::timeout(RELEASE_TIMEOUT, transport.open_udp(0)).await
            {
                let _ = tokio::time::timeout(RELEASE_TIMEOUT, sock.send_to(&req, target)).await;
            }
        }
        PortmapLeaseDetails::NatPmp => {
            let req = build_nat_pmp_udp_map_request(lease.local_port, 0, 0);
            if let Some(sock) = udp_socket {
                let _ = tokio::time::timeout(RELEASE_TIMEOUT, sock.send_to(&req, target)).await;
            } else if let Ok(Ok(sock)) =
                tokio::time::timeout(RELEASE_TIMEOUT, transport.open_udp(0)).await
            {
                let _ = tokio::time::timeout(RELEASE_TIMEOUT, sock.send_to(&req, target)).await;
            }
        }
        PortmapLeaseDetails::Upnp {
            control_host,
            control_port,
            control_path,
            service_type,
        } => {
            let authority = format_http_authority(control_host, *control_port);
            let req = build_upnp_delete_port_mapping_request(
                &authority,
                control_path,
                service_type,
                lease.external_port,
            );
            let _ = tokio::time::timeout(
                RELEASE_TIMEOUT,
                http_exchange_cleanup(transport.as_ref(), control_host, *control_port, &req),
            )
            .await;
        }
    }
}

async fn try_pcp(
    sock: &dyn NodeUdpSocket,
    gateway: Ipv4Addr,
    local_ip: Ipv4Addr,
    local_port: u16,
    cancel: &CancellationToken,
) -> Option<(PortmapMapping, PortmapLease)> {
    let mut nonce = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce);
    let req = build_pcp_udp_map_request(
        nonce,
        local_ip,
        local_port,
        local_port,
        DEFAULT_MAPPING_LIFETIME_SECS,
    );
    let target = SocketAddr::new(IpAddr::V4(gateway), PCP_NAT_PMP_PORT);
    let resp = udp_exchange(sock, target, &req, UDP_PROBE_TIMEOUT, cancel).await?;
    let (external_addr, lifetime_secs) = parse_pcp_udp_map_response(&resp, &nonce).ok()?;
    let lifetime = Duration::from_secs(u64::from(lifetime_secs.max(MIN_RENEW_LIFETIME_SECS)));
    let mapping = PortmapMapping {
        protocol: PortmapProtocol::Pcp,
        external_addr,
        lifetime,
    };
    let lease = PortmapLease {
        gateway,
        local_ip,
        local_port,
        external_port: external_addr.port(),
        details: PortmapLeaseDetails::Pcp { nonce },
    };
    Some((mapping, lease))
}

async fn try_nat_pmp(
    sock: &dyn NodeUdpSocket,
    gateway: Ipv4Addr,
    local_ip: Ipv4Addr,
    local_port: u16,
    cancel: &CancellationToken,
) -> Option<(PortmapMapping, PortmapLease)> {
    let target = SocketAddr::new(IpAddr::V4(gateway), PCP_NAT_PMP_PORT);
    let ext_req = build_nat_pmp_external_ip_request();
    let ext_resp = udp_exchange(sock, target, &ext_req, UDP_PROBE_TIMEOUT, cancel).await?;
    let ext_ip = parse_nat_pmp_external_ip_response(&ext_resp).ok()?;

    let map_req =
        build_nat_pmp_udp_map_request(local_port, local_port, DEFAULT_MAPPING_LIFETIME_SECS);
    let map_resp = udp_exchange(sock, target, &map_req, UDP_PROBE_TIMEOUT, cancel).await?;
    let (_internal, external_port, lifetime_secs) =
        parse_nat_pmp_udp_map_response(&map_resp).ok()?;
    let lifetime = Duration::from_secs(u64::from(lifetime_secs.max(MIN_RENEW_LIFETIME_SECS)));
    let mapping = PortmapMapping {
        protocol: PortmapProtocol::NatPmp,
        external_addr: SocketAddr::new(IpAddr::V4(ext_ip), external_port),
        lifetime,
    };
    let lease = PortmapLease {
        gateway,
        local_ip,
        local_port,
        external_port,
        details: PortmapLeaseDetails::NatPmp,
    };
    Some((mapping, lease))
}

async fn try_upnp(
    sock: &dyn NodeUdpSocket,
    transport: &dyn NodeTransport,
    gateway: Ipv4Addr,
    local_ip: Ipv4Addr,
    local_port: u16,
    cancel: &CancellationToken,
) -> Option<(PortmapMapping, PortmapLease)> {
    let msearch = build_ssdp_msearch("urn:schemas-upnp-org:device:InternetGatewayDevice:1");
    let unicast = SocketAddr::new(IpAddr::V4(gateway), 1900);
    let _ = cancel
        .run_until_cancelled(sock.send_to(&msearch, unicast))
        .await;
    let _ = cancel
        .run_until_cancelled(sock.send_to(&msearch, SSDP_MULTICAST_ADDR))
        .await;

    let mut location = None;
    let deadline = tokio::time::Instant::now() + SSDP_PROBE_TIMEOUT;
    let mut buf = [0u8; 2048];
    while tokio::time::Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let recv = cancel
            .run_until_cancelled(tokio::time::timeout(remaining, sock.recv_from(&mut buf)))
            .await;
        match recv {
            Some(Ok(Ok((n, _src)))) => {
                if let Some(loc) = parse_ssdp_location(&buf[..n]) {
                    location = Some(loc);
                    break;
                }
            }
            _ => break,
        }
    }

    let location = location?;
    let (desc_host, desc_port, desc_path) = parse_http_url(&location)?;
    let desc_authority = format_http_authority(&desc_host, desc_port);
    let get_req =
        format!("GET {desc_path} HTTP/1.1\r\nHost: {desc_authority}\r\nConnection: close\r\n\r\n");
    let desc_resp =
        http_exchange(transport, &desc_host, desc_port, get_req.as_bytes(), cancel).await?;
    let (service_type, control_url) = extract_igd_control_url(&desc_resp, &location)?;
    let (ctrl_host, ctrl_port, ctrl_path) = parse_http_url(&control_url)?;
    let ctrl_authority = format_http_authority(&ctrl_host, ctrl_port);

    let add_req = build_upnp_add_port_mapping_request(
        &ctrl_authority,
        &ctrl_path,
        &service_type,
        local_ip,
        local_port,
        local_port,
        DEFAULT_MAPPING_LIFETIME_SECS,
    );
    let add_resp = http_exchange(transport, &ctrl_host, ctrl_port, &add_req, cancel).await?;
    if !http_status_ok(&add_resp) {
        return None;
    }

    let ip_req = build_upnp_get_external_ip_request(&ctrl_authority, &ctrl_path, &service_type);
    let ip_resp = http_exchange(transport, &ctrl_host, ctrl_port, &ip_req, cancel).await?;
    if !http_status_ok(&ip_resp) {
        return None;
    }
    let ext_ip = parse_upnp_external_ip_response(&ip_resp)?;
    let mapping = PortmapMapping {
        protocol: PortmapProtocol::Upnp,
        external_addr: SocketAddr::new(IpAddr::V4(ext_ip), local_port),
        lifetime: Duration::from_secs(u64::from(DEFAULT_MAPPING_LIFETIME_SECS)),
    };
    let lease = PortmapLease {
        gateway,
        local_ip,
        local_port,
        external_port: local_port,
        details: PortmapLeaseDetails::Upnp {
            control_host: ctrl_host,
            control_port: ctrl_port,
            control_path: ctrl_path,
            service_type,
        },
    };
    Some((mapping, lease))
}

async fn udp_exchange(
    sock: &dyn NodeUdpSocket,
    target: SocketAddr,
    payload: &[u8],
    timeout: Duration,
    cancel: &CancellationToken,
) -> Option<Vec<u8>> {
    let sent = cancel
        .run_until_cancelled(tokio::time::timeout(timeout, sock.send_to(payload, target)))
        .await;
    if !matches!(sent, Some(Ok(Ok(_)))) {
        return None;
    }
    let mut buf = [0u8; 512];
    let recv = cancel
        .run_until_cancelled(tokio::time::timeout(timeout, sock.recv_from(&mut buf)))
        .await;
    match recv {
        Some(Ok(Ok((n, _src)))) => Some(buf[..n].to_vec()),
        _ => None,
    }
}

async fn http_exchange_cleanup(
    transport: &dyn NodeTransport,
    host: &str,
    port: u16,
    request: &[u8],
) -> Option<String> {
    let mut stream = transport.dial_cleanup_tcp(host, port).await.ok()?;
    stream.write_all(request).await.ok()?;
    stream.flush().await.ok()?;
    let mut out = Vec::new();
    let mut chunk = [0u8; 2048];
    while out.len() < MAX_UPNP_HTTP_BYTES {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        let take = n.min(MAX_UPNP_HTTP_BYTES - out.len());
        out.extend_from_slice(&chunk[..take]);
    }
    String::from_utf8(out).ok()
}

async fn http_exchange(
    transport: &dyn NodeTransport,
    host: &str,
    port: u16,
    request: &[u8],
    cancel: &CancellationToken,
) -> Option<String> {
    let fut = async {
        let mut stream = transport.dial_tcp(host, port).await.ok()?;
        stream.write_all(request).await.ok()?;
        stream.flush().await.ok()?;
        let mut out = Vec::new();
        let mut chunk = [0u8; 2048];
        while out.len() < MAX_UPNP_HTTP_BYTES {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                break;
            }
            let take = n.min(MAX_UPNP_HTTP_BYTES - out.len());
            out.extend_from_slice(&chunk[..take]);
        }
        String::from_utf8(out).ok()
    };
    match cancel
        .run_until_cancelled(tokio::time::timeout(UPNP_HTTP_TIMEOUT, fut))
        .await
    {
        Some(Ok(body)) => body,
        _ => None,
    }
}

fn http_status_ok(response: &str) -> bool {
    response
        .lines()
        .next()
        .is_some_and(|line| line.starts_with("HTTP/1.") && line.contains(" 200"))
}

fn format_http_authority(host: &str, port: u16) -> String {
    let needs_brackets = host.contains(':') && !host.starts_with('[');
    match (needs_brackets, port) {
        (true, 80) => format!("[{host}]"),
        (true, p) => format!("[{host}]:{p}"),
        (false, 80) => host.to_string(),
        (false, p) => format!("{host}:{p}"),
    }
}
