//! Explicit host fixtures keep local IP tests independent of an active TUN.

use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::sync::OnceLock;

#[allow(dead_code)]
pub fn non_loopback_host_ipv4() -> Ipv4Addr {
    if let Ok(value) = std::env::var("ZERO_TEST_HOST_IPV4") {
        let address: Ipv4Addr = value
            .parse()
            .expect("ZERO_TEST_HOST_IPV4 must be an IPv4 address");
        assert!(
            !address.is_unspecified() && !address.is_loopback(),
            "test host must be a concrete non-loopback address"
        );
        UdpSocket::bind((address, 0)).expect("ZERO_TEST_HOST_IPV4 must be assigned to this host");
        return address;
    }
    if let Some(ip) = *HOST_IPV4.get_or_init(discover_non_tunnel_host_ipv4) {
        return ip;
    }
    probe_default_route_ipv4().expect("IPv4 route required")
}

static HOST_IPV4: OnceLock<Option<Ipv4Addr>> = OnceLock::new();

#[allow(dead_code)]
fn probe_default_route_ipv4() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if is_bindable_non_loopback(ip) => Some(ip),
        _ => None,
    }
}

#[allow(dead_code)]
fn is_bindable_non_loopback(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && UdpSocket::bind((ip, 0)).is_ok()
}

/// Returns true for IPv4 ranges commonly owned by active TUN / Fake-IP / CGNAT
/// VPN interfaces (`198.18.0.0/15`, `100.64.0.0/10`, link-local, loopback).
#[allow(dead_code)]
fn is_tunnel_or_virtual_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        // RFC 2544 benchmark / Fake-IP TUN pool: 198.18.0.0/15
        || (octets[0] == 198 && (octets[1] & 0xfe) == 18)
        // RFC 6598 CGNAT / Tailscale tailnet: 100.64.0.0/10
        || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
}

#[allow(dead_code)]
fn is_virtual_or_tunnel_interface(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    const PREFIXES: &[&str] = &[
        "lo",
        "utun",
        "tun",
        "tap",
        "wg",
        "tailscale",
        "zero",
        "wintun",
        "ipsec",
        "ppp",
        "gif",
        "stf",
        "awdl",
        "llw",
        "anpi",
        "bridge",
        "docker",
        "veth",
        "virbr",
        "br-",
        "cni",
        "flannel",
        "cali",
        "kube",
        "vethernet",
    ];
    if PREFIXES.iter().any(|prefix| lower.starts_with(prefix)) {
        return true;
    }
    const CONTAINS: &[&str] = &["wintun", "zerotun", "wireguard", "tailscale", "loopback"];
    CONTAINS.iter().any(|needle| lower.contains(needle))
}

#[cfg(target_os = "macos")]
fn discover_non_tunnel_host_ipv4() -> Option<Ipv4Addr> {
    if let Some(ip) = macos_default_non_tunnel_ipv4() {
        return Some(ip);
    }
    macos_ifconfig_non_tunnel_ipv4()
}

#[cfg(target_os = "macos")]
fn macos_default_non_tunnel_ipv4() -> Option<Ipv4Addr> {
    use std::process::Command;
    let route = Command::new("/sbin/route")
        .args(["-n", "get", "default"])
        .output()
        .ok()?;
    if !route.status.success() {
        return None;
    }
    let output = String::from_utf8(route.stdout).ok()?;
    let name = output
        .lines()
        .find_map(|line| line.trim().strip_prefix("interface:"))?
        .trim();
    if is_virtual_or_tunnel_interface(name) {
        return None;
    }
    let addr = Command::new("/usr/sbin/ipconfig")
        .args(["getifaddr", name])
        .output()
        .ok()?;
    if !addr.status.success() {
        return None;
    }
    let ip: Ipv4Addr = String::from_utf8(addr.stdout).ok()?.trim().parse().ok()?;
    (!is_tunnel_or_virtual_ipv4(ip) && is_bindable_non_loopback(ip)).then_some(ip)
}

#[cfg(target_os = "macos")]
fn macos_ifconfig_non_tunnel_ipv4() -> Option<Ipv4Addr> {
    use std::process::Command;
    let out = Command::new("/sbin/ifconfig").arg("-a").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let mut current_iface = String::new();
    let mut current_up = false;
    let mut preferred = None;
    let mut secondary = None;

    for line in text.lines() {
        if !line.starts_with([' ', '\t']) {
            if let Some((name, rest)) = line.split_once(':') {
                current_iface = name.trim().to_owned();
                current_up = rest.contains("UP") && rest.contains("RUNNING");
            } else {
                current_iface.clear();
                current_up = false;
            }
            continue;
        }
        if !current_up || is_virtual_or_tunnel_interface(&current_iface) {
            continue;
        }
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("inet ") else {
            continue;
        };
        let Some(token) = rest.split_whitespace().next() else {
            continue;
        };
        let Ok(ip) = token.parse::<Ipv4Addr>() else {
            continue;
        };
        if is_tunnel_or_virtual_ipv4(ip) || !is_bindable_non_loopback(ip) {
            continue;
        }
        if current_iface.starts_with("en") {
            preferred.get_or_insert(ip);
        } else {
            secondary.get_or_insert(ip);
        }
    }
    preferred.or(secondary)
}

#[cfg(target_os = "linux")]
fn discover_non_tunnel_host_ipv4() -> Option<Ipv4Addr> {
    use std::process::Command;
    let out = Command::new("ip")
        .args(["-4", "-o", "addr", "show", "scope", "global", "up"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let mut fallback = None;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let _idx = parts.next()?;
        let iface = parts.next()?;
        if is_virtual_or_tunnel_interface(iface) {
            continue;
        }
        let mut iter = parts.skip_while(|part| *part != "inet");
        let _inet = iter.next();
        let Some(cidr) = iter.next() else {
            continue;
        };
        let ip_str = cidr.split('/').next().unwrap_or(cidr);
        let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
            continue;
        };
        if !is_bindable_non_loopback(ip) {
            continue;
        }
        if !is_tunnel_or_virtual_ipv4(ip) {
            return Some(ip);
        }
        fallback.get_or_insert(ip);
    }
    fallback
}

#[cfg(windows)]
fn discover_non_tunnel_host_ipv4() -> Option<Ipv4Addr> {
    if let Some(ip) = probe_default_route_ipv4() {
        if !is_tunnel_or_virtual_ipv4(ip) {
            return Some(ip);
        }
    }
    use std::process::Command;
    let out = Command::new("netsh")
        .args(["interface", "ipv4", "show", "addresses"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut skip_section = true;
    for line in text.lines() {
        if let Some(start) = line.find('"') {
            if let Some(end) = line[start + 1..].find('"') {
                let iface = &line[start + 1..start + 1 + end];
                skip_section = is_virtual_or_tunnel_interface(iface);
                continue;
            }
        }
        if skip_section {
            continue;
        }
        // Only inspect lines with a single IPv4 token (avoids subnet mask / gateway duplicates
        // by requiring `is_bindable_non_loopback`, which guarantees the IP belongs to this host).
        for token in line.split_whitespace() {
            let clean = token.trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
            if let Ok(ip) = clean.parse::<Ipv4Addr>() {
                if !is_tunnel_or_virtual_ipv4(ip) && is_bindable_non_loopback(ip) {
                    return Some(ip);
                }
            }
        }
    }
    None
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn discover_non_tunnel_host_ipv4() -> Option<Ipv4Addr> {
    probe_default_route_ipv4().filter(|ip| !is_tunnel_or_virtual_ipv4(*ip))
}
