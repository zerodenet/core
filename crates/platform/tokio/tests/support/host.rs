//! Explicit host fixtures keep local IP tests independent of an active TUN.

use std::net::{IpAddr, Ipv4Addr, UdpSocket};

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
    // A more specific VPN route to TEST-NET can select a utun address
    // that cannot receive local datagrams. Prefer the underlying interface.
    #[cfg(target_os = "macos")]
    if let Some(ip) = *DEFAULT_IPV4.get_or_init(default_interface_ipv4) {
        return ip;
    }
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket.connect("192.0.2.1:9").unwrap();
    let IpAddr::V4(address) = socket.local_addr().unwrap().ip() else {
        panic!("IPv4 route required")
    };
    address
}

#[cfg(target_os = "macos")]
static DEFAULT_IPV4: std::sync::OnceLock<Option<Ipv4Addr>> = std::sync::OnceLock::new();

#[cfg(target_os = "macos")]
fn default_interface_ipv4() -> Option<Ipv4Addr> {
    use std::process::Command;
    let route = Command::new("/sbin/route")
        .args(["-n", "get", "default"])
        .output()
        .ok()?;
    let output = String::from_utf8(route.stdout).ok()?;
    let name = output
        .lines()
        .find_map(|line| line.trim().strip_prefix("interface:"))?
        .trim();
    if !route.status.success() || name.starts_with("utun") || name.is_empty() {
        return None;
    }
    let addr = Command::new("/usr/sbin/ipconfig")
        .args(["getifaddr", name])
        .output()
        .ok()?;
    let ip: Ipv4Addr = String::from_utf8(addr.stdout).ok()?.trim().parse().ok()?;
    if !addr.status.success() || ip.is_unspecified() || ip.is_loopback() {
        return None;
    }
    UdpSocket::bind((ip, 0)).ok()?;
    Some(ip)
}
