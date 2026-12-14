//! Endpoint quality scoring and address classification (`wgengine/magicsock/endpoint.go`).

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// Candidate UDP endpoint paired with its measured round-trip latency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AddrQuality {
    pub addr: SocketAddr,
    pub latency: Duration,
}

/// Reports whether candidate `a` should replace current best `b`.
///
/// Mirrors Tailscale v1.106.4 `betterAddr` (`wgengine/magicsock/endpoint.go:2087-2172`):
/// - Latency percentage improvement gives 0..100 points to the faster endpoint.
/// - Preference bonuses: +50 loopback, +30 link-local unicast, +20 private, +10 IPv6.
/// - Hysteresis: do not switch when `a_points <= 1 && b_points == 0`.
pub(crate) fn better_addr(a: AddrQuality, b: AddrQuality) -> bool {
    if a.addr == b.addr {
        return false;
    }

    let mut a_points: i32 = 0;
    let mut b_points: i32 = 0;

    let a_ns = a.latency.as_nanos();
    let b_ns = b.latency.as_nanos();
    if a_ns > b_ns {
        if let Some(ratio) = (b_ns * 100).checked_div(a_ns) {
            b_points = (100 - ratio) as i32;
        }
    } else if let Some(ratio) = (a_ns * 100).checked_div(b_ns) {
        a_points = (100 - ratio) as i32;
    }

    a_points += ip_preference_bonus(a.addr.ip());
    b_points += ip_preference_bonus(b.addr.ip());

    if a_points <= 1 && b_points == 0 {
        return false;
    }

    a_points > b_points
}

fn ip_preference_bonus(ip: IpAddr) -> i32 {
    let mut points = 0;
    if ip.is_loopback() {
        points += 50;
    } else if is_link_local_unicast(ip) {
        points += 30;
    } else if is_private_ip(ip) {
        points += 20;
    }
    if ip.is_ipv6() {
        points += 10;
    }
    points
}

/// Reports whether `ip` is an IPv6 link-local unicast address (`fe80::/10`).
pub(crate) fn is_ipv6_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V6(v6) => (v6.segments()[0] & 0xFFC0) == 0xFE80,
        IpAddr::V4(_) => false,
    }
}

fn is_link_local_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xFFC0) == 0xFE80,
    }
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xFE00) == 0xFC00,
    }
}
