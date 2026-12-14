//! Cross-platform OS neighbor-table (ARP / NDP) MAC address lookup with bounded TTL caching.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use zero_core::MacAddress;

#[cfg(windows)]
#[path = "neighbor/windows.rs"]
mod platform;
#[cfg(target_os = "linux")]
#[path = "neighbor/linux.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "neighbor/macos.rs"]
mod platform;
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
#[path = "neighbor/unsupported.rs"]
mod platform;

const MAX_CACHE_ENTRIES: usize = 512;
const POSITIVE_TTL: Duration = Duration::from_secs(15);
const NEGATIVE_TTL: Duration = Duration::from_secs(3);

struct CacheEntry {
    mac: Option<MacAddress>,
    expires_at: Instant,
}

static NEIGHBOR_CACHE: OnceLock<Mutex<HashMap<IpAddr, CacheEntry>>> = OnceLock::new();

/// Look up the L2 hardware MAC address for an IP address in the host OS neighbor table
/// (ARP for IPv4, NDP for IPv6), using a bounded short-TTL cache.
///
/// Loopback, unspecified, and multicast addresses always return `None` without querying
/// the operating system.
pub fn lookup_neighbor_mac(ip: IpAddr) -> Option<MacAddress> {
    let ip = canonicalize_ip(ip);
    if !is_neighbor_eligible(ip) {
        return None;
    }

    let now = Instant::now();
    let cache = NEIGHBOR_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(entry) = guard.get(&ip) {
            if now < entry.expires_at {
                return entry.mac;
            }
        }
    }

    let mac = platform::lookup(ip).filter(|m| !m.is_zero() && !m.is_broadcast());
    let ttl = if mac.is_some() {
        POSITIVE_TTL
    } else {
        NEGATIVE_TTL
    };

    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= MAX_CACHE_ENTRIES {
            guard.retain(|_, entry| now < entry.expires_at);
            if guard.len() >= MAX_CACHE_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(
            ip,
            CacheEntry {
                mac,
                expires_at: now + ttl,
            },
        );
    }

    mac
}

/// Pure parser for a single non-header `/proc/net/arp` line.
///
/// Format: `IP address  HW type  Flags  HW address  Mask  Device`
pub fn parse_proc_net_arp_line(line: &str, target: Ipv4Addr) -> Option<MacAddress> {
    let mut fields = line.split_whitespace();
    let ip_field = fields.next()?;
    if ip_field.parse::<Ipv4Addr>().ok()? != target {
        return None;
    }
    let _hw_type = fields.next()?;
    let flags_field = fields.next()?;
    let flags = parse_hex_u32(flags_field)?;
    // Flags == 0x0 indicates an incomplete ARP entry.
    if flags == 0 {
        return None;
    }
    let mac_field = fields.next()?;
    let mac = MacAddress::parse(mac_field)?;
    if mac.is_zero() || mac.is_broadcast() {
        return None;
    }
    Some(mac)
}

fn parse_hex_u32(raw: &str) -> Option<u32> {
    let stripped = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    u32::from_str_radix(stripped, 16).ok()
}

pub(crate) fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn is_neighbor_eligible(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_unspecified() && !v4.is_multicast(),
        IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified() && !v6.is_multicast(),
    }
}
