//! Zero-allocation string, path, principal, and IP classification helpers for route matching.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Zero-allocation domain suffix match (`example.com` matches `example.com` and `a.example.com`).
#[inline]
pub(crate) fn domain_matches(pattern: &str, domain: &str) -> bool {
    let pat = pattern.trim().trim_start_matches('.').trim_end_matches('.');
    let dom = domain.trim_end_matches('.');
    if pat.is_empty() || dom.len() < pat.len() {
        return false;
    }
    if dom.len() == pat.len() {
        return dom.eq_ignore_ascii_case(pat);
    }
    let split = dom.len() - pat.len();
    dom.as_bytes()[split - 1] == b'.' && dom[split..].eq_ignore_ascii_case(pat)
}

/// Zero-allocation exact domain match (ASCII case-insensitive, ignoring optional trailing dot).
#[inline]
pub(crate) fn domain_exact_matches(pattern: &str, domain: &str) -> bool {
    let pat = pattern.trim().trim_end_matches('.');
    let dom = domain.trim_end_matches('.');
    !pat.is_empty() && dom.eq_ignore_ascii_case(pat)
}

/// Zero-allocation ASCII case-insensitive substring search.
#[inline]
pub(crate) fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    let needle = needle.trim();
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    let first_lower = n[0].to_ascii_lowercase();
    let first_upper = n[0].to_ascii_uppercase();
    let limit = h.len() - n.len();
    let mut i = 0;
    while i <= limit {
        let b = h[i];
        if (b == first_lower || b == first_upper) && h[i..i + n.len()].eq_ignore_ascii_case(n) {
            return true;
        }
        i += 1;
    }
    false
}

/// Extract the final non-empty path segment across `/` and `\`.
#[inline]
pub(crate) fn path_basename(path: &str) -> Option<&str> {
    path.rsplit(['/', '\\']).find(|segment| !segment.is_empty())
}

/// Zero-allocation normalized path matcher treating `\` as `/` and matching ASCII case-insensitively.
///
/// Supports exact matches, directory prefix matches (`path/`), and wildcard subtree matches (`path/*`).
#[inline]
pub(crate) fn path_matches(pattern: &str, actual: &str) -> bool {
    let pat = pattern.trim().as_bytes();
    let act = actual.trim().as_bytes();

    if pat.len() >= 2 && pat[pat.len() - 1] == b'*' && is_path_sep(pat[pat.len() - 2]) {
        let prefix = &pat[..pat.len() - 2];
        if act.len() < prefix.len() || !path_bytes_eq(prefix, &act[..prefix.len()]) {
            return false;
        }
        act.len() == prefix.len() || is_path_sep(act[prefix.len()])
    } else if !pat.is_empty() && is_path_sep(pat[pat.len() - 1]) {
        let prefix = &pat[..pat.len() - 1];
        act.len() > prefix.len()
            && path_bytes_eq(prefix, &act[..prefix.len()])
            && is_path_sep(act[prefix.len()])
    } else {
        path_bytes_eq(pat, act)
    }
}

#[inline]
const fn is_path_sep(b: u8) -> bool {
    b == b'/' || b == b'\\'
}

#[inline]
fn path_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).all(|(&x, &y)| {
        if is_path_sep(x) && is_path_sep(y) {
            true
        } else {
            x.eq_ignore_ascii_case(&y)
        }
    })
}

#[inline]
pub(crate) fn principal_matches(pattern: &str, actual: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix("/*") {
        actual == prefix
            || (actual.len() > prefix.len()
                && actual.starts_with(prefix)
                && actual.as_bytes()[prefix.len()] == b'/')
    } else {
        actual == pattern
    }
}

#[inline]
pub(crate) fn spiffe_trust_domain(principal: &str) -> Option<&str> {
    let rest = principal.strip_prefix("spiffe://")?;
    let (domain, workload_path) = rest.split_once('/')?;
    if domain.is_empty() || workload_path.is_empty() {
        return None;
    }
    Some(domain)
}

/// Returns true if `ip` is a private, loopback, link-local, CGNAT, ULA, multicast,
/// documentation, benchmark, unspecified, broadcast, or reserved non-global IP address.
#[inline]
pub(crate) const fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_or_reserved_v4(v4),
        IpAddr::V6(v6) => is_private_or_reserved_v6(v6),
    }
}

#[inline]
const fn is_private_or_reserved_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 0 // 0.0.0.0/8 (this network / unspecified)
        || a == 10 // 10.0.0.0/8 (RFC 1918)
        || (a == 100 && (b & 0xc0) == 64) // 100.64.0.0/10 (RFC 6598 CGNAT)
        || a == 127 // 127.0.0.0/8 (loopback)
        || (a == 169 && b == 254) // 169.254.0.0/16 (link-local)
        || (a == 172 && (b & 0xf0) == 16) // 172.16.0.0/12 (RFC 1918)
        || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24 (IETF protocol assignments)
        || (a == 192 && b == 0 && c == 2) // 192.0.2.0/24 (TEST-NET-1)
        || (a == 192 && b == 168) // 192.168.0.0/16 (RFC 1918)
        || (a == 198 && (b & 0xfe) == 18) // 198.18.0.0/15 (benchmark / fake-ip)
        || (a == 198 && b == 51 && c == 100) // 198.51.100.0/24 (TEST-NET-2)
        || (a == 203 && b == 0 && c == 113) // 203.0.113.0/24 (TEST-NET-3)
        || a >= 224 // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + 255.255.255.255 broadcast
}

#[inline]
const fn is_private_or_reserved_v6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    // IPv4-mapped IPv6 (`::ffff:a.b.c.d`) inherits IPv4 classification.
    if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0xffff {
        let octets = ip.octets();
        return is_private_or_reserved_v4(Ipv4Addr::new(
            octets[12], octets[13], octets[14], octets[15],
        ));
    }
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 (unique local)
        || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 (link-local unicast)
        || (seg[0] == 0x2001 && seg[1] == 0x0db8) // 2001:db8::/32 (documentation)
        || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0) // 100::/64 (discard-only)
}
