//! Cross-platform host interface IP enumeration and default IPv4 gateway discovery.

use std::net::{IpAddr, Ipv4Addr, UdpSocket};

/// Enumerates active, non-loopback, non-link-local unicast IPv4 and IPv6 addresses
/// across all local network interfaces.
///
/// Falls back to default-route UDP socket probing if OS interface enumeration returns
/// no usable addresses.
pub fn host_interface_ips() -> Vec<IpAddr> {
    let mut ips = Vec::new();
    for ip in probe_default_route_ips() {
        push_usable_ip(&mut ips, ip);
    }
    for ip in os_interface_ips() {
        push_usable_ip(&mut ips, ip);
    }
    ips
}

/// Discovers the host's default IPv4 gateway address for LAN port-mapping protocols
/// (PCP / NAT-PMP / UPnP IGD), if one is present.
pub fn default_ipv4_gateway() -> Option<Ipv4Addr> {
    os_default_ipv4_gateway().filter(|ip| !ip.is_unspecified() && !ip.is_loopback())
}

fn push_usable_ip(out: &mut Vec<IpAddr>, ip: IpAddr) {
    let ip = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    };
    if is_usable_interface_ip(ip) && !out.contains(&ip) {
        out.push(ip);
    }
}

fn is_usable_interface_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_loopback() && !v4.is_link_local(),
        IpAddr::V6(v6) => {
            !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_multicast()
                && (v6.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}

fn probe_default_route_ips() -> Vec<IpAddr> {
    let mut ips = Vec::new();
    for (bind_addr, probe) in [
        ("0.0.0.0:0", "192.0.2.1:80"),
        ("[::]:0", "[2001:db8::1]:80"),
    ] {
        if let Ok(sock) = UdpSocket::bind(bind_addr) {
            if sock.connect(probe).is_ok() {
                if let Ok(local) = sock.local_addr() {
                    ips.push(local.ip());
                }
            }
        }
    }
    ips
}

#[cfg(windows)]
fn os_interface_ips() -> Vec<IpAddr> {
    let mut out = Vec::new();
    let _ = windows_impl::visit_adapters(false, |adapter| {
        // SAFETY: FirstUnicastAddress is a valid linked list inside the adapter buffer.
        let mut cur = adapter.FirstUnicastAddress;
        while !cur.is_null() {
            let entry = unsafe { &*cur };
            if let Some(ip) = unsafe { windows_impl::sockaddr_to_ip(entry.Address.lpSockaddr) } {
                out.push(ip);
            }
            cur = entry.Next;
        }
    });
    out
}

#[cfg(windows)]
fn os_default_ipv4_gateway() -> Option<Ipv4Addr> {
    let preferred_v4 = probe_default_route_ips()
        .into_iter()
        .find_map(|ip| match ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        });

    let mut fallback: Option<Ipv4Addr> = None;
    let mut matched: Option<Ipv4Addr> = None;

    let _ = windows_impl::visit_adapters(true, |adapter| {
        let mut gw_v4: Option<Ipv4Addr> = None;
        let mut gw = adapter.FirstGatewayAddress;
        while !gw.is_null() {
            // SAFETY: FirstGatewayAddress is a valid linked list inside the adapter buffer.
            let entry = unsafe { &*gw };
            if let Some(IpAddr::V4(v4)) =
                unsafe { windows_impl::sockaddr_to_ip(entry.Address.lpSockaddr) }
            {
                if !v4.is_unspecified() && !v4.is_loopback() {
                    gw_v4 = Some(v4);
                    break;
                }
            }
            gw = entry.Next;
        }

        let Some(gateway) = gw_v4 else {
            return;
        };
        if fallback.is_none() {
            fallback = Some(gateway);
        }

        if let Some(pref) = preferred_v4 {
            let mut cur = adapter.FirstUnicastAddress;
            while !cur.is_null() {
                // SAFETY: FirstUnicastAddress is a valid linked list inside the adapter buffer.
                let entry = unsafe { &*cur };
                if let Some(IpAddr::V4(v4)) =
                    unsafe { windows_impl::sockaddr_to_ip(entry.Address.lpSockaddr) }
                {
                    if v4 == pref {
                        matched = Some(gateway);
                        break;
                    }
                }
                cur = entry.Next;
            }
        }
    });

    matched.or(fallback)
}

#[cfg(windows)]
mod windows_impl {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr;

    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST,
        GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, IF_TYPE_SOFTWARE_LOOPBACK,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
    };

    const MAX_ADAPTER_BUFFER: u32 = 4 * 1024 * 1024;

    pub(super) fn visit_adapters(
        include_gateways: bool,
        mut f: impl FnMut(&IP_ADAPTER_ADDRESSES_LH),
    ) -> bool {
        let mut flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        if include_gateways {
            flags |= GAA_FLAG_INCLUDE_GATEWAYS;
        }

        let mut size: u32 = 32 * 1024;
        for _ in 0..4 {
            if size > MAX_ADAPTER_BUFFER {
                return false;
            }
            let mut buf = vec![0u8; size as usize];
            let ptr_buf = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            // SAFETY: buf is writable for `size` bytes; GetAdaptersAddresses writes
            // at most `size` bytes and updates `size` on ERROR_BUFFER_OVERFLOW.
            let status = unsafe {
                GetAdaptersAddresses(
                    u32::from(AF_UNSPEC),
                    flags,
                    ptr::null_mut(),
                    ptr_buf,
                    &mut size,
                )
            };
            if status == ERROR_BUFFER_OVERFLOW {
                continue;
            }
            if status != ERROR_SUCCESS {
                return false;
            }

            let mut cur = ptr_buf.cast_const();
            while !cur.is_null() {
                // SAFETY: linked list nodes reside inside `buf` which outlives the loop.
                let adapter = unsafe { &*cur };
                if adapter.OperStatus == IfOperStatusUp
                    && adapter.IfType != IF_TYPE_SOFTWARE_LOOPBACK
                {
                    f(adapter);
                }
                cur = adapter.Next;
            }
            return true;
        }
        false
    }

    pub(super) unsafe fn sockaddr_to_ip(sa: *const SOCKADDR) -> Option<IpAddr> {
        if sa.is_null() {
            return None;
        }
        let family = unsafe { (*sa).sa_family };
        if family == AF_INET {
            let sin = unsafe { sa.cast::<SOCKADDR_IN>().read_unaligned() };
            let bytes = unsafe { sin.sin_addr.S_un.S_addr }.to_ne_bytes();
            Some(IpAddr::V4(Ipv4Addr::from(bytes)))
        } else if family == AF_INET6 {
            let sin6 = unsafe { sa.cast::<SOCKADDR_IN6>().read_unaligned() };
            let bytes = unsafe { sin6.sin6_addr.u.Byte };
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        } else {
            None
        }
    }
}

#[cfg(unix)]
fn os_interface_ips() -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `head` is a valid out-pointer; freed via `freeifaddrs` before return.
    if unsafe { libc::getifaddrs(&mut head) } != 0 || head.is_null() {
        return out;
    }

    struct Guard(*mut libc::ifaddrs);
    impl Drop for Guard {
        fn drop(&mut self) {
            // SAFETY: `self.0` was allocated by `getifaddrs`.
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let _guard = Guard(head);

    let mut cur = head.cast_const();
    while !cur.is_null() {
        // SAFETY: linked list allocated by `getifaddrs` remains valid until `_guard` drops.
        let ifa = unsafe { &*cur };
        let flags = ifa.ifa_flags as i32;
        if (flags & libc::IFF_UP) != 0
            && (flags & libc::IFF_LOOPBACK) == 0
            && !ifa.ifa_addr.is_null()
        {
            let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
            if family == libc::AF_INET {
                let sin = unsafe { ifa.ifa_addr.cast::<libc::sockaddr_in>().read_unaligned() };
                out.push(IpAddr::V4(Ipv4Addr::from(
                    sin.sin_addr.s_addr.to_ne_bytes(),
                )));
            } else if family == libc::AF_INET6 {
                let sin6 = unsafe { ifa.ifa_addr.cast::<libc::sockaddr_in6>().read_unaligned() };
                out.push(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)));
            }
        }
        cur = ifa.ifa_next;
    }
    out
}

#[cfg(target_os = "linux")]
fn os_default_ipv4_gateway() -> Option<Ipv4Addr> {
    let content = std::fs::read_to_string("/proc/net/route").ok()?;
    parse_linux_proc_route_gateway(&content)
}

#[cfg(target_os = "linux")]
fn parse_linux_proc_route_gateway(content: &str) -> Option<Ipv4Addr> {
    let mut best: Option<(u32, Ipv4Addr)> = None;
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let dest = u32::from_str_radix(cols[1], 16).ok()?;
        let gw = u32::from_str_radix(cols[2], 16).ok()?;
        let flags = u32::from_str_radix(cols[3], 16).ok()?;
        let metric = cols[6].parse::<u32>().unwrap_or(u32::MAX);
        // RTF_UP (0x1) | RTF_GATEWAY (0x2)
        if dest == 0 && (flags & 0x3) == 0x3 && gw != 0 {
            let ip = Ipv4Addr::from(gw.to_ne_bytes());
            if best.is_none_or(|(best_metric, _)| metric < best_metric) {
                best = Some((metric, ip));
            }
        }
    }
    best.map(|(_, ip)| ip)
}

#[cfg(target_os = "macos")]
fn os_default_ipv4_gateway() -> Option<Ipv4Addr> {
    use std::mem::size_of;

    let mut mib = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        libc::AF_INET,
        libc::NET_RT_DUMP,
        0,
    ];
    let mut size: usize = 0;
    // SAFETY: read-only sysctl query for IPv4 routing table size.
    if unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            6,
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } != 0
        || size == 0
        || size > 4 * 1024 * 1024
    {
        return None;
    }

    let mut buf = vec![0u8; size];
    // SAFETY: `buf` has `size` writable bytes.
    if unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            6,
            buf.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return None;
    }
    buf.truncate(size);

    let mut offset = 0;
    while offset + size_of::<libc::rt_msghdr>() <= buf.len() {
        let record = &buf[offset..];
        let hdr = unsafe { record.as_ptr().cast::<libc::rt_msghdr>().read_unaligned() };
        let msglen = hdr.rtm_msglen as usize;
        if msglen < size_of::<libc::rt_msghdr>() || offset + msglen > buf.len() {
            break;
        }
        let want = libc::RTF_UP | libc::RTF_GATEWAY;
        if (hdr.rtm_flags & want) == want
            && (hdr.rtm_addrs & (libc::RTA_DST | libc::RTA_GATEWAY))
                == (libc::RTA_DST | libc::RTA_GATEWAY)
        {
            let mut pos = size_of::<libc::rt_msghdr>();
            let mut dst_is_default = false;
            let mut mask_is_default = (hdr.rtm_addrs & libc::RTA_NETMASK) == 0;
            let mut gateway: Option<Ipv4Addr> = None;

            for bit in 0..8 {
                let flag = 1i32 << bit;
                if (hdr.rtm_addrs & flag) == 0 {
                    continue;
                }
                if pos >= msglen {
                    break;
                }
                let sa_len = record[pos] as usize;
                let step = if sa_len == 0 { 4 } else { (sa_len + 3) & !3 };
                if pos + step > msglen {
                    break;
                }
                if sa_len >= size_of::<libc::sockaddr_in>() {
                    let family = record[pos + 1] as i32;
                    if family == libc::AF_INET {
                        let sin = unsafe {
                            record[pos..]
                                .as_ptr()
                                .cast::<libc::sockaddr_in>()
                                .read_unaligned()
                        };
                        let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                        if flag == libc::RTA_DST {
                            dst_is_default = ip.is_unspecified();
                        } else if flag == libc::RTA_GATEWAY {
                            gateway = Some(ip);
                        } else if flag == libc::RTA_NETMASK {
                            mask_is_default = ip.is_unspecified();
                        }
                    }
                } else if flag == libc::RTA_NETMASK && sa_len == 0 {
                    mask_is_default = true;
                }
                pos += step;
            }

            if dst_is_default && mask_is_default {
                if let Some(ip) = gateway {
                    return Some(ip);
                }
            }
        }
        offset += msglen;
    }
    None
}

#[cfg(not(any(windows, unix)))]
fn os_interface_ips() -> Vec<IpAddr> {
    Vec::new()
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn os_default_ipv4_gateway() -> Option<Ipv4Addr> {
    None
}
