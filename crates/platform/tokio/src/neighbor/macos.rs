//! macOS IPv4/IPv6 neighbor table lookup via `sysctl(NET_RT_FLAGS, RTF_LLINFO)`.

use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;

use zero_core::MacAddress;

const MAX_SYSCTL_BYTES: usize = 4 * 1024 * 1024;
const RTA_DST: i32 = 0x1;
const RTA_GATEWAY: i32 = 0x2;

pub(super) fn lookup(target: IpAddr) -> Option<MacAddress> {
    let af = match target {
        IpAddr::V4(_) => libc::AF_INET,
        IpAddr::V6(_) => libc::AF_INET6,
    };

    let mut mib = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        af,
        libc::NET_RT_FLAGS,
        libc::RTF_LLINFO,
    ];
    let mut needed: libc::size_t = 0;
    // SAFETY: Query required buffer size from kernel routing table.
    if unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as u32,
            ptr::null_mut(),
            &mut needed,
            ptr::null_mut(),
            0,
        )
    } != 0
        || needed == 0
        || needed > MAX_SYSCTL_BYTES
    {
        return None;
    }

    let mut buf = vec![0u8; needed];
    // SAFETY: Read kernel neighbor routing table into owned `buf`.
    if unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as u32,
            buf.as_mut_ptr().cast(),
            &mut needed,
            ptr::null_mut(),
            0,
        )
    } != 0
    {
        return None;
    }
    buf.truncate(needed);

    let mut offset = 0usize;
    while offset + size_of::<libc::rt_msghdr>() <= buf.len() {
        // SAFETY: Bounds verified above.
        let rtm: libc::rt_msghdr = unsafe { ptr::read_unaligned(buf.as_ptr().add(offset).cast()) };
        let msg_len = rtm.rtm_msglen as usize;
        if msg_len < size_of::<libc::rt_msghdr>() || offset + msg_len > buf.len() {
            break;
        }
        let addrs_slice = &buf[offset + size_of::<libc::rt_msghdr>()..offset + msg_len];
        if let Some(mac) = parse_rt_addrs(rtm.rtm_addrs, addrs_slice, target) {
            return Some(mac);
        }
        offset += msg_len;
    }

    None
}

fn parse_rt_addrs(addrs_mask: i32, data: &[u8], target: IpAddr) -> Option<MacAddress> {
    if (addrs_mask & RTA_DST) == 0 || (addrs_mask & RTA_GATEWAY) == 0 {
        return None;
    }

    let mut cursor = 0usize;
    let mut matched_dst = false;

    for bit in [RTA_DST, RTA_GATEWAY] {
        if (addrs_mask & bit) == 0 {
            continue;
        }
        if cursor + size_of::<libc::sockaddr>() > data.len() {
            return None;
        }
        // SAFETY: Bounds checked above.
        let sa: libc::sockaddr = unsafe { ptr::read_unaligned(data.as_ptr().add(cursor).cast()) };
        let sa_len = sa.sa_len as usize;
        let advance = if sa_len == 0 {
            size_of::<u32>()
        } else {
            (sa_len + size_of::<u32>() - 1) & !(size_of::<u32>() - 1)
        };
        if cursor + sa_len > data.len() {
            return None;
        }

        if bit == RTA_DST {
            let dst = parse_ip_sockaddr(&data[cursor..cursor + sa_len], sa.sa_family as i32)?;
            if dst != target {
                return None;
            }
            matched_dst = true;
        } else if bit == RTA_GATEWAY && matched_dst && sa.sa_family as i32 == libc::AF_LINK {
            return parse_sdl_mac(&data[cursor..cursor + sa_len]);
        }

        cursor = cursor.saturating_add(advance);
    }

    None
}

fn parse_ip_sockaddr(slice: &[u8], family: i32) -> Option<IpAddr> {
    if family == libc::AF_INET && slice.len() >= size_of::<libc::sockaddr_in>() {
        // SAFETY: Bounds checked above.
        let sin: libc::sockaddr_in = unsafe { ptr::read_unaligned(slice.as_ptr().cast()) };
        Some(IpAddr::V4(Ipv4Addr::from(
            sin.sin_addr.s_addr.to_ne_bytes(),
        )))
    } else if family == libc::AF_INET6 && slice.len() >= size_of::<libc::sockaddr_in6>() {
        // SAFETY: Bounds checked above.
        let sin6: libc::sockaddr_in6 = unsafe { ptr::read_unaligned(slice.as_ptr().cast()) };
        let mut octets = sin6.sin6_addr.s6_addr;
        // Clear embedded macOS KAME scope ID from fe80:: link-local addresses.
        if octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80 {
            octets[2] = 0;
            octets[3] = 0;
        }
        Some(IpAddr::V6(Ipv6Addr::from(octets)))
    } else {
        None
    }
}

fn parse_sdl_mac(slice: &[u8]) -> Option<MacAddress> {
    if slice.len() < size_of::<libc::sockaddr_dl>() {
        return None;
    }
    // SAFETY: Bounds checked above.
    let sdl: libc::sockaddr_dl = unsafe { ptr::read_unaligned(slice.as_ptr().cast()) };
    if sdl.sdl_alen != 6 {
        return None;
    }
    let ll_offset = 8usize + sdl.sdl_nlen as usize;
    if ll_offset + 6 > slice.len() {
        return None;
    }
    let mut octets = [0u8; 6];
    octets.copy_from_slice(&slice[ll_offset..ll_offset + 6]);
    let mac = MacAddress::new(octets);
    (!mac.is_zero() && !mac.is_broadcast()).then_some(mac)
}
