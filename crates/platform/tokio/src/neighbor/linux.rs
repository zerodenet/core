//! Linux IPv4/IPv6 neighbor table lookup via `/proc/net/arp` and Netlink `RTM_GETNEIGH`.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::RawFd;

use zero_core::MacAddress;

const MAX_ARP_LINES: usize = 8192;
const MAX_NETLINK_PACKETS: usize = 256;

struct FdGuard(RawFd);

impl Drop for FdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: `self.0` is an owned file descriptor returned by `libc::socket`.
            unsafe { libc::close(self.0) };
        }
    }
}

pub(super) fn lookup(target: IpAddr) -> Option<MacAddress> {
    if let IpAddr::V4(v4) = target {
        if let Some(mac) = lookup_proc_net_arp(v4) {
            return Some(mac);
        }
    }
    lookup_netlink_neigh(target)
}

fn lookup_proc_net_arp(target: Ipv4Addr) -> Option<MacAddress> {
    let file = File::open("/proc/net/arp").ok()?;
    let reader = BufReader::new(file);
    for (idx, line) in reader.lines().take(MAX_ARP_LINES).enumerate() {
        let Ok(line) = line else { break };
        if idx == 0 {
            continue;
        }
        if let Some(mac) = super::parse_proc_net_arp_line(&line, target) {
            return Some(mac);
        }
    }
    None
}

// Linux UAPI <linux/neighbour.h>. libc exposes the RTM/NUD constants
// but not struct ndmsg. Keep the explicit padding in the request on the wire.
#[repr(C)]
struct NeighborMessage {
    ndm_family: u8,
    _pad1: u8,
    _pad2: u16,
    _ifindex: i32,
    ndm_state: u16,
    _flags: u8,
    _kind: u8,
}

const _: () = assert!(size_of::<NeighborMessage>() == 12);
const _: () = assert!(std::mem::offset_of!(NeighborMessage, ndm_state) == 8);

#[repr(C)]
struct NeighDumpRequest {
    nlh: libc::nlmsghdr,
    ndm: NeighborMessage,
}

fn lookup_netlink_neigh(target: IpAddr) -> Option<MacAddress> {
    let family = match target {
        IpAddr::V4(_) => libc::AF_INET as u8,
        IpAddr::V6(_) => libc::AF_INET6 as u8,
    };

    // SAFETY: Creates a Netlink route socket closed by `FdGuard`.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return None;
    }
    let _guard = FdGuard(fd);

    let timeout = libc::timeval {
        tv_sec: 0,
        tv_usec: 200_000,
    };
    // SAFETY: Sets bounded receive timeout on valid socket `fd`.
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&timeout as *const libc::timeval).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let mut req: NeighDumpRequest = unsafe { zeroed() };
    req.nlh.nlmsg_len = size_of::<NeighDumpRequest>() as u32;
    req.nlh.nlmsg_type = libc::RTM_GETNEIGH;
    req.nlh.nlmsg_flags = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
    req.nlh.nlmsg_seq = 1;
    req.ndm.ndm_family = family;

    let mut kernel_addr: libc::sockaddr_nl = unsafe { zeroed() };
    kernel_addr.nl_family = libc::AF_NETLINK as u16;

    // SAFETY: Sends fixed-size Netlink request struct to kernel PID 0.
    let sent = unsafe {
        libc::sendto(
            fd,
            (&req as *const NeighDumpRequest).cast(),
            size_of::<NeighDumpRequest>(),
            0,
            (&kernel_addr as *const libc::sockaddr_nl).cast(),
            size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return None;
    }

    let mut buf = vec![0u8; 16 * 1024];
    let mut fallback: Option<MacAddress> = None;

    for _ in 0..MAX_NETLINK_PACKETS {
        // SAFETY: Receives into owned `buf`.
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n <= 0 {
            break;
        }
        let mut offset = 0usize;
        let len = n as usize;
        while offset + size_of::<libc::nlmsghdr>() <= len {
            // SAFETY: Bounds verified above; read unaligned to avoid alignment UB.
            let nlh: libc::nlmsghdr =
                unsafe { std::ptr::read_unaligned(buf.as_ptr().add(offset).cast()) };
            let msg_len = nlh.nlmsg_len as usize;
            if msg_len < size_of::<libc::nlmsghdr>() || offset + msg_len > len {
                break;
            }
            if nlh.nlmsg_type == libc::NLMSG_DONE as u16
                || nlh.nlmsg_type == libc::NLMSG_ERROR as u16
            {
                return fallback;
            }
            if nlh.nlmsg_type == libc::RTM_NEWNEIGH
                && msg_len >= size_of::<libc::nlmsghdr>() + size_of::<NeighborMessage>()
            {
                let payload = &buf[offset + size_of::<libc::nlmsghdr>()..offset + msg_len];
                if let Some((priority, mac)) = parse_neigh_msg(payload, target) {
                    if priority == 2 {
                        return Some(mac);
                    }
                    if fallback.is_none() {
                        fallback = Some(mac);
                    }
                }
            }
            offset += nlmsg_align(msg_len);
        }
    }

    fallback
}

fn parse_neigh_msg(payload: &[u8], target: IpAddr) -> Option<(u8, MacAddress)> {
    if payload.len() < size_of::<NeighborMessage>() {
        return None;
    }
    // SAFETY: Bounds checked above.
    let ndm: NeighborMessage = unsafe { std::ptr::read_unaligned(payload.as_ptr().cast()) };
    let priority = if (ndm.ndm_state & (libc::NUD_REACHABLE | libc::NUD_PERMANENT)) != 0 {
        2
    } else if (ndm.ndm_state & (libc::NUD_STALE | libc::NUD_DELAY | libc::NUD_PROBE)) != 0 {
        1
    } else {
        return None;
    };

    let mut dst_ip: Option<IpAddr> = None;
    let mut lladdr: Option<MacAddress> = None;

    let mut attr_off = nlmsg_align(size_of::<NeighborMessage>());
    while attr_off + size_of::<libc::rtattr>() <= payload.len() {
        // SAFETY: Bounds checked above.
        let rta: libc::rtattr =
            unsafe { std::ptr::read_unaligned(payload.as_ptr().add(attr_off).cast()) };
        let rta_len = rta.rta_len as usize;
        if rta_len < size_of::<libc::rtattr>() || attr_off + rta_len > payload.len() {
            break;
        }
        let val = &payload[attr_off + size_of::<libc::rtattr>()..attr_off + rta_len];
        match rta.rta_type {
            libc::NDA_DST => {
                if ndm.ndm_family == libc::AF_INET as u8 && val.len() == 4 {
                    let mut octets = [0u8; 4];
                    octets.copy_from_slice(val);
                    dst_ip = Some(IpAddr::V4(Ipv4Addr::from(octets)));
                } else if ndm.ndm_family == libc::AF_INET6 as u8 && val.len() == 16 {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(val);
                    dst_ip = Some(IpAddr::V6(Ipv6Addr::from(octets)));
                }
            }
            libc::NDA_LLADDR if val.len() == 6 => {
                let mut octets = [0u8; 6];
                octets.copy_from_slice(val);
                let mac = MacAddress::new(octets);
                if !mac.is_zero() && !mac.is_broadcast() {
                    lladdr = Some(mac);
                }
            }
            _ => {}
        }
        attr_off += rta_align(rta_len);
    }

    if dst_ip == Some(target) {
        lladdr.map(|mac| (priority, mac))
    } else {
        None
    }
}

const fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

const fn rta_align(len: usize) -> usize {
    (len + 3) & !3
}

#[cfg(test)]
#[path = "tests/linux.rs"]
mod tests;
