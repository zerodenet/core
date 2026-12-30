//! A destination-specific read-only Darwin lookup. A PID alone cannot
//! distinguish concurrent requests on routing sockets in the same process.
use libc::rt_msghdr as Header;
use std::{
    io::{Read, Write},
    mem::{offset_of, size_of},
    net::Ipv4Addr,
    sync::atomic::{AtomicI32, Ordering},
};

pub(super) fn index(peer: Ipv4Addr) -> Option<u32> {
    static SEQUENCE: AtomicI32 = AtomicI32::new(1);
    let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id() as i32;
    let mut socket = socket2::Socket::new(libc::PF_ROUTE.into(), socket2::Type::RAW, None).ok()?;
    socket.set_nonblocking(true).ok()?;
    const HEADER: usize = size_of::<Header>();
    const SIZE: usize = HEADER + size_of::<libc::sockaddr_in>();
    let mut request = [0u8; SIZE];
    request[..2].copy_from_slice(&(SIZE as u16).to_ne_bytes());
    request[offset_of!(Header, rtm_version)] = libc::RTM_VERSION as u8;
    request[offset_of!(Header, rtm_type)] = libc::RTM_GET as u8;
    for (offset, value) in [
        (offset_of!(Header, rtm_addrs), libc::RTA_DST),
        (offset_of!(Header, rtm_pid), pid),
        (offset_of!(Header, rtm_seq), seq),
    ] {
        request[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
    }
    request[HEADER] = size_of::<libc::sockaddr_in>() as u8;
    request[HEADER + 1] = libc::AF_INET as u8;
    let start = HEADER + offset_of!(libc::sockaddr_in, sin_addr);
    request[start..start + 4].copy_from_slice(&peer.octets());
    if socket.write(&request).ok()? != SIZE {
        return None;
    }
    // Route sockets also receive unrelated notifications. Never block a
    // runtime worker waiting for an answer, even in an event storm.
    let mut reply = [0u8; 1024];
    for _ in 0..8 {
        let len = socket.read(&mut reply).ok()?;
        if len < HEADER {
            continue;
        }
        // SAFETY: checked complete header; Darwin rt_msghdr contains only
        // integer fields. The byte buffer has no alignment requirement.
        let header = unsafe { reply.as_ptr().cast::<Header>().read_unaligned() };
        if header.rtm_version != libc::RTM_VERSION as u8
            || header.rtm_type != libc::RTM_GET as u8
            || header.rtm_seq != seq
            || header.rtm_pid != pid
        {
            continue;
        }
        return (usize::from(header.rtm_msglen) == len
            && header.rtm_errno == 0
            && header.rtm_index != 0
            && header.rtm_flags & (libc::RTF_UP | libc::RTF_BLACKHOLE | libc::RTF_REJECT)
                == libc::RTF_UP)
            .then_some(header.rtm_index.into());
    }
    None
}
