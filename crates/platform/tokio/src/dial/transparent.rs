//! Linux `TPROXY` / `REDIRECT` transparent socket helpers with cross-platform
//! `io::ErrorKind::Unsupported` fallbacks.
use std::{io, net::SocketAddr};

#[cfg(target_os = "linux")]
const SO_ORIGINAL_DST: libc::c_int = 80;
#[cfg(target_os = "linux")]
const IP6T_SO_ORIGINAL_DST: libc::c_int = 80;

#[cfg(target_os = "linux")]
fn set_int_sockopt(
    fd: std::os::fd::RawFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    // SAFETY: `value` is a live `c_int` passed with its exact byte size.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Enable `IP_TRANSPARENT` / `IPV6_TRANSPARENT` on a TCP listener before `bind()`.
pub(crate) fn configure_transparent_tcp(
    socket: &socket2::SockRef<'_>,
    address: SocketAddr,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let fd = socket.as_raw_fd();
        if address.is_ipv4() {
            set_int_sockopt(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1)?;
        } else {
            set_int_sockopt(fd, libc::SOL_IPV6, libc::IPV6_TRANSPARENT, 1)?;
            if address.ip().is_unspecified() {
                let _ = set_int_sockopt(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1);
            }
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, address);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "IP_TRANSPARENT requires Linux",
        ))
    }
}

/// Query netfilter `SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST` on an accepted TCP socket.
pub(crate) fn original_dst_from_sockref(
    socket: &socket2::SockRef<'_>,
    local: SocketAddr,
) -> io::Result<SocketAddr> {
    #[cfg(target_os = "linux")]
    {
        use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
        use std::os::fd::AsRawFd;

        let fd = socket.as_raw_fd();
        let query_v4 = || -> io::Result<SocketAddr> {
            let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            // SAFETY: `addr` and `len` match `sockaddr_in` for `SO_ORIGINAL_DST`.
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_IP,
                    SO_ORIGINAL_DST,
                    (&mut addr as *mut libc::sockaddr_in).cast(),
                    &mut len,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
            let port = u16::from_be(addr.sin_port);
            Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        };

        if local.is_ipv4() {
            return query_v4();
        }

        let mut addr6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        // SAFETY: `addr6` and `len` match `sockaddr_in6` for `IP6T_SO_ORIGINAL_DST`.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_IPV6,
                IP6T_SO_ORIGINAL_DST,
                (&mut addr6 as *mut libc::sockaddr_in6).cast(),
                &mut len,
            )
        };
        if rc == 0 {
            let ip = Ipv6Addr::from(addr6.sin6_addr.s6_addr);
            let port = u16::from_be(addr6.sin6_port);
            if let Some(v4) = ip.to_ipv4_mapped() {
                return Ok(SocketAddr::V4(SocketAddrV4::new(v4, port)));
            }
            return Ok(SocketAddr::V6(SocketAddrV6::new(
                ip,
                port,
                u32::from_be(addr6.sin6_flowinfo),
                addr6.sin6_scope_id,
            )));
        }
        // Fallback for IPv4-mapped IPv6 sockets handled by IPv4 netfilter REDIRECT.
        query_v4()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, local);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SO_ORIGINAL_DST requires Linux",
        ))
    }
}

/// Enable `IP_TRANSPARENT` and `IP_RECVORIGDSTADDR` on a UDP listener before `bind()`.
pub(crate) fn configure_transparent_udp_listener(
    socket: &socket2::SockRef<'_>,
    address: SocketAddr,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let fd = socket.as_raw_fd();
        socket.set_reuse_address(true)?;
        if address.is_ipv4() {
            set_int_sockopt(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1)?;
            set_int_sockopt(fd, libc::SOL_IP, libc::IP_RECVORIGDSTADDR, 1)?;
        } else {
            set_int_sockopt(fd, libc::SOL_IPV6, libc::IPV6_TRANSPARENT, 1)?;
            set_int_sockopt(fd, libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR, 1)?;
            if address.ip().is_unspecified() {
                let _ = set_int_sockopt(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1);
                let _ = set_int_sockopt(fd, libc::SOL_IP, libc::IP_RECVORIGDSTADDR, 1);
            }
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, address);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "transparent UDP listener requires Linux IP_TRANSPARENT",
        ))
    }
}

/// Receive one UDP datagram and extract both peer source and kernel `IP_ORIGDSTADDR` /
/// `IPV6_ORIGDSTADDR` original destination via `recvmsg(2)`.
#[cfg(target_os = "linux")]
pub(crate) fn recvmsg_with_orig_dst(
    fd: std::os::fd::RawFd,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    use std::mem::{self, MaybeUninit};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    #[repr(C, align(8))]
    struct AlignedCtrl([u8; 256]);

    let mut name = MaybeUninit::<libc::sockaddr_storage>::zeroed();
    let mut ctrl = AlignedCtrl([0u8; 256]);
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut hdr: libc::msghdr = unsafe { mem::zeroed() };
    hdr.msg_name = name.as_mut_ptr().cast();
    hdr.msg_namelen = mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    hdr.msg_iov = &mut iov;
    hdr.msg_iovlen = 1;
    hdr.msg_control = ctrl.0.as_mut_ptr().cast();
    hdr.msg_controllen = ctrl.0.len() as _;

    let n = loop {
        // SAFETY: `hdr`, `iov`, `name`, and `ctrl` are valid for the duration of `recvmsg`.
        let rc = unsafe { libc::recvmsg(fd, &mut hdr, 0) };
        if rc >= 0 {
            break rc as usize;
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(error);
    };

    // SAFETY: kernel initialized `msg_namelen` bytes of `name`.
    let storage = unsafe { name.assume_init() };
    let src = sockaddr_storage_to_addr(&storage)?;

    let mut orig_dst = None;
    // SAFETY: `hdr` contains kernel-populated cmsg headers within `ctrl`.
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&hdr) };
    while !cmsg.is_null() {
        let header = unsafe { &*cmsg };
        if header.cmsg_level == libc::SOL_IP && header.cmsg_type == libc::IP_ORIGDSTADDR {
            let needed =
                unsafe { libc::CMSG_LEN(mem::size_of::<libc::sockaddr_in>() as u32) } as usize;
            if (header.cmsg_len as usize) >= needed {
                let data = unsafe { libc::CMSG_DATA(cmsg) };
                let sin: libc::sockaddr_in = unsafe { std::ptr::read_unaligned(data.cast()) };
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                let port = u16::from_be(sin.sin_port);
                orig_dst = Some(SocketAddr::V4(SocketAddrV4::new(ip, port)));
                break;
            }
        }
        if header.cmsg_level == libc::SOL_IPV6 && header.cmsg_type == libc::IPV6_ORIGDSTADDR {
            let needed =
                unsafe { libc::CMSG_LEN(mem::size_of::<libc::sockaddr_in6>() as u32) } as usize;
            if (header.cmsg_len as usize) >= needed {
                let data = unsafe { libc::CMSG_DATA(cmsg) };
                let sin6: libc::sockaddr_in6 = unsafe { std::ptr::read_unaligned(data.cast()) };
                let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                let port = u16::from_be(sin6.sin6_port);
                orig_dst = Some(match ip.to_ipv4_mapped() {
                    Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, port)),
                    None => SocketAddr::V6(SocketAddrV6::new(
                        ip,
                        port,
                        u32::from_be(sin6.sin6_flowinfo),
                        sin6.sin6_scope_id,
                    )),
                });
                break;
            }
        }
        cmsg = unsafe { libc::CMSG_NXTHDR(&hdr, cmsg) };
    }

    let orig_dst = orig_dst.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing IP_ORIGDSTADDR / IPV6_ORIGDSTADDR ancillary data",
        )
    })?;
    Ok((n, src, orig_dst))
}

#[cfg(target_os = "linux")]
fn sockaddr_storage_to_addr(storage: &libc::sockaddr_storage) -> io::Result<SocketAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
    match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            // SAFETY: `ss_family == AF_INET` confirms `sockaddr_in` layout.
            let sin: libc::sockaddr_in = unsafe {
                std::ptr::read_unaligned((storage as *const libc::sockaddr_storage).cast())
            };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let port = u16::from_be(sin.sin_port);
            Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 => {
            // SAFETY: `ss_family == AF_INET6` confirms `sockaddr_in6` layout.
            let sin6: libc::sockaddr_in6 = unsafe {
                std::ptr::read_unaligned((storage as *const libc::sockaddr_storage).cast())
            };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Ok(match ip.to_ipv4_mapped() {
                Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, port)),
                None => SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    port,
                    u32::from_be(sin6.sin6_flowinfo),
                    sin6.sin6_scope_id,
                )),
            })
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported peer address family in transparent recvmsg",
        )),
    }
}

/// Bind a non-blocking, `O_CLOEXEC` transparent UDP reply socket bound to `orig_dst`
/// (`IP_TRANSPARENT` + `SO_REUSEADDR` + `SO_REUSEPORT`).
#[cfg(target_os = "linux")]
pub(crate) fn bind_transparent_reply_socket(
    orig_dst: SocketAddr,
) -> io::Result<std::net::UdpSocket> {
    use std::os::fd::AsRawFd;
    let domain = if orig_dst.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(
        domain,
        socket2::Type::DGRAM.nonblocking().cloexec(),
        Some(socket2::Protocol::UDP),
    )?;
    socket.set_reuse_address(true)?;
    socket.set_reuse_port(true)?;
    let fd = socket.as_raw_fd();
    if orig_dst.is_ipv4() {
        set_int_sockopt(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1)?;
    } else {
        set_int_sockopt(fd, libc::SOL_IPV6, libc::IPV6_TRANSPARENT, 1)?;
    }
    socket.bind(&orig_dst.into())?;
    Ok(socket.into())
}
