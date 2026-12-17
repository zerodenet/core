//! Platform outbound socket protection hook (e.g. Android `VpnService.protect(fd)`).
//!
//! Outbound IP sockets invoke the registered `SocketProtector` immediately
//! after creation and before `bind`, `connect`, or `send_to`, except for an
//! explicitly opted-in, single-peer loopback TCP connect. If protection fails,
//! the socket cannot transfer I/O and its owner must retire it so outbound
//! traffic can never loop back into an active TUN interface.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

/// Platform raw socket descriptor passed to [`SocketProtector::protect_fd`].
#[cfg(unix)]
pub type RawSocketDescriptor = std::os::fd::RawFd;
/// Platform raw socket descriptor placeholder on non-Unix targets.
#[cfg(not(unix))]
pub type RawSocketDescriptor = i32;

/// Whether `SocketProtector::protect_fd` is enforced on this platform.
/// Only Unix/Android sockets support raw FD protection before bind/connect;
/// Windows uses interface-index/WFP egress binding instead.
pub const SOCKET_PROTECTOR_EFFECTIVE: bool = cfg!(unix);

/// Platform hook that marks an outbound socket so it bypasses the active VPN/TUN
/// routing table (for example Android `VpnService.protect(int fd)`).
///
/// Implementations must be thread-safe and non-panicking. Returning `Err(_)`
/// triggers fail-closed rejection with zero network I/O performed.
pub trait SocketProtector: Send + Sync {
    fn protect_fd(&self, fd: RawSocketDescriptor) -> io::Result<()>;

    /// Optional owner of an original TUN flow (6 TCP, 17 UDP). Return only a
    /// trusted, unambiguous name; never infer an owner from a port alone.
    /// The future must not block the executor and may be dropped on timeout.
    fn tun_process_name(
        &self,
        _protocol: u8,
        _local: SocketAddr,
        _remote: SocketAddr,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send + '_>> {
        Box::pin(std::future::ready(None))
    }

    /// Unique Android application owner, NOT a process name or PID.
    /// Same tuple and cancellation contract as `tun_process_name`.
    fn tun_package_name(
        &self,
        _protocol: u8,
        _local: SocketAddr,
        _remote: SocketAddr,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send + '_>> {
        Box::pin(std::future::ready(None))
    }

    /// Protect a still-owned socket before any network I/O. The borrow ties
    /// protection to the lifetime of the caller's original descriptor, which
    /// may close as soon as this future is dropped. Do not move a copied raw FD
    /// into detached work or keep using it after cancellation. `deadline` is
    /// absolute and includes any queueing inside the protector.
    #[cfg(unix)]
    fn protect_fd_async<'a>(
        &'a self,
        fd: std::os::fd::BorrowedFd<'a>,
        _deadline: Option<tokio::time::Instant>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>> {
        use std::os::fd::AsRawFd;
        Box::pin(async move { self.protect_fd(fd.as_raw_fd()) })
    }

    /// A default-network binder can opt out for a TCP socket used only to
    /// connect to a concrete loopback peer. VPN protectors retain the default.
    /// This does not apply to UDP/ICMP or to any explicit interface, source
    /// bind or routing mark.
    fn requires_loopback_tcp_protection(&self) -> bool {
        true
    }
}

pub(crate) fn tcp_protector(
    protector: Option<&dyn SocketProtector>,
    peer: SocketAddr,
    has_explicit_binding: bool,
) -> Option<&dyn SocketProtector> {
    protector.filter(|protector| {
        !peer.ip().is_loopback()
            || has_explicit_binding
            || protector.requires_loopback_tcp_protection()
    })
}

/// Internal `Eq + Debug` wrapper around `Arc<dyn SocketProtector>` so
/// `EgressSelection` preserves value-equality and diagnostics.
#[derive(Clone)]
pub(crate) struct SocketProtectorHandle(Arc<dyn SocketProtector>);

impl SocketProtectorHandle {
    pub(crate) fn new(protector: Arc<dyn SocketProtector>) -> Self {
        Self(protector)
    }

    pub(crate) fn into_arc(self) -> Arc<dyn SocketProtector> {
        self.0
    }

    pub(crate) fn as_dyn(&self) -> &dyn SocketProtector {
        self.0.as_ref()
    }
}

impl PartialEq for SocketProtectorHandle {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for SocketProtectorHandle {}

impl fmt::Debug for SocketProtectorHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SocketProtector(..)")
    }
}

/// Protect an OS socket immediately after creation and strictly before any
/// `bind`, `connect`, or `send_to` call.
#[cfg(unix)]
pub(crate) fn protect_socket<T: std::os::fd::AsRawFd>(
    socket: &T,
    protector: Option<&dyn SocketProtector>,
) -> io::Result<()> {
    if let Some(protector) = protector {
        protector.protect_fd(socket.as_raw_fd())?;
    }
    Ok(())
}

/// No-op on non-Unix platforms (Windows uses interface-index/WFP egress binding).
#[cfg(not(unix))]
pub(crate) fn protect_socket<T>(
    _socket: &T,
    _protector: Option<&dyn SocketProtector>,
) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
pub(crate) async fn protect_socket_async(
    socket: &impl std::os::fd::AsFd,
    protector: Option<&dyn SocketProtector>,
    deadline: Option<tokio::time::Instant>,
) -> io::Result<()> {
    use tokio::time::{sleep_until, Instant};

    let timeout = || {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "socket protection deadline elapsed",
        )
    };
    if deadline.is_some_and(|end| Instant::now() >= end) {
        return Err(timeout());
    }
    if let Some(protector) = protector {
        let protect = protector.protect_fd_async(socket.as_fd(), deadline);
        if let Some(end) = deadline {
            tokio::select! { biased;
                _ = sleep_until(end) => return Err(timeout()),
                result = protect => result?,
            }
            if Instant::now() >= end {
                return Err(timeout());
            }
        } else {
            protect.await?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) async fn protect_socket_async<T>(
    socket: &T,
    protector: Option<&dyn SocketProtector>,
    deadline: Option<tokio::time::Instant>,
) -> io::Result<()> {
    if deadline.is_some_and(|end| tokio::time::Instant::now() >= end) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "socket protection deadline elapsed",
        ));
    }
    protect_socket(socket, protector)
}

pub(crate) fn new_udp_socket(source: SocketAddr) -> io::Result<socket2::Socket> {
    let domain = socket2::Domain::for_address(source);
    socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))
}

/// Create a UDP socket, invoke `SocketProtector::protect_fd` strictly BEFORE
/// `bind`, apply platform options, and bind to `source` (with optional
/// preferred-port fallback).
pub(crate) fn create_and_bind_udp_socket(
    source: SocketAddr,
    v6_only: bool,
    preferred_port: Option<u16>,
    protector: Option<&dyn SocketProtector>,
) -> io::Result<(std::net::UdpSocket, SocketAddr)> {
    let socket = new_udp_socket(source)?;
    // Fail-closed: protect BEFORE bind or any I/O; dropping `socket` on error closes the FD.
    protect_socket(&socket, protector)?;
    bind_udp_socket(socket, source, v6_only, preferred_port)
}

pub(crate) fn bind_udp_socket(
    socket: socket2::Socket,
    source: SocketAddr,
    v6_only: bool,
    preferred_port: Option<u16>,
) -> io::Result<(std::net::UdpSocket, SocketAddr)> {
    let sock_ref = socket2::SockRef::from(&socket);
    #[cfg(windows)]
    crate::windows_socket::disable_udp_connreset(&sock_ref)?;
    if source.is_ipv6() && v6_only {
        socket.set_only_v6(true)?;
    }
    let bound = crate::dial::udp_bind::bind_source(&sock_ref, source, preferred_port)?;
    Ok((socket.into(), bound))
}
