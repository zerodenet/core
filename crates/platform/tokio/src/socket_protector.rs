//! Platform outbound socket protection hook (e.g. Android `VpnService.protect(fd)`).
//!
//! Every real outbound IP socket created by Zero Core invokes the registered
//! `SocketProtector` immediately after OS socket creation and strictly before
//! `bind`, `connect`, or `send_to`. If protection fails, the socket MUST be
//! closed immediately and the error propagated (fail-closed) so outbound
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
/// triggers fail-closed rejection: the socket is closed immediately with zero
/// network I/O performed.
pub trait SocketProtector: Send + Sync {
    fn protect_fd(&self, fd: RawSocketDescriptor) -> io::Result<()>;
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

/// Create a UDP socket, invoke `SocketProtector::protect_fd` strictly BEFORE
/// `bind`, apply platform options, and bind to `source` (with optional
/// preferred-port fallback).
pub(crate) fn create_and_bind_udp_socket(
    source: SocketAddr,
    v6_only: bool,
    preferred_port: Option<u16>,
    protector: Option<&dyn SocketProtector>,
) -> io::Result<(std::net::UdpSocket, SocketAddr)> {
    let domain = if source.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    // Fail-closed: protect BEFORE bind or any I/O; dropping `socket` on error closes the FD.
    protect_socket(&socket, protector)?;
    let sock_ref = socket2::SockRef::from(&socket);
    #[cfg(windows)]
    crate::windows_socket::disable_udp_connreset(&sock_ref)?;
    if source.is_ipv6() && v6_only {
        socket.set_only_v6(true)?;
    }
    let bound = crate::dial::udp_bind::bind_source(&sock_ref, source, preferred_port)?;
    Ok((socket.into(), bound))
}
