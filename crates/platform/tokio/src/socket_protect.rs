//! Host-injected outbound socket protection (e.g. Android `VpnService.protect(fd)`).
//!
//! Mobile VPN hosts intercept all device traffic by default. Outbound sockets
//! opened by the proxy kernel must be marked as protected by the host before
//! `connect(2)` or `send_to(2)` so they bypass the VPN tunnel without creating
//! a routing loop.
//!
//! When no protector is installed (desktop/server builds), every call is a
//! fast, lock-free-friendly no-op.

use std::io;
use std::sync::{Arc, RwLock};

use tokio::net::TcpSocket;

/// Callback interface implemented by mobile VPN hosts (such as Android
/// `VpnService.protect(int fd)`) to exempt outbound kernel sockets from VPN
/// capture.
pub trait SocketProtector: Send + Sync + std::fmt::Debug {
    /// Protect a newly created native socket descriptor before connecting or
    /// sending packets.
    fn protect_fd(&self, fd: i32) -> io::Result<()>;
}

static SOCKET_PROTECTOR: RwLock<Option<Arc<dyn SocketProtector>>> = RwLock::new(None);

/// Install or clear the process-wide outbound socket protector.
///
/// Returns the previously installed protector, if any.
pub fn set_socket_protector(
    protector: Option<Arc<dyn SocketProtector>>,
) -> Option<Arc<dyn SocketProtector>> {
    let mut slot = SOCKET_PROTECTOR
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    std::mem::replace(&mut *slot, protector)
}

/// Return the currently installed outbound socket protector, if any.
pub fn current_socket_protector() -> Option<Arc<dyn SocketProtector>> {
    SOCKET_PROTECTOR
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Scoped RAII guard that restores the previous [`SocketProtector`] on drop.
pub struct SocketProtectorGuard {
    previous: Option<Arc<dyn SocketProtector>>,
}

impl SocketProtectorGuard {
    pub fn install(protector: Arc<dyn SocketProtector>) -> Self {
        let previous = set_socket_protector(Some(protector));
        Self { previous }
    }
}

impl Drop for SocketProtectorGuard {
    fn drop(&mut self) {
        set_socket_protector(self.previous.take());
    }
}

/// Invoke the installed [`SocketProtector`] for a raw native descriptor.
///
/// Succeeds immediately when no protector is installed.
pub fn protect_raw_fd(fd: i32) -> io::Result<()> {
    let protector = current_socket_protector();
    match protector {
        Some(protector) => protector.protect_fd(fd),
        None => Ok(()),
    }
}

#[cfg(unix)]
pub(crate) fn protect_tcp_socket(socket: &TcpSocket) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    protect_raw_fd(socket.as_raw_fd())
}

#[cfg(windows)]
pub(crate) fn protect_tcp_socket(socket: &TcpSocket) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    protect_raw_fd(socket.as_raw_socket() as i32)
}

#[cfg(unix)]
pub(crate) fn protect_std_udp_socket(socket: &std::net::UdpSocket) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    protect_raw_fd(socket.as_raw_fd())
}

#[cfg(windows)]
pub(crate) fn protect_std_udp_socket(socket: &std::net::UdpSocket) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    protect_raw_fd(socket.as_raw_socket() as i32)
}

#[cfg(unix)]
pub(crate) fn protect_socket2(socket: &socket2::Socket) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    protect_raw_fd(socket.as_raw_fd())
}

#[cfg(windows)]
pub(crate) fn protect_socket2(socket: &socket2::Socket) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    protect_raw_fd(socket.as_raw_socket() as i32)
}

#[cfg(test)]
mod tests;
