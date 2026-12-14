//! Native datagram polling for owners that multiplex one receive task.
use std::{
    io,
    net::SocketAddr,
    task::{Context, Poll},
};
use tokio::io::ReadBuf;
mod fixed;

impl crate::TokioDatagramSocket {
    /// One uniquely owned raw UDP carrier to an already resolved peer. The
    /// caller still owns resolution, hard dial policy and prefix validation.
    pub fn into_fixed_datagram_session(
        self,
        association: zero_core::component::AssociationId,
        peer: SocketAddr,
        cancel: crate::contract::CancellationToken,
    ) -> crate::contract::datagram::BoxDatagramSession {
        fixed::session(self, association, peer, cancel)
    }
    fn guard_send(&self, peer: SocketAddr) -> io::Result<Option<crate::BoundFdSendGuard<'_>>> {
        if let Some(control) = &self.egress_control {
            control
                .guard_bound_fd_send(peer, self.bound_protector.as_ref())
                .map(Some)
        } else if cfg!(target_os = "android")
            && !peer.ip().is_loopback()
            && !self.is_protected_at_bind()
        {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Android UDP socket FD requires SocketProtector for non-loopback send",
            ))
        } else {
            Ok(None)
        }
    }

    /// Poll the actual UDP submission without adding a per-packet future/task.
    pub fn poll_send_to_addr(
        &self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        peer: SocketAddr,
    ) -> Poll<io::Result<usize>> {
        let result = loop {
            // Wait for writable readiness outside `BoundFdSendGuard`.
            match self.inner.poll_send_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => break Err(error),
                Poll::Ready(Ok(())) => {}
            }
            let send_result = {
                let _send_guard = match self.guard_send(peer) {
                    Ok(guard) => guard,
                    Err(error) => break Err(error),
                };
                try_single_send_to(&self.inner, bytes, peer)
            };
            match send_result {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                result => break result,
            }
        };
        if let Some(observer) = &self.observer {
            match &result {
                Ok(size) => observer.sent_datagram(*size),
                Err(_) => observer.error(),
            }
        }
        Poll::Ready(result)
    }

    /// Consume the uniquely owned native socket and perform the OS close once.
    /// An error is an unconfirmed outcome: callers must not retry a possibly
    /// closed/reused descriptor or turn it into a successful close report.
    pub fn close(self) -> io::Result<()> {
        native_close(self.inner.into_std()?)
    }

    /// Retry only a close error that explicitly retains a known-open SOCKET.
    /// Unix/ambiguous outcomes never reconstruct or retry a descriptor.
    pub fn retry_close(error: &io::Error) -> io::Result<bool> {
        let retained = error
            .get_ref()
            .and_then(|source| source.downcast_ref::<NativeCloseFailure>())
            .and_then(|failure| {
                failure
                    .retained
                    .lock()
                    .expect("native close owner poisoned")
                    .take()
            });
        let Some(socket) = retained else {
            return Ok(false);
        };
        native_close(socket).map(|()| true)
    }

    pub fn close_is_retryable(error: &io::Error) -> bool {
        error
            .get_ref()
            .and_then(|source| source.downcast_ref::<NativeCloseFailure>())
            .is_some_and(|failure| {
                failure
                    .retained
                    .lock()
                    .expect("native close owner poisoned")
                    .is_some()
            })
    }
    /// Receive into caller-owned storage without constructing a waiting task.
    ///
    /// As with Tokio's native poll API, only the most recent receive waker is
    /// retained. The caller must serialize receive polling for this socket.
    /// Pending readiness is not an I/O error or a received datagram.
    pub fn poll_recv_from_addr(
        &self,
        cx: &mut Context<'_>,
        bytes: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        let mut buffer = ReadBuf::new(bytes);
        match self.inner.poll_recv_from(cx, &mut buffer) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                if let Some(observer) = &self.observer {
                    match &result {
                        Ok(_) => observer.received_datagram(buffer.filled().len()),
                        Err(_) => observer.error(),
                    }
                }
                Poll::Ready(result.map(|peer| (buffer.filled().len(), peer)))
            }
        }
    }
}

/// Execute strictly one non-blocking OS `sendto` syscall without an internal
/// `EINTR` retry loop or Tokio readiness wrapper. Callers MUST wrap this in
/// a single `socket.try_io(Interest::WRITABLE, || ...)` so Tokio readiness is
/// never nested and `BoundFdSendGuard` is dropped before any retry.
#[cfg(unix)]
pub(crate) fn raw_single_send_to(
    socket: &tokio::net::UdpSocket,
    bytes: &[u8],
    peer: SocketAddr,
) -> io::Result<usize> {
    use std::os::fd::AsRawFd;
    let address = socket2::SockAddr::from(peer);
    let sent = unsafe {
        libc::sendto(
            socket.as_raw_fd(),
            bytes.as_ptr().cast(),
            bytes.len(),
            0,
            address.as_ptr().cast(),
            address.len(),
        )
    };
    if sent < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(sent as usize)
    }
}

#[cfg(not(unix))]
pub(crate) fn raw_single_send_to(
    socket: &tokio::net::UdpSocket,
    bytes: &[u8],
    peer: SocketAddr,
) -> io::Result<usize> {
    socket2::SockRef::from(socket).send_to(bytes, &socket2::SockAddr::from(peer))
}

/// Execute strictly one non-blocking OS `send` syscall on a connected socket
/// without an internal `EINTR` retry loop or Tokio readiness wrapper.
#[cfg(unix)]
pub(crate) fn raw_single_send(socket: &tokio::net::UdpSocket, bytes: &[u8]) -> io::Result<usize> {
    use std::os::fd::AsRawFd;
    let sent = unsafe { libc::send(socket.as_raw_fd(), bytes.as_ptr().cast(), bytes.len(), 0) };
    if sent < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(sent as usize)
    }
}

#[cfg(not(unix))]
pub(crate) fn raw_single_send(socket: &tokio::net::UdpSocket, bytes: &[u8]) -> io::Result<usize> {
    socket2::SockRef::from(socket).send(bytes)
}

/// Execute a single non-blocking `sendto` through one layer of Tokio `try_io`
/// (no internal `WouldBlock` or `EINTR` retry loop).
pub(crate) fn try_single_send_to(
    socket: &tokio::net::UdpSocket,
    bytes: &[u8],
    peer: SocketAddr,
) -> io::Result<usize> {
    socket.try_io(tokio::io::Interest::WRITABLE, || {
        raw_single_send_to(socket, bytes, peer)
    })
}

/// Execute a single non-blocking `send` on a connected socket through one layer
/// of Tokio `try_io` (no internal `WouldBlock` or `EINTR` retry loop).
pub(crate) fn try_single_send(socket: &tokio::net::UdpSocket, bytes: &[u8]) -> io::Result<usize> {
    socket.try_io(tokio::io::Interest::WRITABLE, || {
        raw_single_send(socket, bytes)
    })
}

/// Returns `true` for per-datagram OS network/route/ICMP errors commonly
/// observed during interface, Wi-Fi, or route transitions that do not
/// invalidate the underlying bound UDP socket descriptor.
pub fn is_transient_datagram_io_error(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::NetworkDown
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::AddrNotAvailable
    ) {
        return true;
    }
    is_platform_transient_datagram_os_error(error.raw_os_error())
}

#[cfg(unix)]
fn is_platform_transient_datagram_os_error(raw: Option<i32>) -> bool {
    matches!(
        raw,
        Some(
            libc::ENETDOWN
                | libc::ENETRESET
                | libc::ENETUNREACH
                | libc::EHOSTUNREACH
                | libc::EADDRNOTAVAIL
                | libc::ECONNREFUSED
                | libc::ECONNRESET
                | libc::ENOBUFS
        )
    )
}

#[cfg(windows)]
fn is_platform_transient_datagram_os_error(raw: Option<i32>) -> bool {
    use windows_sys::Win32::Networking::WinSock::{
        WSAEADDRNOTAVAIL, WSAECONNREFUSED, WSAECONNRESET, WSAEHOSTUNREACH, WSAENETDOWN,
        WSAENETRESET, WSAENETUNREACH, WSAENOBUFS,
    };
    matches!(
        raw,
        Some(
            WSAENETDOWN
                | WSAENETRESET
                | WSAENETUNREACH
                | WSAEHOSTUNREACH
                | WSAEADDRNOTAVAIL
                | WSAECONNREFUSED
                | WSAECONNRESET
                | WSAENOBUFS
        )
    )
}

#[cfg(not(any(unix, windows)))]
fn is_platform_transient_datagram_os_error(_raw: Option<i32>) -> bool {
    false
}

#[derive(Debug)]
struct NativeCloseFailure {
    source: io::Error,
    retained: std::sync::Mutex<Option<std::net::UdpSocket>>,
}
impl std::fmt::Display for NativeCloseFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.source.fmt(f)
    }
}
impl std::error::Error for NativeCloseFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

#[cfg(unix)]
pub(crate) fn native_close(socket: std::net::UdpSocket) -> io::Result<()> {
    use std::os::fd::IntoRawFd;
    let descriptor = socket.into_raw_fd();
    // Ownership was consumed; even EINTR must not recreate/drop/retry this fd.
    // SAFETY: this is the original uniquely owned socket descriptor.
    if unsafe { libc::close(descriptor) } == 0 {
        Ok(())
    } else {
        let source = io::Error::last_os_error();
        Err(io::Error::new(
            source.kind(),
            NativeCloseFailure {
                source,
                retained: std::sync::Mutex::new(None),
            },
        ))
    }
}

#[cfg(windows)]
pub(crate) fn native_close(socket: std::net::UdpSocket) -> io::Result<()> {
    use std::os::windows::io::{FromRawSocket, IntoRawSocket};
    use windows_sys::Win32::Networking::WinSock::{closesocket, WSAGetLastError, WSAEWOULDBLOCK};
    let socket = socket.into_raw_socket();
    // SAFETY: this is the original uniquely owned Windows SOCKET, not a CRT fd.
    if unsafe { closesocket(socket as _) } == 0 {
        Ok(())
    } else {
        let code = unsafe { WSAGetLastError() };
        let source = io::Error::from_raw_os_error(code);
        // Winsock documents WSAEWOULDBLOCK as not closed. Retain that one
        // known-open handle; ambiguous errors must not recreate a reused one.
        let retained = (code == WSAEWOULDBLOCK)
            .then(|| unsafe { std::net::UdpSocket::from_raw_socket(socket) });
        Err(io::Error::new(
            source.kind(),
            NativeCloseFailure {
                source,
                retained: std::sync::Mutex::new(retained),
            },
        ))
    }
}
