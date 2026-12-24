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
    /// Poll the actual UDP submission without adding a per-packet future/task.
    pub fn poll_send_to_addr(
        &self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        peer: SocketAddr,
    ) -> Poll<io::Result<usize>> {
        let result = self.inner.poll_send_to(cx, bytes, peer);
        if let Poll::Ready(result) = &result {
            if let Some(observer) = &self.observer {
                match result {
                    Ok(size) => observer.sent_datagram(*size),
                    Err(_) => observer.error(),
                }
            }
        }
        result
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

/// Returns `true` when `error` indicates OS socket/buffer exhaustion
/// (`ENOBUFS` on Unix, `WSAENOBUFS` / `10055` on Windows).
pub fn is_buffer_exhausted_io_error(error: &io::Error) -> bool {
    is_platform_buffer_exhausted_os_error(error.raw_os_error())
}

/// Walks the `std::error::Error::source` chain (including immediate
/// `io::Error::get_ref()` custom payloads) and returns `true` if any
/// underlying `io::Error` indicates OS socket/buffer exhaustion (`ENOBUFS` /
/// `WSAENOBUFS`).
pub fn is_buffer_exhausted_error(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(err) = current {
        if let Some(io_err) = err.downcast_ref::<io::Error>() {
            if is_buffer_exhausted_io_error(io_err) {
                return true;
            }
            if let Some(inner) = io_err.get_ref() {
                if is_buffer_exhausted_error(inner) {
                    return true;
                }
            }
        }
        current = err.source();
    }
    false
}

#[cfg(unix)]
fn is_platform_buffer_exhausted_os_error(raw: Option<i32>) -> bool {
    matches!(raw, Some(libc::ENOBUFS))
}

#[cfg(windows)]
fn is_platform_buffer_exhausted_os_error(raw: Option<i32>) -> bool {
    use windows_sys::Win32::Networking::WinSock::WSAENOBUFS;
    matches!(raw, Some(WSAENOBUFS))
}

#[cfg(not(any(unix, windows)))]
fn is_platform_buffer_exhausted_os_error(_raw: Option<i32>) -> bool {
    false
}

/// Constructs a platform-native OS socket buffer exhaustion error (`ENOBUFS` on
/// Unix, `WSAENOBUFS` on Windows) for cross-crate regression tests.
#[cfg(any(test, feature = "test-support"))]
pub fn buffer_exhausted_io_error() -> io::Error {
    #[cfg(unix)]
    let raw = libc::ENOBUFS;
    #[cfg(windows)]
    let raw = windows_sys::Win32::Networking::WinSock::WSAENOBUFS;
    #[cfg(not(any(unix, windows)))]
    let raw = 0;
    io::Error::from_raw_os_error(raw)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(unix, windows))]
    #[test]
    fn buffer_exhausted_detection_only_matches_enobufs_not_ordinary_transient_errors() {
        #[cfg(unix)]
        let enobufs = io::Error::from_raw_os_error(libc::ENOBUFS);
        #[cfg(windows)]
        let enobufs =
            io::Error::from_raw_os_error(windows_sys::Win32::Networking::WinSock::WSAENOBUFS);

        assert!(is_buffer_exhausted_io_error(&enobufs));
        assert!(is_buffer_exhausted_error(&enobufs));

        let wrapped = io::Error::other(enobufs);
        assert!(is_buffer_exhausted_error(&wrapped));

        for kind in [
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::NetworkDown,
            io::ErrorKind::NetworkUnreachable,
            io::ErrorKind::HostUnreachable,
            io::ErrorKind::AddrNotAvailable,
            io::ErrorKind::WouldBlock,
        ] {
            let err = io::Error::new(kind, "transient datagram error");
            assert!(
                !is_buffer_exhausted_io_error(&err),
                "ordinary {kind:?} must not be classified as buffer exhaustion"
            );
            assert!(
                !is_buffer_exhausted_error(&err),
                "ordinary {kind:?} source chain must not be classified as buffer exhaustion"
            );
        }
    }
}
