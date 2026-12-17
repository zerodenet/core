//! Crate-private accepted adoption. Persistent caller entry precedes this call;
//! its control must be installed before configuration, metadata or external code.
use super::*;
impl ControlledTcpStream {
    pub(crate) fn from_accepted(
        socket: tokio::net::TcpStream,
        parent: CancellationToken,
    ) -> (Self, ControlledTcpControl) {
        Self::new_labeled(
            TokioSocket::new(socket),
            parent,
            "native accepted TCP".into(),
        )
    }
    pub(crate) fn configure_accepted(&self) -> io::Result<()> {
        let Some(socket) = self.shared.lease() else {
            return Err(closed());
        };
        match &*socket {
            #[cfg(unix)]
            Socket::Unix(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not an accepted TCP original",
            )),
            Socket::Tokio(socket) => {
                let native = socket.inner.native()?;
                apply_accepted_nodelay(native)
            }
            #[cfg(any(unix, windows))]
            Socket::Native(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not an accepted Tokio original",
            )),
        }
    }
}

/// Apply best-effort `TCP_NODELAY` on a freshly accepted TCP stream.
///
/// On macOS/BSD, `setsockopt(TCP_NODELAY)` returns `EINVAL (os error 22)` when
/// the remote peer has already closed/RST the accepted connection before
/// `setsockopt` runs. Treating peer-reset socket-option failures as non-fatal
/// lets the accepted stream flow into normal per-session EOF/RST handling
/// without poisoning the listening socket or component owner.
pub(crate) fn apply_accepted_nodelay(stream: &tokio::net::TcpStream) -> io::Result<()> {
    match stream.set_nodelay(true) {
        Ok(()) => Ok(()),
        Err(error) if is_ignorable_accepted_nodelay_error(&error) => Ok(()),
        Err(error) => Err(error),
    }
}

pub(crate) fn is_ignorable_accepted_nodelay_error(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::InvalidInput
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::Unsupported
    ) {
        return true;
    }
    #[cfg(unix)]
    {
        matches!(
            error.raw_os_error(),
            Some(
                libc::EINVAL
                    | libc::ECONNRESET
                    | libc::ECONNABORTED
                    | libc::ENOTCONN
                    | libc::EPIPE
                    | libc::ENOPROTOOPT
                    | libc::EOPNOTSUPP
            )
        )
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Networking::WinSock::{
            WSAECONNABORTED, WSAECONNRESET, WSAEINVAL, WSAENOPROTOOPT, WSAENOTCONN, WSAEOPNOTSUPP,
        };
        matches!(
            error.raw_os_error(),
            Some(
                WSAEINVAL
                    | WSAECONNRESET
                    | WSAECONNABORTED
                    | WSAENOTCONN
                    | WSAENOPROTOOPT
                    | WSAEOPNOTSUPP
            )
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

#[cfg(test)]
#[path = "accepted/tests.rs"]
mod tests;
