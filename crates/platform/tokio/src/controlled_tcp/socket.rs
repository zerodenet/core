use super::TokioSocket;
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub(super) use unix::NativeSocket;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(super) use windows::NativeSocket;

pub(super) enum Socket {
    Tokio(TokioSocket),
    #[cfg(unix)]
    Unix(super::unix_connect::NativeUnix),
    #[cfg(any(unix, windows))]
    Native(NativeSocket),
}
impl Socket {
    pub(super) fn nodelay(&self) -> io::Result<bool> {
        match self {
            #[cfg(unix)]
            Self::Unix(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Unix original has no TCP_NODELAY",
            )),
            Self::Tokio(socket) => socket.inner.native()?.nodelay(),
            #[cfg(any(unix, windows))]
            Self::Native(socket) => socket.nodelay(),
        }
    }

    pub(super) fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            #[cfg(unix)]
            Self::Unix(_) => Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "Unix endpoint is not an IP endpoint",
            )),
            Self::Tokio(socket) => socket.local_addr(),
            #[cfg(any(unix, windows))]
            Self::Native(socket) => socket.local_addr(),
        }
    }
    pub(super) fn peer_addr(&self) -> io::Result<SocketAddr> {
        match self {
            #[cfg(unix)]
            Self::Unix(_) => Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "Unix endpoint is not an IP endpoint",
            )),
            Self::Tokio(socket) => socket.peer_addr(),
            #[cfg(any(unix, windows))]
            Self::Native(socket) => socket.peer_addr(),
        }
    }
    pub(super) fn original_dst(&self) -> io::Result<SocketAddr> {
        match self {
            #[cfg(unix)]
            Self::Unix(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Unix endpoint has no SO_ORIGINAL_DST",
            )),
            Self::Tokio(socket) => socket.original_dst(),
            #[cfg(target_os = "linux")]
            Self::Native(socket) => socket.original_dst(),
            #[cfg(all(any(unix, windows), not(target_os = "linux")))]
            Self::Native(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SO_ORIGINAL_DST requires Linux",
            )),
        }
    }
    pub(super) fn egress_interface(&self) -> Option<&crate::EgressInterface> {
        match self {
            #[cfg(unix)]
            Self::Unix(_) => None,
            Self::Tokio(socket) => socket.egress_interface(),
            #[cfg(any(unix, windows))]
            Self::Native(socket) => socket.interface.as_ref(),
        }
    }
    pub(super) fn close(self) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix(socket) => socket.close(),
            Self::Tokio(socket) => socket.close(),
            #[cfg(any(unix, windows))]
            Self::Native(socket) => socket.close(),
        }
    }
    pub(super) fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self {
            #[cfg(unix)]
            Self::Unix(socket) => socket.poll_read(cx, buffer),
            Self::Tokio(socket) => Pin::new(socket).poll_read(cx, buffer),
            #[cfg(any(unix, windows))]
            Self::Native(socket) => socket.poll_read(cx, buffer),
        }
    }
    pub(super) fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self {
            #[cfg(unix)]
            Self::Unix(socket) => socket.poll_write(cx, bytes),
            Self::Tokio(socket) => Pin::new(socket).poll_write(cx, bytes),
            #[cfg(any(unix, windows))]
            Self::Native(socket) => socket.poll_write(cx, bytes),
        }
    }
    pub(super) fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            #[cfg(unix)]
            Self::Unix(_) => Poll::Ready(Ok(())),
            Self::Tokio(socket) => Pin::new(socket).poll_flush(cx),
            #[cfg(any(unix, windows))]
            Self::Native(_) => Poll::Ready(Ok(())),
        }
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn supports_splice(&self) -> bool {
        match self {
            Self::Unix(_) => false,
            Self::Tokio(socket) => socket.inner.native().is_ok(),
            Self::Native(_) => true,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn poll_splice_to_pipe(
        &mut self,
        cx: &mut Context<'_>,
        pipe_wr: std::os::fd::RawFd,
        len: usize,
    ) -> Poll<io::Result<usize>> {
        match self {
            Self::Unix(_) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Unix socket does not support TCP splice",
            ))),
            Self::Tokio(socket) => socket.poll_splice_to_pipe(cx, pipe_wr, len),
            Self::Native(socket) => socket.poll_splice_to_pipe(cx, pipe_wr, len),
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn poll_splice_from_pipe(
        &mut self,
        cx: &mut Context<'_>,
        pipe_rd: std::os::fd::RawFd,
        len: usize,
    ) -> Poll<io::Result<usize>> {
        match self {
            Self::Unix(_) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Unix socket does not support TCP splice",
            ))),
            Self::Tokio(socket) => socket.poll_splice_from_pipe(cx, pipe_rd, len),
            Self::Native(socket) => socket.poll_splice_from_pipe(cx, pipe_rd, len),
        }
    }

    pub(crate) fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            #[cfg(unix)]
            Self::Unix(socket) => Poll::Ready(socket.shutdown()),
            Self::Tokio(socket) => Pin::new(socket).poll_shutdown(cx),
            #[cfg(any(unix, windows))]
            Self::Native(socket) => {
                #[cfg(unix)]
                {
                    Poll::Ready(socket.shutdown_write())
                }
                #[cfg(windows)]
                {
                    socket.poll_shutdown(cx)
                }
            }
        }
    }
}
