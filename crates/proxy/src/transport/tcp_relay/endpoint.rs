use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::transport::failure::{
    is_local_network_error, ordered_error, RelayOrder, TransportFailureOrigin,
};

pub(super) struct RelayEndpoint<'a, S> {
    client_fin: &'a AtomicBool,
    stream: S,
    origin: TransportFailureOrigin,
}

impl<'a, S> RelayEndpoint<'a, S> {
    pub(super) fn new(
        stream: S,
        origin: TransportFailureOrigin,
        client_fin: &'a AtomicBool,
    ) -> Self {
        Self {
            stream,
            origin,
            client_fin,
        }
    }

    fn error(&self, operation: &'static str, error: io::Error) -> io::Error {
        let origin =
            if self.origin == TransportFailureOrigin::Upstream && is_local_network_error(&error) {
                TransportFailureOrigin::LocalNetwork
            } else {
                self.origin
            };
        let order = if origin != TransportFailureOrigin::Upstream {
            RelayOrder::Unknown
        } else if self.client_fin.load(Ordering::Relaxed) {
            RelayOrder::ClientFinFirst
        } else {
            RelayOrder::UpstreamFirst
        };
        ordered_error(origin, operation, error, order)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for RelayEndpoint<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let remaining = buf.remaining();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        if self.origin == TransportFailureOrigin::Client
            && matches!(result, Poll::Ready(Ok(())))
            && remaining != 0
            && buf.remaining() == remaining
        {
            // Mark before copy_one_way shuts down the upstream writer: that
            // shutdown can itself trigger the peer's unexpected EOF.
            self.client_fin.store(true, Ordering::Relaxed);
        }
        result.map_err(|error| self.error("TCP read failed", error))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RelayEndpoint<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream)
            .poll_write(cx, buf)
            .map_err(|error| self.error("TCP write failed", error))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream)
            .poll_flush(cx)
            .map_err(|error| self.error("TCP flush failed", error))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream)
            .poll_shutdown(cx)
            .map_err(|error| self.error("TCP shutdown failed", error))
    }
}
