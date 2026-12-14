//! Preserve packet uploads already received when an upload peer stops reading.
//!
//! The pinned reference's raw HTTP/1 pool does not wait for packet replies and
//! Go GC can close a pooled connection with more requests already in flight.
//! A failed acknowledgement must not discard the remaining received requests.
//! Stream/download replies still fail immediately and cancel their owner.
use super::Profile;
use std::{
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

pub(super) struct PrefixedStream<S> {
    inner: S,
    prefix: Vec<u8>,
    offset: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = &self.prefix[self.offset..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.offset += to_copy;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Inspect only the first H1 request. A GET with packet metadata is an
/// upload, so it must process received requests even if the peer half-closes.
/// A download must still notice the read EOF while its response is streaming.
pub(super) async fn peek_http1_half_close<S>(
    mut stream: S,
    profile: &Profile,
) -> io::Result<(PrefixedStream<S>, bool)>
where
    S: AsyncRead + Unpin,
{
    let mut prefix = Vec::with_capacity(4);
    let mut buf = [0u8; 1024];
    while prefix.len() < 4 {
        let remaining = 4 - prefix.len();
        let n = stream.read(&mut buf[..remaining]).await?;
        if n == 0 {
            break;
        }
        prefix.extend_from_slice(&buf[..n]);
    }
    let half_close = if prefix.starts_with(b"GET ") {
        let limit = (profile.options.server_max_header_bytes as usize).max(8192);
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            while prefix.len() < limit {
                let previous = prefix.len();
                let remaining = (limit - previous).min(buf.len());
                let n = stream.read(&mut buf[..remaining]).await?;
                if n == 0 {
                    break;
                }
                prefix.extend_from_slice(&buf[..n]);
                let added = &prefix[previous.saturating_sub(3)..];
                if added.windows(4).any(|window| window == b"\r\n\r\n")
                    || added.windows(2).any(|window| window == b"\n\n")
                {
                    break;
                }
            }
            Ok::<_, io::Error>(())
        })
        .await??;
        is_packet_get(&prefix, profile)
    } else {
        true
    };
    Ok((
        PrefixedStream {
            inner: stream,
            prefix,
            offset: 0,
        },
        half_close,
    ))
}

fn is_packet_get(prefix: &[u8], profile: &Profile) -> bool {
    // Match Hyper's default HTTP/1 header count. Unparsed input is replayed
    // verbatim so the HTTP parser still owns all rejection and framing rules.
    let mut headers = [httparse::EMPTY_HEADER; 100];
    let mut head = httparse::Request::new(&mut headers);
    if !matches!(head.parse(prefix), Ok(httparse::Status::Complete(_))) {
        return false;
    }
    let mut request = http::Request::builder().uri(head.path.unwrap_or_default());
    for header in head.headers.iter() {
        request = request.header(header.name, header.value);
    }
    request.body(()).ok().is_some_and(|request| {
        profile
            .meta(&request)
            .is_ok_and(|(id, sequence)| !id.is_empty() && sequence.is_some())
    })
}

#[derive(Clone, Default)]
pub(super) struct ReplyPolicy(Arc<AtomicBool>);
impl ReplyPolicy {
    pub(super) fn set_packet(&self, packet: bool) {
        self.0.store(packet, Ordering::Release);
    }
    fn packet(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}
pub(super) struct UploadDrain<S> {
    inner: S,
    policy: ReplyPolicy,
    write_failed: bool,
}
impl<S> UploadDrain<S> {
    pub(super) fn new(inner: S, policy: ReplyPolicy) -> Self {
        Self {
            inner,
            policy,
            write_failed: false,
        }
    }
    fn discard_failed_reply(&mut self, error: &io::Error) -> bool {
        if self.policy.packet()
            && matches!(
                error.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
            )
        {
            self.write_failed = true;
            tracing::trace!(%error, "XHTTP packet reply peer closed; draining received uploads");
            true
        } else {
            false
        }
    }
    fn failed(&self) -> io::Error {
        io::Error::new(io::ErrorKind::BrokenPipe, "HTTP response peer closed")
    }
}
impl<S: AsyncRead + Unpin> AsyncRead for UploadDrain<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for UploadDrain<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_failed {
            return Poll::Ready(if self.policy.packet() {
                Ok(bytes.len())
            } else {
                Err(self.failed())
            });
        }
        match Pin::new(&mut self.inner).poll_write(cx, bytes) {
            Poll::Ready(Err(error)) if self.discard_failed_reply(&error) => {
                Poll::Ready(Ok(bytes.len()))
            }
            result => result,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_failed {
            return Poll::Ready(if self.policy.packet() {
                Ok(())
            } else {
                Err(self.failed())
            });
        }
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(Err(error)) if self.discard_failed_reply(&error) => Poll::Ready(Ok(())),
            result => result,
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
#[cfg(test)]
#[path = "../../../tests/xhttp_server/upload_close.rs"]
mod tests;
