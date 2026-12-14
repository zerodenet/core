use super::{evidence::IoOperation, failure::Failure};
use std::{
    error::Error,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A unique view of the same original IO; no descriptor duplication or piping.
pub(in crate::split_http) struct ObservedIo<S, F> {
    io: S,
    observe: F,
}
impl<S, F> ObservedIo<S, F>
where
    F: Fn(IoOperation, io::Error) -> io::Error,
{
    pub(in crate::split_http) fn new(io: S, observe: F) -> Self {
        Self { io, observe }
    }
    fn capture<T>(
        &self,
        operation: IoOperation,
        result: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        result.map(|result| result.map_err(|error| (self.observe)(operation, error)))
    }
}

pub(super) fn managed_failure(
    failure: Arc<Failure>,
) -> impl Fn(IoOperation, io::Error) -> io::Error {
    move |operation, error| {
        let original = Arc::new(error);
        failure.observe_io(operation, original.clone());
        io::Error::new(original.kind(), SharedIo(original))
    }
}
#[derive(Debug)]
struct SharedIo(Arc<io::Error>);
impl std::fmt::Display for SharedIo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self.0.as_ref(), f)
    }
}
impl Error for SharedIo {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.0.as_ref())
    }
}
impl<S, F> AsyncRead for ObservedIo<S, F>
where
    S: AsyncRead + Unpin,
    F: Fn(IoOperation, io::Error) -> io::Error + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.io).poll_read(cx, buffer);
        this.capture(IoOperation::Read, result)
    }
}
impl<S, F> AsyncWrite for ObservedIo<S, F>
where
    S: AsyncWrite + Unpin,
    F: Fn(IoOperation, io::Error) -> io::Error + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.io).poll_write(cx, bytes);
        this.capture(IoOperation::Write, result)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.io).poll_flush(cx);
        this.capture(IoOperation::Flush, result)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.io).poll_shutdown(cx);
        this.capture(IoOperation::Shutdown, result)
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.io).poll_write_vectored(cx, buffers);
        this.capture(IoOperation::WriteVectored, result)
    }
    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
}
