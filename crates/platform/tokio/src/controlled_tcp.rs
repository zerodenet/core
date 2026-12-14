//! Byte I/O and explicit native close share one original TCP descriptor.
mod inbound_target;
pub use inbound_target::{InboundTargetClosed, InboundTargetNativeOwner, InboundTargetSocketPool};
mod accepted;
#[cfg(any(unix, windows))]
pub(crate) mod connect;
mod control;
mod lease;
mod native;
mod observation;
mod peek;
mod relay;
mod socket;
#[cfg(unix)]
mod unix_connect;
use crate::contract::CancellationToken;
use crate::TokioSocket;
#[cfg(any(unix, windows))]
pub use connect::PendingTcpConnect;
pub(crate) use control::ControlledTcpCloseObserver;
pub use control::{ControlledTcpControl, TcpCloseSources};
use relay::{IoRelays, StateGuard, WaitTarget};
use socket::Socket;
use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
#[cfg(unix)]
pub use unix_connect::{PendingUnixAccept, PendingUnixConnect};

struct Metadata {
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
    interface: Option<crate::EgressInterface>,
}
struct State {
    socket: Option<Socket>,
    closed: bool,
    error: Option<Arc<io::Error>>,
    retry: Option<Arc<io::Error>>,
    unknown: Option<Arc<io::Error>>,
    closing: bool,
    polling: bool,
    protecting: bool,
    metadata: Option<Metadata>,
}
pub(crate) struct Shared {
    state: Mutex<State>,
    pub(crate) cancel: CancellationToken,
    label: String,
    observer: Mutex<Option<Arc<dyn zero_traits::IoObserver>>>,
    observations: Arc<observation::Capture>,
    pub(crate) wakes: IoRelays,
    close_failures: control::failures::CloseFailures,
    protect_done: tokio::sync::Notify,
}

impl Shared {
    fn state(&self) -> StateGuard<'_> {
        StateGuard::lock(self)
    }
    fn poll_io<T>(
        &self,
        operation: impl FnOnce(&mut Socket) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let Some(mut socket) = self.lease() else {
            return Poll::Ready(Err(closed()));
        };
        // The existing registration may still own a pre-transfer RawWaker.
        // Poll outside the state mutex as well as using a fixed relay Context.
        operation(&mut socket)
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn poll_splice_to_pipe(
        &self,
        cx: &mut Context<'_>,
        pipe_wr: std::os::fd::RawFd,
        len: usize,
    ) -> Poll<io::Result<usize>> {
        self.poll_io(|socket| socket.poll_splice_to_pipe(cx, pipe_wr, len))
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn poll_splice_from_pipe(
        &self,
        cx: &mut Context<'_>,
        pipe_rd: std::os::fd::RawFd,
        len: usize,
    ) -> Poll<io::Result<usize>> {
        self.poll_io(|socket| socket.poll_splice_from_pipe(cx, pipe_rd, len))
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn poll_shutdown_write(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(mut socket) = self.lease() else {
            return Poll::Ready(Ok(()));
        };
        socket.poll_shutdown(cx)
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        let state = self.state();
        match state.socket.as_ref() {
            Some(socket) => socket.local_addr(),
            None => state
                .metadata
                .as_ref()
                .and_then(|facts| facts.local)
                .ok_or_else(closed),
        }
    }
    fn peer_addr(&self) -> io::Result<SocketAddr> {
        let state = self.state();
        match state.socket.as_ref() {
            Some(socket) => socket.peer_addr(),
            None => state
                .metadata
                .as_ref()
                .and_then(|facts| facts.peer)
                .ok_or_else(closed),
        }
    }
    fn interface(&self) -> Option<crate::EgressInterface> {
        let state = self.state();
        state
            .socket
            .as_ref()
            .and_then(|socket| socket.egress_interface().cloned())
            .or_else(|| {
                state
                    .metadata
                    .as_ref()
                    .and_then(|facts| facts.interface.clone())
            })
    }
}

/// A unique byte-stream view. Its separate control must remain in a persistent
/// owner before this view is transferred to a cancelable protocol operation.
/// Dropping either view requests cancellation, never a successful close receipt.
pub struct ControlledTcpStream {
    shared: Arc<Shared>,
    read_cancelled: Pin<Box<dyn Future<Output = ()> + Send + Sync>>,
    write_cancelled: Pin<Box<dyn Future<Output = ()> + Send + Sync>>,
    read_waiter: Arc<WaitTarget>,
    write_waiter: Arc<WaitTarget>,
}
impl ControlledTcpStream {
    /// Read the same live original's kernel TCP_NODELAY value. This neither
    /// changes policy nor grants IO. Closed/Unknown originals return their error.
    pub fn nodelay(&self) -> io::Result<bool> {
        let socket = self.shared.lease().ok_or_else(closed)?;
        socket.nodelay()
    }

    pub fn new(
        socket: TokioSocket,
        parent: CancellationToken,
    ) -> Result<(Self, ControlledTcpControl), Box<TokioSocket>> {
        if socket.is_controlled() {
            return Err(Box::new(socket));
        }
        let label = format!(
            "native TCP {:?} -> {:?}",
            socket.inner.local_addr().ok(),
            socket.inner.peer_addr().ok()
        );
        Ok(Self::new_labeled(socket, parent, label))
    }
    fn new_labeled(
        mut socket: TokioSocket,
        parent: CancellationToken,
        label: String,
    ) -> (Self, ControlledTcpControl) {
        let observer = socket.observer.take();
        let observations = Arc::new(observation::Capture::default());
        socket.observer = Some(observations.clone());
        let cancel = parent.child_token();
        let shared = Arc::new(Shared {
            label,
            state: Mutex::new(State {
                socket: Some(Socket::Tokio(socket)),
                closed: false,
                error: None,
                retry: None,
                unknown: None,
                closing: false,
                polling: false,
                protecting: false,
                metadata: None,
            }),
            cancel,
            observer: Mutex::new(observer),
            observations,
            wakes: IoRelays::new(),
            close_failures: Default::default(),
            protect_done: tokio::sync::Notify::new(),
        });
        (
            Self::from_shared(shared.clone()),
            ControlledTcpControl {
                shared,
                reported: false,
            },
        )
    }
    fn from_shared(shared: Arc<Shared>) -> Self {
        Self {
            read_cancelled: Box::pin(shared.cancel.clone().cancelled_owned()),
            write_cancelled: Box::pin(shared.cancel.clone().cancelled_owned()),
            read_waiter: shared.wakes.read.waiter(),
            write_waiter: shared.wakes.write.waiter(),
            shared,
        }
    }
    #[cfg(target_os = "linux")]
    pub fn zero_copy_tcp_handle(&self) -> Option<crate::splice::SpliceTcpHandle> {
        let state = self.shared.state();
        if state.socket.as_ref().is_some_and(Socket::supports_splice) {
            Some(crate::splice::SpliceTcpHandle::from_controlled(
                self.shared.clone(),
            ))
        } else {
            None
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.shared.local_addr()
    }
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.shared.peer_addr()
    }
    pub fn original_dst(&self) -> io::Result<SocketAddr> {
        let socket = self.shared.lease().ok_or_else(closed)?;
        socket.original_dst()
    }
    pub fn egress_interface(&self) -> Option<crate::EgressInterface> {
        self.shared.interface()
    }
}
pub(crate) fn closed() -> io::Error {
    // Permanent retirement must not use Interrupted, which I/O helpers retry.
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "TCP channel is cancelled or closed",
    )
}
impl AsyncRead for ControlledTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.read_waiter.publish(cx.waker());
        let waker = std::task::Waker::from(this.shared.wakes.read.clone());
        let mut native = Context::from_waker(&waker);
        if this.read_cancelled.as_mut().poll(&mut native).is_ready() {
            return Poll::Ready(Err(closed()));
        }
        this.shared
            .poll_io(|socket| socket.poll_read(&mut native, buffer))
    }
}
impl AsyncWrite for ControlledTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.write_waiter.publish(cx.waker());
        let waker = std::task::Waker::from(this.shared.wakes.write.clone());
        let mut native = Context::from_waker(&waker);
        if this.write_cancelled.as_mut().poll(&mut native).is_ready() {
            return Poll::Ready(Err(closed()));
        }
        this.shared
            .poll_io(|socket| socket.poll_write(&mut native, bytes))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write_waiter.publish(cx.waker());
        let waker = std::task::Waker::from(this.shared.wakes.write.clone());
        let mut native = Context::from_waker(&waker);
        if this.write_cancelled.as_mut().poll(&mut native).is_ready() {
            return Poll::Ready(Err(closed()));
        }
        this.shared.poll_io(|socket| socket.poll_flush(&mut native))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write_waiter.publish(cx.waker());
        let waker = std::task::Waker::from(this.shared.wakes.write.clone());
        let mut native = Context::from_waker(&waker);
        if this.write_cancelled.as_mut().poll(&mut native).is_ready() {
            return Poll::Ready(Err(closed()));
        }
        this.shared
            .poll_io(|socket| socket.poll_shutdown(&mut native))
    }
}
impl Drop for ControlledTcpStream {
    fn drop(&mut self) {
        self.shared.cancel.cancel();
    }
}
impl TokioSocket {
    pub fn into_controlled(
        self,
        cancel: CancellationToken,
    ) -> Result<(ControlledTcpStream, ControlledTcpControl), Box<Self>> {
        ControlledTcpStream::new(self, cancel)
    }
}

#[cfg(test)]
#[path = "../tests/controlled_tcp/reentry/mod.rs"]
mod reentry_tests;

impl crate::ClientStream for ControlledTcpStream {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        ControlledTcpStream::local_addr(self)
    }
    fn peer_addr(&self) -> io::Result<SocketAddr> {
        ControlledTcpStream::peer_addr(self)
    }
}

impl zero_traits::AsyncSocket for ControlledTcpStream {
    type Error = std::io::Error;
    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        tokio::io::AsyncReadExt::read(self, buf).await
    }
    async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        tokio::io::AsyncWriteExt::write_all(self, buf).await
    }
    async fn shutdown(&mut self) -> std::io::Result<()> {
        tokio::io::AsyncWriteExt::shutdown(self).await
    }
}
