//! Host-safe Linux `splice(2)` zero-copy TCP relay over `ControlledTcpStream`.
//!
//! Never exposes an unguarded `RawFd`: every non-blocking `splice(2)` syscall
//! checks `Shared::cancel` and acquires a synchronous `Shared::lease()` so
//! `ControlledTcpControl::wait_closed` can never race with an in-flight splice.
use crate::{
    contract::{inbound::StreamActivity, stream::BoxStream, CancellationToken},
    controlled_carrier::slot::Slot,
    controlled_tcp::{closed, Shared},
    rate_limit::SharedRateLimiter,
    AcceptedTcpStream, ControlledTcpStream, TcpRelayStream, TokioSocket,
};
use std::{
    any::Any,
    future::{poll_fn, Future},
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    task::{Context, Poll, Waker},
};

const SPLICE_CHUNK_BYTES: usize = 64 * 1024;

#[cfg(any(test, feature = "test-support"))]
static SPLICE_RELAY_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(any(test, feature = "test-support"))]
static SPLICE_BYTES_TOTAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Number of Linux `splice(2)` bidirectional relays that successfully moved at
/// least one byte through the kernel zero-copy pipe path.
#[cfg(any(test, feature = "test-support"))]
pub fn splice_relay_count() -> u64 {
    SPLICE_RELAY_COUNT.load(Ordering::Relaxed)
}

/// Total payload bytes transferred through Linux `splice(2)` relays.
#[cfg(any(test, feature = "test-support"))]
pub fn splice_bytes_total() -> u64 {
    SPLICE_BYTES_TOTAL.load(Ordering::Relaxed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpliceSide {
    Left,
    Right,
}

#[derive(Debug)]
pub enum SpliceError {
    /// Kernel or socket type rejected `splice(2)` (`EINVAL` / `ENOSYS`) before
    /// any payload bytes were moved; callers should fall back to userspace copy.
    Unsupported,
    Io {
        side: SpliceSide,
        error: io::Error,
    },
}

/// Opaque host-owned zero-copy TCP handle bound to the original `ControlledTcpStream`
/// lease/cancellation state, optional `CarrierIo` slot fence, and any attached
/// transparent component-lease revocation tokens.
#[derive(Clone)]
pub struct SpliceTcpHandle {
    shared: Arc<Shared>,
    carrier_slot: Option<Arc<Slot>>,
    revocation_tokens: Vec<CancellationToken>,
}

impl SpliceTcpHandle {
    pub(crate) fn from_controlled(shared: Arc<Shared>) -> Self {
        Self {
            shared,
            carrier_slot: None,
            revocation_tokens: Vec::new(),
        }
    }

    pub(crate) fn with_carrier_slot(mut self, slot: Arc<Slot>) -> Self {
        self.carrier_slot = Some(slot);
        self
    }

    /// Attach host-owned revocation/cancellation tokens from a transparent
    /// wrapper (such as a transferred component user lease) so in-flight
    /// `splice(2)` operations abort immediately on revocation.
    pub fn with_revocation_tokens(
        mut self,
        tokens: impl IntoIterator<Item = CancellationToken>,
    ) -> Self {
        self.revocation_tokens.extend(tokens);
        self
    }

    fn retired_error() -> io::Error {
        io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "component resource retired",
        )
    }

    fn is_revoked(&self) -> bool {
        self.revocation_tokens
            .iter()
            .any(CancellationToken::is_cancelled)
    }

    fn check_fences(&self) -> io::Result<()> {
        if let Some(slot) = &self.carrier_slot {
            slot.check_process_endpoint()?;
        }
        if self.shared.cancel.is_cancelled() {
            return Err(closed());
        }
        if self.is_revoked() {
            return Err(Self::retired_error());
        }
        Ok(())
    }

    async fn wait_revoked(&self) {
        if self.revocation_tokens.is_empty() {
            std::future::pending::<()>().await;
        }
        let mut waits: Vec<_> = self
            .revocation_tokens
            .iter()
            .cloned()
            .map(|token| Box::pin(token.cancelled_owned()))
            .collect();
        poll_fn(|cx| {
            for wait in &mut waits {
                if wait.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(());
                }
            }
            Poll::Pending
        })
        .await;
    }

    async fn splice_to_pipe(&self, pipe_wr: RawFd, len: usize) -> io::Result<usize> {
        self.check_fences()?;
        let waiter = self.shared.wakes.read.waiter();
        tokio::select! {
            biased;
            _ = self.shared.cancel.cancelled() => Err(closed()),
            _ = self.wait_revoked() => Err(Self::retired_error()),
            result = poll_fn(|cx| {
                if let Err(error) = self.check_fences() {
                    return Poll::Ready(Err(error));
                }
                waiter.publish(cx.waker());
                let waker = Waker::from(self.shared.wakes.read.clone());
                let mut native = Context::from_waker(&waker);
                self.shared.poll_splice_to_pipe(&mut native, pipe_wr, len)
            }) => result,
        }
    }

    async fn splice_from_pipe(&self, pipe_rd: RawFd, len: usize) -> io::Result<usize> {
        self.check_fences()?;
        let waiter = self.shared.wakes.write.waiter();
        tokio::select! {
            biased;
            _ = self.shared.cancel.cancelled() => Err(closed()),
            _ = self.wait_revoked() => Err(Self::retired_error()),
            result = poll_fn(|cx| {
                if let Err(error) = self.check_fences() {
                    return Poll::Ready(Err(error));
                }
                waiter.publish(cx.waker());
                let waker = Waker::from(self.shared.wakes.write.clone());
                let mut native = Context::from_waker(&waker);
                self.shared.poll_splice_from_pipe(&mut native, pipe_rd, len)
            }) => result,
        }
    }

    async fn shutdown_write(&self) -> io::Result<()> {
        if self.is_revoked() {
            return Err(Self::retired_error());
        }
        if self.shared.cancel.is_cancelled() {
            return Ok(());
        }
        let waiter = self.shared.wakes.write.waiter();
        let result = tokio::select! {
            biased;
            _ = self.wait_revoked() => Err(Self::retired_error()),
            result = poll_fn(|cx| {
                if self.is_revoked() {
                    return Poll::Ready(Err(Self::retired_error()));
                }
                if self.shared.cancel.is_cancelled() {
                    return Poll::Ready(Ok(()));
                }
                waiter.publish(cx.waker());
                let waker = Waker::from(self.shared.wakes.write.clone());
                let mut native = Context::from_waker(&waker);
                self.shared.poll_shutdown_write(&mut native)
            }) => result,
        };
        match result {
            Ok(()) => Ok(()),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotConnected | io::ErrorKind::BrokenPipe
                ) =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
}

/// Resolve a zero-copy handle from any transparent platform-owned TCP wrapper.
/// Wrapped TLS / protocol streams automatically yield `None`.
pub fn resolve_from_any(stream: &dyn Any) -> Option<SpliceTcpHandle> {
    if let Some(s) = stream.downcast_ref::<ControlledTcpStream>() {
        return s.zero_copy_tcp_handle();
    }
    if let Some(s) = stream.downcast_ref::<AcceptedTcpStream>() {
        return s.zero_copy_tcp_handle();
    }
    if let Some(s) = stream.downcast_ref::<TokioSocket>() {
        return s.zero_copy_tcp_handle();
    }
    if let Some(s) = stream.downcast_ref::<TcpRelayStream>() {
        return s.zero_copy_tcp_handle();
    }
    if let Some(s) = stream.downcast_ref::<crate::controlled_carrier::CarrierIo>() {
        return s.zero_copy_tcp_handle();
    }
    if let Some(s) = stream.downcast_ref::<BoxStream>() {
        return s.as_ref().get_ref().zero_copy_tcp_handle();
    }
    None
}

/// RAII non-blocking `O_CLOEXEC` kernel pipe closed automatically on return or cancel.
struct SplicePipe {
    read: OwnedFd,
    write: OwnedFd,
}

impl SplicePipe {
    fn new() -> io::Result<Self> {
        let mut fds: [libc::c_int; 2] = [0; 2];
        // SAFETY: `fds` is a valid 2-element array for `pipe2`.
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `pipe2` returned 0, transferring ownership of both fresh descriptors.
        let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        Ok(Self { read, write })
    }
}

pub(crate) fn splice_nonblocking(fd_in: RawFd, fd_out: RawFd, len: usize) -> io::Result<usize> {
    loop {
        // SAFETY: Both descriptors are live for the duration of the synchronous
        // `SocketLease` (and RAII `SplicePipe`), and null offsets are valid for sockets/pipes.
        let rc = unsafe {
            libc::splice(
                fd_in,
                std::ptr::null_mut(),
                fd_out,
                std::ptr::null_mut(),
                len,
                libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
            )
        };
        if rc >= 0 {
            return Ok(rc as usize);
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(error);
    }
}

fn is_splice_unsupported(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS))
}

/// Bidirectional zero-copy `splice(2)` relay with byte accounting, idle-activity
/// updates, and optional rate-limiter throttling.
pub async fn splice_bidirectional_metered_throttled<F1, F2>(
    left: SpliceTcpHandle,
    right: SpliceTcpHandle,
    left_to_right: F1,
    right_to_left: F2,
    upload_limiter: Option<SharedRateLimiter>,
    download_limiter: Option<SharedRateLimiter>,
    activity: Option<StreamActivity>,
) -> Result<(u64, u64), SpliceError>
where
    F1: FnMut(u64),
    F2: FnMut(u64),
{
    left.check_fences().map_err(|error| SpliceError::Io {
        side: SpliceSide::Left,
        error,
    })?;
    right.check_fences().map_err(|error| SpliceError::Io {
        side: SpliceSide::Right,
        error,
    })?;

    let pipe_lr = SplicePipe::new().map_err(|error| {
        if is_splice_unsupported(&error) {
            SpliceError::Unsupported
        } else {
            SpliceError::Io {
                side: SpliceSide::Left,
                error,
            }
        }
    })?;
    let pipe_rl = SplicePipe::new().map_err(|error| {
        if is_splice_unsupported(&error) {
            SpliceError::Unsupported
        } else {
            SpliceError::Io {
                side: SpliceSide::Right,
                error,
            }
        }
    })?;

    let any_bytes_moved = AtomicBool::new(false);
    // Keep observing both sides' component revocation tokens across the entire
    // bidirectional relay lifetime (including after one direction reaches EOF
    // or while either direction is paused in rate-limiter backpressure).
    let result = tokio::select! {
        biased;
        _ = left.wait_revoked() => Err(SpliceError::Io {
            side: SpliceSide::Left,
            error: SpliceTcpHandle::retired_error(),
        }),
        _ = right.wait_revoked() => Err(SpliceError::Io {
            side: SpliceSide::Right,
            error: SpliceTcpHandle::retired_error(),
        }),
        result = async {
            tokio::try_join!(
                splice_one_way(
                    &left,
                    &right,
                    pipe_lr,
                    SpliceSide::Left,
                    SpliceSide::Right,
                    left_to_right,
                    upload_limiter,
                    activity.as_ref(),
                    &any_bytes_moved,
                ),
                splice_one_way(
                    &right,
                    &left,
                    pipe_rl,
                    SpliceSide::Right,
                    SpliceSide::Left,
                    right_to_left,
                    download_limiter,
                    activity.as_ref(),
                    &any_bytes_moved,
                ),
            )
        } => result,
    };
    #[cfg(any(test, feature = "test-support"))]
    if any_bytes_moved.load(Ordering::Acquire) {
        SPLICE_RELAY_COUNT.fetch_add(1, Ordering::Relaxed);
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn splice_one_way<F>(
    src: &SpliceTcpHandle,
    dst: &SpliceTcpHandle,
    pipe: SplicePipe,
    src_side: SpliceSide,
    dst_side: SpliceSide,
    mut on_bytes: F,
    limiter: Option<SharedRateLimiter>,
    activity: Option<&StreamActivity>,
    any_bytes_moved: &AtomicBool,
) -> Result<u64, SpliceError>
where
    F: FnMut(u64),
{
    let mut total = 0_u64;
    let pipe_wr = pipe.write.as_raw_fd();
    let pipe_rd = pipe.read.as_raw_fd();

    loop {
        let pulled = match src.splice_to_pipe(pipe_wr, SPLICE_CHUNK_BYTES).await {
            Ok(n) => n,
            Err(error)
                if total == 0
                    && !any_bytes_moved.load(Ordering::Acquire)
                    && is_splice_unsupported(&error) =>
            {
                return Err(SpliceError::Unsupported);
            }
            Err(error) => {
                return Err(SpliceError::Io {
                    side: src_side,
                    error,
                });
            }
        };

        if pulled == 0 {
            dst.shutdown_write()
                .await
                .map_err(|error| SpliceError::Io {
                    side: dst_side,
                    error,
                })?;
            return Ok(total);
        }
        any_bytes_moved.store(true, Ordering::Release);

        if let Some(limiter) = limiter.as_ref() {
            limiter.throttle(pulled).await;
        }

        let mut remaining = pulled;
        while remaining > 0 {
            let written = dst
                .splice_from_pipe(pipe_rd, remaining)
                .await
                .map_err(|error| SpliceError::Io {
                    side: dst_side,
                    error,
                })?;
            if written == 0 {
                return Err(SpliceError::Io {
                    side: dst_side,
                    error: io::Error::new(
                        io::ErrorKind::WriteZero,
                        "splice to destination wrote zero bytes",
                    ),
                });
            }
            remaining -= written;
            total = total.saturating_add(written as u64);
            #[cfg(any(test, feature = "test-support"))]
            SPLICE_BYTES_TOTAL.fetch_add(written as u64, Ordering::Relaxed);
            on_bytes(written as u64);
            if let Some(activity) = activity {
                activity.touch();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };

    #[tokio::test]
    async fn splice_handle_revocation_token_aborts_inflight_relay() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let accept = tokio::spawn(async move {
            let (left_peer, _) = listener.accept().await.unwrap();
            let (right_peer, _) = listener.accept().await.unwrap();
            (left_peer, right_peer)
        });

        let c1 = TcpStream::connect(addr).await.unwrap();
        let c2 = TcpStream::connect(addr).await.unwrap();
        let (mut left_peer, mut right_peer) = accept.await.unwrap();

        let (left, _left_ctl) =
            ControlledTcpStream::new(TokioSocket::new(c1), CancellationToken::new())
                .expect("wrap left controlled tcp");
        let (right, _right_ctl) =
            ControlledTcpStream::new(TokioSocket::new(c2), CancellationToken::new())
                .expect("wrap right controlled tcp");

        let revoked = CancellationToken::new();
        let left_handle = left.zero_copy_tcp_handle().expect("left splice handle");
        let right_handle = right
            .zero_copy_tcp_handle()
            .expect("right splice handle")
            .with_revocation_tokens([revoked.child_token()]);

        let relay = tokio::spawn(async move {
            splice_bidirectional_metered_throttled(
                left_handle,
                right_handle,
                |_| {},
                |_| {},
                None,
                None,
                None,
            )
            .await
        });

        // Synchronize on a real relayed byte so we know splice is actively running.
        left_peer.write_all(b"p").await.unwrap();
        let mut ping = [0_u8; 1];
        right_peer.read_exact(&mut ping).await.unwrap();
        assert_eq!(&ping, b"p");
        assert!(!relay.is_finished(), "relay must remain live before revoke");

        revoked.cancel();

        let result = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .expect("revoked splice must abort promptly")
            .expect("splice task must not panic");

        match result {
            Err(SpliceError::Io {
                side: SpliceSide::Right,
                error,
            }) => {
                assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
            }
            other => panic!("expected Right ConnectionAborted on revocation, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn splice_handle_revocation_token_aborts_after_peer_half_close_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let accept = tokio::spawn(async move {
            let (left_peer, _) = listener.accept().await.unwrap();
            let (right_peer, _) = listener.accept().await.unwrap();
            (left_peer, right_peer)
        });

        let c1 = TcpStream::connect(addr).await.unwrap();
        let c2 = TcpStream::connect(addr).await.unwrap();
        let (mut left_peer, mut right_peer) = accept.await.unwrap();

        let (left, _left_ctl) =
            ControlledTcpStream::new(TokioSocket::new(c1), CancellationToken::new())
                .expect("wrap left controlled tcp");
        let (right, _right_ctl) =
            ControlledTcpStream::new(TokioSocket::new(c2), CancellationToken::new())
                .expect("wrap right controlled tcp");

        let revoked = CancellationToken::new();
        let left_handle = left.zero_copy_tcp_handle().expect("left splice handle");
        let right_handle = right
            .zero_copy_tcp_handle()
            .expect("right splice handle")
            .with_revocation_tokens([revoked.child_token()]);

        let relay = tokio::spawn(async move {
            splice_bidirectional_metered_throttled(
                left_handle,
                right_handle,
                |_| {},
                |_| {},
                None,
                None,
                None,
            )
            .await
        });

        // Keep left_peer write half completely open; close right_peer write half
        // and synchronize on left_peer observing the forwarded TCP FIN (read == 0).
        right_peer.shutdown().await.unwrap();
        let mut eof_buf = [0_u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(2), left_peer.read(&mut eof_buf))
            .await
            .expect("left peer must receive forwarded FIN promptly")
            .unwrap();
        assert_eq!(n, 0, "expected real FIN/EOF forwarded from right_peer");
        assert!(
            !relay.is_finished(),
            "relay must stay alive while left->right half remains open"
        );

        revoked.cancel();

        let result = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .expect("revocation after right->left EOF must still abort relay promptly")
            .expect("splice task must not panic");

        match result {
            Err(SpliceError::Io {
                side: SpliceSide::Right,
                error,
            }) => {
                assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
            }
            other => {
                panic!("expected Right ConnectionAborted on post-EOF revocation, got {other:?}")
            }
        }
    }
}
