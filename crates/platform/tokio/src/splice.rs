//! Host-safe Linux `splice(2)` zero-copy TCP relay over `ControlledTcpStream`.
//!
//! Never exposes an unguarded `RawFd`: every non-blocking `splice(2)` syscall
//! checks `Shared::cancel` and acquires a synchronous `Shared::lease()` so
//! `ControlledTcpControl::wait_closed` can never race with an in-flight splice.
use crate::{
    contract::{inbound::StreamActivity, stream::BoxStream},
    controlled_carrier::slot::Slot,
    controlled_tcp::{closed, Shared},
    rate_limit::SharedRateLimiter,
    AcceptedTcpStream, ControlledTcpStream, TcpRelayStream, TokioSocket,
};
use std::{
    any::Any,
    future::poll_fn,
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
/// lease/cancellation state and optional `CarrierIo` slot fence.
#[derive(Clone)]
pub struct SpliceTcpHandle {
    shared: Arc<Shared>,
    carrier_slot: Option<Arc<Slot>>,
}

impl SpliceTcpHandle {
    pub(crate) fn from_controlled(shared: Arc<Shared>) -> Self {
        Self {
            shared,
            carrier_slot: None,
        }
    }

    pub(crate) fn with_carrier_slot(mut self, slot: Arc<Slot>) -> Self {
        self.carrier_slot = Some(slot);
        self
    }

    fn check_fences(&self) -> io::Result<()> {
        if let Some(slot) = &self.carrier_slot {
            slot.check_process_endpoint()?;
        }
        if self.shared.cancel.is_cancelled() {
            return Err(closed());
        }
        Ok(())
    }

    async fn splice_to_pipe(&self, pipe_wr: RawFd, len: usize) -> io::Result<usize> {
        self.check_fences()?;
        let waiter = self.shared.wakes.read.waiter();
        tokio::select! {
            biased;
            _ = self.shared.cancel.cancelled() => Err(closed()),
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
        if self.shared.cancel.is_cancelled() {
            return Ok(());
        }
        let waiter = self.shared.wakes.write.waiter();
        let result = poll_fn(|cx| {
            if self.shared.cancel.is_cancelled() {
                return Poll::Ready(Ok(()));
            }
            waiter.publish(cx.waker());
            let waker = Waker::from(self.shared.wakes.write.clone());
            let mut native = Context::from_waker(&waker);
            self.shared.poll_shutdown_write(&mut native)
        })
        .await;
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
    let result = tokio::try_join!(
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
    );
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
