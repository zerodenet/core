//! Standalone guarded metadata UDP socket reusing the per-syscall
//! `sys::UdpSocketState::try_send_outcome_guarded` path so callers implementing
//! `quinn::AsyncUdpSocket` never hold `BoundFdSendGuard` across third-party
//! `EINTR`/`EINVAL` retry loops.
use super::*;
use std::{
    io::IoSliceMut,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::io::Interest;
use tokio_util::sync::ReusableBoxFuture;

/// Platform-specific maximum receive batch size for [`GuardedMetadataUdpSocket`].
pub const BATCH_SIZE: usize = sys::BATCH_SIZE;

/// Non-blocking UDP socket with ECN/PKTINFO/GSO/GRO ancillary support and
/// strict per-syscall `BoundFdSendGuard` enforcement.
pub struct GuardedMetadataUdpSocket {
    inner: tokio::net::UdpSocket,
    state: sys::UdpSocketState,
    egress: Option<crate::EgressInterfaceControl>,
    protection: crate::BoundFdProtection,
}

impl fmt::Debug for GuardedMetadataUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardedMetadataUdpSocket")
            .field("capabilities", &self.capabilities())
            .finish_non_exhaustive()
    }
}

impl GuardedMetadataUdpSocket {
    /// Wrap an already-bound `std::net::UdpSocket` (protected at bind time when
    /// required) with per-syscall `BoundFdSendGuard` protection enforcement.
    ///
    /// Any temporary OS offload capability probe sockets created during
    /// initialization are explicitly closed and reaped before returning.
    pub fn from_std(
        socket: std::net::UdpSocket,
        egress: Option<crate::EgressInterfaceControl>,
        protection: crate::BoundFdProtection,
    ) -> std_io::Result<Self> {
        let mut probes = probes::Probes::new(
            NonZeroUsize::new(1).expect("non-zero probe limit"),
            NonZeroUsize::new(4).expect("non-zero probe attempt limit"),
        );
        probes.begin();
        let state = sys::UdpSocketState::new_with_owned_probes(
            socket2::SockRef::from(&socket),
            &mut probes,
        )?;
        let inner = tokio::net::UdpSocket::from_std(socket)?;
        Ok(Self {
            inner,
            state,
            egress,
            protection,
        })
    }

    pub fn local_addr(&self) -> std_io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    pub fn capabilities(&self) -> MetadataCapabilities {
        MetadataCapabilities {
            transmit_segments: self.state.max_gso_segments(),
            receive_segments: self.state.gro_segments(),
            batch_size: sys::BATCH_SIZE,
            may_fragment: self.state.may_fragment(),
        }
    }

    /// Create an independent writable-readiness poller backed by Tokio's
    /// multi-waiter `UdpSocket::writable()` queue.
    pub fn create_write_poller(self: &Arc<Self>) -> GuardedMetadataWritePoller {
        let socket = self.clone();
        GuardedMetadataWritePoller {
            socket: self.clone(),
            future: Mutex::new(ReusableBoxFuture::new(wait_writable(socket))),
        }
    }

    pub fn try_send(&self, transmit: &MetadataTransmit<'_>) -> std_io::Result<MetadataSendOutcome> {
        self.try_send_detailed(transmit)
            .map_err(|failure| failure.error)
    }

    /// Execute a non-blocking metadata send where each individual `sendmsg`
    /// syscall acquires and immediately releases `BoundFdSendGuard`.
    pub fn try_send_detailed(
        &self,
        transmit: &MetadataTransmit<'_>,
    ) -> Result<MetadataSendOutcome, MetadataSendFailure> {
        io::validate(transmit, self.capabilities()).map_err(MetadataSendFailure::local)?;
        let mut guard_error: Option<std_io::Error> = None;
        let mut acquire_guard =
            || -> std_io::Result<Option<crate::egress::BoundFdSendGuard<'_>>> {
                let result = if let Some(control) = &self.egress {
                    control
                        .guard_bound_fd_send_with_protection(transmit.destination, &self.protection)
                        .map(Some)
                } else {
                    self.protection
                        .verify_unmanaged_send(transmit.destination)
                        .map(|()| None)
                };
                match result {
                    Ok(guard) => Ok(guard),
                    Err(error) => {
                        let kind = error.kind();
                        guard_error = Some(error);
                        Err(std_io::Error::new(kind, "metadata send guard rejected"))
                    }
                }
            };
        // Pre-check protection before `try_io` so a socket that has not yet
        // observed WRITABLE readiness still rejects a rotated/missing protector
        // immediately as a local failure; drop the read guard before entering
        // `try_io` so `sys::UdpSocketState::try_send_outcome_guarded` holds it
        // strictly around each individual syscall.
        if acquire_guard().map(drop).is_err() {
            let local = guard_error
                .take()
                .expect("guard rejection records original local error");
            return Err(MetadataSendFailure::local(local));
        }
        self.inner
            .try_io(Interest::WRITABLE, || {
                self.state.try_send_outcome_guarded(
                    socket2::SockRef::from(&self.inner),
                    transmit,
                    &mut acquire_guard,
                )
            })
            .map_err(|source| match guard_error.take() {
                Some(local) => MetadataSendFailure::local(local),
                None => MetadataSendFailure::native(source),
            })
    }

    pub fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [MetadataReceive],
    ) -> Poll<std_io::Result<usize>> {
        let count = buffers.len().min(sys::BATCH_SIZE);
        if count == 0 || metadata.len() < count {
            return Poll::Ready(Err(std_io::Error::new(
                std_io::ErrorKind::InvalidInput,
                "UDP receive metadata capacity is too small",
            )));
        }
        for _ in 0..32 {
            match self.inner.poll_recv_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
            let mut native_metadata = [MetadataReceive::default(); sys::BATCH_SIZE];
            match self.inner.try_io(Interest::READABLE, || {
                self.state.recv(
                    socket2::SockRef::from(&self.inner),
                    &mut buffers[..count],
                    &mut native_metadata[..count],
                )
            }) {
                Err(error)
                    if error.kind() == std_io::ErrorKind::WouldBlock
                        || crate::is_transient_datagram_io_error(&error) =>
                {
                    continue;
                }
                Err(error) => return Poll::Ready(Err(error)),
                Ok(received) => {
                    metadata[..received].copy_from_slice(&native_metadata[..received]);
                    return Poll::Ready(Ok(received));
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

async fn wait_writable(socket: Arc<GuardedMetadataUdpSocket>) -> std_io::Result<()> {
    socket.inner.writable().await
}

/// Reusable writable-readiness poller for [`GuardedMetadataUdpSocket`].
pub struct GuardedMetadataWritePoller {
    socket: Arc<GuardedMetadataUdpSocket>,
    future: Mutex<ReusableBoxFuture<'static, std_io::Result<()>>>,
}

impl fmt::Debug for GuardedMetadataWritePoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardedMetadataWritePoller")
            .finish_non_exhaustive()
    }
}

impl GuardedMetadataWritePoller {
    pub fn poll_writable(&mut self, cx: &mut Context<'_>) -> Poll<std_io::Result<()>> {
        // Exclusive `&mut self` avoids taking the mutex; the `Mutex` wrapper
        // only supplies `Sync` for `quinn::UdpPoller`.
        let future = self
            .future
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let result = future.poll(cx);
        if result.is_ready() {
            future.set(wait_writable(self.socket.clone()));
        }
        result
    }
}
