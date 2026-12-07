use super::*;
use std::{io::IoSliceMut, task::Context};
use tokio::io::Interest;
impl MetadataDatagramTx {
    pub fn try_send(&self, transmit: &MetadataTransmit<'_>) -> std_io::Result<MetadataSendOutcome> {
        self.try_send_detailed(transmit)
            .map_err(|failure| failure.error)
    }
    /// Preserve the original failure origin for adapters whose native-error
    /// disposition differs from local authorization/admission rejection.
    pub fn try_send_detailed(
        &self,
        transmit: &MetadataTransmit<'_>,
    ) -> Result<MetadataSendOutcome, MetadataSendFailure> {
        self.shared.check().map_err(MetadataSendFailure::local)?;
        if self
            .shared
            .outbound_peer
            .is_some_and(|peer| peer != transmit.destination)
        {
            return Err(MetadataSendFailure::local(std_io::Error::new(
                std_io::ErrorKind::PermissionDenied,
                "metadata destination is outside its original grant",
            )));
        }
        // This bounds callers inside or waiting for the native gate, not the
        // number of long-lived TX views. There is no outside waiting queue.
        let _admission = self.shared.sends.try_acquire().map_err(|_| {
            MetadataSendFailure::local(std_io::Error::new(
                std_io::ErrorKind::WouldBlock,
                "UDP native send call capacity exhausted",
            ))
        })?;
        validate(transmit, self.shared.capabilities()).map_err(MetadataSendFailure::local)?;
        let (result, observer) = send_native(&self.shared, transmit);
        observation::send(observer, &result, transmit.segment_size);
        result
    }
}
fn send_native(
    shared: &Shared,
    transmit: &MetadataTransmit<'_>,
) -> (
    Result<MetadataSendOutcome, MetadataSendFailure>,
    super::super::observation::Observer,
) {
    let _defer = shared.pollers.defer();
    let native = shared.socket.entry.lock();
    if let Err(error) = shared.check() {
        return (Err(MetadataSendFailure::local(error)), None);
    }
    let NativeHandleState::Live(socket) = &*native else {
        return (
            Err(MetadataSendFailure::local(super::super::io::unavailable(
                &native,
            ))),
            None,
        );
    };
    let mut guard_error: Option<std_io::Error> = None;
    let mut acquire_guard = || -> std_io::Result<Option<crate::egress::BoundFdSendGuard<'_>>> {
        let result = if let Some(control) = &shared.egress {
            control
                .guard_bound_fd_send(transmit.destination, shared.socket.bound_protector())
                .map(Some)
        } else if cfg!(target_os = "android")
            && !transmit.destination.ip().is_loopback()
            && !shared.socket.is_protected_at_bind()
        {
            Err(std_io::Error::new(
                std_io::ErrorKind::PermissionDenied,
                "Android metadata UDP listener FD requires SocketProtector for non-loopback send",
            ))
        } else {
            Ok(None)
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
    // Pre-check protection before `try_io` so a socket that has not yet observed
    // WRITABLE readiness still rejects a rotated/missing protector immediately
    // as a local failure; drop the read guard before entering `try_io` so
    // `msg::send_outcome` holds it strictly around each individual syscall.
    if acquire_guard().map(drop).is_err() {
        let local = guard_error
            .take()
            .expect("guard rejection records original local error");
        return (Err(MetadataSendFailure::local(local)), None);
    }
    let result = socket
        .inner
        .try_io(Interest::WRITABLE, || {
            shared.state.try_send_outcome_guarded(
                socket2::SockRef::from(&socket.inner),
                transmit,
                &mut acquire_guard,
            )
        })
        .map_err(|source| match guard_error.take() {
            Some(local) => MetadataSendFailure::local(local),
            None => MetadataSendFailure::native(source),
        });
    (result, socket.observer.clone())
}

pub(super) fn validate(
    transmit: &MetadataTransmit<'_>,
    caps: MetadataCapabilities,
) -> std_io::Result<()> {
    if let Some(size) = transmit.segment_size {
        if size == 0 || size > u16::MAX as usize {
            return Err(std_io::Error::new(
                std_io::ErrorKind::InvalidInput,
                "invalid native UDP segment size",
            ));
        }
        if transmit.contents.len().div_ceil(size).max(1) > caps.transmit_segments {
            return Err(std_io::Error::new(
                std_io::ErrorKind::Unsupported,
                "UDP segment count exceeds actual native capability",
            ));
        }
    }
    Ok(())
}
impl MetadataDatagramRx {
    pub fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [MetadataReceive],
    ) -> Poll<std_io::Result<usize>> {
        if self
            .registration
            .prepare(cx, &self.shared.socket.entry.retired)
        {
            return Poll::Ready(self.shared.check().map(|()| 0));
        }
        if buffers.is_empty() || metadata.len() < buffers.len().min(sys::BATCH_SIZE) {
            return Poll::Ready(Err(std_io::Error::new(
                std_io::ErrorKind::InvalidInput,
                "UDP receive metadata capacity is too small",
            )));
        }
        let waker = self.registration.waker();
        let mut internal = Context::from_waker(&waker);
        let (result, observer) = recv_native(&self.shared, &mut internal, buffers, metadata);
        observation::receive(observer, &result, metadata);
        result
    }
}
fn recv_native(
    shared: &Shared,
    internal: &mut Context<'_>,
    buffers: &mut [IoSliceMut<'_>],
    metadata: &mut [MetadataReceive],
) -> (
    Poll<std_io::Result<usize>>,
    super::super::observation::Observer,
) {
    let _defer = shared.pollers.defer();
    let native = shared.socket.entry.lock();
    if let Err(error) = shared.check() {
        return (Poll::Ready(Err(error)), None);
    }
    let NativeHandleState::Live(socket) = &*native else {
        return (
            Poll::Ready(Err(super::super::io::unavailable(&native))),
            None,
        );
    };
    let result = loop {
        match socket.inner.poll_recv_ready(internal) {
            Poll::Pending => break Poll::Pending,
            Poll::Ready(Err(error)) => break Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        let mut native_metadata = [MetadataReceive::default(); sys::BATCH_SIZE];
        let count = buffers.len().min(sys::BATCH_SIZE);
        match socket.inner.try_io(Interest::READABLE, || {
            shared.state.recv(
                socket2::SockRef::from(&socket.inner),
                &mut buffers[..count],
                &mut native_metadata[..count],
            )
        }) {
            Err(error) if error.kind() == std_io::ErrorKind::WouldBlock => continue,
            Err(error) => break Poll::Ready(Err(error)),
            Ok(count) => {
                metadata[..count].copy_from_slice(&native_metadata[..count]);
                break Poll::Ready(Ok(count));
            }
        }
    };
    (result, socket.observer.clone())
}
