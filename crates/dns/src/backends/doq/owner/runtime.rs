//! Quinn's opaque driver futures are registered rather than detached. Runtime
//! holds a Weak owner so EndpointRef/driver/runtime cannot create an owner cycle.
use super::{EndpointOwner, Status};
use quinn::{AsyncTimer, AsyncUdpSocket, Runtime, UdpPoller};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Weak},
    task::{Context, Poll},
};

pub(super) struct OwnedRuntime {
    pub(super) owner: Weak<EndpointOwner>,
    pub(super) status: Arc<Status>,
    pub(super) egress: Option<zero_platform_tokio::EgressInterfaceControl>,
    pub(super) protection: zero_platform_tokio::BoundFdProtection,
}
impl std::fmt::Debug for OwnedRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsQuinnRuntime").finish_non_exhaustive()
    }
}
impl Runtime for OwnedRuntime {
    fn new_timer(&self, at: std::time::Instant) -> Pin<Box<dyn AsyncTimer>> {
        quinn::TokioRuntime.new_timer(at)
    }
    fn now(&self) -> std::time::Instant {
        quinn::TokioRuntime.now()
    }
    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        match self.owner.upgrade() {
            Some(owner) => {
                if let Err(source) = owner.spawn(future) {
                    self.status.record(source);
                }
            }
            None => self.status.record(io::Error::new(
                io::ErrorKind::NotConnected,
                "DoQ runtime lost its registered endpoint owner",
            )),
        }
    }
    fn wrap_udp_socket(&self, socket: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        let inner =
            zero_platform_tokio::controlled_datagram::metadata::GuardedMetadataUdpSocket::from_std(
                socket,
                self.egress.clone(),
                self.protection.clone(),
            )?;
        Ok(Arc::new(RecordedSocket {
            inner: Arc::new(inner),
            status: self.status.clone(),
        }))
    }
}
struct RecordedSocket {
    inner: Arc<zero_platform_tokio::controlled_datagram::metadata::GuardedMetadataUdpSocket>,
    status: Arc<Status>,
}
impl std::fmt::Debug for RecordedSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsQuinnSocket").finish_non_exhaustive()
    }
}
impl AsyncUdpSocket for RecordedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(RecordedPoller {
            inner: self.inner.create_write_poller(),
            status: self.status.clone(),
        })
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        use zero_platform_tokio::controlled_datagram::metadata::{
            DatagramEcn, MetadataSendErrorOrigin, MetadataTransmit,
        };
        let message = MetadataTransmit {
            destination: transmit.destination,
            contents: transmit.contents,
            source_ip: transmit.src_ip,
            ecn: transmit.ecn.map(|ecn| match ecn {
                quinn::udp::EcnCodepoint::Ect0 => DatagramEcn::Ect0,
                quinn::udp::EcnCodepoint::Ect1 => DatagramEcn::Ect1,
                quinn::udp::EcnCodepoint::Ce => DatagramEcn::Ce,
            }),
            segment_size: transmit.segment_size,
        };
        match self.inner.try_send_detailed(&message) {
            Ok(_) => Ok(()),
            Err(failure)
                if failure.origin == MetadataSendErrorOrigin::Native
                    && failure.error.kind() != io::ErrorKind::WouldBlock
                    && failure.error.raw_os_error().is_some() =>
            {
                tracing::warn!(error = %failure.error, "DoQ native UDP send dropped");
                Ok(())
            }
            Err(failure) => {
                if failure.error.kind() == io::ErrorKind::WouldBlock {
                    Err(failure.error)
                } else {
                    Err(self.status.io_error(failure.error))
                }
            }
        }
    }
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        use zero_platform_tokio::controlled_datagram::metadata::{
            DatagramEcn, MetadataReceive, BATCH_SIZE,
        };
        let count = bufs.len().min(meta.len()).min(BATCH_SIZE);
        if count == 0 {
            return Poll::Ready(Err(self.status.io_error(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DoQ metadata receive capacity is too small",
            ))));
        }
        let mut neutral = [MetadataReceive::default(); BATCH_SIZE];
        for _ in 0..32 {
            match self
                .inner
                .poll_recv(cx, &mut bufs[..count], &mut neutral[..count])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error))
                    if zero_platform_tokio::is_transient_datagram_io_error(&error) =>
                {
                    tracing::debug!(
                        error = %error,
                        "DoQ native UDP receive transient error dropped"
                    );
                }
                Poll::Ready(Err(source)) => {
                    return Poll::Ready(Err(self.status.io_error(source)));
                }
                Poll::Ready(Ok(received)) => {
                    for (target, source) in meta.iter_mut().zip(neutral).take(received) {
                        *target = quinn::udp::RecvMeta {
                            addr: source.source,
                            dst_ip: source.destination_ip,
                            len: source.len,
                            stride: source.stride,
                            ecn: source.ecn.map(|ecn| match ecn {
                                DatagramEcn::Ect0 => quinn::udp::EcnCodepoint::Ect0,
                                DatagramEcn::Ect1 => quinn::udp::EcnCodepoint::Ect1,
                                DatagramEcn::Ce => quinn::udp::EcnCodepoint::Ce,
                            }),
                        };
                    }
                    return Poll::Ready(Ok(received));
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.inner.capabilities().transmit_segments
    }
    fn max_receive_segments(&self) -> usize {
        self.inner.capabilities().receive_segments
    }
    fn may_fragment(&self) -> bool {
        self.inner.capabilities().may_fragment
    }
}
struct RecordedPoller {
    inner: zero_platform_tokio::controlled_datagram::metadata::GuardedMetadataWritePoller,
    status: Arc<Status>,
}
impl std::fmt::Debug for RecordedPoller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsQuinnPoller").finish_non_exhaustive()
    }
}
impl UdpPoller for RecordedPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.inner
            .poll_writable(cx)
            .map(|result| result.map_err(|source| this.status.io_error(source)))
    }
}
