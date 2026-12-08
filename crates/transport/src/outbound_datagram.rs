use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use zero_platform_tokio::{EgressInterfaceControl, TokioDatagramSocket};

/// Owned future returned by the runtime node resolver bridge.
pub type OutboundHostResolveFuture =
    Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'static>>;

/// Runtime bridge used by UDP/QUIC carriers to resolve their node endpoint
/// without reaching around the configured DNS subsystem.
pub trait OutboundHostResolver: Send + Sync + std::fmt::Debug {
    fn resolve(&self, host: String, port: u16) -> OutboundHostResolveFuture;
}

/// Runtime-owned factory for every external UDP/QUIC socket.
///
/// The control handle and node resolver are read when a socket is created, so
/// route and DNS reconciliation affect new flows without mutating established
/// sockets.
#[derive(Clone, Debug)]
pub struct OutboundDatagramSocketFactory {
    egress: EgressInterfaceControl,
    final_mask: crate::finalmask::Profile,
    resolver: Option<Arc<dyn OutboundHostResolver>>,
    relay: Option<RelayFactory>,
    hopping: Option<crate::datagram_hop::Profile>,
    observer: Option<Arc<dyn zero_traits::IoObserver>>,
}

impl OutboundDatagramSocketFactory {
    pub fn with_observer(mut self, observer: Option<Arc<dyn zero_traits::IoObserver>>) -> Self {
        self.observer = observer;
        self
    }

    pub fn with_final_mask(mut self, profile: crate::finalmask::Profile) -> Self {
        self.final_mask = profile;
        self
    }
    pub fn final_mask(&self) -> &crate::finalmask::Profile {
        &self.final_mask
    }

    pub fn new(egress: EgressInterfaceControl) -> Self {
        Self {
            egress,
            final_mask: Default::default(),
            resolver: None,
            relay: None,
            hopping: None,
            observer: None,
        }
    }

    pub fn with_host_resolver(mut self, resolver: Arc<dyn OutboundHostResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    pub async fn resolve_server_addresses(
        &self,
        host: &str,
        port: u16,
    ) -> io::Result<Vec<SocketAddr>> {
        if let Ok(address) = host.parse::<std::net::IpAddr>() {
            return Ok(vec![SocketAddr::new(address, port)]);
        }
        let resolver = self.resolver.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("node host `{host}` requires the runtime DNS resolver"),
            )
        })?;
        let addresses = resolver.resolve(host.to_owned(), port).await?;
        let mut deduplicated = Vec::with_capacity(addresses.len());
        for address in addresses {
            if !deduplicated.contains(&address) {
                deduplicated.push(address);
            }
        }
        if deduplicated.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("node host `{host}` resolved to no addresses"),
            ));
        }
        Ok(deduplicated)
    }

    pub fn egress_for(&self, peer: SocketAddr) -> Option<zero_platform_tokio::EgressInterface> {
        self.egress.current_for_peer(peer)
    }

    pub fn select_egress(&self, peer: SocketAddr) -> zero_platform_tokio::EgressSelection {
        self.egress.select_for_peer(peer)
    }

    pub fn egress_generation(&self) -> u64 {
        self.egress.generation()
    }

    pub fn socket_protector(&self) -> Option<Arc<dyn zero_platform_tokio::SocketProtector>> {
        self.egress.socket_protector()
    }

    pub fn bind_std(&self, peer: SocketAddr) -> io::Result<std::net::UdpSocket> {
        let selection = self.egress.select_for_peer(peer);
        self.bind_std_with_selection(peer, &selection)
    }

    pub fn bind_std_with_selection(
        &self,
        peer: SocketAddr,
        selection: &zero_platform_tokio::EgressSelection,
    ) -> io::Result<std::net::UdpSocket> {
        self.require_direct()?;
        selection.ensure_connectable()?;
        let protector = selection.socket_protector();
        zero_platform_tokio::bind_std_datagram_socket_for_peer_with_protector(
            peer,
            selection.interface(),
            protector.as_deref(),
        )
    }

    /// Use the caller's already-installed finite original owner. This narrow
    /// root-wire path cannot silently bypass relay, hopping or UDP transforms.
    pub fn bind_owned(
        &self,
        owner: &mut zero_platform_tokio::controlled_datagram::ControlledDatagramOwner,
        peer: SocketAddr,
        policy: &zero_traits::DialPolicy,
        expected_generation: u64,
    ) -> Result<
        zero_platform_tokio::controlled_datagram::ControlledDatagramSocket,
        zero_platform_tokio::controlled_datagram::DatagramAcquisitionError,
    > {
        use zero_platform_tokio::controlled_datagram::{
            AcquisitionOutcome, DatagramAcquisitionError,
        };
        let no_native = |source: io::Error| {
            DatagramAcquisitionError::unverified(
                None,
                AcquisitionOutcome::KnownNoNative,
                Arc::new(source),
            )
        };
        self.require_direct().map_err(no_native)?;
        if self.hopping.is_some() || !self.final_mask.udp().is_empty() {
            return Err(no_native(io::Error::new(
                io::ErrorKind::Unsupported,
                "owned UDP wire does not grant hopping or UDP transforms",
            )));
        }
        let selection = self
            .egress
            .select_for_peer_with_policy(peer, policy)
            .map_err(no_native)?;
        if selection.generation() != expected_generation
            || self.egress.generation() != expected_generation
        {
            return Err(no_native(io::Error::new(
                io::ErrorKind::Interrupted,
                "owned UDP wire binding belongs to a stale physical egress generation",
            )));
        }
        let mut socket =
            owner.acquire_with_egress(peer, None, policy, &selection, Some(&self.egress))?;
        let failure = if self.egress.generation() != expected_generation {
            Some(io::Error::new(
                io::ErrorKind::Interrupted,
                "physical egress changed during owned UDP acquisition",
            ))
        } else {
            socket.set_observer(self.observer.clone()).err()
        };
        if let Some(source) = failure {
            let outcome = match socket.close() {
                Ok(closed) => AcquisitionOutcome::Closed(closed),
                Err(_) => AcquisitionOutcome::Unknown(socket.reservation()),
            };
            return Err(DatagramAcquisitionError::unverified(
                Some(socket.reservation()),
                outcome,
                Arc::new(source),
            ));
        }
        Ok(socket)
    }

    pub async fn bind_tokio(&self, peer: SocketAddr) -> io::Result<TokioDatagramSocket> {
        self.require_direct()?;
        let selection = self.egress.select_for_peer(peer);
        selection.ensure_connectable()?;
        TokioDatagramSocket::bind_for_peer_on_selection(peer, &selection, Some(&self.egress), None)
            .await
            .map(|socket| socket.with_observer(self.observer.clone()))
    }

    pub async fn bind_tokio_preserving_port(
        &self,
        peer: SocketAddr,
        preferred_port: Option<u16>,
    ) -> io::Result<TokioDatagramSocket> {
        self.require_direct()?;
        let selection = self.egress.select_for_peer(peer);
        selection.ensure_connectable()?;
        TokioDatagramSocket::bind_for_peer_on_selection(
            peer,
            &selection,
            Some(&self.egress),
            preferred_port,
        )
        .await
        .map(|socket| socket.with_observer(self.observer.clone()))
    }
}

#[derive(Clone)]
struct RelayFactory(crate::datagram_relay::ConnectFn);
impl std::fmt::Debug for RelayFactory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PreparedDatagramRelay")
    }
}
impl OutboundDatagramSocketFactory {
    pub fn with_relay(mut self, open: crate::datagram_relay::ConnectFn) -> Self {
        self.relay = Some(RelayFactory(open));
        self
    }
    pub fn with_hopping(mut self, profile: Option<crate::datagram_hop::Profile>) -> Self {
        self.hopping = profile;
        self
    }
    pub fn is_relay(&self) -> bool {
        self.relay.is_some()
    }
    pub async fn open_socket(
        &self,
        peer: SocketAddr,
    ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        let selection = self.egress.select_for_peer(peer);
        self.open_socket_with_selection(peer, &selection).await
    }
    pub async fn open_socket_with_selection(
        &self,
        peer: SocketAddr,
        selection: &zero_platform_tokio::EgressSelection,
    ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        if let Some(hopping) = &self.hopping {
            return hopping.open_with_selection(self.clone(), peer, Some(selection));
        }
        if let Some(relay) = &self.relay {
            return crate::datagram_relay::socket_observed(
                (relay.0)(peer).await?,
                peer,
                self.observer.clone(),
            );
        }
        self.open_native_socket_with_selection(peer, selection)
    }
    pub(crate) fn open_native_socket(
        &self,
        peer: SocketAddr,
    ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        let selection = self.egress.select_for_peer(peer);
        self.open_native_socket_with_selection(peer, &selection)
    }
    pub(crate) fn open_native_socket_with_selection(
        &self,
        peer: SocketAddr,
        selection: &zero_platform_tokio::EgressSelection,
    ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        let protection = selection.bound_fd_protection();
        let std_socket = self.bind_std_with_selection(peer, selection)?;
        let inner =
            zero_platform_tokio::controlled_datagram::metadata::GuardedMetadataUdpSocket::from_std(
                std_socket,
                Some(self.egress.clone()),
                protection,
            )?;
        let observer = self.observer.clone();
        if let Some(observer) = &observer {
            observer.datagram_boundary();
        }
        Ok(Arc::new(GuardedAsyncUdpSocket {
            inner: Arc::new(inner),
            observer,
        }))
    }
    fn require_direct(&self) -> io::Result<()> {
        if self.is_relay() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "native UDP socket cannot bypass a configured datagram relay",
            ));
        }
        Ok(())
    }
}

#[derive(Debug)]
struct GuardedAsyncUdpSocket {
    inner: Arc<zero_platform_tokio::controlled_datagram::metadata::GuardedMetadataUdpSocket>,
    observer: Option<Arc<dyn zero_traits::IoObserver>>,
}

#[derive(Debug)]
struct GuardedUdpPoller(
    zero_platform_tokio::controlled_datagram::metadata::GuardedMetadataWritePoller,
);

impl quinn::UdpPoller for GuardedUdpPoller {
    fn poll_writable(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context,
    ) -> std::task::Poll<io::Result<()>> {
        self.get_mut().0.poll_writable(cx)
    }
}

impl quinn::AsyncUdpSocket for GuardedAsyncUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(GuardedUdpPoller(self.inner.create_write_poller()))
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
            Ok(outcome) => {
                if let Some(observer) = &self.observer {
                    let stride = transmit.segment_size.map(|size| size.max(1));
                    let mut remaining = outcome.bytes;
                    for _ in 0..outcome.datagrams {
                        let bytes = stride.map_or(remaining, |stride| remaining.min(stride));
                        observer.sent_datagram(bytes);
                        remaining -= bytes;
                    }
                }
                Ok(())
            }
            Err(failure)
                if failure.origin == MetadataSendErrorOrigin::Native
                    && failure.error.kind() != io::ErrorKind::WouldBlock
                    && failure.error.raw_os_error().is_some() =>
            {
                if let Some(observer) = &self.observer {
                    observer.error();
                }
                tracing::warn!(
                    error = %failure.error,
                    "guarded native Quinn UDP send dropped"
                );
                Ok(())
            }
            Err(failure) => {
                if failure.error.kind() != io::ErrorKind::WouldBlock {
                    if let Some(observer) = &self.observer {
                        observer.error();
                    }
                }
                Err(failure.error)
            }
        }
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<io::Result<usize>> {
        use std::task::Poll;
        use zero_platform_tokio::controlled_datagram::metadata::{
            DatagramEcn, MetadataReceive, BATCH_SIZE,
        };
        let count = bufs.len().min(meta.len()).min(BATCH_SIZE);
        if count == 0 {
            if let Some(observer) = &self.observer {
                observer.error();
            }
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Quinn metadata receive capacity is too small",
            )));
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
                    if let Some(observer) = &self.observer {
                        observer.error();
                    }
                    tracing::debug!(
                        error = %error,
                        "guarded native Quinn UDP receive transient error dropped"
                    );
                }
                Poll::Ready(Err(error)) => {
                    if error.kind() != io::ErrorKind::WouldBlock {
                        if let Some(observer) = &self.observer {
                            observer.error();
                        }
                    }
                    return Poll::Ready(Err(error));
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
                    if let Some(observer) = &self.observer {
                        for item in meta.iter().take(received) {
                            let mut remaining = item.len;
                            loop {
                                let bytes = if item.stride == 0 {
                                    remaining
                                } else {
                                    remaining.min(item.stride)
                                };
                                observer.received_datagram(bytes);
                                remaining -= bytes;
                                if remaining == 0 {
                                    break;
                                }
                            }
                        }
                    }
                    return Poll::Ready(Ok(received));
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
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
