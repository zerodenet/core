pub mod net_telemetry;
pub mod owned_process;
#[cfg(any(unix, windows))]
pub mod parent_input;
#[cfg(target_os = "linux")]
pub mod splice;
#[cfg(feature = "native-packet-origin")]
pub use zero_tun::packet_memory;
pub mod contract;
pub mod controlled_icmp;
pub mod rate_limit;
mod tokio_listener;
mod tokio_socket;
pub use tokio_listener::TokioListener;
use tokio_socket::Storage as TcpStorage;
mod controlled_listener;
pub mod device_load;
pub mod file;
pub use controlled_listener::{
    AcceptedCaller, AcceptedOrigin, AcceptedPeerScope, AcceptedResource,
    AcceptedResourceObservation, AcceptedTaskFailureCursor, AcceptedTaskFailureRegistration,
    AcceptedTaskFailureReservation, AcceptedTaskFailureStats, AcceptedTaskFailureView,
    AcceptedTaskFailures, AcceptedTasks, AcceptedTcp, AcceptedTcpCapacityHealth,
    AcceptedTcpCarrierOrigin, AcceptedTcpClaim, AcceptedTcpClosed, AcceptedTcpEvidence,
    AcceptedTcpNativeClosed, AcceptedTcpStream, AcceptedTcpTaskReceiver, AcceptedTcpUsers,
    ControlledTcpListener, ControlledTcpListenerControl, ControlledTcpListenerOwner,
};
pub mod network_statistics;
use std::io;
mod icmp;
mod packet_socket;
pub use icmp::IcmpSocket;
pub use packet_socket::{
    PacketScopeRestoreFailure, PacketSocket, PacketSocketReceiver, PacketSocketSender,
};

use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use zero_traits::{
    AsyncSocket, DatagramSocket as DatagramSocketTrait, DnsResolver, IpAddress, SocketAddress,
    TransportBypassControl,
};

pub mod controlled_carrier;
pub mod controlled_datagram;
#[cfg(windows)]
mod controlled_pipe;
mod controlled_tcp;
mod datagram;
pub use datagram::is_transient_datagram_io_error;
mod original_poll;

// Only for large control futures constructed behind non-inlined boundaries.
// Capture a function pointer (not a function item) in the returned future so
// the enclosing crate emits the poll body. Drop stays with the original caller.
fn local_poll<F: std::future::Future>(future: F) -> impl std::future::Future<Output = F::Output> {
    use std::task::{Context, Poll};
    let poll: fn(std::pin::Pin<&mut F>, &mut Context<'_>) -> Poll<F::Output> = F::poll;
    async move {
        let mut future = std::pin::pin!(future);
        std::future::poll_fn(|cx| poll(future.as_mut(), cx)).await
    }
}

mod original_protocol;
#[cfg(windows)]
mod windows_socket;
#[cfg(windows)]
pub use controlled_pipe::{ControlledPipe, ControlledPipeOwner, PipeClosed, PipeNativeFailures};
pub use controlled_tcp::PendingTcpConnect;
#[cfg(any(unix, windows))]
pub use controlled_tcp::{InboundTargetClosed, InboundTargetNativeOwner, InboundTargetSocketPool};
#[cfg(unix)]
pub use controlled_tcp::{PendingUnixAccept, PendingUnixConnect};
#[cfg(unix)]
mod controlled_unix;
pub use controlled_tcp::{ControlledTcpControl, ControlledTcpStream, TcpCloseSources};
#[cfg(unix)]
pub use controlled_unix::{
    ControlledUnixListener, ControlledUnixListenerOwner, UnixListenerClosed,
};
pub mod dial;
mod network_service;
pub use dial::validate_dial_policy;

mod cpu;
pub use cpu::{cpu_topology, CpuTopology};
mod local_interfaces;
pub use local_interfaces::{default_ipv4_gateway, host_interface_ips};

mod egress;
mod process;
mod socket_protector;
mod system_dns;
use egress::{bind_tcp_to_interface, bind_udp_to_interface, datagram_bind_address};
pub use egress::{
    BoundFdProtection, BoundFdSendGuard, EgressBindingReason, EgressFamilySnapshot,
    EgressInterface, EgressInterfaceControl, EgressReadObservation, EgressRouteLookupStatus,
    EgressSelection, OsDnsGuard, SocketProtectorPin,
};
#[doc(hidden)]
pub use process::proc_net;
pub use process::{
    LocalProcessInfo, LocalProcessLookup, LocalProcessLookupStart, LocalProcessTransport,
};
pub use socket_protector::{RawSocketDescriptor, SocketProtector, SOCKET_PROTECTOR_EFFECTIVE};
pub use system_dns::system_dns_servers;

/// Resolve IP literals and `localhost` statically without invoking OS DNS
/// (`getaddrinfo`). Returns `None` for any general hostname that would require
/// an OS resolver lookup.
pub fn resolve_local_literal_or_localhost(host: &str, port: u16) -> Option<Vec<SocketAddr>> {
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(vec![SocketAddr::new(ip, port)]);
    }
    if trimmed.eq_ignore_ascii_case("localhost") || trimmed.eq_ignore_ascii_case("localhost.") {
        return Some(vec![
            SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port),
            SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), port),
        ]);
    }
    None
}

#[derive(Debug)]
pub struct TokioSocket {
    inner: TcpStorage,
    effective_addresses: Option<(SocketAddr, SocketAddr)>,
    egress_interface: Option<EgressInterface>,
    socket_protector: Option<socket_protector::SocketProtectorHandle>,
    observer: Option<std::sync::Arc<dyn zero_traits::IoObserver>>,
}

#[derive(Debug)]
pub struct TcpConnectError {
    stage: &'static str,
    interface_bound: bool,
    local_addr: Option<SocketAddr>,
    native_closed: bool,
    error: io::Error,
}

impl std::fmt::Display for TcpConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}
impl std::error::Error for TcpConnectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

impl TcpConnectError {
    pub fn stage(&self) -> &'static str {
        self.stage
    }

    pub fn interface_bound(&self) -> bool {
        self.interface_bound
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    /// True only when an explicit OS `close()` confirmed the raw socket was
    /// closed (never inferred from `Drop`).
    pub(crate) fn native_closed(&self) -> bool {
        self.native_closed
    }

    pub fn error(&self) -> &io::Error {
        &self.error
    }

    pub fn into_inner(self) -> io::Error {
        self.error
    }
}

impl TokioSocket {
    pub fn with_observer(
        mut self,
        observer: Option<std::sync::Arc<dyn zero_traits::IoObserver>>,
    ) -> Self {
        if let Some(observer) = &observer {
            observer.stream_boundary();
        }
        self.observer = observer;
        self
    }

    #[cfg(target_os = "linux")]
    pub fn zero_copy_tcp_handle(&self) -> Option<crate::splice::SpliceTcpHandle> {
        self.inner.zero_copy_tcp_handle()
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn poll_splice_to_pipe(
        &self,
        cx: &mut Context<'_>,
        pipe_wr: std::os::fd::RawFd,
        len: usize,
    ) -> Poll<io::Result<usize>> {
        use std::os::fd::AsRawFd;
        let stream = match self.inner.native() {
            Ok(stream) => stream,
            Err(error) => return Poll::Ready(Err(error)),
        };
        loop {
            match stream.poll_read_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    if let Some(observer) = &self.observer {
                        observer.error();
                    }
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(())) => {}
            }
            match stream.try_io(tokio::io::Interest::READABLE, || {
                crate::splice::splice_nonblocking(stream.as_raw_fd(), pipe_wr, len)
            }) {
                Ok(n) => {
                    if let Some(observer) = &self.observer {
                        observer.received(n);
                    }
                    return Poll::Ready(Ok(n));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => {
                    if let Some(observer) = &self.observer {
                        observer.error();
                    }
                    return Poll::Ready(Err(error));
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn poll_splice_from_pipe(
        &self,
        cx: &mut Context<'_>,
        pipe_rd: std::os::fd::RawFd,
        len: usize,
    ) -> Poll<io::Result<usize>> {
        use std::os::fd::AsRawFd;
        let stream = match self.inner.native() {
            Ok(stream) => stream,
            Err(error) => return Poll::Ready(Err(error)),
        };
        loop {
            match stream.poll_write_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    if let Some(observer) = &self.observer {
                        observer.error();
                    }
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(())) => {}
            }
            match stream.try_io(tokio::io::Interest::WRITABLE, || {
                crate::splice::splice_nonblocking(pipe_rd, stream.as_raw_fd(), len)
            }) {
                Ok(n) => {
                    if let Some(observer) = &self.observer {
                        observer.sent(n);
                    }
                    return Poll::Ready(Ok(n));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => {
                    if let Some(observer) = &self.observer {
                        observer.error();
                    }
                    return Poll::Ready(Err(error));
                }
            }
        }
    }

    pub fn new(inner: TcpStream) -> Self {
        Self {
            inner: TcpStorage::Native(inner),
            effective_addresses: None,
            egress_interface: None,
            socket_protector: None,
            observer: None,
        }
    }

    /// Observe control-channel closure without consuming protocol bytes.
    pub async fn peek(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.peek(buf).await
    }

    /// Query netfilter `SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST` for Linux `REDIRECT`
    /// sockets. Returns `io::ErrorKind::Unsupported` on non-Linux platforms.
    pub fn original_dst(&self) -> io::Result<SocketAddr> {
        self.inner.original_dst()
    }

    pub async fn connect(addr: &str) -> io::Result<Self> {
        #[cfg(target_os = "android")]
        {
            Self::connect_literal_or_localhost_guarded(addr, true).await
        }
        #[cfg(not(target_os = "android"))]
        {
            let stream = TcpStream::connect(addr).await?;
            stream.set_nodelay(true)?;
            Ok(Self::new(stream))
        }
    }

    #[cfg_attr(not(any(target_os = "android", test)), allow(dead_code))]
    pub(crate) async fn connect_literal_or_localhost_guarded(
        addr: &str,
        require_protector_for_non_loopback: bool,
    ) -> io::Result<Self> {
        let candidates = resolve_connect_addr_literal_or_localhost(addr)?;
        let mut last_error = None;
        for candidate in candidates {
            if require_protector_for_non_loopback && !candidate.ip().is_loopback() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Android outbound TCP socket requires an installed SocketProtector",
                ));
            }
            match Self::connect_addr_on_with_protector(candidate, None, None).await {
                Ok(stream) => return Ok(stream),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "address resolved to no connectable socket addresses",
            )
        }))
    }

    pub async fn connect_addr(addr: SocketAddr) -> io::Result<Self> {
        Self::connect_addr_on(addr, None).await
    }

    /// Connect while forcing the socket onto a physical egress interface.
    ///
    /// TUN runtimes use this before installing a default route through the
    /// tunnel so Zero's own upstream and direct connections cannot re-enter
    /// the TUN device.
    pub async fn connect_addr_on(
        addr: SocketAddr,
        interface: Option<&EgressInterface>,
    ) -> io::Result<Self> {
        Self::connect_addr_on_with_protector(addr, interface, None).await
    }

    pub async fn connect_addr_on_with_protector(
        addr: SocketAddr,
        interface: Option<&EgressInterface>,
        protector: Option<std::sync::Arc<dyn SocketProtector>>,
    ) -> io::Result<Self> {
        Self::connect_addr_on_with_protector_observed(addr, interface, protector)
            .await
            .map_err(TcpConnectError::into_inner)
    }

    pub async fn connect_addr_on_observed(
        addr: SocketAddr,
        interface: Option<&EgressInterface>,
    ) -> Result<Self, TcpConnectError> {
        Self::connect_addr_on_with_protector_observed(addr, interface, None).await
    }

    pub async fn connect_addr_on_with_protector_observed(
        addr: SocketAddr,
        interface: Option<&EgressInterface>,
        protector: Option<std::sync::Arc<dyn SocketProtector>>,
    ) -> Result<Self, TcpConnectError> {
        #[cfg(target_os = "android")]
        if !addr.ip().is_loopback() && protector.is_none() {
            return Err(TcpConnectError {
                stage: "protect_socket",
                interface_bound: false,
                local_addr: None,
                native_closed: false,
                error: io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Android outbound TCP socket requires an installed SocketProtector",
                ),
            });
        }
        let socket = if addr.is_ipv4() {
            TcpSocket::new_v4()
        } else {
            TcpSocket::new_v6()
        }
        .map_err(|error| TcpConnectError {
            stage: "create_socket",
            interface_bound: false,
            local_addr: None,
            native_closed: false,
            error,
        })?;
        let to_protect =
            socket_protector::tcp_protector(protector.as_deref(), addr, interface.is_some());
        socket_protector::protect_socket_async(&socket, to_protect, None)
            .await
            .map_err(|error| TcpConnectError {
                stage: "protect_socket",
                interface_bound: false,
                local_addr: None,
                native_closed: false,
                error,
            })?;
        let interface = interface.filter(|_| !addr.ip().is_loopback());
        if let Some(interface) = interface {
            bind_tcp_to_interface(&socket, addr, interface).map_err(|error| TcpConnectError {
                stage: "bind_interface",
                interface_bound: false,
                local_addr: socket.local_addr().ok(),
                native_closed: false,
                error,
            })?;
        }
        let interface_bound = interface.is_some();
        let local_addr = socket.local_addr().ok();
        let stream = socket
            .connect(addr)
            .await
            .map_err(|error| TcpConnectError {
                stage: "connect_socket",
                interface_bound,
                local_addr,
                native_closed: false,
                error,
            })?;
        let local_addr = stream.local_addr().ok();
        stream.set_nodelay(true).map_err(|error| TcpConnectError {
            stage: "configure_socket",
            interface_bound,
            local_addr,
            native_closed: false,
            error,
        })?;
        Ok(Self {
            inner: TcpStorage::Native(stream),
            effective_addresses: None,
            egress_interface: interface.cloned(),
            socket_protector: if to_protect.is_some() {
                protector.map(socket_protector::SocketProtectorHandle::new)
            } else {
                None
            },
            observer: None,
        })
    }

    /// Native-only extraction. A controlled accepted view is returned intact;
    /// its original descriptor/control never escapes the listener's entry.
    pub fn into_inner(self) -> Result<TcpStream, Box<Self>> {
        match self.inner {
            TcpStorage::Native(inner) => Ok(inner),
            inner => Err(Box::new(Self { inner, ..self })),
        }
    }
    /// Pure view adaptation, without getters, cloning, binding or close rights.
    pub fn from_accepted(io: AcceptedTcpStream) -> Self {
        Self {
            inner: TcpStorage::Accepted(Box::new(io)),
            effective_addresses: None,
            egress_interface: None,
            socket_protector: None,
            observer: None,
        }
    }
    pub(crate) fn is_controlled(&self) -> bool {
        matches!(self.inner, TcpStorage::Accepted(_))
    }

    /// Addresses supplied by an explicitly enabled listener prelude.
    pub fn set_effective_addresses(&mut self, source: SocketAddr, destination: SocketAddr) {
        self.effective_addresses = Some((source, destination));
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        if let Some((_, destination)) = self.effective_addresses {
            return Ok(destination);
        }
        self.inner.local_addr()
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        if let Some((source, _)) = self.effective_addresses {
            return Ok(source);
        }
        self.inner.peer_addr()
    }

    /// Physical interface selected when this outbound socket was created.
    /// Transport layers that open companion sockets must preserve it.
    pub fn egress_interface(&self) -> Option<&EgressInterface> {
        self.egress_interface.as_ref()
    }

    /// Outbound socket protector captured when this socket was created.
    /// Transport layers that open companion sockets must preserve it.
    pub fn socket_protector(&self) -> Option<std::sync::Arc<dyn SocketProtector>> {
        self.socket_protector
            .clone()
            .map(socket_protector::SocketProtectorHandle::into_arc)
    }
}

impl AsyncSocket for TokioSocket {
    type Error = io::Error;

    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        tokio::io::AsyncReadExt::read(self, buf).await
    }

    async fn write_all(&mut self, buf: &[u8]) -> Result<(), Self::Error> {
        tokio::io::AsyncWriteExt::write_all(self, buf).await
    }

    async fn shutdown(&mut self) -> Result<(), Self::Error> {
        tokio::io::AsyncWriteExt::shutdown(self).await
    }
}

impl AsyncRead for TokioSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Some(observer) = &self.observer {
            match &result {
                Poll::Ready(Ok(())) => observer.received(buf.filled().len() - before),
                Poll::Ready(Err(_)) => observer.error(),
                Poll::Pending => {}
            }
        }
        result
    }
}

impl AsyncWrite for TokioSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Some(observer) = &self.observer {
            match &result {
                Poll::Ready(Ok(size)) => observer.sent(*size),
                Poll::Ready(Err(_)) => observer.error(),
                Poll::Pending => {}
            }
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Debug)]
pub struct PrefixedSocket {
    prefix: Vec<u8>,
    offset: usize,
    inner: TokioSocket,
}

impl PrefixedSocket {
    pub fn from_prefix(inner: TokioSocket, prefix: Vec<u8>) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }

    pub fn from_byte(inner: TokioSocket, first: u8) -> Self {
        Self::from_prefix(inner, vec![first])
    }
}

impl ClientStream for PrefixedSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.inner.peer_addr()
    }
}

impl AsyncSocket for PrefixedSocket {
    type Error = io::Error;

    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        if self.offset < self.prefix.len() {
            let available = self.prefix.len() - self.offset;
            let to_copy = available.min(buf.len());
            buf[..to_copy].copy_from_slice(&self.prefix[self.offset..self.offset + to_copy]);
            self.offset += to_copy;
            return Ok(to_copy);
        }

        AsyncSocket::read(&mut self.inner, buf).await
    }

    async fn write_all(&mut self, buf: &[u8]) -> Result<(), Self::Error> {
        AsyncSocket::write_all(&mut self.inner, buf).await
    }

    async fn shutdown(&mut self) -> Result<(), Self::Error> {
        AsyncSocket::shutdown(&mut self.inner).await
    }
}

impl AsyncRead for PrefixedSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let available = self.prefix.len() - self.offset;
            let to_copy = available.min(buf.remaining());
            if to_copy > 0 {
                let start = self.offset;
                let end = start + to_copy;
                buf.put_slice(&self.prefix[start..end]);
                self.offset = end;
            }
            return Poll::Ready(Ok(()));
        }

        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedSocket {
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

#[derive(Debug, Default, Clone, Copy)]
pub struct TokioResolver;

#[cfg_attr(not(any(target_os = "android", test)), allow(dead_code))]
pub(crate) fn resolve_bind_addr_literal_or_localhost(
    addr: &str,
    denied_message: &'static str,
) -> io::Result<Vec<SocketAddr>> {
    if let Ok(literal) = addr.parse::<SocketAddr>() {
        return Ok(vec![literal]);
    }
    let (host, port) = addr.rsplit_once(':').ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket address requires host:port",
        )
    })?;
    let port = port
        .parse::<u16>()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    resolve_local_literal_or_localhost(host, port)
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, denied_message))
}

#[cfg_attr(not(any(target_os = "android", test)), allow(dead_code))]
pub(crate) fn resolve_connect_addr_literal_or_localhost(addr: &str) -> io::Result<Vec<SocketAddr>> {
    resolve_bind_addr_literal_or_localhost(
        addr,
        "Android TokioSocket::connect forbids unprotected OS DNS; pass a resolved SocketAddr with SocketProtector",
    )
}

#[cfg_attr(not(any(target_os = "android", test)), allow(dead_code))]
pub(crate) fn resolve_literal_or_localhost_ips(domain: &str) -> io::Result<Vec<IpAddress>> {
    resolve_local_literal_or_localhost(domain, 0)
        .map(|addresses| {
            addresses
                .into_iter()
                .map(|addr| ip_addr_to_ip(addr.ip()))
                .collect()
        })
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TokioResolver OS DNS is disabled on Android; configure an explicit protected upstream DNS server",
            )
        })
}

impl DnsResolver for TokioResolver {
    type Error = io::Error;

    async fn resolve(&self, domain: &str) -> Result<Vec<IpAddress>, Self::Error> {
        #[cfg(target_os = "android")]
        {
            resolve_literal_or_localhost_ips(domain)
        }
        #[cfg(not(target_os = "android"))]
        {
            let mut resolved = Vec::new();

            for addr in tokio::net::lookup_host((domain, 0)).await? {
                resolved.push(ip_addr_to_ip(addr.ip()));
            }

            Ok(resolved)
        }
    }
}

pub fn socket_addr_to_ip(addr: SocketAddr) -> IpAddress {
    ip_addr_to_ip(addr.ip())
}

pub fn socket_addr_to_socket_address(addr: SocketAddr) -> SocketAddress {
    SocketAddress::new(socket_addr_to_ip(addr), addr.port())
}

pub fn socket_address_to_socket_addr(addr: SocketAddress) -> SocketAddr {
    socket_addr_from_ip(addr.ip, addr.port)
}

fn ip_addr_to_ip(addr: IpAddr) -> IpAddress {
    match addr {
        IpAddr::V4(addr) => IpAddress::V4(addr.octets()),
        IpAddr::V6(addr) => IpAddress::V6(addr.octets()),
    }
}

pub async fn relay_bidirectional(
    mut left: TokioSocket,
    mut right: TokioSocket,
) -> io::Result<(u64, u64)> {
    // Keep the original accepted view/control relationship through relay.
    // As before, this low-level helper bypasses the facade's optional observer.
    copy_bidirectional(&mut left.inner, &mut right.inner).await
}

#[derive(Debug)]
pub struct TokioDatagramSocket {
    inner: UdpSocket,
    egress_interface: Option<EgressInterface>,
    egress_control: Option<EgressInterfaceControl>,
    bound_protector: Option<socket_protector::SocketProtectorHandle>,
    protected_at_bind: bool,
    observer: Option<std::sync::Arc<dyn zero_traits::IoObserver>>,
}

impl TokioDatagramSocket {
    pub(crate) fn bound_protector(&self) -> Option<&socket_protector::SocketProtectorHandle> {
        self.bound_protector.as_ref()
    }
    pub(crate) fn is_protected_at_bind(&self) -> bool {
        self.protected_at_bind || self.bound_protector.is_some()
    }
    pub fn with_observer(
        mut self,
        observer: Option<std::sync::Arc<dyn zero_traits::IoObserver>>,
    ) -> Self {
        self.set_observer(observer);
        self
    }

    /// Attach observation after the unique socket has entered its actual owner.
    /// A callback panic must not move/drop that owner's original descriptor.
    pub fn set_observer(&mut self, observer: Option<std::sync::Arc<dyn zero_traits::IoObserver>>) {
        if let Some(observer) = &observer {
            observer.datagram_boundary();
        }
        self.observer = observer;
    }

    pub async fn bind(addr: &str) -> io::Result<Self> {
        #[cfg(target_os = "android")]
        {
            Self::bind_literal_or_localhost_guarded(addr).await
        }
        #[cfg(not(target_os = "android"))]
        {
            UdpSocket::bind(addr).await.map(|inner| Self {
                inner,
                egress_interface: None,
                egress_control: None,
                bound_protector: None,
                protected_at_bind: false,
                observer: None,
            })
        }
    }

    #[cfg_attr(not(any(target_os = "android", test)), allow(dead_code))]
    pub(crate) async fn bind_literal_or_localhost_guarded(addr: &str) -> io::Result<Self> {
        let candidates = resolve_bind_addr_literal_or_localhost(
            addr,
            "Android TokioDatagramSocket::bind forbids unprotected OS DNS; pass an IP literal, localhost, or use bind_addr",
        )?;
        let mut last_error = None;
        for candidate in candidates {
            match Self::bind_addr(candidate).await {
                Ok(socket) => return Ok(socket),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP bind address resolved to no socket addresses",
            )
        }))
    }

    pub async fn bind_addr(addr: SocketAddr) -> io::Result<Self> {
        UdpSocket::bind(addr).await.map(|inner| Self {
            inner,
            egress_interface: None,
            egress_control: None,
            bound_protector: None,
            protected_at_bind: false,
            observer: None,
        })
    }

    /// Bind a datagram socket and force its packets onto a physical egress
    /// interface when one is selected by the active TUN route transaction.
    pub async fn bind_addr_on(
        addr: SocketAddr,
        interface: Option<&EgressInterface>,
    ) -> io::Result<Self> {
        Self::bind_addr_on_with_protector(addr, interface, None).await
    }

    pub async fn bind_addr_on_with_protector(
        addr: SocketAddr,
        interface: Option<&EgressInterface>,
        protector: Option<&dyn SocketProtector>,
    ) -> io::Result<Self> {
        if interface.is_none() && protector.is_none() {
            return Self::bind_addr(addr).await;
        }
        let socket = socket_protector::new_udp_socket(addr)?;
        socket_protector::protect_socket_async(&socket, protector, None).await?;
        let (socket, bound) = socket_protector::bind_udp_socket(socket, addr, false, None)?;
        if let Some(interface) = interface {
            bind_udp_to_interface(&socket, bound, interface)?;
        }
        socket.set_nonblocking(true)?;
        let protected_at_bind = socket_protector::SOCKET_PROTECTOR_EFFECTIVE && protector.is_some();
        UdpSocket::from_std(socket).map(|inner| Self {
            inner,
            egress_interface: interface.cloned(),
            egress_control: None,
            bound_protector: None,
            protected_at_bind,
            observer: None,
        })
    }

    /// Bind a datagram socket for a specific peer, applying the physical
    /// egress only for non-loopback traffic.
    pub async fn bind_for_peer_on(
        peer: SocketAddr,
        interface: Option<&EgressInterface>,
    ) -> io::Result<Self> {
        Self::bind_for_peer_on_with_port_and_protector(peer, interface, None, None).await
    }

    pub async fn bind_for_peer_on_with_protector(
        peer: SocketAddr,
        interface: Option<&EgressInterface>,
        protector: Option<&dyn SocketProtector>,
    ) -> io::Result<Self> {
        Self::bind_for_peer_on_with_port_and_protector(peer, interface, None, protector).await
    }

    /// Bind for a peer while attempting to retain a caller-owned UDP source
    /// port. Address conflicts fall back to an ephemeral port; interface
    /// binding failures remain fatal.
    pub async fn bind_for_peer_on_with_port(
        peer: SocketAddr,
        interface: Option<&EgressInterface>,
        preferred_port: Option<u16>,
    ) -> io::Result<Self> {
        Self::bind_for_peer_on_with_port_and_protector(peer, interface, preferred_port, None).await
    }

    pub async fn bind_for_peer_on_with_port_and_protector(
        peer: SocketAddr,
        interface: Option<&EgressInterface>,
        preferred_port: Option<u16>,
        protector: Option<&dyn SocketProtector>,
    ) -> io::Result<Self> {
        let egress_interface = interface.filter(|_| !peer.ip().is_loopback()).cloned();
        let socket =
            bind_std_datagram_socket_for_peer_async(peer, interface, preferred_port, protector)
                .await?;
        let protected_at_bind = socket_protector::SOCKET_PROTECTOR_EFFECTIVE && protector.is_some();
        UdpSocket::from_std(socket).map(|inner| Self {
            inner,
            egress_interface,
            egress_control: None,
            bound_protector: None,
            protected_at_bind,
            observer: None,
        })
    }

    /// Bind for `peer` using a prepared `EgressSelection` and retain
    /// `egress_control` plus the bound `SocketProtector` handle so every
    /// subsequent non-blocking send re-verifies protection under the
    /// protector-transition gate.
    pub async fn bind_for_peer_on_selection(
        peer: SocketAddr,
        selection: &EgressSelection,
        egress_control: Option<&EgressInterfaceControl>,
        preferred_port: Option<u16>,
    ) -> io::Result<Self> {
        selection.ensure_connectable()?;
        let egress_interface = selection
            .interface()
            .filter(|_| !peer.ip().is_loopback())
            .cloned();
        let bound_protector = selection
            .socket_protector_handle()
            .filter(|_| socket_protector::SOCKET_PROTECTOR_EFFECTIVE);
        let protector_ref = selection.socket_protector_ref();
        let socket = bind_std_datagram_socket_for_peer_async(
            peer,
            selection.interface(),
            preferred_port,
            protector_ref,
        )
        .await?;
        let protected_at_bind =
            socket_protector::SOCKET_PROTECTOR_EFFECTIVE && protector_ref.is_some();
        UdpSocket::from_std(socket).map(|inner| Self {
            inner,
            egress_interface,
            egress_control: egress_control.cloned(),
            bound_protector,
            protected_at_bind,
            observer: None,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    pub fn egress_interface(&self) -> Option<&EgressInterface> {
        self.egress_interface.as_ref()
    }

    pub async fn recv_from_addr(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let result = self.inner.recv_from(buf).await;
        if let Some(observer) = &self.observer {
            match &result {
                Ok((size, _)) => observer.received_datagram(*size),
                Err(_) => observer.error(),
            }
        }
        result
    }

    pub async fn send_to_addr(&self, buf: &[u8], addr: SocketAddr) -> io::Result<usize> {
        std::future::poll_fn(|cx| self.poll_send_to_addr(cx, buf, addr)).await
    }
}

/// Create a non-blocking standard UDP socket suitable for Tokio or QUIC and
/// bind it to the selected physical egress for `peer`.
pub fn bind_std_datagram_socket_for_peer(
    peer: SocketAddr,
    interface: Option<&EgressInterface>,
) -> io::Result<std::net::UdpSocket> {
    bind_std_datagram_socket_for_peer_with_port_and_protector(peer, interface, None, None)
}

pub fn bind_std_datagram_socket_for_peer_with_protector(
    peer: SocketAddr,
    interface: Option<&EgressInterface>,
    protector: Option<&dyn SocketProtector>,
) -> io::Result<std::net::UdpSocket> {
    bind_std_datagram_socket_for_peer_with_port_and_protector(peer, interface, None, protector)
}

pub fn bind_std_datagram_socket_for_peer_with_port(
    peer: SocketAddr,
    interface: Option<&EgressInterface>,
    preferred_port: Option<u16>,
) -> io::Result<std::net::UdpSocket> {
    bind_std_datagram_socket_for_peer_with_port_and_protector(peer, interface, preferred_port, None)
}

pub fn bind_std_datagram_socket_for_peer_with_port_and_protector(
    peer: SocketAddr,
    interface: Option<&EgressInterface>,
    preferred_port: Option<u16>,
    protector: Option<&dyn SocketProtector>,
) -> io::Result<std::net::UdpSocket> {
    let local = datagram_source(peer, interface, preferred_port, protector)?;
    let (socket, bound) =
        socket_protector::create_and_bind_udp_socket(local, false, preferred_port, protector)?;
    finish_std_datagram(socket, bound, peer, interface)
}

/// Await protection of the same native UDP descriptor before binding it.
pub async fn bind_std_datagram_socket_for_peer_async(
    peer: SocketAddr,
    interface: Option<&EgressInterface>,
    preferred_port: Option<u16>,
    protector: Option<&dyn SocketProtector>,
) -> io::Result<std::net::UdpSocket> {
    let local = datagram_source(peer, interface, preferred_port, protector)?;
    let socket = socket_protector::new_udp_socket(local)?;
    socket_protector::protect_socket_async(&socket, protector, None).await?;
    let (socket, bound) = socket_protector::bind_udp_socket(socket, local, false, preferred_port)?;
    finish_std_datagram(socket, bound, peer, interface)
}

fn datagram_source(
    peer: SocketAddr,
    interface: Option<&EgressInterface>,
    preferred_port: Option<u16>,
    _protector: Option<&dyn SocketProtector>,
) -> io::Result<SocketAddr> {
    #[cfg(target_os = "android")]
    if !peer.ip().is_loopback() && _protector.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Android outbound UDP socket requires an installed SocketProtector",
        ));
    }
    let mut local = datagram_bind_address(peer, interface)?;
    local.set_port(preferred_port.unwrap_or(0));
    Ok(local)
}

fn finish_std_datagram(
    socket: std::net::UdpSocket,
    bound: SocketAddr,
    peer: SocketAddr,
    interface: Option<&EgressInterface>,
) -> io::Result<std::net::UdpSocket> {
    if let Some(interface) = interface.filter(|_| !peer.ip().is_loopback()) {
        bind_udp_to_interface(&socket, bound, interface)?;
    }
    socket.set_nonblocking(true)?;
    Ok(socket)
}

impl DatagramSocketTrait for TokioDatagramSocket {
    type Error = io::Error;

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, IpAddress, u16), Self::Error> {
        let (read, addr) = self.recv_from_addr(buf).await?;
        Ok((read, ip_addr_to_ip(addr.ip()), addr.port()))
    }

    async fn send_to(&self, buf: &[u8], addr: IpAddress, port: u16) -> Result<(), Self::Error> {
        self.send_to_addr(buf, socket_addr_from_ip(addr, port))
            .await
            .map(|_| ())
    }
}

fn socket_addr_from_ip(ip: IpAddress, port: u16) -> SocketAddr {
    match ip {
        IpAddress::V4(bytes) => SocketAddr::new(IpAddr::V4(bytes.into()), port),
        IpAddress::V6(bytes) => SocketAddr::new(IpAddr::V6(bytes.into()), port),
    }
}

// ── ClientStream & TcpRelayStream ──

/// Authenticated application settings negotiated by a carrier handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationSettings {
    pub protocol: Vec<u8>,
    pub peer: Vec<u8>,
}

/// A bidirectional client stream with address and authenticated carrier metadata.
pub trait ClientStream:
    AsyncSocket<Error = io::Error> + AsyncRead + AsyncWrite + Send + Sync + Unpin
{
    fn application_settings(&self) -> Option<&ApplicationSettings> {
        None
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "ClientStream: local_addr not available",
        ))
    }

    /// The remote (peer) socket address, if available.
    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "ClientStream: peer_addr not available",
        ))
    }
}

impl ClientStream for TokioSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.local_addr()
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.peer_addr()
    }
}

/// Type-erased bidirectional relay stream.
///
/// Wraps any `AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static` stream
/// behind a `Box<dyn>` so callers can return different concrete stream types
/// from the same function.
pub struct TcpRelayStream {
    inner: Box<dyn RelayIo>,
    application_settings: Option<ApplicationSettings>,
    local_addr: Option<SocketAddr>,
    peer_addr: Option<SocketAddr>,
    transport_bypass_control: Option<TransportBypassControl>,
    // The concrete erased IO allocation is freed before its original credit.
    _boxing: Option<zero_traits::packet_metadata::PacketMetadataCredit>,
}

trait RelayIo: AsyncRead + AsyncWrite + Send + Sync + Unpin {
    #[cfg(target_os = "linux")]
    fn zero_copy_tcp_handle(&self) -> Option<crate::splice::SpliceTcpHandle>;
}

impl<T> RelayIo for T
where
    T: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static,
{
    #[cfg(target_os = "linux")]
    fn zero_copy_tcp_handle(&self) -> Option<crate::splice::SpliceTcpHandle> {
        crate::splice::resolve_from_any(self)
    }
}

impl TcpRelayStream {
    #[cfg(target_os = "linux")]
    pub fn zero_copy_tcp_handle(&self) -> Option<crate::splice::SpliceTcpHandle> {
        self.inner.zero_copy_tcp_handle()
    }
    pub fn with_application_settings(mut self, settings: Option<ApplicationSettings>) -> Self {
        self.application_settings = settings;
        self
    }
    pub fn application_settings(&self) -> Option<&ApplicationSettings> {
        self.application_settings.as_ref()
    }

    pub fn from_client<S: ClientStream + 'static>(stream: S) -> Self {
        let application_settings = stream.application_settings().cloned();
        let local_addr = stream.local_addr().ok();
        let peer_addr = stream.peer_addr().ok();
        let transport_bypass_control = stream.transport_bypass_control();
        Self {
            inner: Box::new(stream),
            application_settings,
            local_addr,
            peer_addr,
            transport_bypass_control,
            _boxing: None,
        }
    }

    /// Same erased ClientStream allocation, prepaid by its actual Host. The
    /// returned error preserves the exact original value and unspent credit.
    pub fn from_client_prepaid<S: ClientStream + 'static>(
        stream: S,
        credit: zero_traits::packet_metadata::PacketMetadataCredit,
    ) -> Result<
        Self,
        (
            zero_traits::packet_metadata::PacketMemoryError,
            S,
            zero_traits::packet_metadata::PacketMetadataCredit,
        ),
    > {
        let needed = zero_traits::packet_metadata::PacketMetadataLayout::boxed::<S>();
        let paid = credit.layout();
        if paid.allocations() < needed.allocations() || paid.bytes() < needed.bytes() {
            return Err((
                zero_traits::packet_metadata::PacketMemoryError::Capacity,
                stream,
                credit,
            ));
        }
        let mut original = Self::from_client(stream);
        original._boxing = Some(credit);
        Ok(original)
    }

    pub fn new<S>(stream: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static,
    {
        Self {
            inner: Box::new(stream),
            application_settings: None,
            local_addr: None,
            peer_addr: None,
            transport_bypass_control: None,
            _boxing: None,
        }
    }

    pub fn with_local_addr<S>(stream: S, addr: SocketAddr) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static,
    {
        Self {
            inner: Box::new(stream),
            application_settings: None,
            local_addr: Some(addr),
            peer_addr: None,
            transport_bypass_control: None,
            _boxing: None,
        }
    }

    pub fn with_transport_bypass_control<S>(stream: S, control: TransportBypassControl) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static,
    {
        Self {
            inner: Box::new(stream),
            application_settings: None,
            local_addr: None,
            peer_addr: None,
            transport_bypass_control: Some(control),
            _boxing: None,
        }
    }
}

impl From<TokioSocket> for TcpRelayStream {
    fn from(socket: TokioSocket) -> Self {
        Self::from_client(socket)
    }
}

impl ClientStream for TcpRelayStream {
    fn application_settings(&self) -> Option<&ApplicationSettings> {
        self.application_settings.as_ref()
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.local_addr
            .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "local_addr not available"))
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.peer_addr
            .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "peer_addr not available"))
    }
}

impl AsyncSocket for TcpRelayStream {
    type Error = io::Error;

    fn transport_bypass_control(&self) -> Option<TransportBypassControl> {
        self.transport_bypass_control.clone()
    }

    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        AsyncReadExt::read(&mut self.inner, buf).await
    }

    async fn write_all(&mut self, buf: &[u8]) -> Result<(), Self::Error> {
        AsyncWriteExt::write_all(&mut self.inner, buf).await?;
        AsyncWriteExt::flush(&mut self.inner).await
    }

    async fn shutdown(&mut self) -> Result<(), Self::Error> {
        AsyncWriteExt::shutdown(&mut self.inner).await
    }
}

impl AsyncRead for TcpRelayStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TcpRelayStream {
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

/// Carrier established by relay prefix hops, consumed by the final-hop transport builder.
pub struct RelayCarrier {
    pub stream: TcpRelayStream,
    pub server: String,
    pub port: u16,
}

// ── TransportConnector trait ──

/// Establishes transport-layer connections over raw TCP sockets.
///
/// Protocol crates implement this to wrap a connected [`TokioSocket`] with
/// their transport (TLS, WebSocket, gRPC, H2, etc.).  Callers inject the
/// transport configuration at construction time and call
/// [`TransportConnector::connect`] for each socket.
#[allow(async_fn_in_trait)]
pub trait TransportConnector: Send + Sync {
    /// The concrete bidirectional stream type, e.g. [`TcpRelayStream`].
    type Stream;

    /// Wrap `socket` with the transport layer and return a stream
    /// connected to `server:port`.
    async fn connect(
        &self,
        socket: TokioSocket,
        server: &str,
        port: u16,
    ) -> io::Result<Self::Stream>;
}

/// Resolves a host and establishes a raw TCP connection.
///
/// Used by connection pools and protocol handlers to obtain connected
/// [`TokioSocket`]s for further transport wrapping.
#[allow(async_fn_in_trait)]
pub trait TcpConnector: Send + Sync {
    /// Resolve `host` and connect to `host:port`, returning a connected socket.
    async fn connect(&self, host: &str, port: u16) -> io::Result<TokioSocket>;
}

// ── Cross-crate trait impls ──

/// Bounded asynchronous sender retaining its actual reservation across polls.
pub use tokio_util::sync::PollSender;

mod local_stream;
pub use local_stream::{OriginalLocalStream, OriginalLocalStreamClosed};

/// Declared read/write journal originals; no protocol persistence policy.
pub mod journal;

#[cfg(test)]
#[path = "../tests/egress/android_guards.rs"]
mod android_guards_tests;
