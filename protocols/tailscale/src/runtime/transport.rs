//! Host-owned network and task spawning traits for [`TailscaleNode`](super::TailscaleNode).
//!
//! All TCP, TLS, UDP, and background-task resources are injected by the host
//! runtime so `tailscale::runtime` never opens raw OS sockets or calls
//! `tokio::spawn` directly.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};

/// Supertrait for bidirectional async streams carried by [`BoxNodeStream`].
pub trait NodeStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T> NodeStream for T where T: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

/// Type-erased async bidirectional stream returned by [`NodeTransport`].
pub type BoxNodeStream = Pin<Box<dyn NodeStream>>;

/// Type-erased `Send` future used in object-safe transport traits.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Host-owned UDP datagram socket shared by WireGuard, Disco, and STUN.
pub trait NodeUdpSocket: Send + Sync + 'static {
    /// Returns the local socket address bound by this UDP socket.
    fn local_addr(&self) -> io::Result<SocketAddr>;

    /// Sends `buf` to `target`, returning the number of bytes written.
    fn send_to<'a>(&'a self, buf: &'a [u8], target: SocketAddr)
        -> BoxFuture<'a, io::Result<usize>>;

    /// Receives a datagram into `buf`, returning `(bytes_read, source_addr)`.
    fn recv_from<'a>(&'a self, buf: &'a mut [u8])
        -> BoxFuture<'a, io::Result<(usize, SocketAddr)>>;
}

/// Host-owned network dialer and interface discovery surface for a Tailscale node.
pub trait NodeTransport: Send + Sync + 'static {
    /// Opens a plaintext TCP connection to `host:port`.
    fn dial_tcp<'a>(&'a self, host: &'a str, port: u16)
        -> BoxFuture<'a, io::Result<BoxNodeStream>>;

    /// Opens a short-lived plaintext TCP connection used for best-effort
    /// teardown cleanup (e.g. UPnP `DeletePortMapping`) after the node's
    /// shutdown cancellation token has fired.
    ///
    /// Callers must always bound cleanup operations with a short timeout.
    fn dial_cleanup_tcp<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, io::Result<BoxNodeStream>> {
        self.dial_tcp(host, port)
    }

    /// Opens a TLS connection to `host:port` with SNI `sni`.
    ///
    /// When `verify_cert` is `false` (e.g. ts2021 port 443 fallback where Noise
    /// authenticates the peer, or `InsecureForTests` DERP nodes), certificate
    /// chain verification may be skipped. When `cert_pin_sha256` is `Some`,
    /// the leaf certificate's raw SHA-256 digest must match the pin.
    fn dial_tls<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        sni: &'a str,
        verify_cert: bool,
        cert_pin_sha256: Option<[u8; 32]>,
    ) -> BoxFuture<'a, io::Result<BoxNodeStream>>;

    /// Binds a host-owned UDP socket on `bind_port` (`0` for ephemeral).
    fn open_udp<'a>(&'a self, bind_port: u16) -> BoxFuture<'a, io::Result<Arc<dyn NodeUdpSocket>>>;

    /// Returns candidate local interface IP addresses for endpoint advertisement.
    fn local_interface_ips(&self) -> Vec<IpAddr>;

    /// Returns the host's default IPv4 gateway address for LAN port mapping
    /// (PCP / NAT-PMP / UPnP IGD), if known.
    fn default_gateway(&self) -> Option<Ipv4Addr> {
        None
    }

    /// Resolves `host` to socket addresses on `port`.
    fn resolve_host<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, io::Result<Vec<SocketAddr>>> {
        Box::pin(async move {
            if let Ok(ip) = host.parse::<IpAddr>() {
                return Ok(vec![SocketAddr::new(ip, port)]);
            }
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "host DNS lookup not implemented",
            ))
        })
    }
}

/// Host-owned background task spawner enforcing the component task budget.
pub trait NodeTaskSpawner: Send + Sync + 'static {
    /// Spawns a named background future owned by the host task scope.
    fn spawn(
        &self,
        name: &'static str,
        fut: Pin<Box<dyn Future<Output = ()> + Send + 'static>>,
    ) -> io::Result<()>;
}
