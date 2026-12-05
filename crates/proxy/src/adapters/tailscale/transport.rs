//! Host-owned network dialer, UDP socket, and tracked task spawner for TailscaleNode.

use std::{
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
};

use ::tailscale::runtime::{
    BoxFuture, BoxNodeStream, NodeTaskSpawner, NodeTransport, NodeUdpSocket,
};
use zero_core::component::TaskId;
use zero_platform_tokio::{
    contract::{
        scope::{TaskClass, TaskJoinWitness, WeakTaskRegistrar},
        CancellationToken,
    },
    TokioDatagramSocket, TokioSocket,
};
use zero_traits::ClientTlsOptions;
use zero_transport::profile::OwnedClientTlsProfile;

use crate::component::background::BackgroundNetwork;

/// Host-owned TCP, TLS, UDP, and local-interface provider for `TailscaleNode`.
pub(super) struct HostNodeTransport {
    network: Option<Arc<BackgroundNetwork>>,
    cancel: CancellationToken,
}

impl HostNodeTransport {
    pub(super) fn new(network: Option<Arc<BackgroundNetwork>>, cancel: CancellationToken) -> Self {
        Self { network, cancel }
    }

    async fn resolve_host_addrs(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let resolved = tokio::select! {
            _ = self.cancel.cancelled() => {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "tailscale transport cancelled during DNS lookup",
                ));
            }
            res = tokio::net::lookup_host((host, port)) => res?,
        };
        let addrs: Vec<SocketAddr> = resolved.collect();
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("no addresses resolved for {host}:{port}"),
            ));
        }
        Ok(addrs)
    }

    async fn connect_tcp_socket(&self, host: &str, port: u16) -> io::Result<TokioSocket> {
        let candidates = self.resolve_host_addrs(host, port).await?;
        let mut last_err = None;
        for addr in candidates {
            let egress = self
                .network
                .as_ref()
                .and_then(|net| net.egress.current_for(addr.is_ipv6()));
            let attempt = tokio::select! {
                _ = self.cancel.cancelled() => {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "tailscale TCP connect cancelled",
                    ));
                }
                res = TokioSocket::connect_addr_on(addr, egress.as_ref()) => res,
            };
            match attempt {
                Ok(socket) => return Ok(socket),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("failed to connect to {host}:{port}"),
            )
        }))
    }
}

impl NodeTransport for HostNodeTransport {
    fn dial_tcp<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, io::Result<BoxNodeStream>> {
        Box::pin(async move {
            let socket = self.connect_tcp_socket(host, port).await?;
            Ok(Box::pin(socket) as BoxNodeStream)
        })
    }

    fn dial_tls<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        sni: &'a str,
        verify_cert: bool,
        cert_pin_sha256: Option<[u8; 32]>,
    ) -> BoxFuture<'a, io::Result<BoxNodeStream>> {
        Box::pin(async move {
            let socket = self.connect_tcp_socket(host, port).await?;
            let mut options = ClientTlsOptions::default();
            if let Some(pin) = cert_pin_sha256 {
                options.pinned_peer_cert_sha256.push(encode_base64(&pin));
            }
            let profile = OwnedClientTlsProfile {
                options,
                server_name: Some(sni.to_owned()),
                disable_sni: false,
                ca_cert_path: None,
                insecure: !verify_cert,
                alpn: Vec::new(),
                client_fingerprint: None,
            };
            let tls_stream = tokio::select! {
                _ = self.cancel.cancelled() => {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "tailscale TLS handshake cancelled",
                    ));
                }
                res = zero_transport::tls::connect_tls_stream(socket, &profile, None, sni) => {
                    res.map_err(|err| io::Error::other(err.to_string()))?
                }
            };
            Ok(Box::pin(tls_stream) as BoxNodeStream)
        })
    }

    fn open_udp<'a>(&'a self, bind_port: u16) -> BoxFuture<'a, io::Result<Arc<dyn NodeUdpSocket>>> {
        Box::pin(async move {
            let bind_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), bind_port);
            let egress_v4 = self
                .network
                .as_ref()
                .and_then(|net| net.egress.current_for(false));
            let v4 = TokioDatagramSocket::bind_addr_on(bind_v4, egress_v4.as_ref()).await?;

            let egress_v6 = self
                .network
                .as_ref()
                .and_then(|net| net.egress.current_for(true));
            let bind_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), bind_port);
            let v6 = match TokioDatagramSocket::bind_addr_on(bind_v6, egress_v6.as_ref()).await {
                Ok(sock) => Some(sock),
                Err(_) if bind_port != 0 => {
                    let fallback = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
                    TokioDatagramSocket::bind_addr_on(fallback, egress_v6.as_ref())
                        .await
                        .ok()
                }
                Err(_) => None,
            };

            Ok(Arc::new(HostUdpSocket {
                v4,
                v6,
                v6_buf: tokio::sync::Mutex::new(Vec::new()),
            }) as Arc<dyn NodeUdpSocket>)
        })
    }

    fn resolve_host<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, io::Result<Vec<SocketAddr>>> {
        Box::pin(async move { self.resolve_host_addrs(host, port).await })
    }

    fn local_interface_ips(&self) -> Vec<IpAddr> {
        let mut ips = Vec::new();
        for probe in ["192.0.2.1:80", "[2001:db8::1]:80"] {
            let bind_addr = if probe.starts_with('[') {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            if let Ok(sock) = std::net::UdpSocket::bind(bind_addr) {
                if sock.connect(probe).is_ok() {
                    if let Ok(local) = sock.local_addr() {
                        let ip = local.ip();
                        if is_advertisable_local_ip(ip) && !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    }
                }
            }
        }
        ips
    }
}

struct HostUdpSocket {
    v4: TokioDatagramSocket,
    v6: Option<TokioDatagramSocket>,
    v6_buf: tokio::sync::Mutex<Vec<u8>>,
}

impl NodeUdpSocket for HostUdpSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.v4.local_addr()
    }

    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            match target {
                SocketAddr::V4(_) => self.v4.send_to_addr(buf, target).await,
                SocketAddr::V6(_) => match &self.v6 {
                    Some(v6) => v6.send_to_addr(buf, target).await,
                    None => Err(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "IPv6 UDP socket unavailable",
                    )),
                },
            }
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move {
            let Some(v6) = &self.v6 else {
                return self.v4.recv_from_addr(buf).await;
            };
            let mut scratch = self.v6_buf.lock().await;
            if scratch.len() < buf.len() {
                scratch.resize(buf.len(), 0);
            }
            let len = buf.len();
            tokio::select! {
                res = self.v4.recv_from_addr(buf) => res,
                res = v6.recv_from_addr(&mut scratch[..len]) => {
                    let (n, addr) = res?;
                    buf[..n].copy_from_slice(&scratch[..n]);
                    Ok((n, addr))
                }
            }
        })
    }
}

/// Host task spawner backed by the component's `WeakTaskRegistrar`.
///
/// Tracks every `TaskJoinWitness` so `shutdown()` can confirm every spawned
/// node, pump, and inbound stack task has exited before returning `CloseReport`.
pub(super) struct HostTaskSpawner {
    registrar: WeakTaskRegistrar,
    witnesses: Arc<Mutex<Vec<(&'static str, TaskJoinWitness)>>>,
}

impl HostTaskSpawner {
    pub(super) fn new(registrar: WeakTaskRegistrar) -> Arc<Self> {
        Arc::new(Self {
            registrar,
            witnesses: Arc::new(Mutex::new(Vec::new())),
        })
    }

    pub(super) fn registrar(&self) -> WeakTaskRegistrar {
        self.registrar.clone()
    }

    pub(super) fn spawn_tracked(
        &self,
        name: &'static str,
        fut: Pin<Box<dyn Future<Output = ()> + Send + 'static>>,
    ) -> io::Result<(TaskId, TaskJoinWitness)> {
        let (task_id, witness) = self
            .registrar
            .spawn_tracked(TaskClass::Auxiliary, async move {
                fut.await;
                Ok(())
            })
            .map_err(|err| io::Error::other(format!("tailscale task `{name}` spawn: {err}")))?;
        let mut guard = self
            .witnesses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(|(_, existing)| !existing.is_joined());
        guard.push((name, witness.clone()));
        Ok((task_id, witness))
    }

    /// Awaits all tracked task witnesses up to `deadline`.
    ///
    /// Completed witnesses are removed; any still-running witnesses remain
    /// retained for retry idempotence and their task names are returned.
    pub(super) async fn wait_all_joined(
        &self,
        deadline: tokio::time::Instant,
    ) -> Vec<&'static str> {
        let pending: Vec<_> = {
            let mut guard = self
                .witnesses
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *guard)
        };
        let mut remaining = Vec::new();
        let mut unfinished = Vec::new();
        for (name, witness) in pending {
            if witness.is_joined() {
                continue;
            }
            if tokio::time::timeout_at(deadline, witness.wait())
                .await
                .is_err()
            {
                unfinished.push(name);
                remaining.push((name, witness));
            }
        }
        if !remaining.is_empty() {
            let mut guard = self
                .witnesses
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.extend(remaining);
        }
        unfinished
    }
}

impl NodeTaskSpawner for HostTaskSpawner {
    fn spawn(
        &self,
        name: &'static str,
        fut: Pin<Box<dyn Future<Output = ()> + Send + 'static>>,
    ) -> io::Result<()> {
        self.spawn_tracked(name, fut).map(|_| ())
    }
}

impl zero_stack::TcpTaskOwner for HostTaskSpawner {
    fn spawn(&self, worker: Pin<Box<dyn Future<Output = ()> + Send + 'static>>) -> bool {
        NodeTaskSpawner::spawn(self, "tailscale-inbound-tcp-worker", worker).is_ok()
    }
}

fn is_advertisable_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_unspecified()
                && !v4.is_link_local()
                && !(v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && (v6.segments()[0] & 0xffc0) != 0xfe80
                && !(v6.segments()[0] == 0xfd7a
                    && v6.segments()[1] == 0x115c
                    && v6.segments()[2] == 0xa1e0)
        }
    }
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push('=');
    }
    out
}
