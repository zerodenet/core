//! Host-owned network dialer, UDP socket adapter, and tracked task spawner for TailscaleNode.
//!
//! Outer UDP resilience, dual-stack binding, and `TrafficPlane::Outer`
//! accounting are delegated to the shared L3 endpoint runtime boundary.

use std::{
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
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
    TokioSocket,
};
use zero_traits::ClientTlsOptions;
use zero_transport::profile::OwnedClientTlsProfile;

use crate::{
    component::background::BackgroundNetwork,
    runtime::raw_ip::{RawIpEndpointBoundary, ResilientEndpointUdpSocket},
};

/// Host-owned TCP, TLS, UDP, and local-interface provider for `TailscaleNode`.
pub(super) struct HostNodeTransport {
    network: Option<Arc<BackgroundNetwork>>,
    cancel: CancellationToken,
    boundary: RawIpEndpointBoundary,
}

impl HostNodeTransport {
    pub(super) fn new(
        network: Option<Arc<BackgroundNetwork>>,
        cancel: CancellationToken,
        boundary: RawIpEndpointBoundary,
    ) -> Self {
        Self {
            network,
            cancel,
            boundary,
        }
    }

    async fn resolve_host_addrs(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        self.resolve_host_addrs_inner(host, port, true).await
    }

    async fn resolve_host_addrs_inner(
        &self,
        host: &str,
        port: u16,
        honor_cancel: bool,
    ) -> io::Result<Vec<SocketAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        if let Some(resolver) = self.network.as_ref().and_then(|net| net.node_resolver()) {
            let resolved = if honor_cancel {
                tokio::select! {
                    _ = self.cancel.cancelled() => {
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "tailscale transport cancelled during node DNS lookup",
                        ));
                    }
                    res = resolver.resolve_node(host) => res,
                }
            } else {
                resolver.resolve_node(host).await
            };
            if let Ok(ips) = resolved {
                let addrs: Vec<SocketAddr> = ips
                    .into_iter()
                    .map(|ip| match ip {
                        zero_traits::IpAddress::V4(octets) => {
                            SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port)
                        }
                        zero_traits::IpAddress::V6(octets) => {
                            SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::from(octets)), port)
                        }
                    })
                    .collect();
                if !addrs.is_empty() {
                    return Ok(addrs);
                }
            }
        }
        let resolved = if honor_cancel {
            tokio::select! {
                _ = self.cancel.cancelled() => {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "tailscale transport cancelled during DNS lookup",
                    ));
                }
                res = tokio::net::lookup_host((host, port)) => res?,
            }
        } else {
            tokio::net::lookup_host((host, port)).await?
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

    fn select_tcp_egress(
        &self,
        addr: SocketAddr,
    ) -> io::Result<Option<zero_platform_tokio::EgressInterface>> {
        let Some(net) = self.network.as_deref() else {
            return Ok(None);
        };
        let selection = net.egress.select_for_peer(addr);
        selection.ensure_connectable()?;
        Ok(selection.interface().cloned())
    }

    async fn connect_tcp_candidates(
        &self,
        host: &str,
        port: u16,
        candidates: Vec<SocketAddr>,
        honor_cancel: bool,
    ) -> io::Result<TokioSocket> {
        let mut last_err = None;
        for addr in candidates {
            let egress = match self.select_tcp_egress(addr) {
                Ok(egress) => egress,
                Err(err) => {
                    last_err = Some(err);
                    continue;
                }
            };
            let attempt = if honor_cancel {
                tokio::select! {
                    _ = self.cancel.cancelled() => {
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "tailscale TCP connect cancelled",
                        ));
                    }
                    res = TokioSocket::connect_addr_on(addr, egress.as_ref()) => res,
                }
            } else {
                TokioSocket::connect_addr_on(addr, egress.as_ref()).await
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

    async fn connect_tcp_socket(&self, host: &str, port: u16) -> io::Result<TokioSocket> {
        let candidates = self.resolve_host_addrs(host, port).await?;
        self.connect_tcp_candidates(host, port, candidates, true)
            .await
    }

    async fn connect_cleanup_tcp_socket(&self, host: &str, port: u16) -> io::Result<TokioSocket> {
        let candidates = self.resolve_host_addrs_inner(host, port, false).await?;
        self.connect_tcp_candidates(host, port, candidates, false)
            .await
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
            Ok(Box::pin(self.boundary.wrap_outer_stream(socket)) as BoxNodeStream)
        })
    }

    fn dial_cleanup_tcp<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, io::Result<BoxNodeStream>> {
        Box::pin(async move {
            let socket = self.connect_cleanup_tcp_socket(host, port).await?;
            Ok(Box::pin(self.boundary.wrap_outer_stream(socket)) as BoxNodeStream)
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
            let observed = self.boundary.wrap_outer_stream(socket);
            let tls_stream = tokio::select! {
                _ = self.cancel.cancelled() => {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "tailscale TLS handshake cancelled",
                    ));
                }
                res = zero_transport::tls::connect_tls_stream(observed, &profile, None, sni) => {
                    res.map_err(|err| io::Error::other(err.to_string()))?
                }
            };
            Ok(Box::pin(tls_stream) as BoxNodeStream)
        })
    }

    fn open_udp<'a>(&'a self, bind_port: u16) -> BoxFuture<'a, io::Result<Arc<dyn NodeUdpSocket>>> {
        Box::pin(async move {
            let socket = self
                .boundary
                .bind_outer_udp(self.network.as_deref(), bind_port)
                .await?;
            Ok(Arc::new(HostUdpSocket(socket)) as Arc<dyn NodeUdpSocket>)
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
        for ip in zero_platform_tokio::host_interface_ips() {
            if is_advertisable_local_ip(ip) && !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        ips
    }

    fn default_gateway(&self) -> Option<Ipv4Addr> {
        zero_platform_tokio::default_ipv4_gateway()
    }
}

struct HostUdpSocket(ResilientEndpointUdpSocket);

impl NodeUdpSocket for HostUdpSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move { self.0.send_to(buf, target).await })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move { self.0.recv_from(buf).await })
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

#[cfg(test)]
mod tests;
