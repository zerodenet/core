//! Shared resilient outer UDP and stream wrappers for L3 endpoints.
//!
//! Centralizes dual-stack UDP binding, transient OS UDP error suppression
//! (such as Windows `WSAECONNRESET` on ICMP Port Unreachable), IPv6 error
//! isolation, and automatic `TrafficPlane::Outer` accounting so individual
//! protocol adapters never duplicate OS-socket quirks or outer traffic meters.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zero_api::TrafficPlane;
use zero_platform_tokio::{EgressInterface, EgressInterfaceControl, TokioDatagramSocket};

use super::RawIpTraffic;
use crate::component::background::BackgroundNetwork;

/// Dual-stack IPv4+IPv6 outer UDP socket shared by L3 endpoints with built-in
/// transient-error handling, IPv6 fault isolation, and outer traffic accounting.
pub(crate) struct ResilientEndpointUdpSocket {
    v4: Option<TokioDatagramSocket>,
    v6: Option<TokioDatagramSocket>,
    egress: Option<EgressInterfaceControl>,
    v4_failed: AtomicBool,
    v6_failed: AtomicBool,
    v6_buf: tokio::sync::Mutex<Vec<u8>>,
    traffic: RawIpTraffic,
}

fn select_bind_egress(
    egress: Option<&EgressInterfaceControl>,
    bind_addr: SocketAddr,
) -> io::Result<Option<EgressInterface>> {
    let Some(egress) = egress else {
        return Ok(None);
    };
    let selection = egress.select_for_peer(bind_addr);
    selection.ensure_connectable()?;
    Ok(selection.interface().cloned())
}

impl ResilientEndpointUdpSocket {
    /// Binds IPv4 and/or IPv6 UDP sockets on `bind_port` (0 for ephemeral),
    /// honoring host egress bindings and failing closed per address family when
    /// TUN capture is active without a physical underlay egress.
    pub(crate) async fn bind(
        network: Option<&BackgroundNetwork>,
        bind_port: u16,
        traffic: RawIpTraffic,
    ) -> io::Result<Self> {
        let egress = network.map(|net| net.egress.clone());
        let bind_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), bind_port);
        let (v4, v4_err) = match select_bind_egress(egress.as_ref(), bind_v4) {
            Ok(egress_v4) => {
                match TokioDatagramSocket::bind_addr_on(bind_v4, egress_v4.as_ref()).await {
                    Ok(socket) => (Some(socket), None),
                    Err(err) => (None, Some(err)),
                }
            }
            Err(err) => (None, Some(err)),
        };

        let v6_port = match &v4 {
            Some(socket) => socket.local_addr()?.port(),
            None => bind_port,
        };
        let bind_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), v6_port);
        let (v6, v6_err) = match select_bind_egress(egress.as_ref(), bind_v6) {
            Ok(egress_v6) => {
                match TokioDatagramSocket::bind_addr_on(bind_v6, egress_v6.as_ref()).await {
                    Ok(socket) => (Some(socket), None),
                    Err(err) => (None, Some(err)),
                }
            }
            Err(err) => (None, Some(err)),
        };

        if v4.is_none() && v6.is_none() {
            return Err(v4_err.or(v6_err).unwrap_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "no usable IPv4 or IPv6 physical egress for outer UDP socket",
                )
            }));
        }

        Ok(Self {
            v4,
            v6,
            egress,
            v4_failed: AtomicBool::new(false),
            v6_failed: AtomicBool::new(false),
            v6_buf: tokio::sync::Mutex::new(Vec::new()),
            traffic,
        })
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        if let Some(v4) = &self.v4 {
            return v4.local_addr();
        }
        if let Some(v6) = &self.v6 {
            return v6.local_addr();
        }
        Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "outer UDP socket has no bound address family",
        ))
    }

    pub(crate) async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        if let Some(egress) = &self.egress {
            egress.select_for_peer(target).ensure_connectable()?;
        }
        let sent = match target {
            SocketAddr::V4(_) => match &self.v4 {
                Some(v4) => v4.send_to_addr(buf, target).await?,
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "IPv4 UDP socket unavailable",
                    ));
                }
            },
            SocketAddr::V6(_) => match &self.v6 {
                Some(v6) => v6.send_to_addr(buf, target).await?,
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "IPv6 UDP socket unavailable",
                    ));
                }
            },
        };
        if sent > 0 {
            self.traffic.tx(TrafficPlane::Outer, sent);
        }
        Ok(sent)
    }

    pub(crate) async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        loop {
            let v4 = self
                .v4
                .as_ref()
                .filter(|_| !self.v4_failed.load(Ordering::Acquire));
            let v6 = self
                .v6
                .as_ref()
                .filter(|_| !self.v6_failed.load(Ordering::Acquire));
            let res = match (v4, v6) {
                (None, None) => {
                    return Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "outer UDP socket has no active address family",
                    ));
                }
                (Some(v4), None) => v4.recv_from_addr(buf).await,
                (None, Some(v6)) => v6.recv_from_addr(buf).await,
                (Some(v4), Some(v6)) => {
                    let mut scratch = self.v6_buf.lock().await;
                    if scratch.len() < buf.len() {
                        scratch.resize(buf.len(), 0);
                    }
                    let len = buf.len();
                    tokio::select! {
                        res = v4.recv_from_addr(buf) => match res {
                            Ok(packet) => Ok(packet),
                            Err(err) if is_transient_udp_error(&err) => {
                                tracing::trace!(%err, "ignoring transient endpoint IPv4 UDP recv error");
                                continue;
                            }
                            Err(err) => {
                                tracing::debug!(
                                    %err,
                                    "disabling endpoint IPv4 UDP recv after error; continuing on IPv6"
                                );
                                self.v4_failed.store(true, Ordering::Release);
                                continue;
                            }
                        },
                        res = v6.recv_from_addr(&mut scratch[..len]) => match res {
                            Ok((n, addr)) => {
                                buf[..n].copy_from_slice(&scratch[..n]);
                                Ok((n, addr))
                            }
                            Err(err) if is_transient_udp_error(&err) => {
                                tracing::trace!(%err, "ignoring transient endpoint IPv6 UDP recv error");
                                continue;
                            }
                            Err(err) => {
                                tracing::debug!(
                                    %err,
                                    "disabling endpoint IPv6 UDP recv after error; continuing on IPv4"
                                );
                                self.v6_failed.store(true, Ordering::Release);
                                continue;
                            }
                        }
                    }
                }
            };
            match res {
                Ok((n, addr)) => {
                    if n > 0 {
                        self.traffic.rx(TrafficPlane::Outer, n, false);
                    }
                    return Ok((n, addr));
                }
                Err(err) if is_transient_udp_error(&err) => {
                    tracing::trace!(%err, "ignoring transient endpoint UDP recv error");
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
    }
}

/// Transparent outer TCP/TLS stream wrapper recording `TrafficPlane::Outer`
/// read/write bytes for an L3 endpoint carrier (such as DERP or control streams).
pub(crate) struct ObservedOuterStream<S> {
    inner: S,
    traffic: RawIpTraffic,
}

impl<S> ObservedOuterStream<S> {
    pub(crate) fn new(inner: S, traffic: RawIpTraffic) -> Self {
        Self { inner, traffic }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ObservedOuterStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let delta = buf.filled().len().saturating_sub(before);
            if delta > 0 {
                self.traffic.rx_stream(TrafficPlane::Outer, delta);
            }
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ObservedOuterStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll {
            if *n > 0 {
                self.traffic.tx_stream(TrafficPlane::Outer, *n);
            }
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn is_transient_udp_error(err: &io::Error) -> bool {
    use io::ErrorKind;
    matches!(
        err.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionAborted
            | ErrorKind::Interrupted
            | ErrorKind::WouldBlock
            | ErrorKind::TimedOut
            | ErrorKind::AddrNotAvailable
            | ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
    )
}

#[cfg(test)]
mod tests;
