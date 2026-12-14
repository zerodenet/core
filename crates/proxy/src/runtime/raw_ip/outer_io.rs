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
use zero_platform_tokio::TokioDatagramSocket;

use super::RawIpTraffic;
use crate::component::background::BackgroundNetwork;

/// Dual-stack IPv4+IPv6 outer UDP socket shared by L3 endpoints with built-in
/// transient-error handling, IPv6 fault isolation, and outer traffic accounting.
pub(crate) struct ResilientEndpointUdpSocket {
    v4: TokioDatagramSocket,
    v6: Option<TokioDatagramSocket>,
    v6_failed: AtomicBool,
    v6_buf: tokio::sync::Mutex<Vec<u8>>,
    traffic: RawIpTraffic,
}

impl ResilientEndpointUdpSocket {
    /// Binds an IPv4 UDP socket on `bind_port` (0 for ephemeral) and a best-effort
    /// dual-stack IPv6 socket on the exact same port, honoring host egress bindings.
    pub(crate) async fn bind(
        network: Option<&BackgroundNetwork>,
        bind_port: u16,
        traffic: RawIpTraffic,
    ) -> io::Result<Self> {
        let bind_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), bind_port);
        let egress_v4 = network.and_then(|net| net.egress.current_for(false));
        let v4 = TokioDatagramSocket::bind_addr_on(bind_v4, egress_v4.as_ref()).await?;
        let actual_port = v4.local_addr()?.port();

        let egress_v6 = network.and_then(|net| net.egress.current_for(true));
        let bind_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), actual_port);
        let v6 = TokioDatagramSocket::bind_addr_on(bind_v6, egress_v6.as_ref())
            .await
            .ok();

        Ok(Self {
            v4,
            v6,
            v6_failed: AtomicBool::new(false),
            v6_buf: tokio::sync::Mutex::new(Vec::new()),
            traffic,
        })
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.v4.local_addr()
    }

    pub(crate) async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        let sent = match target {
            SocketAddr::V4(_) => self.v4.send_to_addr(buf, target).await?,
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
            let v6 = self
                .v6
                .as_ref()
                .filter(|_| !self.v6_failed.load(Ordering::Acquire));
            let res = match v6 {
                None => self.v4.recv_from_addr(buf).await,
                Some(v6) => {
                    let mut scratch = self.v6_buf.lock().await;
                    if scratch.len() < buf.len() {
                        scratch.resize(buf.len(), 0);
                    }
                    let len = buf.len();
                    tokio::select! {
                        res = self.v4.recv_from_addr(buf) => res,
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
                    tracing::trace!(%err, "ignoring transient endpoint IPv4 UDP recv error");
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
