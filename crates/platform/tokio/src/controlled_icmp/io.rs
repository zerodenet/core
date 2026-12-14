use super::*;
use std::{
    future::poll_fn,
    net::{IpAddr, SocketAddr},
    task::Poll,
};
use tokio::io::ReadBuf;
impl ControlledIcmpSocket {
    pub fn reservation(&self) -> IcmpReservationId {
        self.entry.id
    }
    pub fn mode(&self) -> IcmpMode {
        self.entry
            .metadata()
            .mode
            .expect("actual acquired ICMP mode")
    }
    pub fn raw_permission_source(&self) -> Option<Arc<std_io::Error>> {
        self.entry.metadata().raw_permission_source.clone()
    }
    fn with_live<T>(
        &self,
        action: impl FnOnce(&tokio::net::UdpSocket) -> std_io::Result<T>,
    ) -> std_io::Result<T> {
        let native = self.entry.native();
        if self.entry.cancel.is_cancelled() {
            return Err(retired());
        }
        match &*native {
            Native::Live(socket) => action(socket),
            _ => Err(unavailable(&native)),
        }
    }
    pub fn local_addr(&self) -> std_io::Result<IpAddr> {
        self.with_live(|socket| socket.local_addr().map(|address| address.ip()))
    }
    pub fn reply_identifier(&self, sent: u16) -> std_io::Result<u16> {
        self.with_live(|socket| {
            if self.mode() == IcmpMode::PingDatagram {
                socket.local_addr().map(|address| address.port())
            } else {
                Ok(sent)
            }
        })
    }
    pub async fn connect(&mut self, peer: IpAddr) -> std_io::Result<IpAddr> {
        self.check_family(peer)?;
        let (egress, bound_protector, protected_at_bind) = self.protection_metadata();
        // Tokio's literal UDP connect uses this synchronous native operation;
        // hold `native` across OS `connect` and `connected_peer` update
        // (respecting `native` -> `metadata` lock order) without holding any
        // lock over an await.
        self.with_live(|socket| {
            {
                let _send_guard = Self::guard_peer_send(
                    egress.as_ref(),
                    bound_protector.as_ref(),
                    protected_at_bind,
                    peer,
                )?;
                socket2::SockRef::from(socket).connect(&SocketAddr::new(peer, 0).into())?;
            }
            self.entry.metadata().connected_peer = Some(peer);
            socket.local_addr().map(|address| address.ip())
        })
    }
    fn protection_metadata(
        &self,
    ) -> (
        Option<crate::EgressInterfaceControl>,
        Option<crate::socket_protector::SocketProtectorHandle>,
        bool,
    ) {
        let metadata = self.entry.metadata();
        (
            metadata.egress.clone(),
            metadata.bound_protector.clone(),
            metadata.protected_at_bind,
        )
    }
    fn guard_peer_send<'a>(
        egress: Option<&'a crate::EgressInterfaceControl>,
        bound_protector: Option<&crate::socket_protector::SocketProtectorHandle>,
        protected_at_bind: bool,
        peer: IpAddr,
    ) -> std_io::Result<Option<crate::egress::BoundFdSendGuard<'a>>> {
        Self::guard_peer_send_with_policy(
            egress,
            bound_protector,
            protected_at_bind,
            peer,
            cfg!(target_os = "android"),
        )
    }
    pub(crate) fn guard_peer_send_with_policy<'a>(
        egress: Option<&'a crate::EgressInterfaceControl>,
        bound_protector: Option<&crate::socket_protector::SocketProtectorHandle>,
        protected_at_bind: bool,
        peer: IpAddr,
        require_protector_for_non_loopback: bool,
    ) -> std_io::Result<Option<crate::egress::BoundFdSendGuard<'a>>> {
        if let Some(control) = egress {
            let target = SocketAddr::new(peer, 0);
            control
                .guard_bound_fd_send(target, bound_protector)
                .map(Some)
        } else if require_protector_for_non_loopback
            && !peer.is_loopback()
            && !protected_at_bind
            && bound_protector.is_none()
        {
            Err(std_io::Error::new(
                std_io::ErrorKind::PermissionDenied,
                "Android ICMP socket FD requires SocketProtector for non-loopback peer",
            ))
        } else {
            Ok(None)
        }
    }
    fn check_family(&self, peer: IpAddr) -> std_io::Result<()> {
        if peer.is_ipv6() == self.entry.ipv6 {
            Ok(())
        } else {
            Err(std_io::Error::new(
                std_io::ErrorKind::InvalidInput,
                "ICMP address family mismatch",
            ))
        }
    }
    pub async fn send(&mut self, bytes: &[u8]) -> std_io::Result<usize> {
        let waiter = self.entry.wakes.write.waiter();
        let cancelled = self.entry.cancel.clone().cancelled_owned();
        tokio::pin!(cancelled);
        poll_fn(|cx| {
            waiter.publish(cx.waker());
            let relay_waker = std::task::Waker::from(self.entry.wakes.write.clone());
            let cx = &mut std::task::Context::from_waker(&relay_waker);
            if std::future::Future::poll(cancelled.as_mut(), cx).is_ready() {
                return Poll::Ready(Err(retired()));
            }
            let native = self.entry.native();
            if self.entry.cancel.is_cancelled() {
                return Poll::Ready(Err(retired()));
            }
            let Native::Live(socket) = &*native else {
                return Poll::Ready(Err(unavailable(&native)));
            };
            // Lock order: `native` -> `metadata`, matching `connect` / `close`.
            let (egress, bound_protector, protected_at_bind, connected_peer) = {
                let metadata = self.entry.metadata();
                (
                    metadata.egress.clone(),
                    metadata.bound_protector.clone(),
                    metadata.protected_at_bind,
                    metadata.connected_peer,
                )
            };
            let peer = match connected_peer {
                Some(peer) => peer,
                None => match socket.peer_addr() {
                    Ok(addr) => addr.ip(),
                    Err(error) => return Poll::Ready(Err(error)),
                },
            };
            loop {
                // Wait for writable readiness outside `_send_guard`.
                match socket.poll_send_ready(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => {}
                }
                let send_result = {
                    let _send_guard = match Self::guard_peer_send(
                        egress.as_ref(),
                        bound_protector.as_ref(),
                        protected_at_bind,
                        peer,
                    ) {
                        Ok(guard) => guard,
                        Err(error) => return Poll::Ready(Err(error)),
                    };
                    crate::datagram::try_single_send(socket, bytes)
                };
                match send_result {
                    Err(error)
                        if matches!(
                            error.kind(),
                            std_io::ErrorKind::WouldBlock | std_io::ErrorKind::Interrupted
                        ) =>
                    {
                        continue;
                    }
                    result => return Poll::Ready(result),
                }
            }
        })
        .await
    }
    pub async fn send_to(&mut self, bytes: &[u8], peer: IpAddr) -> std_io::Result<usize> {
        self.check_family(peer)?;
        let target = SocketAddr::new(peer, 0);
        let waiter = self.entry.wakes.write.waiter();
        let cancelled = self.entry.cancel.clone().cancelled_owned();
        tokio::pin!(cancelled);
        poll_fn(|cx| {
            waiter.publish(cx.waker());
            let relay_waker = std::task::Waker::from(self.entry.wakes.write.clone());
            let cx = &mut std::task::Context::from_waker(&relay_waker);
            if std::future::Future::poll(cancelled.as_mut(), cx).is_ready() {
                return Poll::Ready(Err(retired()));
            }
            let native = self.entry.native();
            if self.entry.cancel.is_cancelled() {
                return Poll::Ready(Err(retired()));
            }
            let Native::Live(socket) = &*native else {
                return Poll::Ready(Err(unavailable(&native)));
            };
            let (egress, bound_protector, protected_at_bind) = self.protection_metadata();
            loop {
                // Wait for writable readiness outside `_send_guard`.
                match socket.poll_send_ready(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => {}
                }
                let send_result = {
                    let _send_guard = match Self::guard_peer_send(
                        egress.as_ref(),
                        bound_protector.as_ref(),
                        protected_at_bind,
                        peer,
                    ) {
                        Ok(guard) => guard,
                        Err(error) => return Poll::Ready(Err(error)),
                    };
                    crate::datagram::try_single_send_to(socket, bytes, target)
                };
                match send_result {
                    Err(error)
                        if matches!(
                            error.kind(),
                            std_io::ErrorKind::WouldBlock | std_io::ErrorKind::Interrupted
                        ) =>
                    {
                        continue;
                    }
                    result => return Poll::Ready(result),
                }
            }
        })
        .await
    }
    pub async fn recv_from(&mut self, bytes: &mut [u8]) -> std_io::Result<(usize, IpAddr)> {
        let waiter = self.entry.wakes.read.waiter();
        let cancelled = self.entry.cancel.clone().cancelled_owned();
        tokio::pin!(cancelled);
        loop {
            let (size, peer) = poll_fn(|cx| {
                waiter.publish(cx.waker());
                let relay_waker = std::task::Waker::from(self.entry.wakes.read.clone());
                let cx = &mut std::task::Context::from_waker(&relay_waker);
                if std::future::Future::poll(cancelled.as_mut(), cx).is_ready() {
                    return Poll::Ready(Err(retired()));
                }
                let native = self.entry.native();
                if self.entry.cancel.is_cancelled() {
                    return Poll::Ready(Err(retired()));
                }
                match &*native {
                    Native::Live(socket) => {
                        let mut buffer = ReadBuf::new(&mut *bytes);
                        match socket.poll_recv_from(cx, &mut buffer) {
                            Poll::Pending => Poll::Pending,
                            Poll::Ready(result) => {
                                Poll::Ready(result.map(|peer| (buffer.filled().len(), peer.ip())))
                            }
                        }
                    }
                    _ => Poll::Ready(Err(unavailable(&native))),
                }
            })
            .await?;
            if !self.entry.ipv6 && size > 0 && bytes[0] >> 4 == 4 {
                let header = usize::from(bytes[0] & 15) * 4;
                if header < 20 || header > size || bytes[9] != 1 {
                    continue;
                }
                bytes.copy_within(header..size, 0);
                return Ok((size - header, peer));
            }
            return Ok((size, peer));
        }
    }
}
fn retired() -> std_io::Error {
    std_io::Error::new(std_io::ErrorKind::NotConnected, "ICMP original is retired")
}
fn unavailable(native: &Native) -> std_io::Error {
    match native {
        Native::Unknown(source) => std_io::Error::new(source.kind(), Retained(source.clone())),
        _ => retired(),
    }
}
#[derive(Debug)]
struct Retained(Arc<std_io::Error>);
impl fmt::Display for Retained {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl std::error::Error for Retained {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}
