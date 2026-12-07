//! OS raw ICMP I/O. Echo framing, identifiers and polling belong to the carrier.
use crate::{EgressInterface, EgressInterfaceControl};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    future::poll_fn,
    io,
    net::{IpAddr, SocketAddr},
    sync::RwLock,
    task::Poll,
};
pub struct IcmpSocket {
    socket: tokio::net::UdpSocket,
    ipv6: bool,
    ping_datagram: bool,
    egress_control: Option<EgressInterfaceControl>,
    bound_protector: Option<crate::socket_protector::SocketProtectorHandle>,
    protected_at_bind: bool,
    /// Strict lock order: `connected_peer` -> `egress_control` send guard.
    /// `connect` holds write access across OS `connect` + peer update;
    /// `send` holds read access across peer verification + single send syscall.
    connected_peer: RwLock<Option<IpAddr>>,
}
impl IcmpSocket {
    pub fn bind(address: IpAddr, egress: Option<&EgressInterface>) -> io::Result<Self> {
        Self::bind_with_protector(address, egress, None)
    }

    pub fn bind_with_protector(
        address: IpAddr,
        egress: Option<&EgressInterface>,
        protector: Option<&dyn crate::SocketProtector>,
    ) -> io::Result<Self> {
        #[cfg(target_os = "android")]
        if !address.is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Android non-loopback bare IcmpSocket requires EgressInterfaceControl and SocketProtector",
            ));
        }
        Self::bind_internal(address, egress, None, protector, None)
    }

    pub fn bind_with_egress(
        address: IpAddr,
        egress: Option<&EgressInterface>,
        egress_control: Option<&EgressInterfaceControl>,
    ) -> io::Result<Self> {
        let bound_protector = egress_control
            .and_then(EgressInterfaceControl::socket_protector_handle)
            .filter(|_| crate::socket_protector::SOCKET_PROTECTOR_EFFECTIVE);
        #[cfg(target_os = "android")]
        if !address.is_loopback() && bound_protector.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Android non-loopback ICMP socket requires an installed SocketProtector",
            ));
        }
        let protector_ref = bound_protector
            .as_ref()
            .map(crate::socket_protector::SocketProtectorHandle::as_dyn);
        Self::bind_internal(
            address,
            egress,
            egress_control.cloned(),
            protector_ref,
            bound_protector.clone(),
        )
    }

    fn bind_internal(
        address: IpAddr,
        egress: Option<&EgressInterface>,
        egress_control: Option<EgressInterfaceControl>,
        protector: Option<&dyn crate::SocketProtector>,
        bound_protector: Option<crate::socket_protector::SocketProtectorHandle>,
    ) -> io::Result<Self> {
        let ipv6 = address.is_ipv6();
        let domain = if ipv6 { Domain::IPV6 } else { Domain::IPV4 };
        let protocol = if ipv6 {
            Protocol::ICMPV6
        } else {
            Protocol::ICMPV4
        };
        let (socket, ping_datagram) = match Socket::new(domain, Type::RAW, Some(protocol)) {
            Ok(socket) => (socket, false),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                // Ping sockets are available to unprivileged processes on
                // supported hosts. Linux assigns their ICMP identifier.
                (Socket::new(domain, Type::DGRAM, Some(protocol))?, true)
            }
            Err(error) => return Err(error),
        };
        // Fail-closed: protect strictly before bind or any network I/O.
        crate::socket_protector::protect_socket(&socket, protector)?;
        socket.bind(&SocketAddr::new(address, 0).into())?;
        socket.set_nonblocking(true)?;
        let socket: std::net::UdpSocket = socket.into();
        if let Some(interface) = egress {
            crate::egress::bind_udp_to_interface(&socket, SocketAddr::new(address, 0), interface)?;
        }
        let protected_at_bind = crate::socket_protector::SOCKET_PROTECTOR_EFFECTIVE
            && (protector.is_some() || bound_protector.is_some());
        Ok(Self {
            socket: tokio::net::UdpSocket::from_std(socket)?,
            ipv6,
            ping_datagram,
            egress_control,
            bound_protector,
            protected_at_bind,
            connected_peer: RwLock::new(None),
        })
    }

    fn guard_peer_send(&self, peer: IpAddr) -> io::Result<Option<crate::BoundFdSendGuard<'_>>> {
        Self::guard_peer_send_with_policy(
            self.egress_control.as_ref(),
            self.bound_protector.as_ref(),
            self.protected_at_bind,
            peer,
            cfg!(target_os = "android"),
        )
    }

    pub(crate) fn guard_peer_send_with_policy<'a>(
        egress: Option<&'a EgressInterfaceControl>,
        bound_protector: Option<&crate::socket_protector::SocketProtectorHandle>,
        _protected_at_bind: bool,
        peer: IpAddr,
        require_managed_for_non_loopback: bool,
    ) -> io::Result<Option<crate::BoundFdSendGuard<'a>>> {
        if let Some(control) = egress {
            control
                .guard_bound_fd_send(SocketAddr::new(peer, 0), bound_protector)
                .map(Some)
        } else if require_managed_for_non_loopback && !peer.is_loopback() {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Android bare IcmpSocket requires EgressInterfaceControl with SocketProtector for non-loopback peer",
            ))
        } else {
            Ok(None)
        }
    }

    /// Linux ping datagram sockets replace the sent echo identifier with the
    /// socket's assigned port. Raw sockets preserve the caller's identifier.
    pub fn reply_identifier(&self, sent_identifier: u16) -> io::Result<u16> {
        if self.ping_datagram {
            Ok(self.socket.local_addr()?.port())
        } else {
            Ok(sent_identifier)
        }
    }
    #[cfg(test)]
    pub(crate) fn from_test_udp(
        socket: tokio::net::UdpSocket,
        egress_control: Option<EgressInterfaceControl>,
        bound_protector: Option<crate::socket_protector::SocketProtectorHandle>,
        protected_at_bind: bool,
    ) -> Self {
        let ipv6 = socket
            .local_addr()
            .map(|addr| addr.is_ipv6())
            .unwrap_or(false);
        Self {
            socket,
            ipv6,
            ping_datagram: true,
            egress_control,
            bound_protector,
            protected_at_bind,
            connected_peer: RwLock::new(None),
        }
    }

    #[cfg(test)]
    pub(crate) fn recorded_connected_peer(&self) -> Option<IpAddr> {
        *self
            .connected_peer
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn local_addr(&self) -> io::Result<IpAddr> {
        self.socket.local_addr().map(|addr| addr.ip())
    }
    pub async fn connect(&self, peer: IpAddr) -> io::Result<IpAddr> {
        if peer.is_ipv6() != self.ipv6 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ICMP address family mismatch",
            ));
        }
        {
            // Strict lock order: `connected_peer.write()` -> `_send_guard`.
            // Hold write access across peer validation, OS `connect`, and
            // updating `connected_peer` so concurrent `send(&self)` calls
            // cannot validate an old loopback peer and send to a new remote peer.
            let mut connected_peer = self
                .connected_peer
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _send_guard = self.guard_peer_send(peer)?;
            socket2::SockRef::from(&self.socket).connect(&SocketAddr::new(peer, 0).into())?;
            *connected_peer = Some(peer);
        }
        self.local_addr()
    }
    pub async fn send(&self, bytes: &[u8]) -> io::Result<usize> {
        poll_fn(|cx| loop {
            // Wait for writable readiness outside both locks.
            match self.socket.poll_send_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
            let send_result = {
                // Strict lock order: `connected_peer.read()` -> `_send_guard`.
                let connected_peer = self
                    .connected_peer
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let peer = match *connected_peer {
                    Some(peer) => peer,
                    None => match self.socket.peer_addr() {
                        Ok(addr) => addr.ip(),
                        Err(error) => return Poll::Ready(Err(error)),
                    },
                };
                let _send_guard = match self.guard_peer_send(peer) {
                    Ok(guard) => guard,
                    Err(error) => return Poll::Ready(Err(error)),
                };
                crate::datagram::try_single_send(&self.socket, bytes)
            };
            match send_result {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                result => return Poll::Ready(result),
            }
        })
        .await
    }
    pub async fn send_to(&self, bytes: &[u8], peer: IpAddr) -> io::Result<usize> {
        if peer.is_ipv6() != self.ipv6 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ICMP address family mismatch",
            ));
        }
        let target = SocketAddr::new(peer, 0);
        poll_fn(|cx| loop {
            // Wait for writable readiness outside `_send_guard`.
            match self.socket.poll_send_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
            let send_result = {
                let _send_guard = match self.guard_peer_send(peer) {
                    Ok(guard) => guard,
                    Err(error) => return Poll::Ready(Err(error)),
                };
                crate::datagram::try_single_send_to(&self.socket, bytes, target)
            };
            match send_result {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                result => return Poll::Ready(result),
            }
        })
        .await
    }
    pub async fn recv_from(&self, bytes: &mut [u8]) -> io::Result<(usize, IpAddr)> {
        loop {
            let (n, peer) = self.socket.recv_from(bytes).await?;
            // Raw IPv4 sockets include an IP header on supported OSes. IPv6
            // raw ICMP sockets expose the ICMP message directly.
            if !self.ipv6 && n > 0 && bytes[0] >> 4 == 4 {
                let header = usize::from(bytes[0] & 15) * 4;
                if header < 20 || header > n || bytes[9] != 1 {
                    continue;
                }
                bytes.copy_within(header..n, 0);
                return Ok((n - header, peer.ip()));
            }
            return Ok((n, peer.ip()));
        }
    }
}
