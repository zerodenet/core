//! OS raw ICMP I/O. Echo framing, identifiers and polling belong to the carrier.
use crate::EgressInterface;
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io,
    net::{IpAddr, SocketAddr},
};
pub struct IcmpSocket {
    socket: tokio::net::UdpSocket,
    ipv6: bool,
    ping_datagram: bool,
}
impl IcmpSocket {
    pub fn bind(address: IpAddr, egress: Option<&EgressInterface>) -> io::Result<Self> {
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
        socket.bind(&SocketAddr::new(address, 0).into())?;
        socket.set_nonblocking(true)?;
        let socket: std::net::UdpSocket = socket.into();
        if let Some(interface) = egress {
            crate::egress::bind_udp_to_interface(&socket, SocketAddr::new(address, 0), interface)?;
        }
        Ok(Self {
            socket: tokio::net::UdpSocket::from_std(socket)?,
            ipv6,
            ping_datagram,
        })
    }
    /// Linux/Android ping datagram sockets replace the sent echo identifier with
    /// the socket's assigned ephemeral port. macOS/BSD ping datagram sockets and
    /// raw sockets preserve the caller's identifier (`local_addr().port() == 0`).
    pub fn reply_identifier(&self, sent_identifier: u16) -> io::Result<u16> {
        if self.ping_datagram {
            Ok(ping_datagram_reply_identifier(
                self.socket.local_addr()?.port(),
                sent_identifier,
            ))
        } else {
            Ok(sent_identifier)
        }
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
        self.socket.connect(SocketAddr::new(peer, 0)).await?;
        self.local_addr()
    }
    pub async fn send(&self, bytes: &[u8]) -> io::Result<usize> {
        self.socket.send(bytes).await
    }
    pub async fn send_to(&self, bytes: &[u8], peer: IpAddr) -> io::Result<usize> {
        if peer.is_ipv6() != self.ipv6 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ICMP address family mismatch",
            ));
        }
        self.socket.send_to(bytes, SocketAddr::new(peer, 0)).await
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

pub(crate) fn ping_datagram_reply_identifier(local_port: u16, sent_identifier: u16) -> u16 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if local_port != 0 {
            return local_port;
        }
        sent_identifier
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = local_port;
        sent_identifier
    }
}

#[cfg(test)]
mod tests {
    use super::ping_datagram_reply_identifier;

    #[test]
    fn ping_datagram_reply_identifier_preserves_sent_when_kernel_port_is_zero() {
        assert_eq!(ping_datagram_reply_identifier(0, 0x4567), 0x4567);
    }

    #[test]
    fn ping_datagram_reply_identifier_follows_platform_kernel_contract() {
        let actual = ping_datagram_reply_identifier(4242, 0x4567);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert_eq!(actual, 4242);
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        assert_eq!(actual, 0x4567);
    }
}
