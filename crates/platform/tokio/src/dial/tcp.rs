use super::{prepare, race_tcp_candidates, sort_candidates_rfc8305};
use crate::{
    contract::CancellationToken, egress::bind_tcp_to_interface, EgressInterfaceControl,
    EgressSelection, TcpConnectError, TokioSocket,
};
use std::{io, net::SocketAddr, time::Duration};
use tokio::{net::TcpSocket, time::Instant};
use zero_traits::{AddressFamily, DialPolicy};
impl TokioSocket {
    /// Connect to one of `addrs` using RFC 8305 (Happy Eyeballs v2) candidate
    /// interleaving and staggered concurrent connection attempts.
    pub async fn connect_addrs_happy_eyeballs(
        addrs: Vec<SocketAddr>,
        policy: &DialPolicy,
        egress: &EgressInterfaceControl,
        delay: Option<Duration>,
        deadline: Option<Instant>,
        cancel: &CancellationToken,
    ) -> io::Result<Self> {
        let filtered = policy
            .filter_candidates(addrs)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let prefer_ipv6 = policy
            .effective_family()
            .map(|family| family != AddressFamily::OnlyIpv4)
            .unwrap_or(true);
        let ordered = sort_candidates_rfc8305(filtered, prefer_ipv6);
        race_tcp_candidates(ordered, delay, deadline, cancel, |peer, attempt_cancel| {
            let policy = policy.clone();
            let egress = egress.clone();
            async move {
                let selection = egress.select_for_peer_with_policy(peer, &policy)?;
                selection.ensure_connectable()?;
                tokio::select! {
                    biased;
                    _ = attempt_cancel.cancelled() => Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "TCP dial cancelled",
                    )),
                    result = Self::connect_addr_with_policy_observed_until(peer, &policy, &selection, deadline, Some(&egress)) => result.map_err(TcpConnectError::into_inner),
                }
            }
        })
        .await
    }

    pub async fn connect_addr_with_policy(
        peer: SocketAddr,
        policy: &DialPolicy,
        selection: &EgressSelection,
    ) -> io::Result<Self> {
        Self::connect_addr_with_policy_observed(peer, policy, selection)
            .await
            .map_err(TcpConnectError::into_inner)
    }
    pub async fn connect_addr_with_policy_observed(
        peer: SocketAddr,
        policy: &DialPolicy,
        selection: &EgressSelection,
    ) -> Result<Self, TcpConnectError> {
        Self::connect_addr_with_policy_observed_until(peer, policy, selection, None, None).await
    }

    pub(crate) async fn connect_addr_with_policy_observed_until(
        peer: SocketAddr,
        policy: &DialPolicy,
        selection: &EgressSelection,
        deadline: Option<Instant>,
        egress: Option<&EgressInterfaceControl>,
    ) -> Result<Self, TcpConnectError> {
        let _timing = crate::net_telemetry::stage(crate::net_telemetry::Stage::Dial);
        let dial = prepare(peer, policy, selection).map_err(|error| TcpConnectError {
            stage: "validate_dial_policy",
            interface_bound: false,
            local_addr: None,
            native_closed: false,
            error,
        })?;
        let socket = if dial.peer.is_ipv4() {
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
        let protector = crate::socket_protector::tcp_protector(
            selection.socket_protector_ref(),
            dial.peer,
            dial.source.is_some() || dial.interface.is_some() || dial.routing_mark.is_some(),
        );
        crate::socket_protector::protect_socket_async(&socket, protector, deadline)
            .await
            .map_err(|error| TcpConnectError {
                stage: "protect_socket",
                interface_bound: false,
                local_addr: None,
                native_closed: false,
                error,
            })?;
        if egress.is_some_and(|egress| egress.generation() != selection.generation()) {
            return Err(TcpConnectError {
                stage: "select_egress",
                interface_bound: false,
                local_addr: None,
                native_closed: false,
                error: io::Error::new(
                    io::ErrorKind::NotConnected,
                    "TCP egress changed during protection",
                ),
            });
        }
        if let Some(source) = dial.source {
            socket.bind(source).map_err(|error| TcpConnectError {
                stage: "bind_source",
                interface_bound: false,
                local_addr: socket.local_addr().ok(),
                native_closed: false,
                error,
            })?;
        }
        if let Some(interface) = &dial.interface {
            bind_tcp_to_interface(&socket, dial.peer, interface).map_err(|error| {
                TcpConnectError {
                    stage: "bind_interface",
                    interface_bound: false,
                    local_addr: socket.local_addr().ok(),
                    native_closed: false,
                    error,
                }
            })?;
        }
        super::apply_routing_mark(&socket2::SockRef::from(&socket), dial.routing_mark).map_err(
            |error| TcpConnectError {
                stage: "configure_mark",
                interface_bound: dial.interface.is_some(),
                local_addr: socket.local_addr().ok(),
                native_closed: false,
                error,
            },
        )?;
        let interface_bound = dial.interface.is_some();
        let local_addr = socket.local_addr().ok();
        let stream = socket
            .connect(dial.peer)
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
            inner: crate::TcpStorage::Native(stream),
            effective_addresses: None,
            egress_interface: dial.interface,
            socket_protector: protector.and_then(|_| selection.socket_protector_handle()),
            observer: None,
        })
    }
}
