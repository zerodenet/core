//! Additive native preparation; existing production dial entrypoints are unchanged.
use super::prepare;
use crate::contract::CancellationToken;
use crate::{
    controlled_tcp::PendingTcpConnect, egress::bind_tcp_to_interface, ControlledTcpControl,
    EgressSelection, TcpConnectError,
};
#[cfg(unix)]
use std::os::fd::{FromRawFd, IntoRawFd};
#[cfg(windows)]
use std::os::windows::io::{FromRawSocket, IntoRawSocket};
use std::{
    net::{SocketAddr, TcpStream},
    sync::Arc,
};
use tokio::net::TcpSocket;
use zero_traits::{DialPolicy, IoObserver};
impl PendingTcpConnect {
    /// Original-controlled readiness I/O to a host-selected local listener.
    /// Selection is pure: no second, unowned UDP route-probe descriptor.
    pub fn prepare_listener_probe(
        peer: SocketAddr,
        parent: CancellationToken,
    ) -> Result<(Self, ControlledTcpControl), TcpConnectError> {
        let selection = EgressSelection::local_service(peer);
        Self::prepare(peer, &DialPolicy::default(), &selection, parent, None)
    }

    /// Reuses the production policy validation, source and interface binding.
    /// Transfers (never duplicates) the raw socket into a persistent owner before
    /// any connect future exists. A Tokio runtime with I/O is required when
    /// polling `connect`, just as for other native Tokio socket operations.
    pub fn prepare(
        peer: SocketAddr,
        policy: &DialPolicy,
        selection: &EgressSelection,
        parent: CancellationToken,
        observer: Option<Arc<dyn IoObserver>>,
    ) -> Result<(Self, ControlledTcpControl), TcpConnectError> {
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
        if let Err(error) =
            crate::socket_protector::protect_socket(&socket, selection.socket_protector_ref())
        {
            // Explicitly close the raw OS socket and verify the close return
            // code so a fail-closed protect_fd error proves native cleanup
            // without poisoning the carrier slot as Unknown.
            #[cfg(unix)]
            let native_closed = unsafe { libc::close(socket.into_raw_fd()) == 0 };
            #[cfg(not(unix))]
            let native_closed = {
                drop(socket);
                false
            };
            return Err(TcpConnectError {
                stage: "protect_socket",
                interface_bound: false,
                local_addr: None,
                native_closed,
                error,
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
                native_closed: false,
                interface_bound: dial.interface.is_some(),
                local_addr: socket.local_addr().ok(),
                error,
            },
        )?;
        // SAFETY: IntoRawFd relinquishes the one socket. The std wrapper takes
        // that exact ownership once; there is no clone, dup, or connect await.
        #[cfg(unix)]
        let original = unsafe { TcpStream::from_raw_fd(socket.into_raw_fd()) };
        // SAFETY: the same exclusive ownership transfer on Winsock; no clone.
        #[cfg(windows)]
        let original = unsafe { TcpStream::from_raw_socket(socket.into_raw_socket()) };
        Ok(Self::from_socket(
            original,
            dial.peer,
            dial.interface,
            parent,
            observer,
        ))
    }
}
