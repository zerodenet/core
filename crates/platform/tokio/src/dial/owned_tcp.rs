//! Original-controlled native TCP preparation.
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
        let protector = crate::socket_protector::tcp_protector(
            selection.socket_protector_ref(),
            dial.peer,
            dial.source.is_some() || dial.interface.is_some() || dial.routing_mark.is_some(),
        );
        #[cfg(unix)]
        if let Some(protector) = protector.and_then(|_| selection.socket_protector_handle()) {
            // Transfer the unique, untouched fd before the caller can poll
            // protection. The retained controller owns cancellation receipts.
            let original = unsafe { TcpStream::from_raw_fd(socket.into_raw_fd()) };
            let (mut pending, control) =
                Self::from_socket(original, dial.peer, dial.interface, parent, observer);
            pending.defer_protection(dial.source, dial.routing_mark, protector);
            return Ok((pending, control));
        }
        #[cfg(not(unix))]
        let _ = protector; // Socket protection is a Unix-only facility.
        let configured = (|| {
            if let Some(source) = dial.source {
                socket
                    .bind(source)
                    .map_err(|error| ("bind_source", false, error))?;
            }
            if let Some(interface) = &dial.interface {
                bind_tcp_to_interface(&socket, dial.peer, interface)
                    .map_err(|error| ("bind_interface", false, error))?;
            }
            super::apply_routing_mark(&socket2::SockRef::from(&socket), dial.routing_mark)
                .map_err(|error| ("configure_mark", dial.interface.is_some(), error))
        })();
        if let Err((stage, interface_bound, error)) = configured {
            let local_addr = socket.local_addr().ok();
            // The original has not yet transferred into its controller. An
            // actual OS close (not Drop) may settle this preparation failure.
            #[cfg(unix)]
            let native_closed = unsafe { libc::close(socket.into_raw_fd()) == 0 };
            #[cfg(not(unix))]
            let native_closed = false;
            return Err(TcpConnectError {
                stage,
                interface_bound,
                local_addr,
                native_closed,
                error,
            });
        }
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
