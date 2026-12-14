use super::prepare;
use crate::{
    egress::{bind_udp_to_interface, datagram_bind_address},
    EgressSelection, TokioDatagramSocket,
};
use std::{io, net::SocketAddr};
use tokio::net::UdpSocket;
use zero_traits::{AddressFamily, DialPolicy};
impl TokioDatagramSocket {
    pub async fn bind_for_peer_with_policy(
        peer: SocketAddr,
        policy: &DialPolicy,
        selection: &EgressSelection,
    ) -> io::Result<Self> {
        Self::bind_for_peer_with_policy_preserving_port(peer, None, policy, selection).await
    }
    /// A preferred-port conflict (including Windows WSAEACCES) permits one
    /// ephemeral retry. Source address, family, interface and route mark remain.
    pub async fn bind_for_peer_with_policy_preserving_port(
        peer: SocketAddr,
        preferred_port: Option<u16>,
        policy: &DialPolicy,
        selection: &EgressSelection,
    ) -> io::Result<Self> {
        Self::bind_for_peer_with_policy_preserving_port_with_egress(
            peer,
            preferred_port,
            policy,
            selection,
            None,
        )
        .await
    }
    /// Same as [`Self::bind_for_peer_with_policy_preserving_port`], retaining
    /// `egress_control` so subsequent non-blocking sends guard against
    /// concurrent `SocketProtector` transitions.
    pub async fn bind_for_peer_with_policy_preserving_port_with_egress(
        peer: SocketAddr,
        preferred_port: Option<u16>,
        policy: &DialPolicy,
        selection: &EgressSelection,
        egress_control: Option<&crate::EgressInterfaceControl>,
    ) -> io::Result<Self> {
        let (dial, source, v6_only) = prepare_udp(peer, preferred_port, policy, selection)?;
        let original = crate::socket_protector::new_udp_socket(source)
            .map_err(|error| phase("create_socket", error))?;
        crate::socket_protector::protect_socket_async(
            &original,
            selection.socket_protector_ref(),
            None,
        )
        .await
        .map_err(|error| phase("protect_socket", error))?;
        let (socket, source) =
            crate::socket_protector::bind_udp_socket(original, source, v6_only, preferred_port)
                .map_err(|error| phase("bind_source", error))?;
        Self::finish_policy_bind(dial, socket, source, selection, egress_control)
    }
    /// Synchronous native acquisition with no observer callbacks or hidden job.
    /// A grant owner must reserve its attempt before calling this and install
    /// success before its next await. An error can consume a native handle (for
    /// example Tokio registration failure); it is not a native close receipt.
    pub fn bind_for_peer_with_policy_preserving_port_sync(
        peer: SocketAddr,
        preferred_port: Option<u16>,
        policy: &DialPolicy,
        selection: &EgressSelection,
    ) -> io::Result<Self> {
        Self::bind_for_peer_with_policy_preserving_port_sync_with_egress(
            peer,
            preferred_port,
            policy,
            selection,
            None,
        )
    }
    /// Same as [`Self::bind_for_peer_with_policy_preserving_port_sync`],
    /// retaining `egress_control` for send-time `SocketProtector` verification.
    pub fn bind_for_peer_with_policy_preserving_port_sync_with_egress(
        peer: SocketAddr,
        preferred_port: Option<u16>,
        policy: &DialPolicy,
        selection: &EgressSelection,
        egress_control: Option<&crate::EgressInterfaceControl>,
    ) -> io::Result<Self> {
        let (dial, source, v6_only) = prepare_udp(peer, preferred_port, policy, selection)?;
        let (socket, source) = crate::socket_protector::create_and_bind_udp_socket(
            source,
            v6_only,
            preferred_port,
            selection.socket_protector_ref(),
        )
        .map_err(|error| phase("bind_source", error))?;
        Self::finish_policy_bind(dial, socket, source, selection, egress_control)
    }

    fn finish_policy_bind(
        dial: super::PreparedDial,
        socket: std::net::UdpSocket,
        source: SocketAddr,
        selection: &EgressSelection,
        egress_control: Option<&crate::EgressInterfaceControl>,
    ) -> io::Result<Self> {
        if let Some(interface) = &dial.interface {
            bind_udp_to_interface(&socket, source, interface)
                .map_err(|error| phase("bind_interface", error))?;
        }
        super::apply_routing_mark(&socket2::SockRef::from(&socket), dial.routing_mark)
            .map_err(|error| phase("configure_mark", error))?;
        socket
            .set_nonblocking(true)
            .map_err(|error| phase("configure_socket", error))?;
        let bound_protector = selection
            .socket_protector_handle()
            .filter(|_| crate::socket_protector::SOCKET_PROTECTOR_EFFECTIVE);
        let protected_at_bind = crate::socket_protector::SOCKET_PROTECTOR_EFFECTIVE
            && selection.socket_protector_ref().is_some();
        UdpSocket::from_std(socket)
            .map(|inner| Self {
                inner,
                egress_interface: dial.interface,
                egress_control: egress_control.cloned(),
                bound_protector,
                protected_at_bind,
                observer: None,
            })
            .map_err(|error| phase("configure_socket", error))
    }
}

fn prepare_udp(
    peer: SocketAddr,
    preferred_port: Option<u16>,
    policy: &DialPolicy,
    selection: &EgressSelection,
) -> io::Result<(super::PreparedDial, SocketAddr, bool)> {
    let dial =
        prepare(peer, policy, selection).map_err(|error| phase("validate_dial_policy", error))?;
    let mut source = match dial.source {
        Some(source) => source,
        None => datagram_bind_address(dial.peer, dial.interface.as_ref())
            .map_err(|error| phase("select_source", error))?,
    };
    source.set_port(preferred_port.unwrap_or(0));
    let v6_only = policy
        .effective_family()
        .is_ok_and(|family| family == AddressFamily::OnlyIpv6);
    Ok((dial, source, v6_only))
}
fn phase(stage: &'static str, error: io::Error) -> io::Error {
    // The outer error adds context, so its raw_os_error() may be None. Keep the
    // original error (including its native code or typed payload) in source().
    io::Error::new(
        error.kind(),
        BindPhaseError {
            stage,
            source: error,
        },
    )
}
#[derive(Debug)]
struct BindPhaseError {
    stage: &'static str,
    source: io::Error,
}
impl std::fmt::Display for BindPhaseError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.stage, self.source)
    }
}
impl std::error::Error for BindPhaseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}
#[cfg(test)]
#[path = "../../tests/dial_policy/udp_error.rs"]
mod tests;
