//! Fixed profile entry points for protocols that already own their settings.
//! Capture each poll entry here, not in the protocol embedding the handshake.
//! The generic implementations remain the sole owners of layering semantics.
use super::{RuntimeError, TcpRelayStream, TokioSocket};
use crate::profile::{
    OwnedClientTlsProfile, OwnedGrpcProfile, OwnedH2Profile, OwnedHttpUpgradeProfile,
    OwnedWebSocketProfile,
};
use std::future::Future;

pub type StreamTransportStack<'a> = super::StreamTransportStack<
    'a,
    OwnedClientTlsProfile,
    OwnedWebSocketProfile,
    OwnedGrpcProfile,
    OwnedH2Profile,
    OwnedHttpUpgradeProfile,
>;

#[inline(never)]
pub fn connect_socket_transport_stack<'a>(
    carrier: TokioSocket,
    stack: StreamTransportStack<'a>,
    server: &'a str,
    port: u16,
    invalid_message: &'static str,
) -> impl Future<Output = Result<TcpRelayStream, RuntimeError>> + 'a {
    crate::local_poll(super::connect_socket_transport_stack(
        carrier,
        stack,
        server,
        port,
        invalid_message,
    ))
}

#[inline(never)]
pub fn connect_relay_transport_stack<'a>(
    carrier: TcpRelayStream,
    stack: StreamTransportStack<'a>,
    server: &'a str,
    port: u16,
    invalid_message: &'static str,
) -> impl Future<Output = Result<TcpRelayStream, RuntimeError>> + 'a {
    crate::local_poll(super::connect_relay_transport_stack(
        carrier,
        stack,
        server,
        port,
        invalid_message,
    ))
}

/// The carrier is already prepared; never reconnect it.
#[inline(never)]
pub fn connect_layered_transport_stack<'a>(
    carrier: TcpRelayStream,
    stack: StreamTransportStack<'a>,
    server: &'a str,
    port: u16,
    invalid_message: &'static str,
) -> impl Future<Output = Result<TcpRelayStream, RuntimeError>> + 'a {
    crate::local_poll(super::connect_layered_transport_stack(
        carrier,
        stack,
        server,
        port,
        invalid_message,
    ))
}
