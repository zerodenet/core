//! Standard logical UDP session over one original in-memory stack socket.
//! The endpoint keeps the shared wire/native owner and its original Scope.
use std::{
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};
use zero_core::{
    component::AssociationId,
    packet::Datagram,
    request::{DatagramTargets, Destination},
};
use zero_platform_tokio::contract::{
    datagram::{DatagramLimits, DatagramRx, DatagramSession, DatagramTx},
    CancellationToken, ChannelError, DeliveryState, Impact, Reason, SendFailure, SendReceipt,
    Stage,
};
use zero_stack::client_udp::{
    ClientUdpCloseReceipt, ClientUdpPacketEvent, ClientUdpSendError, ClientUdpSocket,
};

mod control;
mod tx;
type Cancelled = Pin<Box<dyn Future<Output = ()> + Send>>;
pub(super) struct Tx {
    shared: Arc<Shared>,
    cancelled: Cancelled,
    user_stop: CancellationToken,
    users_cancelled: Cancelled,
    _user: Arc<crate::runtime::packet_flow::FlowUser>,
}
pub(super) struct Rx {
    shared: Arc<Shared>,
    cancelled: Cancelled,
    user_stop: CancellationToken,
    users_cancelled: Cancelled,
    _user: Arc<crate::runtime::packet_flow::FlowUser>,
}
pub(super) struct Control {
    shared: Arc<Shared>,
    deadline: Option<tokio::time::Instant>,
}
pub(super) type Session = DatagramSession<Tx, Rx, Control>;
type Sending = Pin<Box<dyn Future<Output = Result<(), ClientUdpSendError>> + Send>>;
struct Pending {
    frame: Arc<Datagram>,
    sending: Sending,
}
struct State {
    pending: Option<Pending>,
    first: Option<Arc<ChannelError>>,
}
struct Original {
    socket: ClientUdpSocket,
    closed: Option<ClientUdpCloseReceipt>,
}
struct Shared {
    original: Mutex<Original>,
    state: Mutex<State>,
    peer: SocketAddr,
    target: Destination,
    association: AssociationId,
    cancel: CancellationToken,
    // The same token requires both returned actual views and matching logical
    // socket closure; a retained control alone cannot refund this user.
    user: Mutex<Option<Arc<crate::runtime::packet_flow::FlowUser>>>,
    completion: crate::runtime::packet_flow::FlowLogicalClose,
}
pub(super) fn session(
    socket: ClientUdpSocket,
    peer: SocketAddr,
    target: Destination,
    association: AssociationId,
    cancel: CancellationToken,
    user: crate::runtime::packet_flow::FlowUser,
    user_stop: CancellationToken,
) -> Session {
    let user = Arc::new(user);
    let completion = user.logical_completion();
    let shared = Arc::new(Shared {
        original: Mutex::new(Original {
            socket,
            closed: None,
        }),
        state: Mutex::new(State {
            pending: None,
            first: None,
        }),
        peer,
        target: target.clone(),
        association,
        cancel: cancel.child_token(),
        user: Mutex::new(Some(user.clone())),
        completion,
    });
    DatagramSession {
        tx: Tx {
            shared: shared.clone(),
            cancelled: Box::pin(shared.cancel.clone().cancelled_owned()),
            user_stop: user_stop.clone(),
            users_cancelled: Box::pin(user_stop.clone().cancelled_owned()),
            _user: user.clone(),
        },
        rx: Rx {
            shared: shared.clone(),
            cancelled: Box::pin(shared.cancel.clone().cancelled_owned()),
            user_stop: user_stop.clone(),
            users_cancelled: Box::pin(user_stop.clone().cancelled_owned()),
            _user: user.clone(),
        },
        control: Control {
            shared,
            deadline: None,
        },
        limits: DatagramLimits {
            max_payload: 65_507,
            targets: DatagramTargets::Fixed(target),
            queued_bytes: 65_507,
        },
    }
}
fn failure(stage: Stage, reason: Reason) -> ChannelError {
    ChannelError::new(stage, reason, Impact::Session)
}
impl Shared {
    fn stop(&self) {
        let sender = self
            .original
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .socket
            .sender();
        let _notifications = sender.defer_memory_notifications();
        self.cancel.cancel();
        let mut original = self
            .original
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if original.closed.is_none() {
            original.closed = Some(original.socket.close());
        }
    }
    fn poll_pending(&self, cx: &mut Context<'_>) -> Poll<Result<(), ClientUdpSendError>> {
        let sender = self
            .original
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .socket
            .sender();
        let _notifications = sender.defer_memory_notifications();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(pending) = state.pending.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        let result = std::task::ready!(pending.sending.as_mut().poll(cx));
        state.pending.take();
        if let Err(source) = &result {
            if source.accepted_fragments != 0 && state.first.is_none() {
                let mut error = failure(Stage::Send, Reason::Io).with_source(*source);
                error.delivery = DeliveryState::Unknown;
                state.first = Some(Arc::new(error));
            }
        }
        Poll::Ready(result)
    }
}
impl DatagramRx for Rx {
    fn poll_recv(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Datagram>, ChannelError>> {
        if self.user_stop.is_cancelled() || self.users_cancelled.as_mut().poll(cx).is_ready() {
            self.shared.stop();
            return Poll::Ready(Err(failure(Stage::Receive, Reason::Revoked)));
        }
        if !self.shared.cancel.is_cancelled() && self.cancelled.as_mut().poll(cx).is_ready() {
            self.shared.stop();
        }
        let shared = &self.shared;
        if shared.cancel.is_cancelled() {
            shared.stop();
            return Poll::Ready(Ok(None));
        }
        let sender = shared
            .original
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .socket
            .sender();
        let _notifications = sender.defer_memory_notifications();
        let mut original = shared
            .original
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            match std::task::ready!(original.socket.poll_recv_packet_event(cx)) {
                Some(ClientUdpPacketEvent::Datagram(packet)) => {
                    if packet.source.ip != shared.peer.ip()
                        || packet.source.port != shared.peer.port()
                    {
                        continue;
                    }
                    return Poll::Ready(Ok(Some(Datagram {
                        // Receive facts name the authenticated numeric peer;
                        // the configured domain remains the send target only.
                        address: Destination::new(
                            match packet.source.ip {
                                std::net::IpAddr::V4(ip) => zero_core::Address::Ipv4(ip.octets()),
                                std::net::IpAddr::V6(ip) => zero_core::Address::Ipv6(ip.octets()),
                            },
                            packet.source.port,
                        ),
                        association: shared.association,
                        payload: packet.payload,
                    })));
                }
                Some(ClientUdpPacketEvent::IcmpError(source)) => {
                    return Poll::Ready(Err(failure(Stage::Receive, Reason::Io).with_source(
                        std::io::Error::new(
                            std::io::ErrorKind::NetworkUnreachable,
                            format!("packet endpoint ICMP error: {source:?}"),
                        ),
                    )))
                }
                None => return Poll::Ready(Ok(None)),
            }
        }
    }
}

#[cfg(test)]
#[path = "session_udp/tests/recovery.rs"]
mod recovery;
