//! Inbound per-`assoc_id` UDP association (`DatagramReply`, `Tx`, `Rx`, `Control`)
//! supporting both `native` (QUIC datagram) and `quic` (QUIC uni-stream) modes.

use crate::fragment::{fragment_packet, AssembledPacket};
use crate::metadata::protocol_type;
use crate::validation::UdpRelayMode;
use crate::wire::WireAddress;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, Notify};
use zero_core::request::Destination;
use zero_core::InboundUdpDispatch;
use zero_platform_tokio::contract::{
    context::{HandshakeContext, InboundConnectionFacts},
    datagram::{DatagramLimits, DatagramRx, DatagramSession, DatagramTx},
    inbound::{
        accept_datagram, AcceptedRequest, DatagramReply, DatagramReplyResult, InboundDatagramEvent,
        InboundDatagramReceipt, InboundDatagramResponse, InboundDatagramSession, InboundHandshake,
        ReplyOutcome,
    },
    lifecycle::{ChannelControl, CloseReport},
    BoxFuture, CancellationToken, ChannelError, CloseReason, DeliveryState, Impact, Reason,
    SendFailure, SendReceipt, Stage,
};
use zero_transport::quic::owned::OwnedConnection;

pub(super) struct AssocPacket {
    pub packet: AssembledPacket,
    pub wire_bytes: u64,
}

pub(super) struct Incoming {
    pub assoc_id: u16,
    pub connection: OwnedConnection,
    pub rx: mpsc::Receiver<AssocPacket>,
    pub udp_mode: Arc<Mutex<Option<UdpRelayMode>>>,
    pub assocs: Arc<Mutex<HashMap<u16, mpsc::Sender<AssocPacket>>>>,
    pub max_payload: usize,
    pub auth: zero_core::SessionAuth,
    pub facts: InboundConnectionFacts,
}

impl InboundHandshake for Incoming {
    async fn complete(self, context: HandshakeContext) -> Result<AcceptedRequest, ChannelError> {
        let facts = self
            .facts
            .request(&context, protocol_type(), None, Some(self.auth))?;
        Ok(AcceptedRequest::Datagram(accept_datagram(Reply {
            assoc_id: self.assoc_id,
            connection: self.connection,
            rx: self.rx,
            udp_mode: self.udp_mode,
            assocs: self.assocs,
            max_payload: self.max_payload,
            sender: self.facts.original_source.unwrap(),
            facts,
        })))
    }
}

struct Reply {
    assoc_id: u16,
    connection: OwnedConnection,
    rx: mpsc::Receiver<AssocPacket>,
    udp_mode: Arc<Mutex<Option<UdpRelayMode>>>,
    assocs: Arc<Mutex<HashMap<u16, mpsc::Sender<AssocPacket>>>>,
    max_payload: usize,
    sender: SocketAddr,
    facts: zero_core::request::RequestFacts,
}

struct Shared {
    cancel: CancellationToken,
    users: AtomicUsize,
    changed: Notify,
    assoc_id: u16,
    assocs: Arc<Mutex<HashMap<u16, mpsc::Sender<AssocPacket>>>>,
}

struct Usage(Arc<Shared>);
impl Drop for Usage {
    fn drop(&mut self) {
        self.0.users.fetch_sub(1, Ordering::AcqRel);
        self.0.changed.notify_waiters();
    }
}

struct Control(Arc<Shared>);

impl ChannelControl for Control {
    fn cancel(&self, _: CloseReason) {
        self.0.cancel.cancel();
    }

    async fn wait_closed(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Result<CloseReport, ChannelError> {
        self.0.cancel.cancel();
        loop {
            let notified = self.0.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.0.users.load(Ordering::Acquire) == 0 {
                let removed = self.0.assocs.lock().unwrap().remove(&self.0.assoc_id);
                drop(removed);
                return Ok(CloseReport::default());
            }
            tokio::time::timeout_at(deadline, notified)
                .await
                .map_err(|source| {
                    ChannelError::new(Stage::Close, Reason::Timeout, Impact::Session)
                        .with_source(source)
                })?;
        }
    }
}

impl DatagramReply for Reply {
    type Tx = Tx;
    type Rx = Rx;
    type Control = Control;

    fn facts(&self) -> &zero_core::request::RequestFacts {
        &self.facts
    }

    async fn respond(self, outcome: ReplyOutcome) -> DatagramReplyResult<Tx, Rx, Control> {
        if !matches!(outcome, ReplyOutcome::LocalChannelReady) {
            let removed = self.assocs.lock().unwrap().remove(&self.assoc_id);
            drop(removed);
            return Ok(None);
        }
        let shared = Arc::new(Shared {
            cancel: CancellationToken::new(),
            users: AtomicUsize::new(2),
            changed: Notify::new(),
            assoc_id: self.assoc_id,
            assocs: self.assocs,
        });
        let tx = Tx {
            assoc_id: self.assoc_id,
            connection: self.connection,
            udp_mode: self.udp_mode,
            next_pkt_id: AtomicU16::new(0),
            pending: None,
            usage: Usage(shared.clone()),
        };
        let rx = Rx {
            rx: Some(self.rx),
            pending: None,
            sender: self.sender,
            usage: Usage(shared.clone()),
        };
        Ok(Some(InboundDatagramSession {
            negotiation: Default::default(),
            io: DatagramSession {
                tx,
                rx,
                control: Control(shared),
                limits: DatagramLimits {
                    max_payload: self.max_payload,
                    targets: zero_core::request::DatagramTargets::Multiple,
                    queued_bytes: self.max_payload.max(65535),
                },
            },
        }))
    }
}

struct PendingSend {
    source: Destination,
    payload: Arc<[u8]>,
    future: BoxFuture<'static, Result<usize, SendFailure>>,
}

struct Tx {
    assoc_id: u16,
    connection: OwnedConnection,
    udp_mode: Arc<Mutex<Option<UdpRelayMode>>>,
    next_pkt_id: AtomicU16,
    pending: Option<PendingSend>,
    usage: Usage,
}

impl<'a> DatagramTx<InboundDatagramResponse<'a>, InboundDatagramReceipt> for Tx {
    fn poll_send(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        response: &InboundDatagramResponse<'a>,
    ) -> Poll<Result<InboundDatagramReceipt, SendFailure>> {
        let this = self.get_mut();
        if this.usage.0.cancel.is_cancelled() {
            this.pending = None;
            return Poll::Ready(Err(SendFailure::new(
                ChannelError::new(Stage::Send, Reason::Revoked, Impact::Session),
                DeliveryState::NotSubmitted,
            )));
        }
        if let Some(id) = response.client_session_id {
            if id != u64::from(this.assoc_id) {
                return Poll::Ready(Err(SendFailure::new(
                    ChannelError::new(Stage::Send, Reason::InvalidConfig, Impact::Session),
                    DeliveryState::NotSubmitted,
                )));
            }
        }

        if let Some(pending) = &mut this.pending {
            if pending.source != response.source || pending.payload.as_ref() != response.payload {
                this.usage.0.cancel.cancel();
                this.pending = None;
                return Poll::Ready(Err(SendFailure::new(
                    ChannelError::new(Stage::Send, Reason::Protocol, Impact::Session),
                    DeliveryState::NotSubmitted,
                )));
            }
            let result = std::task::ready!(pending.future.as_mut().poll(cx));
            this.pending = None;
            return Poll::Ready(result.map(|protocol_bytes| InboundDatagramReceipt {
                payload: SendReceipt::accepted(response.payload.len()),
                protocol_bytes,
            }));
        }

        let mode = this
            .udp_mode
            .lock()
            .unwrap()
            .unwrap_or(UdpRelayMode::Native);
        let pkt_id = this.next_pkt_id.fetch_add(1, Ordering::AcqRel);
        let wire_addr = match WireAddress::from_destination(&response.source) {
            Ok(addr) => addr,
            Err(source) => {
                return Poll::Ready(Err(SendFailure::new(
                    ChannelError::new(Stage::Send, Reason::Protocol, Impact::Datagram)
                        .with_source(source),
                    DeliveryState::NotSubmitted,
                )));
            }
        };

        match mode {
            UdpRelayMode::Native => {
                let Some(max) = this.connection.max_datagram_size() else {
                    return Poll::Ready(Err(SendFailure::new(
                        ChannelError::new(Stage::Send, Reason::Unsupported, Impact::Session),
                        DeliveryState::NotSubmitted,
                    )));
                };
                let fragments = match fragment_packet(
                    this.assoc_id,
                    pkt_id,
                    wire_addr,
                    response.payload,
                    max,
                ) {
                    Ok(f) => f,
                    Err(source) => {
                        return Poll::Ready(Err(SendFailure::new(
                            ChannelError::new(Stage::Send, Reason::Protocol, Impact::Datagram)
                                .with_source(source),
                            DeliveryState::NotSubmitted,
                        )));
                    }
                };
                let mut protocol_bytes = 0usize;
                for fragment in fragments {
                    let size = fragment.len();
                    if let Err(err) = this.connection.send_datagram(fragment.into()) {
                        return Poll::Ready(Err(SendFailure::new(
                            err,
                            if protocol_bytes == 0 {
                                DeliveryState::NotSubmitted
                            } else {
                                DeliveryState::Unknown
                            },
                        )));
                    }
                    protocol_bytes += size;
                }
                Poll::Ready(Ok(InboundDatagramReceipt {
                    payload: SendReceipt::accepted(response.payload.len()),
                    protocol_bytes,
                }))
            }
            UdpRelayMode::Quic => {
                let fragments = match fragment_packet(
                    this.assoc_id,
                    pkt_id,
                    wire_addr,
                    response.payload,
                    u16::MAX as usize,
                ) {
                    Ok(f) => f,
                    Err(source) => {
                        return Poll::Ready(Err(SendFailure::new(
                            ChannelError::new(Stage::Send, Reason::Protocol, Impact::Datagram)
                                .with_source(source),
                            DeliveryState::NotSubmitted,
                        )));
                    }
                };
                let conn = match this.connection.try_clone() {
                    Ok(conn) => conn,
                    Err(err) => {
                        return Poll::Ready(Err(SendFailure::new(
                            err,
                            DeliveryState::NotSubmitted,
                        )));
                    }
                };
                let payload_arc: Arc<[u8]> = response.payload.into();
                let source_dest = response.source.clone();
                let mut pending = PendingSend {
                    source: source_dest,
                    payload: payload_arc,
                    future: Box::pin(async move {
                        let mut protocol_bytes = 0usize;
                        for fragment in fragments {
                            let size = fragment.len();
                            let delivery_on_err = if protocol_bytes == 0 {
                                DeliveryState::NotSubmitted
                            } else {
                                DeliveryState::Unknown
                            };
                            let mut uni = conn
                                .open_uni()
                                .await
                                .map_err(|err| SendFailure::new(err, delivery_on_err))?;
                            uni.write_all(&fragment).await.map_err(|source| {
                                SendFailure::new(
                                    ChannelError::new(Stage::Send, Reason::Io, Impact::Session)
                                        .with_source(source),
                                    delivery_on_err,
                                )
                            })?;
                            uni.finish().map_err(|source| {
                                SendFailure::new(
                                    ChannelError::new(Stage::Send, Reason::Io, Impact::Session)
                                        .with_source(source),
                                    DeliveryState::Unknown,
                                )
                            })?;
                            protocol_bytes += size;
                        }
                        Ok(protocol_bytes)
                    }),
                };
                match pending.future.as_mut().poll(cx) {
                    Poll::Pending => {
                        this.pending = Some(pending);
                        Poll::Pending
                    }
                    Poll::Ready(result) => {
                        Poll::Ready(result.map(|protocol_bytes| InboundDatagramReceipt {
                            payload: SendReceipt::accepted(response.payload.len()),
                            protocol_bytes,
                        }))
                    }
                }
            }
        }
    }
}

type PendingRecv = BoxFuture<'static, (mpsc::Receiver<AssocPacket>, Option<AssocPacket>)>;

struct Rx {
    rx: Option<mpsc::Receiver<AssocPacket>>,
    pending: Option<PendingRecv>,
    sender: SocketAddr,
    usage: Usage,
}

impl DatagramRx<InboundDatagramEvent> for Rx {
    fn poll_recv(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<InboundDatagramEvent>, ChannelError>> {
        let this = self.get_mut();
        if this.usage.0.cancel.is_cancelled() {
            return Poll::Ready(Ok(None));
        }
        if this.pending.is_none() {
            let Some(mut rx) = this.rx.take() else {
                return Poll::Ready(Ok(None));
            };
            let cancel = this.usage.0.cancel.clone();
            this.pending = Some(Box::pin(async move {
                let item = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => None,
                    item = rx.recv() => item,
                };
                (rx, item)
            }));
        }
        match this.pending.as_mut().unwrap().as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready((rx, item)) => {
                this.rx = Some(rx);
                this.pending = None;
                let Some(AssocPacket { packet, wire_bytes }) = item else {
                    return Poll::Ready(Ok(None));
                };
                let (address, port) = packet.addr.into_address_port().map_err(|source| {
                    ChannelError::new(Stage::Receive, Reason::Protocol, Impact::Datagram)
                        .with_source(source)
                })?;
                let dispatch = InboundUdpDispatch::new(
                    protocol_type(),
                    address,
                    port,
                    packet.payload,
                    Some(u64::from(packet.assoc_id)),
                );
                Poll::Ready(Ok(Some(InboundDatagramEvent::Packet {
                    dispatch,
                    sender: this.sender,
                    protocol_bytes: wire_bytes,
                })))
            }
        }
    }
}
