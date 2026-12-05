//! Inbound RFC 9298 `CONNECT-UDP` per-stream `DatagramReply` (`Tx`, `Rx`, `Control`).

use crate::h3::frame::encode_data_frame;
use crate::metadata::protocol_type;
use crate::wire::{
    encode_capsule_vec, encode_h3_datagram, header_overhead, Capsule, DEFAULT_CONTEXT_ID,
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, Mutex as AsyncMutex, Notify};
use zero_core::request::{DatagramTargets, Destination};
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
use zero_transport::quic::owned::{OwnedConnection, OwnedSendStream};

pub(super) struct InboundUdpPacket {
    pub payload: Vec<u8>,
    pub wire_bytes: u64,
}

pub(super) struct ConnectUdpIncoming {
    pub qsid: u64,
    pub target: Destination,
    pub connection: OwnedConnection,
    pub send: Arc<AsyncMutex<OwnedSendStream>>,
    pub rx: mpsc::Receiver<InboundUdpPacket>,
    pub peer_h3_datagram: bool,
    pub dg_routes: Arc<Mutex<HashMap<u64, mpsc::Sender<InboundUdpPacket>>>>,
    pub stream_cancel: CancellationToken,
    pub auth: zero_core::SessionAuth,
    pub facts: InboundConnectionFacts,
}

impl InboundHandshake for ConnectUdpIncoming {
    async fn complete(self, context: HandshakeContext) -> Result<AcceptedRequest, ChannelError> {
        let facts = self.facts.request(
            &context,
            protocol_type(),
            Some(self.target.clone()),
            Some(self.auth),
        )?;
        Ok(AcceptedRequest::Datagram(accept_datagram(Reply {
            qsid: self.qsid,
            target: self.target,
            connection: self.connection,
            send: self.send,
            rx: self.rx,
            peer_h3_datagram: self.peer_h3_datagram,
            dg_routes: self.dg_routes,
            stream_cancel: self.stream_cancel,
            sender: self.facts.original_source.unwrap(),
            facts,
        })))
    }
}

struct Reply {
    qsid: u64,
    target: Destination,
    connection: OwnedConnection,
    send: Arc<AsyncMutex<OwnedSendStream>>,
    rx: mpsc::Receiver<InboundUdpPacket>,
    peer_h3_datagram: bool,
    dg_routes: Arc<Mutex<HashMap<u64, mpsc::Sender<InboundUdpPacket>>>>,
    stream_cancel: CancellationToken,
    sender: SocketAddr,
    facts: zero_core::request::RequestFacts,
}

struct Shared {
    cancel: CancellationToken,
    users: AtomicUsize,
    changed: Notify,
    qsid: u64,
    dg_routes: Arc<Mutex<HashMap<u64, mpsc::Sender<InboundUdpPacket>>>>,
    send: Arc<AsyncMutex<OwnedSendStream>>,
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
                let removed = self.0.dg_routes.lock().unwrap().remove(&self.0.qsid);
                drop(removed);
                if let Ok(mut send) = self.0.send.try_lock() {
                    let _ = send.finish();
                }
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
            self.stream_cancel.cancel();
            let removed = self.dg_routes.lock().unwrap().remove(&self.qsid);
            drop(removed);
            if let Ok(mut send) = self.send.try_lock() {
                let _ = send.finish();
            }
            return Ok(None);
        }
        let shared = Arc::new(Shared {
            cancel: self.stream_cancel,
            users: AtomicUsize::new(2),
            changed: Notify::new(),
            qsid: self.qsid,
            dg_routes: self.dg_routes,
            send: self.send.clone(),
        });
        let tx = Tx {
            qsid: self.qsid,
            connection: self.connection,
            send: self.send,
            peer_h3_datagram: self.peer_h3_datagram,
            pending: None,
            usage: Usage(shared.clone()),
        };
        let rx = Rx {
            qsid: self.qsid,
            target: self.target.clone(),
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
                    max_payload: 65507,
                    targets: DatagramTargets::Fixed(self.target),
                    queued_bytes: 65535,
                },
            },
        }))
    }
}

struct PendingSend {
    payload: Arc<[u8]>,
    future: BoxFuture<'static, Result<usize, SendFailure>>,
}

struct Tx {
    qsid: u64,
    connection: OwnedConnection,
    send: Arc<AsyncMutex<OwnedSendStream>>,
    peer_h3_datagram: bool,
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
        if let Some(pending) = &mut this.pending {
            if pending.payload.as_ref() != response.payload {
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

        // Prefer QUIC datagram when enabled and within peer's max_datagram_size.
        if this.peer_h3_datagram {
            if let Some(max) = this.connection.max_datagram_size() {
                if let Ok(overhead) = header_overhead(this.qsid, DEFAULT_CONTEXT_ID) {
                    if overhead + response.payload.len() <= max {
                        let dg = match encode_h3_datagram(
                            this.qsid,
                            DEFAULT_CONTEXT_ID,
                            response.payload,
                        ) {
                            Ok(dg) => dg,
                            Err(source) => {
                                return Poll::Ready(Err(SendFailure::new(
                                    ChannelError::new(
                                        Stage::Send,
                                        Reason::Protocol,
                                        Impact::Datagram,
                                    )
                                    .with_source(source),
                                    DeliveryState::NotSubmitted,
                                )));
                            }
                        };
                        let wire_len = dg.len();
                        if let Err(err) = this.connection.send_datagram(dg.into()) {
                            return Poll::Ready(Err(SendFailure::new(
                                err,
                                DeliveryState::NotSubmitted,
                            )));
                        }
                        return Poll::Ready(Ok(InboundDatagramReceipt {
                            payload: SendReceipt::accepted(response.payload.len()),
                            protocol_bytes: wire_len,
                        }));
                    }
                }
            }
        }

        // Automatic fallback to HTTP/3 DATA frame carrying RFC 9297 DATAGRAM capsule.
        let capsule = Capsule::Datagram {
            context_id: DEFAULT_CONTEXT_ID,
            payload: response.payload.to_vec(),
        };
        let cap_bytes = match encode_capsule_vec(&capsule) {
            Ok(b) => b,
            Err(source) => {
                return Poll::Ready(Err(SendFailure::new(
                    ChannelError::new(Stage::Send, Reason::Protocol, Impact::Datagram)
                        .with_source(source),
                    DeliveryState::NotSubmitted,
                )));
            }
        };
        let frame = match encode_data_frame(&cap_bytes) {
            Ok(f) => f,
            Err(source) => {
                return Poll::Ready(Err(SendFailure::new(
                    ChannelError::new(Stage::Send, Reason::Protocol, Impact::Datagram)
                        .with_source(source),
                    DeliveryState::NotSubmitted,
                )));
            }
        };
        let wire_len = frame.len();
        let send_stream = this.send.clone();
        let payload_arc: Arc<[u8]> = response.payload.into();
        let mut pending = PendingSend {
            payload: payload_arc,
            future: Box::pin(async move {
                let mut guard = send_stream.lock().await;
                guard.write_all(&frame).await.map_err(|source| {
                    SendFailure::new(
                        ChannelError::new(Stage::Send, Reason::Io, Impact::Session)
                            .with_source(source),
                        DeliveryState::Unknown,
                    )
                })?;
                Ok(wire_len)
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

type PendingRecv = BoxFuture<'static, (mpsc::Receiver<InboundUdpPacket>, Option<InboundUdpPacket>)>;

struct Rx {
    qsid: u64,
    target: Destination,
    rx: Option<mpsc::Receiver<InboundUdpPacket>>,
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
                let Some(InboundUdpPacket {
                    payload,
                    wire_bytes,
                }) = item
                else {
                    return Poll::Ready(Ok(None));
                };
                let dispatch = InboundUdpDispatch::new(
                    protocol_type(),
                    this.target.address.clone(),
                    this.target.port,
                    payload,
                    Some(this.qsid),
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
