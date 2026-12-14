//! Linux `TPROXY` transparent UDP inbound connection and dual-stack pair source.
use super::socket_addr_to_destination;
use std::{
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};
use zero_core::{
    request::{DatagramTargets, Destination, RequestFacts},
    ProtocolType,
};
use zero_platform_tokio::contract::{
    context::{AcceptContext, HandshakeContext},
    datagram::{DatagramLimits, DatagramRx, DatagramSession, DatagramTx},
    inbound::{
        accept_datagram,
        udp::{DatagramPeer, PeerControl, PeerRx, PeerTx},
        AcceptedRequest, DatagramReply, InboundDatagramEvent, InboundDatagramReceipt,
        InboundDatagramResponse, InboundDatagramSession, InboundHandshake, InboundSource,
        PendingInbound, ReplyOutcome,
    },
    BoxFuture, ChannelError, DeliveryState, Impact, Reason, SendFailure, SendReceipt, Stage,
};

pub(super) struct Connection {
    peer: DatagramPeer,
    listen_addr: Option<SocketAddr>,
}

impl Connection {
    pub(super) fn new(peer: DatagramPeer, listen_addr: Option<SocketAddr>) -> Self {
        Self { peer, listen_addr }
    }
}

impl InboundHandshake for Connection {
    async fn complete(self, context: HandshakeContext) -> Result<AcceptedRequest, ChannelError> {
        let orig_dst = self.peer.original_dst().ok_or_else(|| {
            ChannelError::new(Stage::Handshake, Reason::Unsupported, Impact::Session).with_source(
                std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "missing transparent UDP original destination",
                ),
            )
        })?;
        if self.listen_addr.is_some_and(|listen| {
            listen.port() != 0
                && orig_dst.port() == listen.port()
                && (orig_dst.ip() == listen.ip()
                    || (listen.ip().is_unspecified() && orig_dst.ip().is_loopback()))
        }) {
            return Err(
                ChannelError::new(Stage::Handshake, Reason::Protocol, Impact::Session).with_source(
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "transparent UDP target matches inbound listen address",
                    ),
                ),
            );
        }
        let target = socket_addr_to_destination(orig_dst);
        let connection = self.peer.connection_facts().map_err(io_err)?;
        let sender = connection.effective_source.expect("actual UDP sender");
        let facts =
            connection.request(&context, ProtocolType::UNKNOWN, Some(target.clone()), None)?;
        Ok(AcceptedRequest::Datagram(accept_datagram(Reply {
            peer: self.peer,
            target,
            orig_dst,
            sender,
            facts,
        })))
    }
}

struct Reply {
    peer: DatagramPeer,
    target: Destination,
    orig_dst: SocketAddr,
    sender: SocketAddr,
    facts: RequestFacts,
}

impl DatagramReply for Reply {
    type Tx = Tx;
    type Rx = Rx;
    type Control = PeerControl;

    fn facts(&self) -> &RequestFacts {
        &self.facts
    }

    async fn respond(
        self,
        outcome: ReplyOutcome,
    ) -> Result<Option<InboundDatagramSession<Tx, Rx, PeerControl>>, ChannelError> {
        if !matches!(outcome, ReplyOutcome::LocalChannelReady) {
            return Ok(None);
        }
        let (tx, rx, control) = self.peer.split();
        Ok(Some(InboundDatagramSession {
            negotiation: Default::default(),
            io: DatagramSession {
                tx: Tx {
                    io: Some(tx),
                    orig_dst: self.orig_dst,
                    pending: None,
                },
                rx: Rx {
                    io: rx,
                    target: self.target.clone(),
                    sender: self.sender,
                },
                control,
                limits: DatagramLimits {
                    max_payload: 65535,
                    targets: DatagramTargets::Fixed(self.target),
                    queued_bytes: 65535,
                },
            },
        }))
    }
}

struct Tx {
    io: Option<PeerTx>,
    orig_dst: SocketAddr,
    pending: Option<BoxFuture<'static, (PeerTx, Result<InboundDatagramReceipt, SendFailure>)>>,
}

impl<'a> DatagramTx<InboundDatagramResponse<'a>, InboundDatagramReceipt> for Tx {
    fn poll_send(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        frame: &InboundDatagramResponse<'a>,
    ) -> Poll<Result<InboundDatagramReceipt, SendFailure>> {
        let this = self.get_mut();
        if this.pending.is_none() {
            let tx = this.io.take().expect("one actual sender");
            let payload = frame.payload.to_vec();
            let orig_dst = this.orig_dst;
            this.pending = Some(Box::pin(async move {
                let result = tx
                    .send_from_orig_dst(&payload, orig_dst)
                    .await
                    .map_err(|source| SendFailure::new(io_err(source), DeliveryState::NotSubmitted))
                    .and_then(|written| {
                        if written != payload.len() {
                            return Err(SendFailure::new(
                                ChannelError::new(Stage::Send, Reason::Internal, Impact::Session),
                                DeliveryState::Unknown,
                            ));
                        }
                        Ok(InboundDatagramReceipt {
                            payload: SendReceipt::accepted(written),
                            protocol_bytes: written,
                        })
                    });
                (tx, result)
            }));
        }
        match this.pending.as_mut().unwrap().as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready((tx, result)) => {
                this.pending = None;
                this.io = Some(tx);
                Poll::Ready(result)
            }
        }
    }
}

struct Rx {
    io: PeerRx,
    target: Destination,
    sender: SocketAddr,
}

impl DatagramRx<InboundDatagramEvent> for Rx {
    fn poll_recv(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<InboundDatagramEvent>, ChannelError>> {
        let this = self.get_mut();
        this.io.poll_recv(cx).map(|result| {
            result.map(|packet| {
                packet.map(|payload| InboundDatagramEvent::Packet {
                    dispatch: zero_core::InboundUdpDispatch::new(
                        ProtocolType::UNKNOWN,
                        this.target.address.clone(),
                        this.target.port,
                        payload,
                        None,
                    ),
                    sender: this.sender,
                    protocol_bytes: 0,
                })
            })
        })
    }
}

pub(super) struct PairSource<A, B> {
    pub(super) tcp: A,
    pub(super) udp: B,
}

impl<A, B> InboundSource for PairSource<A, B>
where
    A: InboundSource<Handshake = PendingInbound>,
    B: InboundSource<Handshake = PendingInbound>,
{
    type Handshake = PendingInbound;

    async fn next(
        &mut self,
        context: AcceptContext,
    ) -> Result<Option<Self::Handshake>, ChannelError> {
        tokio::select! {
            result = self.tcp.next(context.clone()) => result,
            result = self.udp.next(context) => result,
        }
    }
}

fn io_err(source: std::io::Error) -> ChannelError {
    ChannelError::new(Stage::Receive, Reason::Io, Impact::Session).with_source(source)
}
