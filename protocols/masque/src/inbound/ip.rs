//! Inbound RFC 9484 `CONNECT-IP` tunnel driver backed by `zero_stack::{UserTcpStack, UserUdpStack}`.

use super::udp::InboundUdpPacket;
use crate::h3::frame::{encode_data_frame, read_data_frame_async};
use crate::ip_pool::IpLease;
use crate::metadata::protocol_type;
use crate::stack_owner::{InDriverTcpTaskOwner, StackWorkerFuture};
use crate::wire::{
    decode_capsule, encode_capsule_vec, encode_h3_datagram, header_overhead, AssignedAddress,
    Capsule, DEFAULT_CONTEXT_ID,
};
use futures_util::stream::{FuturesUnordered, StreamExt};
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, Notify};
use zero_core::request::{DatagramTargets, Destination};
use zero_core::{Address, InboundUdpDispatch, SessionAuth};
use zero_platform_tokio::contract::{
    context::{HandshakeContext, InboundConnectionFacts},
    datagram::{DatagramLimits, DatagramRx, DatagramSession, DatagramTx},
    inbound::{
        accept_datagram, accept_stream, AcceptedRequest, DatagramReply, DatagramReplyResult,
        InboundDatagramEvent, InboundDatagramReceipt, InboundDatagramResponse,
        InboundDatagramSession, InboundHandshake, PendingInbound, ReplyOutcome, StreamReply,
    },
    lifecycle::{ChannelControl, CloseReport},
    stream::BoxStream,
    BoxFuture, CancellationToken, ChannelError, CloseReason, DeliveryState, Impact, Reason,
    SendFailure, SendReceipt, Stage,
};
use zero_stack::{tcp_mss_for_mtu, UserNetworkStack, UserTcpStream, UserUdpStack};
use zero_traits::{IpAddress, SocketAddress, TcpStack, UdpStack};
use zero_transport::quic::owned::{OwnedConnection, OwnedRecvStream, OwnedSendStream};

const IP_OUTBOUND_QUEUE: usize = 256;
const UDP_FLOW_QUEUE: usize = 64;
const MAX_IP_UDP_FLOWS: usize = 256;

fn sockaddr_to_dest(sa: SocketAddress) -> Destination {
    let addr = match sa.ip {
        IpAddress::V4(v4) => Address::Ipv4(v4),
        IpAddress::V6(v6) => Address::Ipv6(v6),
    };
    Destination::new(addr, sa.port)
}

fn dest_to_sockaddr(dest: &Destination) -> Option<SocketAddress> {
    let ip = match &dest.address {
        Address::Ipv4(v4) => IpAddress::V4(*v4),
        Address::Ipv6(v6) => IpAddress::V6(*v6),
        Address::Domain(_) => return None,
    };
    Some(SocketAddress::new(ip, dest.port))
}

async fn send_ip_packet(
    conn: &OwnedConnection,
    qsid: u64,
    peer_h3_datagram: bool,
    send: &mut OwnedSendStream,
    pkt: &[u8],
) -> bool {
    if peer_h3_datagram {
        if let Some(max) = conn.max_datagram_size() {
            if let Ok(overhead) = header_overhead(qsid, DEFAULT_CONTEXT_ID) {
                if overhead + pkt.len() <= max {
                    if let Ok(dg) = encode_h3_datagram(qsid, DEFAULT_CONTEXT_ID, pkt) {
                        if conn.send_datagram(dg.into()).is_ok() {
                            return true;
                        }
                    }
                }
            }
        }
    }
    let capsule = Capsule::Datagram {
        context_id: DEFAULT_CONTEXT_ID,
        payload: pkt.to_vec(),
    };
    let Ok(cap_bytes) = encode_capsule_vec(&capsule) else {
        return false;
    };
    let Ok(frame) = encode_data_frame(&cap_bytes) else {
        return false;
    };
    send.write_all(&frame).await.is_ok()
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_connect_ip_tunnel(
    qsid: u64,
    conn: OwnedConnection,
    mut send: OwnedSendStream,
    mut recv: OwnedRecvStream,
    mut dg_rx: mpsc::Receiver<InboundUdpPacket>,
    dg_routes: Arc<Mutex<HashMap<u64, mpsc::Sender<InboundUdpPacket>>>>,
    lease: IpLease,
    mtu: u16,
    peer_h3_datagram: bool,
    auth: SessionAuth,
    facts: InboundConnectionFacts,
    pending_tx: mpsc::Sender<PendingInbound>,
    cancel: CancellationToken,
) {
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(IP_OUTBOUND_QUEUE);
    let (task_owner, mut workers_rx) = InDriverTcpTaskOwner::new();
    let mss = tcp_mss_for_mtu(mtu);
    let stack = UserNetworkStack::new_with_packet_output_and_task_owner(
        outbound_tx.into(),
        mss,
        task_owner.clone(),
    );
    let (tcp_stack, udp_stack) = stack.into_parts();

    let mut tcp_workers: FuturesUnordered<StackWorkerFuture> = FuturesUnordered::new();
    let mut capsule_buf: Vec<u8> = Vec::new();
    let udp_flows: Arc<Mutex<HashMap<SocketAddress, mpsc::Sender<IpUdpEvent>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut next_flow_id: u64 = 1;

    let process_ip_packet =
        |mut pkt: Vec<u8>, lease: &IpLease, mtu: u16| -> Result<Vec<u8>, Option<Vec<u8>>> {
            let Some(src_ip) = zero_stack::packet::ip_source(&pkt) else {
                return Err(None);
            };
            if !lease.contains_ip(src_ip) {
                return Err(None);
            }
            if !zero_stack::packet::advance_ip_hop(&mut pkt) {
                let router_ip = match src_ip {
                    IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                    IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
                };
                let icmp = zero_stack::packet::build_icmp_time_exceeded_response(
                    &pkt,
                    router_ip,
                    usize::from(mtu),
                );
                return Err(icmp);
            }
            Ok(pkt)
        };

    'tunnel: loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break 'tunnel,
            Some(worker) = workers_rx.recv() => {
                tcp_workers.push(worker);
            }
            Some(()) = tcp_workers.next(), if !tcp_workers.is_empty() => {}
            pkt = outbound_rx.recv() => {
                let Some(pkt) = pkt else { break; };
                if !send_ip_packet(&conn, qsid, peer_h3_datagram, &mut send, &pkt).await {
                    break;
                }
            }
            dg = dg_rx.recv() => {
                let Some(InboundUdpPacket { payload, .. }) = dg else {
                    break;
                };
                match process_ip_packet(payload, &lease, mtu) {
                    Ok(pkt) => {
                        match zero_stack::packet::ip_protocol(&pkt) {
                            Some(zero_stack::packet::IPPROTO_TCP) => tcp_stack.feed(&pkt).await,
                            Some(zero_stack::packet::IPPROTO_UDP) => udp_stack.feed(&pkt).await,
                            _ => {}
                        }
                    }
                    Err(Some(icmp)) => {
                        let _ = send_ip_packet(&conn, qsid, peer_h3_datagram, &mut send, &icmp).await;
                    }
                    Err(None) => {}
                }
            }
            frame = read_data_frame_async(&mut recv) => {
                match frame {
                    Ok(Some(data)) => {
                        if capsule_buf.len().saturating_add(data.len())
                            > crate::wire::capsule::MAX_CAPSULE_PAYLOAD + 16
                        {
                            break 'tunnel;
                        }
                        capsule_buf.extend_from_slice(&data);
                        loop {
                            match decode_capsule(&capsule_buf) {
                                Ok(Some((capsule, consumed))) => {
                                    capsule_buf.drain(..consumed);
                                    match capsule {
                                        Capsule::Datagram {
                                            context_id: DEFAULT_CONTEXT_ID,
                                            payload,
                                        } => {
                                            match process_ip_packet(payload, &lease, mtu) {
                                                Ok(pkt) => {
                                                    match zero_stack::packet::ip_protocol(&pkt) {
                                                        Some(zero_stack::packet::IPPROTO_TCP) => {
                                                            tcp_stack.feed(&pkt).await;
                                                        }
                                                        Some(zero_stack::packet::IPPROTO_UDP) => {
                                                            udp_stack.feed(&pkt).await;
                                                        }
                                                        _ => {}
                                                    }
                                                }
                                                Err(Some(icmp)) => {
                                                    let _ = send_ip_packet(
                                                        &conn,
                                                        qsid,
                                                        peer_h3_datagram,
                                                        &mut send,
                                                        &icmp,
                                                    )
                                                    .await;
                                                }
                                                Err(None) => {}
                                            }
                                        }
                                        Capsule::AddressRequest(reqs) => {
                                            let mut replies = Vec::new();
                                            for req in reqs {
                                                if let Some((ip, prefix_len)) =
                                                    lease.find_for_family(req.ip.is_ipv4())
                                                {
                                                    replies.push(AssignedAddress {
                                                        request_id: req.request_id,
                                                        ip,
                                                        prefix_len,
                                                    });
                                                }
                                            }
                                            if !replies.is_empty() {
                                                if let Ok(cap_bytes) =
                                                    encode_capsule_vec(&Capsule::AddressAssign(replies))
                                                {
                                                    if let Ok(frame) = encode_data_frame(&cap_bytes) {
                                                        if send.write_all(&frame).await.is_err() {
                                                            break 'tunnel;
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                                Ok(None) => break,
                                Err(_) => break 'tunnel,
                            }
                        }
                    }
                    Ok(None) | Err(_) => break 'tunnel,
                }
            }
            accepted_tcp = tcp_stack.accept() => {
                let Some((stream, _src, dst)) = accepted_tcp else {
                    break;
                };
                let pending = PendingInbound::new(IpTcpIncoming {
                    stream,
                    destination: sockaddr_to_dest(dst),
                    cancel: cancel.child_token(),
                    auth: auth.clone(),
                    facts: facts.clone(),
                });
                if pending_tx.send(pending).await.is_err() {
                    break;
                }
            }
            accepted_udp = udp_stack.recv_datagram_with_peer() => {
                let Some(dgram) = accepted_udp else {
                    break;
                };
                let client_src = dgram.source;
                let dest = sockaddr_to_dest(dgram.destination);
                let payload = dgram.data.to_vec();
                let wire_bytes = payload.len() as u64;

                let existing_tx = {
                    let mut map = udp_flows.lock().unwrap();
                    map.retain(|_, tx| !tx.is_closed());
                    map.get(&client_src).cloned()
                };
                if let Some(tx) = existing_tx {
                    let _ = tx.try_send(IpUdpEvent {
                        destination: dest,
                        payload,
                        wire_bytes,
                    });
                } else {
                    let flow_id = next_flow_id;
                    next_flow_id = next_flow_id.wrapping_add(1).max(1);
                    let (tx, rx) = mpsc::channel(UDP_FLOW_QUEUE);
                    let _ = tx.try_send(IpUdpEvent {
                        destination: dest,
                        payload,
                        wire_bytes,
                    });
                    let admitted = {
                        let mut map = udp_flows.lock().unwrap();
                        if map.len() < MAX_IP_UDP_FLOWS {
                            map.insert(client_src, tx);
                            true
                        } else {
                            false
                        }
                    };
                    if admitted {
                        let pending = PendingInbound::new(IpUdpIncoming {
                            flow_id,
                            client_src,
                            udp_stack: udp_stack.clone(),
                            udp_flows: udp_flows.clone(),
                            rx,
                            mtu,
                            cancel: cancel.child_token(),
                            auth: auth.clone(),
                            facts: facts.clone(),
                        });
                        if pending_tx.send(pending).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    }

    task_owner.close();
    tcp_stack.cleanup_idle(std::time::Duration::ZERO).await;
    let _ = dg_routes.lock().unwrap().remove(&qsid);
    udp_flows.lock().unwrap().clear();
    drop(tcp_workers);
    let _ = send.finish();
    drop(lease);
}

// ── CONNECT-IP TCP StreamReply ───────────────────────────────────────────────

struct CancelableTcpStream {
    inner: UserTcpStream,
    cancelled: Pin<Box<zero_platform_tokio::contract::WaitForCancellationFutureOwned>>,
}

impl CancelableTcpStream {
    fn new(inner: UserTcpStream, cancel: CancellationToken) -> Self {
        Self {
            inner,
            cancelled: Box::pin(cancel.cancelled_owned()),
        }
    }
}

impl tokio::io::AsyncRead for CancelableTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.cancelled.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for CancelableTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.cancelled.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "masque connect-ip tunnel closed",
            )));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.cancelled.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "masque connect-ip tunnel closed",
            )));
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.cancelled.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

struct IpTcpIncoming {
    stream: UserTcpStream,
    destination: Destination,
    cancel: CancellationToken,
    auth: SessionAuth,
    facts: InboundConnectionFacts,
}

impl InboundHandshake for IpTcpIncoming {
    async fn complete(self, context: HandshakeContext) -> Result<AcceptedRequest, ChannelError> {
        let facts = self.facts.request(
            &context,
            protocol_type(),
            Some(self.destination),
            Some(self.auth),
        )?;
        Ok(AcceptedRequest::Stream(accept_stream(IpTcpReply {
            stream: self.stream,
            cancel: self.cancel,
            facts,
        })))
    }
}

struct IpTcpReply {
    stream: UserTcpStream,
    cancel: CancellationToken,
    facts: zero_core::request::RequestFacts,
}

impl StreamReply for IpTcpReply {
    type Stream = BoxStream;

    fn facts(&self) -> &zero_core::request::RequestFacts {
        &self.facts
    }

    async fn respond(self, outcome: ReplyOutcome) -> Result<Option<BoxStream>, ChannelError> {
        match outcome {
            ReplyOutcome::LocalChannelReady => Ok(Some(Box::pin(CancelableTcpStream::new(
                self.stream,
                self.cancel,
            )) as BoxStream)),
            ReplyOutcome::Blocked | ReplyOutcome::UpstreamFailed => Ok(None),
        }
    }
}

// ── CONNECT-IP UDP DatagramReply ─────────────────────────────────────────────

struct IpUdpEvent {
    destination: Destination,
    payload: Vec<u8>,
    wire_bytes: u64,
}

struct IpUdpIncoming {
    flow_id: u64,
    client_src: SocketAddress,
    udp_stack: Arc<UserUdpStack>,
    udp_flows: Arc<Mutex<HashMap<SocketAddress, mpsc::Sender<IpUdpEvent>>>>,
    rx: mpsc::Receiver<IpUdpEvent>,
    mtu: u16,
    cancel: CancellationToken,
    auth: SessionAuth,
    facts: InboundConnectionFacts,
}

impl InboundHandshake for IpUdpIncoming {
    async fn complete(self, context: HandshakeContext) -> Result<AcceptedRequest, ChannelError> {
        let facts = self
            .facts
            .request(&context, protocol_type(), None, Some(self.auth))?;
        let sender = self
            .facts
            .effective_source
            .or(self.facts.original_source)
            .unwrap();
        Ok(AcceptedRequest::Datagram(accept_datagram(IpUdpReply {
            flow_id: self.flow_id,
            client_src: self.client_src,
            udp_stack: self.udp_stack,
            udp_flows: self.udp_flows,
            rx: self.rx,
            mtu: self.mtu,
            cancel: self.cancel,
            sender,
            facts,
        })))
    }
}

struct IpUdpReply {
    flow_id: u64,
    client_src: SocketAddress,
    udp_stack: Arc<UserUdpStack>,
    udp_flows: Arc<Mutex<HashMap<SocketAddress, mpsc::Sender<IpUdpEvent>>>>,
    rx: mpsc::Receiver<IpUdpEvent>,
    mtu: u16,
    cancel: CancellationToken,
    sender: SocketAddr,
    facts: zero_core::request::RequestFacts,
}

struct IpUdpShared {
    cancel: CancellationToken,
    users: AtomicUsize,
    changed: Notify,
    client_src: SocketAddress,
    udp_flows: Arc<Mutex<HashMap<SocketAddress, mpsc::Sender<IpUdpEvent>>>>,
}

struct IpUdpUsage(Arc<IpUdpShared>);

impl Drop for IpUdpUsage {
    fn drop(&mut self) {
        self.0.users.fetch_sub(1, Ordering::AcqRel);
        self.0.changed.notify_waiters();
    }
}

struct IpUdpControl(Arc<IpUdpShared>);

impl ChannelControl for IpUdpControl {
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
                let removed = self.0.udp_flows.lock().unwrap().remove(&self.0.client_src);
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

impl DatagramReply for IpUdpReply {
    type Tx = IpUdpTx;
    type Rx = IpUdpRx;
    type Control = IpUdpControl;

    fn facts(&self) -> &zero_core::request::RequestFacts {
        &self.facts
    }

    async fn respond(
        self,
        outcome: ReplyOutcome,
    ) -> DatagramReplyResult<Self::Tx, Self::Rx, Self::Control> {
        if !matches!(outcome, ReplyOutcome::LocalChannelReady) {
            let removed = self.udp_flows.lock().unwrap().remove(&self.client_src);
            drop(removed);
            return Ok(None);
        }
        let shared = Arc::new(IpUdpShared {
            cancel: self.cancel,
            users: AtomicUsize::new(2),
            changed: Notify::new(),
            client_src: self.client_src,
            udp_flows: self.udp_flows,
        });
        let max_payload = usize::from(self.mtu).saturating_sub(48).max(512);
        Ok(Some(InboundDatagramSession {
            negotiation: Default::default(),
            io: DatagramSession {
                tx: IpUdpTx {
                    client_src: self.client_src,
                    udp_stack: self.udp_stack,
                    pending: None,
                    usage: IpUdpUsage(shared.clone()),
                },
                rx: IpUdpRx {
                    flow_id: self.flow_id,
                    rx: Some(self.rx),
                    pending: None,
                    sender: self.sender,
                    usage: IpUdpUsage(shared.clone()),
                },
                control: IpUdpControl(shared),
                limits: DatagramLimits {
                    max_payload,
                    targets: DatagramTargets::Multiple,
                    queued_bytes: max_payload.max(65535),
                },
            },
        }))
    }
}

struct IpUdpPendingSend {
    source: Destination,
    payload: Arc<[u8]>,
    future: BoxFuture<'static, usize>,
}

struct IpUdpTx {
    client_src: SocketAddress,
    udp_stack: Arc<UserUdpStack>,
    pending: Option<IpUdpPendingSend>,
    usage: IpUdpUsage,
}

impl<'a> DatagramTx<InboundDatagramResponse<'a>, InboundDatagramReceipt> for IpUdpTx {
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
            if pending.source != response.source || pending.payload.as_ref() != response.payload {
                this.usage.0.cancel.cancel();
                this.pending = None;
                return Poll::Ready(Err(SendFailure::new(
                    ChannelError::new(Stage::Send, Reason::Protocol, Impact::Session),
                    DeliveryState::NotSubmitted,
                )));
            }
            let protocol_bytes = std::task::ready!(pending.future.as_mut().poll(cx));
            this.pending = None;
            return Poll::Ready(Ok(InboundDatagramReceipt {
                payload: SendReceipt::accepted(response.payload.len()),
                protocol_bytes,
            }));
        }

        let Some(src_sa) = dest_to_sockaddr(&response.source) else {
            return Poll::Ready(Err(SendFailure::new(
                ChannelError::new(Stage::Send, Reason::Unsupported, Impact::Datagram),
                DeliveryState::NotSubmitted,
            )));
        };
        let stack = this.udp_stack.clone();
        let client_dst = this.client_src;
        let payload_vec = response.payload.to_vec();
        let payload_arc: Arc<[u8]> = response.payload.into();
        let source_dest = response.source.clone();
        let mut pending = IpUdpPendingSend {
            source: source_dest,
            payload: payload_arc,
            future: Box::pin(async move {
                let len = payload_vec.len();
                stack.send_to(&payload_vec, src_sa, client_dst).await;
                len
            }),
        };
        match pending.future.as_mut().poll(cx) {
            Poll::Pending => {
                this.pending = Some(pending);
                Poll::Pending
            }
            Poll::Ready(protocol_bytes) => Poll::Ready(Ok(InboundDatagramReceipt {
                payload: SendReceipt::accepted(response.payload.len()),
                protocol_bytes,
            })),
        }
    }
}

type IpUdpPendingRecv = BoxFuture<'static, (mpsc::Receiver<IpUdpEvent>, Option<IpUdpEvent>)>;

struct IpUdpRx {
    flow_id: u64,
    rx: Option<mpsc::Receiver<IpUdpEvent>>,
    pending: Option<IpUdpPendingRecv>,
    sender: SocketAddr,
    usage: IpUdpUsage,
}

impl DatagramRx<InboundDatagramEvent> for IpUdpRx {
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
                let Some(IpUdpEvent {
                    destination,
                    payload,
                    wire_bytes,
                }) = item
                else {
                    return Poll::Ready(Ok(None));
                };
                let dispatch = InboundUdpDispatch::new(
                    protocol_type(),
                    destination.address,
                    destination.port,
                    payload,
                    Some(this.flow_id),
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
