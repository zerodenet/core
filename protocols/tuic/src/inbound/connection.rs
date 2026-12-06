//! TUIC v5 inbound QUIC connection handshake, pre-auth task pausing,
//! TCP `Connect` dispatch, and UDP `Packet`/`Dissociate` pump.

use super::datagram::{self, AssocPacket};
use super::profile::ActiveInbound;
use crate::fragment::{ReassemblyTable, DEFAULT_MAX_PENDING_BYTES, DEFAULT_MAX_PENDING_PACKETS};
use crate::metadata::protocol_type;
use crate::validation::UdpRelayMode;
use crate::wire::{
    decode_datagram, read_command, Command, DatagramCommand, PacketHeader, WireError,
};
use futures_util::stream::{FuturesUnordered, StreamExt};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;
use tokio::time::MissedTickBehavior;
use zero_core::request::Destination;
use zero_platform_tokio::contract::{
    context::{AcceptContext, HandshakeContext, InboundConnectionFacts},
    inbound::{
        accept_stream, AcceptedRequest, InboundHandshake, PendingInbound, ReplyOutcome,
        RequestMultiplexer, StreamReply,
    },
    lifecycle::TaskClass,
    stream::BoxStream,
    BoxFuture, CancellationToken, ChannelError, Impact, Reason, Stage,
};
use zero_transport::quic::owned::{OwnedBiStream, OwnedConnection, OwnedIncoming, OwnedRecvStream};

const MAX_IN_FLIGHT_UNI: usize = 64;
const MAX_PRE_AUTH_CONNECTS: usize = 32;
const MAX_PRE_AUTH_UDP: usize = 64;
const MAX_ACTIVE_ASSOCS: usize = 256;
const ASSOC_QUEUE_CAPACITY: usize = 64;

fn protocol_err(source: impl std::error::Error + Send + Sync + 'static) -> ChannelError {
    ChannelError::new(Stage::Handshake, Reason::Protocol, Impact::Session).with_source(source)
}

fn msg_err(msg: &'static str) -> ChannelError {
    protocol_err(io::Error::other(msg))
}

enum PreAuthUdp {
    Packet {
        mode: UdpRelayMode,
        header: PacketHeader,
        payload: Vec<u8>,
        wire_bytes: u64,
    },
    Dissociate(u16),
}

enum UniEvent {
    Authenticate {
        uuid: [u8; 16],
        token: [u8; 32],
    },
    Packet {
        header: PacketHeader,
        payload: Vec<u8>,
        wire_bytes: u64,
    },
    Dissociate(u16),
}

async fn read_uni_event(
    mut recv: OwnedRecvStream,
    timeout: Duration,
) -> Result<UniEvent, WireError> {
    let cmd = tokio::time::timeout(timeout, read_command(&mut recv))
        .await
        .map_err(|_| WireError::Io("uni command negotiation timeout".into()))??;
    match cmd {
        Command::Authenticate { uuid, token } => Ok(UniEvent::Authenticate { uuid, token }),
        Command::Packet(header) => {
            let wire_bytes = (header.wire_len() + header.size as usize) as u64;
            let mut payload = vec![0u8; header.size as usize];
            tokio::time::timeout(timeout, recv.read_exact(&mut payload))
                .await
                .map_err(|_| WireError::Io("uni packet payload timeout".into()))?
                .map_err(|err| {
                    if err.kind() == io::ErrorKind::UnexpectedEof {
                        WireError::Truncated
                    } else {
                        WireError::Io(err.to_string())
                    }
                })?;
            Ok(UniEvent::Packet {
                header,
                payload,
                wire_bytes,
            })
        }
        Command::Dissociate { assoc_id } => Ok(UniEvent::Dissociate(assoc_id)),
        Command::Connect { .. } => Err(WireError::BadCommandForCarrier(
            "Connect is not valid on unidirectional stream",
        )),
        Command::Heartbeat => Err(WireError::BadCommandForCarrier(
            "Heartbeat is not valid on unidirectional stream",
        )),
    }
}

async fn read_connect_header(
    stream: &mut OwnedBiStream,
    timeout: Duration,
) -> Result<Destination, WireError> {
    let cmd = tokio::time::timeout(timeout, read_command(stream))
        .await
        .map_err(|_| WireError::Io("connect header negotiation timeout".into()))??;
    match cmd {
        Command::Connect { addr } => addr.into_destination(),
        _ => Err(WireError::BadCommandForCarrier(
            "only Connect is valid on bidirectional stream",
        )),
    }
}

fn lock_udp_mode(slot: &Mutex<Option<UdpRelayMode>>, mode: UdpRelayMode) -> Result<(), ()> {
    let mut guard = slot.lock().unwrap();
    match *guard {
        None => {
            *guard = Some(mode);
            Ok(())
        }
        Some(existing) if existing == mode => Ok(()),
        Some(_) => Err(()),
    }
}

struct NewAssoc {
    assoc_id: u16,
    rx: mpsc::Receiver<AssocPacket>,
}

/// Accepted incoming QUIC connection awaiting TUIC v5 authentication.
pub(crate) struct Incoming {
    pub incoming: OwnedIncoming,
    pub active: ActiveInbound,
}

impl InboundHandshake for Incoming {
    async fn complete(self, context: HandshakeContext) -> Result<AcceptedRequest, ChannelError> {
        let local = self.incoming.local_addr();
        let (connection, zero_rtt) = if self.active.settings.zero_rtt_handshake {
            let (conn, accepted) = self.incoming.establish_0rtt()?;
            (conn, Some(accepted))
        } else {
            (self.incoming.establish().await?, None)
        };
        let (sni, _alpn) = connection.handshake_metadata();
        let peer = connection.remote_address();
        let mut facts = InboundConnectionFacts {
            original_source: Some(peer),
            effective_source: Some(peer),
            local_endpoint: Some(local),
            sni,
            verified_client_identity: None,
        };
        let cancel = context.cancel.child_token();
        let caller = context
            .accepted
            .as_ref()
            .ok_or_else(|| msg_err("missing carrier caller"))?;

        let udp_mode = Arc::new(Mutex::new(None));
        let mut pre_auth_connects: VecDeque<(OwnedBiStream, Destination)> = VecDeque::new();
        let mut pre_auth_udp: Vec<PreAuthUdp> = Vec::new();
        let auth_deadline = tokio::time::Instant::now() + self.active.settings.auth_timeout;
        let negotiation_timeout = self.active.settings.task_negotiation_timeout;
        let mut zero_rtt_wait: Option<BoxFuture<'static, Result<bool, ChannelError>>> =
            zero_rtt.map(|accepted| Box::pin(accepted.wait()) as _);

        let mut in_flight_unis: FuturesUnordered<BoxFuture<'static, Result<UniEvent, WireError>>> =
            FuturesUnordered::new();
        let mut in_flight_connects: FuturesUnordered<
            BoxFuture<'static, Result<(OwnedBiStream, Destination), WireError>>,
        > = FuturesUnordered::new();

        // Wait for Authenticate while pausing any concurrent/0-RTT Connect, Packet,
        // Dissociate, or Heartbeat tasks.
        let auth = loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    connection.close(quinn::VarInt::from_u32(0), b"");
                    return Err(ChannelError::new(Stage::Handshake, Reason::Cancelled, Impact::Session));
                }
                _ = tokio::time::sleep_until(auth_deadline) => {
                    connection.close(quinn::VarInt::from_u32(0), b"");
                    return Err(ChannelError::new(Stage::Handshake, Reason::Timeout, Impact::Session));
                }
                res = async { zero_rtt_wait.as_mut().unwrap().await }, if zero_rtt_wait.is_some() => {
                    zero_rtt_wait = None;
                    match res {
                        Ok(_) => {
                            if connection.close_reason().is_some() {
                                connection.close(quinn::VarInt::from_u32(0), b"");
                                return Err(ChannelError::new(Stage::Handshake, Reason::Io, Impact::Session));
                            }
                            if facts.sni.is_none() {
                                facts.sni = connection.handshake_metadata().0;
                            }
                        }
                        Err(err) => {
                            connection.close(quinn::VarInt::from_u32(0), b"");
                            return Err(err);
                        }
                    }
                }
                uni = connection.accept_uni(), if in_flight_unis.len() < MAX_IN_FLIGHT_UNI => {
                    match uni {
                        Ok(recv) => {
                            in_flight_unis.push(Box::pin(read_uni_event(recv, negotiation_timeout)));
                        }
                        Err(err) => {
                            connection.close(quinn::VarInt::from_u32(0), b"");
                            return Err(err);
                        }
                    }
                }
                Some(event) = in_flight_unis.next(), if !in_flight_unis.is_empty() => {
                    match event {
                        Ok(UniEvent::Authenticate { uuid, token }) => {
                            if let Some(wait) = zero_rtt_wait.take() {
                                let ready = tokio::select! {
                                    biased;
                                    _ = cancel.cancelled() => {
                                        connection.close(quinn::VarInt::from_u32(0), b"");
                                        return Err(ChannelError::new(Stage::Handshake, Reason::Cancelled, Impact::Session));
                                    }
                                    _ = tokio::time::sleep_until(auth_deadline) => {
                                        connection.close(quinn::VarInt::from_u32(0), b"");
                                        return Err(ChannelError::new(Stage::Handshake, Reason::Timeout, Impact::Session));
                                    }
                                    res = wait => res,
                                };
                                if let Err(err) = ready {
                                    connection.close(quinn::VarInt::from_u32(0), b"");
                                    return Err(err);
                                }
                                if connection.close_reason().is_some() {
                                    connection.close(quinn::VarInt::from_u32(0), b"");
                                    return Err(ChannelError::new(Stage::Handshake, Reason::Io, Impact::Session));
                                }
                                if facts.sni.is_none() {
                                    facts.sni = connection.handshake_metadata().0;
                                }
                            }
                            let verified = self.active.profile.authenticate_token(
                                &uuid,
                                &token,
                                |label, ctx, out| connection.export_keying_material(out, label, ctx),
                            );
                            match verified {
                                Ok(auth) => break auth,
                                Err(err) => {
                                    connection.close(quinn::VarInt::from_u32(0), b"");
                                    return Err(err);
                                }
                            }
                        }
                        Ok(UniEvent::Packet { header, payload, wire_bytes }) => {
                            if lock_udp_mode(&udp_mode, UdpRelayMode::Quic).is_err() {
                                connection.close(quinn::VarInt::from_u32(0), b"");
                                return Err(msg_err("tuic conflicting udp relay mode"));
                            }
                            if pre_auth_udp.len() < MAX_PRE_AUTH_UDP {
                                pre_auth_udp.push(PreAuthUdp::Packet {
                                    mode: UdpRelayMode::Quic,
                                    header,
                                    payload,
                                    wire_bytes,
                                });
                            }
                        }
                        Ok(UniEvent::Dissociate(assoc_id)) => {
                            if pre_auth_udp.len() < MAX_PRE_AUTH_UDP {
                                pre_auth_udp.push(PreAuthUdp::Dissociate(assoc_id));
                            }
                        }
                        Err(err) => {
                            connection.close(quinn::VarInt::from_u32(0), b"");
                            return Err(protocol_err(err));
                        }
                    }
                }
                dg = connection.read_datagram() => {
                    match dg {
                        Ok(bytes) => {
                            match decode_datagram(&bytes) {
                                Ok(DatagramCommand::Heartbeat) => {}
                                Ok(DatagramCommand::Packet { header, payload }) => {
                                    if lock_udp_mode(&udp_mode, UdpRelayMode::Native).is_err() {
                                        connection.close(quinn::VarInt::from_u32(0), b"");
                                        return Err(msg_err("tuic conflicting udp relay mode"));
                                    }
                                    if pre_auth_udp.len() < MAX_PRE_AUTH_UDP {
                                        pre_auth_udp.push(PreAuthUdp::Packet {
                                            mode: UdpRelayMode::Native,
                                            header,
                                            payload: payload.to_vec(),
                                            wire_bytes: bytes.len() as u64,
                                        });
                                    }
                                }
                                Err(err) => {
                                    connection.close(quinn::VarInt::from_u32(0), b"");
                                    return Err(protocol_err(err));
                                }
                            }
                        }
                        Err(err) => {
                            connection.close(quinn::VarInt::from_u32(0), b"");
                            return Err(err);
                        }
                    }
                }
                bi = connection.accept_bi_with_connection(), if pre_auth_connects.len() + in_flight_connects.len() < MAX_PRE_AUTH_CONNECTS => {
                    match bi {
                        Ok((conn_view, send, recv)) => {
                            let mut stream = OwnedBiStream::from_streams(conn_view, send, recv);
                            in_flight_connects.push(Box::pin(async move {
                                let destination =
                                    read_connect_header(&mut stream, negotiation_timeout).await?;
                                Ok((stream, destination))
                            }));
                        }
                        Err(err) => {
                            connection.close(quinn::VarInt::from_u32(0), b"");
                            return Err(err);
                        }
                    }
                }
                Some(connect_res) = in_flight_connects.next(), if !in_flight_connects.is_empty() => {
                    match connect_res {
                        Ok((stream, destination)) => {
                            pre_auth_connects.push_back((stream, destination));
                        }
                        Err(err) => {
                            connection.close(quinn::VarInt::from_u32(0), b"");
                            return Err(protocol_err(err));
                        }
                    }
                }
            }
        };

        let assocs: Arc<Mutex<HashMap<u16, mpsc::Sender<AssocPacket>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (new_assocs_tx, new_assocs_rx) = mpsc::channel::<NewAssoc>(MAX_ACTIVE_ASSOCS);

        // Spawn a single Auxiliary pump task for post-auth datagrams, uni-streams
        // (Packet/Dissociate/duplicate-Authenticate), connection close watch, and GC.
        let pump_conn = connection.try_clone()?;
        let pump_cancel = cancel.clone();
        let pump_mode = udp_mode.clone();
        let pump_assocs = assocs.clone();
        let gc_interval = self.active.settings.gc_interval;
        let gc_lifetime = self.active.settings.gc_lifetime;
        caller.spawn(TaskClass::Auxiliary, move |_| async move {
            run_inbound_pump(
                pump_conn,
                pump_cancel,
                pump_mode,
                pump_assocs,
                new_assocs_tx,
                pre_auth_udp,
                in_flight_unis,
                gc_interval,
                gc_lifetime,
                negotiation_timeout,
            )
            .await;
            Ok(())
        })?;

        Ok(AcceptedRequest::Multiplex(Box::new(Source {
            connection,
            auth,
            facts,
            cancel,
            udp_mode,
            assocs,
            new_assocs_rx,
            pre_auth_connects,
            in_flight_connects,
            negotiation_timeout,
            max_udp_payload: self.active.settings.max_udp_relay_packet_size,
        })))
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_inbound_pump(
    conn: OwnedConnection,
    cancel: CancellationToken,
    udp_mode: Arc<Mutex<Option<UdpRelayMode>>>,
    assocs: Arc<Mutex<HashMap<u16, mpsc::Sender<AssocPacket>>>>,
    new_assocs_tx: mpsc::Sender<NewAssoc>,
    pre_auth_udp: Vec<PreAuthUdp>,
    mut in_flight_unis: FuturesUnordered<BoxFuture<'static, Result<UniEvent, WireError>>>,
    gc_interval: Duration,
    gc_lifetime: Duration,
    negotiation_timeout: Duration,
) {
    let mut reassembly = ReassemblyTable::new(
        gc_lifetime,
        DEFAULT_MAX_PENDING_PACKETS,
        DEFAULT_MAX_PENDING_BYTES,
    );

    let dispatch_packet = |reassembly: &mut ReassemblyTable,
                           header: PacketHeader,
                           payload: Vec<u8>,
                           wire_bytes: u64| {
        if let Ok(Some(assembled)) = reassembly.push(header, payload, Instant::now()) {
            let assoc_id = assembled.assoc_id;
            let mut guard = assocs.lock().unwrap();
            if let Some(tx) = guard.get(&assoc_id) {
                if tx
                    .try_send(AssocPacket {
                        packet: assembled,
                        wire_bytes,
                    })
                    .is_err()
                    && tx.is_closed()
                {
                    guard.remove(&assoc_id);
                }
            } else if guard.len() < MAX_ACTIVE_ASSOCS {
                let (tx, rx) = mpsc::channel(ASSOC_QUEUE_CAPACITY);
                let _ = tx.try_send(AssocPacket {
                    packet: assembled,
                    wire_bytes,
                });
                if new_assocs_tx.try_send(NewAssoc { assoc_id, rx }).is_ok() {
                    guard.insert(assoc_id, tx);
                }
            }
        }
    };

    // Replay any pre-auth UDP packets/dissociates now that authentication succeeded.
    for event in pre_auth_udp {
        match event {
            PreAuthUdp::Packet {
                mode,
                header,
                payload,
                wire_bytes,
            } => {
                if lock_udp_mode(&udp_mode, mode).is_err() {
                    conn.close(quinn::VarInt::from_u32(0), b"");
                    cancel.cancel();
                    return;
                }
                dispatch_packet(&mut reassembly, header, payload, wire_bytes);
            }
            PreAuthUdp::Dissociate(assoc_id) => {
                reassembly.remove_assoc(assoc_id);
                let removed = assocs.lock().unwrap().remove(&assoc_id);
                drop(removed);
            }
        }
    }

    let mut gc_tick = tokio::time::interval(gc_interval);
    gc_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    gc_tick.tick().await;

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = conn.closed() => {
                cancel.cancel();
                break;
            }
            _ = gc_tick.tick() => {
                reassembly.gc(Instant::now());
            }
            dg = conn.read_datagram() => {
                match dg {
                    Ok(bytes) => {
                        match decode_datagram(&bytes) {
                            Ok(DatagramCommand::Heartbeat) => {}
                            Ok(DatagramCommand::Packet { header, payload }) => {
                                if lock_udp_mode(&udp_mode, UdpRelayMode::Native).is_err() {
                                    conn.close(quinn::VarInt::from_u32(0), b"");
                                    cancel.cancel();
                                    break;
                                }
                                dispatch_packet(
                                    &mut reassembly,
                                    header,
                                    payload.to_vec(),
                                    bytes.len() as u64,
                                );
                            }
                            Err(_) => {
                                conn.close(quinn::VarInt::from_u32(0), b"");
                                cancel.cancel();
                                break;
                            }
                        }
                    }
                    Err(_) => {
                        cancel.cancel();
                        break;
                    }
                }
            }
            uni = conn.accept_uni(), if in_flight_unis.len() < MAX_IN_FLIGHT_UNI => {
                match uni {
                    Ok(recv) => {
                        in_flight_unis.push(Box::pin(read_uni_event(recv, negotiation_timeout)));
                    }
                    Err(_) => {
                        cancel.cancel();
                        break;
                    }
                }
            }
            Some(result) = in_flight_unis.next(), if !in_flight_unis.is_empty() => {
                match result {
                    Ok(UniEvent::Authenticate { .. }) => {
                        // Duplicate Authenticate after authentication is forbidden.
                        conn.close(quinn::VarInt::from_u32(0), b"");
                        cancel.cancel();
                        break;
                    }
                    Ok(UniEvent::Packet { header, payload, wire_bytes }) => {
                        if lock_udp_mode(&udp_mode, UdpRelayMode::Quic).is_err() {
                            conn.close(quinn::VarInt::from_u32(0), b"");
                            cancel.cancel();
                            break;
                        }
                        dispatch_packet(&mut reassembly, header, payload, wire_bytes);
                    }
                    Ok(UniEvent::Dissociate(assoc_id)) => {
                        reassembly.remove_assoc(assoc_id);
                        let removed = assocs.lock().unwrap().remove(&assoc_id);
                        drop(removed);
                    }
                    Err(_) => {
                        conn.close(quinn::VarInt::from_u32(0), b"");
                        cancel.cancel();
                        break;
                    }
                }
            }
        }
    }

    drop(in_flight_unis);
    let retired = std::mem::take(&mut *assocs.lock().unwrap());
    drop(retired);
    drop(new_assocs_tx);
    drop(conn);
}

struct Source {
    connection: OwnedConnection,
    auth: zero_core::SessionAuth,
    facts: InboundConnectionFacts,
    cancel: CancellationToken,
    udp_mode: Arc<Mutex<Option<UdpRelayMode>>>,
    assocs: Arc<Mutex<HashMap<u16, mpsc::Sender<AssocPacket>>>>,
    new_assocs_rx: mpsc::Receiver<NewAssoc>,
    pre_auth_connects: VecDeque<(OwnedBiStream, Destination)>,
    in_flight_connects:
        FuturesUnordered<BoxFuture<'static, Result<(OwnedBiStream, Destination), WireError>>>,
    negotiation_timeout: Duration,
    max_udp_payload: usize,
}

impl Drop for Source {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.connection.close(quinn::VarInt::from_u32(0), b"");
    }
}

impl RequestMultiplexer for Source {
    fn auth(&self) -> Option<&zero_core::SessionAuth> {
        Some(&self.auth)
    }

    fn max_in_flight(&self) -> NonZeroUsize {
        NonZeroUsize::new(256).unwrap()
    }

    fn cancellation(&self) -> Option<CancellationToken> {
        Some(self.cancel.clone())
    }

    fn close(&mut self, _: &str) {
        self.cancel.cancel();
        self.connection.close(quinn::VarInt::from_u32(0), b"");
    }

    fn next(
        &mut self,
        context: AcceptContext,
    ) -> BoxFuture<'_, Result<Option<PendingInbound>, ChannelError>> {
        Box::pin(async move {
            if self.cancel.is_cancelled() || context.cancel.is_cancelled() {
                return Ok(None);
            }
            if let Some((stream, destination)) = self.pre_auth_connects.pop_front() {
                return Ok(Some(PendingInbound::new(PreAuthTcp {
                    stream,
                    destination,
                    auth: self.auth.clone(),
                    facts: self.facts.clone(),
                })));
            }

            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => Ok(None),
                _ = context.cancel.cancelled() => Ok(None),
                Some(connect_res) = self.in_flight_connects.next(), if !self.in_flight_connects.is_empty() => {
                    match connect_res {
                        Ok((stream, destination)) => Ok(Some(PendingInbound::new(PreAuthTcp {
                            stream,
                            destination,
                            auth: self.auth.clone(),
                            facts: self.facts.clone(),
                        }))),
                        Err(err) => {
                            self.close("tuic pre-auth connect failed");
                            Err(protocol_err(err))
                        }
                    }
                }
                _ = async {
                    match context.deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                } => Err(ChannelError::new(Stage::Receive, Reason::Timeout, Impact::Session)),
                assoc = self.new_assocs_rx.recv() => {
                    let Some(NewAssoc { assoc_id, rx }) = assoc else {
                        return Ok(None);
                    };
                    let conn_view = self.connection.try_clone_wait().await?;
                    Ok(Some(PendingInbound::new(datagram::Incoming {
                        assoc_id,
                        connection: conn_view,
                        rx,
                        udp_mode: self.udp_mode.clone(),
                        assocs: self.assocs.clone(),
                        max_payload: self.max_udp_payload,
                        auth: self.auth.clone(),
                        facts: self.facts.clone(),
                    })))
                }
                bi = self.connection.accept_bi_with_connection() => {
                    let (conn_view, send, recv) = bi?;
                    let stream = OwnedBiStream::from_streams(conn_view, send, recv);
                    Ok(Some(PendingInbound::new(Tcp {
                        stream,
                        auth: self.auth.clone(),
                        facts: self.facts.clone(),
                        negotiation_timeout: self.negotiation_timeout,
                    })))
                }
            }
        })
    }
}

struct PreAuthTcp {
    stream: OwnedBiStream,
    destination: Destination,
    auth: zero_core::SessionAuth,
    facts: InboundConnectionFacts,
}

impl InboundHandshake for PreAuthTcp {
    async fn complete(self, context: HandshakeContext) -> Result<AcceptedRequest, ChannelError> {
        let facts = self.facts.request(
            &context,
            protocol_type(),
            Some(self.destination),
            Some(self.auth),
        )?;
        Ok(AcceptedRequest::Stream(accept_stream(Reply {
            stream: self.stream,
            facts,
        })))
    }
}

struct Tcp {
    stream: OwnedBiStream,
    auth: zero_core::SessionAuth,
    facts: InboundConnectionFacts,
    negotiation_timeout: Duration,
}

impl InboundHandshake for Tcp {
    async fn complete(
        mut self,
        context: HandshakeContext,
    ) -> Result<AcceptedRequest, ChannelError> {
        let destination = read_connect_header(&mut self.stream, self.negotiation_timeout)
            .await
            .map_err(protocol_err)?;
        let facts = self.facts.request(
            &context,
            protocol_type(),
            Some(destination),
            Some(self.auth),
        )?;
        Ok(AcceptedRequest::Stream(accept_stream(Reply {
            stream: self.stream,
            facts,
        })))
    }
}

struct Reply {
    stream: OwnedBiStream,
    facts: zero_core::request::RequestFacts,
}

impl StreamReply for Reply {
    type Stream = BoxStream;

    fn facts(&self) -> &zero_core::request::RequestFacts {
        &self.facts
    }

    fn before_reply_reader(&mut self) -> Option<&mut (dyn tokio::io::AsyncRead + Send + Unpin)> {
        Some(&mut self.stream)
    }

    async fn respond(mut self, outcome: ReplyOutcome) -> Result<Option<BoxStream>, ChannelError> {
        // TUIC v5 has NO server Connect response header.
        match outcome {
            ReplyOutcome::LocalChannelReady => Ok(Some(Box::pin(self.stream) as BoxStream)),
            ReplyOutcome::Blocked | ReplyOutcome::UpstreamFailed => {
                // Close/reset only this stream without closing the QUIC connection.
                self.stream.retire_logical();
                Ok(None)
            }
        }
    }
}
