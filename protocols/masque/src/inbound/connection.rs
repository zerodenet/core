//! MASQUE inbound HTTP/3 QUIC connection handshake, Extended CONNECT dispatch
//! (`connect-udp` & `connect-ip`), and datagram/capsule pump.

use super::ip::run_connect_ip_tunnel;
use super::profile::ActiveInbound;
use super::udp::{ConnectUdpIncoming, InboundUdpPacket};
use crate::h3::frame::{
    encode_control_stream_init, encode_data_frame, encode_headers_frame,
    read_control_settings_async, read_data_frame_async, read_headers_async, H3Settings,
    H3_NO_ERROR, UNI_STREAM_CONTROL, UNI_STREAM_QPACK_DECODER, UNI_STREAM_QPACK_ENCODER,
};
use crate::wire::{
    decode_capsule, decode_h3_datagram, encode_capsule, parse_connect_ip_path,
    parse_connect_udp_path, quarter_stream_id, varint, Capsule, IpRoute, DEFAULT_CONTEXT_ID,
};
use futures_util::stream::{FuturesUnordered, StreamExt};
use std::collections::HashMap;
use std::io;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use zero_platform_tokio::contract::{
    context::{AcceptContext, HandshakeContext, InboundConnectionFacts},
    inbound::{AcceptedRequest, InboundHandshake, PendingInbound, RequestMultiplexer},
    lifecycle::TaskClass,
    BoxFuture, CancellationToken, ChannelError, Impact, Reason, Stage,
};
use zero_transport::quic::owned::{
    OwnedConnection, OwnedIncoming, OwnedRecvStream, OwnedSendStream,
};

const MAX_ACTIVE_STREAMS: usize = 256;
const PENDING_INBOUND_QUEUE: usize = 256;
const STREAM_DG_QUEUE: usize = 64;

fn protocol_err(source: impl std::error::Error + Send + Sync + 'static) -> ChannelError {
    ChannelError::new(Stage::Handshake, Reason::Protocol, Impact::Session).with_source(source)
}

fn msg_err(msg: &'static str) -> ChannelError {
    protocol_err(io::Error::other(msg))
}

async fn send_status_and_finish(mut send: OwnedSendStream, status: &str) {
    let headers = [(":status", status)];
    if let Ok(frame) = encode_headers_frame(&headers) {
        let _ = send.write_all(&frame).await;
    }
    let _ = send.finish();
}

/// Accepted incoming QUIC connection awaiting HTTP/3 `SETTINGS` exchange.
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
        if let Some(accepted) = zero_rtt {
            let _ = accepted.wait().await?;
        }
        let (sni, _alpn) = connection.handshake_metadata();
        let peer = connection.remote_address();
        let facts = InboundConnectionFacts {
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

        // 1. Open server HTTP/3 control uni-stream and send MASQUE SETTINGS.
        let mut control_send = connection.open_uni().await?;
        let init_bytes =
            encode_control_stream_init(&H3Settings::masque_default()).map_err(protocol_err)?;
        control_send
            .write_all(&init_bytes)
            .await
            .map_err(|source| {
                ChannelError::new(Stage::Handshake, Reason::Io, Impact::Session).with_source(source)
            })?;

        // 2. Read peer HTTP/3 control uni-stream SETTINGS within auth_timeout.
        let auth_deadline = tokio::time::Instant::now() + self.active.settings.auth_timeout;
        let mut peer_unis = Vec::new();
        type UniTypeFuture =
            BoxFuture<'static, Result<(OwnedRecvStream, Option<u64>), ChannelError>>;
        let mut in_flight_unis: FuturesUnordered<UniTypeFuture> = FuturesUnordered::new();
        let peer_settings = loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    connection.close(quinn::VarInt::from_u32(H3_NO_ERROR), b"");
                    return Err(ChannelError::new(Stage::Handshake, Reason::Cancelled, Impact::Session));
                }
                _ = tokio::time::sleep_until(auth_deadline) => {
                    connection.close(quinn::VarInt::from_u32(H3_NO_ERROR), b"");
                    return Err(ChannelError::new(Stage::Handshake, Reason::Timeout, Impact::Session));
                }
                uni = connection.accept_uni(), if in_flight_unis.len() < 8 => {
                    let mut recv = uni?;
                    in_flight_unis.push(Box::pin(async move {
                        let stream_type = varint::read_async(&mut recv).await.map_err(|source| {
                            ChannelError::new(Stage::Handshake, Reason::Io, Impact::Session)
                                .with_source(source)
                        })?;
                        Ok((recv, stream_type))
                    }));
                }
                Some(res) = in_flight_unis.next(), if !in_flight_unis.is_empty() => {
                    let (mut recv, Some(stream_type)) = res? else {
                        continue;
                    };
                    match stream_type {
                        UNI_STREAM_CONTROL => {
                            let settings = tokio::time::timeout_at(
                                auth_deadline,
                                read_control_settings_async(&mut recv),
                            )
                            .await
                            .map_err(|_| ChannelError::new(Stage::Handshake, Reason::Timeout, Impact::Session))?
                            .map_err(protocol_err)?;
                            peer_unis.push(recv);
                            break settings;
                        }
                        UNI_STREAM_QPACK_ENCODER | UNI_STREAM_QPACK_DECODER
                            if peer_unis.len() < 8 =>
                        {
                            peer_unis.push(recv);
                        }
                        _ => {
                            // Ignore unknown/GREASE unidirectional streams (RFC 9114 §6.2.1).
                        }
                    }
                }
            }
        };

        let (pending_tx, pending_rx) = mpsc::channel::<PendingInbound>(PENDING_INBOUND_QUEUE);
        let pump_conn = connection.try_clone()?;
        let pump_cancel = cancel.clone();
        let active = self.active;
        let pump_facts = facts;

        caller.spawn(TaskClass::Auxiliary, move |_| async move {
            run_connection_pump(
                pump_conn,
                control_send,
                peer_unis,
                peer_settings,
                active,
                pump_facts,
                pending_tx,
                pump_cancel,
            )
            .await;
            Ok(())
        })?;

        Ok(AcceptedRequest::Multiplex(Box::new(Source {
            connection,
            cancel,
            pending_rx,
        })))
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_connection_pump(
    conn: OwnedConnection,
    control_send: OwnedSendStream,
    mut peer_unis: Vec<OwnedRecvStream>,
    peer_settings: H3Settings,
    active: ActiveInbound,
    facts: InboundConnectionFacts,
    pending_tx: mpsc::Sender<PendingInbound>,
    cancel: CancellationToken,
) {
    let dg_routes: Arc<Mutex<HashMap<u64, mpsc::Sender<InboundUdpPacket>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    type PumpUniFuture = BoxFuture<'static, Option<(OwnedRecvStream, u64)>>;
    let mut stream_tasks: FuturesUnordered<BoxFuture<'static, ()>> = FuturesUnordered::new();
    let mut uni_readers: FuturesUnordered<PumpUniFuture> = FuturesUnordered::new();

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = conn.closed() => {
                cancel.cancel();
                break;
            }
            Some(()) = stream_tasks.next(), if !stream_tasks.is_empty() => {}
            Some(uni_res) = uni_readers.next(), if !uni_readers.is_empty() => {
                if let Some((recv, stream_type)) = uni_res {
                    if matches!(
                        stream_type,
                        UNI_STREAM_CONTROL | UNI_STREAM_QPACK_ENCODER | UNI_STREAM_QPACK_DECODER
                    ) && peer_unis.len() < 8 {
                        peer_unis.push(recv);
                    }
                }
            }
            dg = conn.read_datagram() => {
                match dg {
                    Ok(bytes) => {
                        let wire_bytes = bytes.len() as u64;
                        if let Ok(frame) = decode_h3_datagram(&bytes) {
                            // RFC 9298 §5 / RFC 9484 §6: silently ignore non-zero context_id.
                            if frame.context_id != DEFAULT_CONTEXT_ID {
                                continue;
                            }
                            let route = {
                                dg_routes.lock().unwrap().get(&frame.quarter_stream_id).cloned()
                            };
                            if let Some(tx) = route {
                                let _ = tx.try_send(InboundUdpPacket {
                                    payload: frame.payload.to_vec(),
                                    wire_bytes,
                                });
                            }
                        }
                    }
                    Err(_) => {
                        cancel.cancel();
                        break;
                    }
                }
            }
            bi = conn.accept_bi_with_connection(), if stream_tasks.len() < MAX_ACTIVE_STREAMS => {
                match bi {
                    Ok((conn_view, send, recv)) => {
                        let task = handle_incoming_bidi(
                            conn_view,
                            send,
                            recv,
                            peer_settings.h3_datagram,
                            active.clone(),
                            facts.clone(),
                            dg_routes.clone(),
                            pending_tx.clone(),
                            cancel.child_token(),
                        );
                        stream_tasks.push(Box::pin(task));
                    }
                    Err(_) => {
                        cancel.cancel();
                        break;
                    }
                }
            }
            uni = conn.accept_uni(), if uni_readers.len() < 8 => {
                match uni {
                    Ok(mut recv) => {
                        let uni_cancel = cancel.clone();
                        uni_readers.push(Box::pin(async move {
                            tokio::select! {
                                biased;
                                _ = uni_cancel.cancelled() => None,
                                res = tokio::time::timeout(
                                    std::time::Duration::from_secs(5),
                                    varint::read_async(&mut recv),
                                ) => {
                                    match res {
                                        Ok(Ok(Some(stream_type))) => Some((recv, stream_type)),
                                        _ => None,
                                    }
                                }
                            }
                        }));
                    }
                    Err(_) => {
                        cancel.cancel();
                        break;
                    }
                }
            }
        }
    }

    cancel.cancel();
    drop(stream_tasks);
    dg_routes.lock().unwrap().clear();
    drop(pending_tx);
    drop(peer_unis);
    drop(control_send);
    drop(conn);
}

#[allow(clippy::too_many_arguments)]
async fn handle_incoming_bidi(
    conn: OwnedConnection,
    mut send: OwnedSendStream,
    mut recv: OwnedRecvStream,
    peer_h3_datagram: bool,
    active: ActiveInbound,
    facts: InboundConnectionFacts,
    dg_routes: Arc<Mutex<HashMap<u64, mpsc::Sender<InboundUdpPacket>>>>,
    pending_tx: mpsc::Sender<PendingInbound>,
    stream_cancel: CancellationToken,
) {
    let qsid = quarter_stream_id(u64::from(send.id()));
    let headers = match tokio::select! {
        biased;
        _ = stream_cancel.cancelled() => return,
        res = tokio::time::timeout(
            active.settings.negotiation_timeout,
            read_headers_async(&mut recv),
        ) => res,
    } {
        Ok(Ok(headers)) => headers,
        _ => {
            send_status_and_finish(send, "400").await;
            return;
        }
    };

    let get_header = |name: &str| -> Option<&str> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };

    // 1. Authenticate Bearer token before servicing any tunnel mode.
    let auth_header = get_header("authorization").or_else(|| get_header("proxy-authorization"));
    let auth = match active
        .profile
        .authenticate_authorization(auth_header, active.settings.allow_anonymous)
    {
        Ok(auth) => auth,
        Err(code) => {
            let status = code.to_string();
            send_status_and_finish(send, &status).await;
            return;
        }
    };

    // 2. Validate Extended CONNECT method & protocol.
    if get_header(":method") != Some("CONNECT") {
        send_status_and_finish(send, "405").await;
        return;
    }
    let Some(protocol) = get_header(":protocol") else {
        send_status_and_finish(send, "400").await;
        return;
    };
    let Some(path) = get_header(":path") else {
        send_status_and_finish(send, "400").await;
        return;
    };

    match protocol {
        "connect-udp" => {
            if !active.settings.mode.supports_udp() {
                send_status_and_finish(send, "403").await;
                return;
            }
            let target = match parse_connect_udp_path(&active.settings.udp_uri_template, path) {
                Ok(dest) => dest,
                Err(_) => {
                    send_status_and_finish(send, "400").await;
                    return;
                }
            };
            let ok_headers = [(":status", "200"), ("capsule-protocol", "?1")];
            let Ok(resp_frame) = encode_headers_frame(&ok_headers) else {
                return;
            };
            if send.write_all(&resp_frame).await.is_err() {
                return;
            }

            let (dg_tx, dg_rx) = mpsc::channel::<InboundUdpPacket>(STREAM_DG_QUEUE);
            dg_routes.lock().unwrap().insert(qsid, dg_tx.clone());

            let incoming = ConnectUdpIncoming {
                qsid,
                target,
                connection: conn,
                send: Arc::new(AsyncMutex::new(send)),
                rx: dg_rx,
                peer_h3_datagram,
                dg_routes: dg_routes.clone(),
                stream_cancel: stream_cancel.clone(),
                auth,
                facts,
            };
            if pending_tx
                .send(PendingInbound::new(incoming))
                .await
                .is_err()
            {
                dg_routes.lock().unwrap().remove(&qsid);
                return;
            }

            // Read RFC 9297 DATAGRAM capsule fallback frames on this CONNECT-UDP stream.
            let mut capsule_buf = Vec::new();
            'udp_capsules: loop {
                let frame = tokio::select! {
                    biased;
                    _ = stream_cancel.cancelled() => break,
                    res = read_data_frame_async(&mut recv) => res,
                };
                let Ok(Some(data)) = frame else {
                    break;
                };
                if capsule_buf.len().saturating_add(data.len())
                    > crate::wire::capsule::MAX_CAPSULE_PAYLOAD + 16
                {
                    stream_cancel.cancel();
                    break 'udp_capsules;
                }
                capsule_buf.extend_from_slice(&data);
                loop {
                    match decode_capsule(&capsule_buf) {
                        Ok(Some((capsule, consumed))) => {
                            capsule_buf.drain(..consumed);
                            if let Capsule::Datagram {
                                context_id: DEFAULT_CONTEXT_ID,
                                payload,
                            } = capsule
                            {
                                let wire_bytes = consumed as u64;
                                if dg_tx
                                    .try_send(InboundUdpPacket {
                                        payload,
                                        wire_bytes,
                                    })
                                    .is_err()
                                    && dg_tx.is_closed()
                                {
                                    break 'udp_capsules;
                                }
                            }
                        }
                        Ok(None) => break,
                        Err(_) => {
                            stream_cancel.cancel();
                            break 'udp_capsules;
                        }
                    }
                }
            }
            stream_cancel.cancel();
            dg_routes.lock().unwrap().remove(&qsid);
        }
        "connect-ip" => {
            if !active.settings.mode.supports_ip() {
                send_status_and_finish(send, "403").await;
                return;
            }
            if parse_connect_ip_path(&active.settings.ip_uri_template, path).is_err() {
                send_status_and_finish(send, "400").await;
                return;
            }
            let Some(lease) = active.ip_pool.as_ref().and_then(|pool| pool.allocate()) else {
                send_status_and_finish(send, "503").await;
                return;
            };

            let ok_headers = [(":status", "200"), ("capsule-protocol", "?1")];
            let Ok(resp_frame) = encode_headers_frame(&ok_headers) else {
                return;
            };
            if send.write_all(&resp_frame).await.is_err() {
                return;
            }

            // Send initial ADDRESS_ASSIGN + ROUTE_ADVERTISEMENT capsules in one DATA frame.
            let mut initial_capsules = Vec::new();
            let assign = Capsule::AddressAssign(lease.to_assigned_entries(0));
            let mut routes = Vec::new();
            if lease.addresses().iter().any(|(ip, _)| ip.is_ipv4()) {
                routes.push(IpRoute::default_v4());
            }
            if lease.addresses().iter().any(|(ip, _)| ip.is_ipv6()) {
                routes.push(IpRoute::default_v6());
            }
            if encode_capsule(&assign, &mut initial_capsules).is_err()
                || encode_capsule(&Capsule::RouteAdvertisement(routes), &mut initial_capsules)
                    .is_err()
            {
                return;
            }
            let Ok(data_frame) = encode_data_frame(&initial_capsules) else {
                return;
            };
            if send.write_all(&data_frame).await.is_err() {
                return;
            }

            let (dg_tx, dg_rx) = mpsc::channel::<InboundUdpPacket>(STREAM_DG_QUEUE);
            dg_routes.lock().unwrap().insert(qsid, dg_tx);

            run_connect_ip_tunnel(
                qsid,
                conn,
                send,
                recv,
                dg_rx,
                dg_routes,
                lease,
                active.settings.mtu,
                peer_h3_datagram,
                auth,
                facts,
                pending_tx,
                stream_cancel,
            )
            .await;
        }
        _ => {
            send_status_and_finish(send, "501").await;
        }
    }
}

struct Source {
    connection: OwnedConnection,
    cancel: CancellationToken,
    pending_rx: mpsc::Receiver<PendingInbound>,
}

impl Drop for Source {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.connection
            .close(quinn::VarInt::from_u32(H3_NO_ERROR), b"");
    }
}

impl RequestMultiplexer for Source {
    fn max_in_flight(&self) -> NonZeroUsize {
        NonZeroUsize::new(MAX_ACTIVE_STREAMS).unwrap()
    }

    fn cancellation(&self) -> Option<CancellationToken> {
        Some(self.cancel.clone())
    }

    fn close(&mut self, _: &str) {
        self.cancel.cancel();
        self.connection
            .close(quinn::VarInt::from_u32(H3_NO_ERROR), b"");
    }

    fn next(
        &mut self,
        context: AcceptContext,
    ) -> BoxFuture<'_, Result<Option<PendingInbound>, ChannelError>> {
        Box::pin(async move {
            if self.cancel.is_cancelled() || context.cancel.is_cancelled() {
                return Ok(None);
            }
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => Ok(None),
                _ = context.cancel.cancelled() => Ok(None),
                _ = async {
                    match context.deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                } => Err(ChannelError::new(Stage::Receive, Reason::Timeout, Impact::Session)),
                item = self.pending_rx.recv() => Ok(item),
            }
        })
    }
}
