//! Single-task outbound TUIC v5 session driver: incoming UDP packets (`native`
//! datagrams or `quic` uni-streams), conditional `Heartbeat`, deferred
//! `Dissociate` flushes, and periodic fragment reassembly GC.

use super::session::SessionShared;
use crate::fragment::{ReassemblyTable, DEFAULT_MAX_PENDING_PACKETS};
use crate::validation::UdpRelayMode;
use crate::wire::{
    decode_datagram, encode_authenticate, encode_dissociate, encode_heartbeat, read_command,
    Command, DatagramCommand, PacketHeader, WireError,
};
use bytes::Bytes;
use futures_util::stream::{FuturesUnordered, StreamExt};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::MissedTickBehavior;
use zero_platform_tokio::contract::{
    BoxFuture, CancellationToken, ChannelError, Impact, Reason, Stage,
};
use zero_transport::quic::owned::{OwnedConnection, OwnedRecvStream, OwnedZeroRttAccepted};

const MAX_IN_FLIGHT_UNI_READS: usize = 64;
const UNI_READ_TIMEOUT: Duration = Duration::from_secs(5);

type UniReadFuture = BoxFuture<'static, Result<(PacketHeader, Vec<u8>), WireError>>;

pub(super) struct DriverConfig {
    pub udp_relay_mode: UdpRelayMode,
    pub heartbeat: Duration,
    pub gc_interval: Duration,
    pub gc_lifetime: Duration,
    pub udp_pending_bytes: usize,
}

async fn read_uni_packet(mut recv: OwnedRecvStream) -> Result<(PacketHeader, Vec<u8>), WireError> {
    let cmd = tokio::time::timeout(UNI_READ_TIMEOUT, read_command(&mut recv))
        .await
        .map_err(|_| WireError::Io("uni packet header timeout".into()))??;
    match cmd {
        Command::Packet(header) => {
            let mut payload = vec![0u8; header.size as usize];
            tokio::time::timeout(UNI_READ_TIMEOUT, recv.read_exact(&mut payload))
                .await
                .map_err(|_| WireError::Io("uni packet payload timeout".into()))?
                .map_err(|err| {
                    if err.kind() == std::io::ErrorKind::UnexpectedEof {
                        WireError::Truncated
                    } else {
                        WireError::Io(err.to_string())
                    }
                })?;
            Ok((header, payload))
        }
        _ => Err(WireError::BadCommandForCarrier(
            "server may only send Packet on unidirectional stream",
        )),
    }
}

async fn send_dissociate(conn: &OwnedConnection, assoc_id: u16) {
    if let Ok(mut uni) = conn.open_uni().await {
        let frame = encode_dissociate(assoc_id);
        if uni.write_all(&frame).await.is_ok() {
            let _ = uni.finish();
        }
    }
}

pub(super) struct DeferredCreds {
    pub uuid: [u8; 16],
    pub password: Vec<u8>,
}

impl Drop for DeferredCreds {
    fn drop(&mut self) {
        // SAFETY: self.password is overwritten with zeros right before deallocation.
        for byte in &mut self.password {
            unsafe {
                std::ptr::write_volatile(byte, 0);
            }
        }
    }
}

pub(super) struct DeferredAuth {
    pub accepted: OwnedZeroRttAccepted,
    pub creds: DeferredCreds,
}

async fn send_authenticate(
    conn: &OwnedConnection,
    uuid: [u8; 16],
    token: [u8; 32],
) -> Result<(), ChannelError> {
    let frame = encode_authenticate(uuid, token);
    let mut uni = conn.open_uni().await?;
    uni.write_all(&frame).await.map_err(|source| {
        ChannelError::new(Stage::Handshake, Reason::Io, Impact::Session).with_source(source)
    })?;
    uni.finish().map_err(|source| {
        ChannelError::new(Stage::Handshake, Reason::Io, Impact::Session).with_source(source)
    })?;
    Ok(())
}

pub(super) async fn run(
    conn: OwnedConnection,
    shared: Arc<SessionShared>,
    cancel: CancellationToken,
    cfg: DriverConfig,
    deferred_auth: Option<DeferredAuth>,
) -> Result<(), ChannelError> {
    let mut reassembly = ReassemblyTable::new(
        cfg.gc_lifetime,
        DEFAULT_MAX_PENDING_PACKETS,
        cfg.udp_pending_bytes,
    );

    let (mut zero_rtt_wait, mut deferred_creds) = match deferred_auth {
        Some(DeferredAuth { accepted, creds }) => (
            Some(Box::pin(accepted.wait()) as BoxFuture<'static, Result<bool, ChannelError>>),
            Some(creds),
        ),
        None => (None, None),
    };

    let mut heartbeat_tick = tokio::time::interval(cfg.heartbeat);
    heartbeat_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    heartbeat_tick.tick().await; // skip immediate tick

    let mut gc_tick = tokio::time::interval(cfg.gc_interval);
    gc_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    gc_tick.tick().await; // skip immediate tick

    let mut in_flight_unis: FuturesUnordered<UniReadFuture> = FuturesUnordered::new();

    loop {
        // Flush any deferred Dissociate notifications queued from synchronous Drop.
        for assoc_id in shared.drain_pending_dissociates() {
            reassembly.remove_assoc(assoc_id);
            send_dissociate(&conn, assoc_id).await;
        }

        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            auth_res = async { zero_rtt_wait.as_mut().unwrap().await }, if zero_rtt_wait.is_some() => {
                zero_rtt_wait = None;
                let creds = deferred_creds.take().unwrap();
                match auth_res {
                    Ok(accepted) => {
                        shared.record_zero_rtt(accepted);
                        let mut token = [0u8; 32];
                        if conn
                            .export_keying_material(&mut token, &creds.uuid, &creds.password)
                            .is_err()
                        {
                            conn.close(quinn::VarInt::from_u32(0), b"");
                            break;
                        }
                        let sent = tokio::select! {
                            biased;
                            _ = cancel.cancelled() => break,
                            res = send_authenticate(&conn, creds.uuid, token) => res,
                        };
                        if sent.is_err() {
                            conn.close(quinn::VarInt::from_u32(0), b"");
                            break;
                        }
                    }
                    Err(_) => {
                        conn.close(quinn::VarInt::from_u32(0), b"");
                        break;
                    }
                }
            }
            _ = shared.dissociate_notify.notified() => {
                for assoc_id in shared.drain_pending_dissociates() {
                    reassembly.remove_assoc(assoc_id);
                    send_dissociate(&conn, assoc_id).await;
                }
            }
            _ = heartbeat_tick.tick() => {
                if shared.has_active_tasks() {
                    const HEARTBEAT: [u8; 2] = encode_heartbeat();
                    let _ = conn.send_datagram(Bytes::from_static(&HEARTBEAT));
                }
            }
            _ = gc_tick.tick() => {
                reassembly.gc(Instant::now());
            }
            dg = conn.read_datagram() => {
                match dg {
                    Ok(bytes) => {
                        match decode_datagram(&bytes) {
                            Ok(DatagramCommand::Packet { header, payload })
                                if cfg.udp_relay_mode == UdpRelayMode::Native =>
                            {
                                if !shared.has_assoc(header.assoc_id) {
                                    continue;
                                }
                                if let Ok(Some(assembled)) = reassembly.push(
                                    header,
                                    payload.to_vec(),
                                    Instant::now(),
                                ) {
                                    shared.deliver(assembled);
                                }
                            }
                            Ok(_) | Err(_) => {
                                conn.close(quinn::VarInt::from_u32(0), b"");
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            uni = conn.accept_uni(), if in_flight_unis.len() < MAX_IN_FLIGHT_UNI_READS => {
                match uni {
                    Ok(recv) => {
                        if cfg.udp_relay_mode != UdpRelayMode::Quic {
                            conn.close(quinn::VarInt::from_u32(0), b"");
                            break;
                        }
                        in_flight_unis.push(Box::pin(read_uni_packet(recv)));
                    }
                    Err(_) => break,
                }
            }
            Some(result) = in_flight_unis.next(), if !in_flight_unis.is_empty() => {
                match result {
                    Ok((header, payload)) => {
                        if !shared.has_assoc(header.assoc_id) {
                            continue;
                        }
                        if let Ok(Some(assembled)) = reassembly.push(
                            header,
                            payload,
                            Instant::now(),
                        ) {
                            shared.deliver(assembled);
                        }
                    }
                    Err(WireError::InvalidVersion(_)
                        | WireError::InvalidCommand(_)
                        | WireError::InvalidAddressType(_)
                        | WireError::BadCommandForCarrier(_)) => {
                        conn.close(quinn::VarInt::from_u32(0), b"");
                        break;
                    }
                    Err(_) => {}
                }
            }
        }
    }

    // Release all in-flight stream permits and wake every waiting UDP receiver.
    drop(in_flight_unis);
    shared.close_all();
    if conn.close_reason().is_none() {
        conn.close(quinn::VarInt::from_u32(0), b"");
    }
    drop(conn);
    Ok(())
}
