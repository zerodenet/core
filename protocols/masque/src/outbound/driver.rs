//! Single-task outbound MASQUE HTTP/3 session driver.
//!
//! Owns the HTTP/3 control stream, peer unidirectional streams, QUIC datagram
//! demux (`CONNECT-UDP` + `CONNECT-IP`), `CONNECT-UDP` `DATAGRAM` capsule
//! readers, and the `CONNECT-IP` `zero_stack` L3 packet pump & worker pool.

use super::session::{ConnectIpHandle, SessionShared, UdpStreamReaderReg};
use crate::h3::frame::{
    encode_data_frame, read_data_frame_async, H3_NO_ERROR, UNI_STREAM_CONTROL,
    UNI_STREAM_QPACK_DECODER, UNI_STREAM_QPACK_ENCODER,
};
use crate::stack_owner::{InDriverTcpTaskOwner, StackWorkerFuture};
use crate::wire::{
    decode_capsule, decode_h3_datagram, encode_capsule_vec, encode_h3_datagram, header_overhead,
    varint, Capsule, DEFAULT_CONTEXT_ID,
};
use futures_util::stream::{FuturesUnordered, StreamExt};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use zero_platform_tokio::contract::{BoxFuture, CancellationToken, ChannelError};
use zero_transport::quic::owned::{
    OwnedConnection, OwnedRecvStream, OwnedSendStream, OwnedZeroRttAccepted,
};

pub(super) struct ConnectIpDriverParts {
    pub qsid: u64,
    pub send: OwnedSendStream,
    pub recv: OwnedRecvStream,
    pub leftover_capsule_bytes: Vec<u8>,
    pub outbound_rx: mpsc::Receiver<Vec<u8>>,
    pub workers_rx: mpsc::UnboundedReceiver<StackWorkerFuture>,
    pub task_owner: Arc<InDriverTcpTaskOwner>,
    pub handle: Arc<ConnectIpHandle>,
}

pub(super) struct DriverArgs {
    pub conn: OwnedConnection,
    pub shared: Arc<SessionShared>,
    pub cancel: CancellationToken,
    pub control_send: OwnedSendStream,
    pub peer_unis: Vec<OwnedRecvStream>,
    pub peer_h3_datagram: bool,
    pub udp_reader_rx: mpsc::UnboundedReceiver<UdpStreamReaderReg>,
    pub connect_ip: Option<ConnectIpDriverParts>,
    pub zero_rtt: Option<OwnedZeroRttAccepted>,
}

async fn run_udp_capsule_reader(
    qsid: u64,
    mut recv: OwnedRecvStream,
    shared: Arc<SessionShared>,
    stream_cancel: CancellationToken,
) {
    let mut buf = Vec::new();
    loop {
        let frame = tokio::select! {
            biased;
            _ = stream_cancel.cancelled() => break,
            res = read_data_frame_async(&mut recv) => res,
        };
        let Ok(Some(data)) = frame else {
            break;
        };
        buf.extend_from_slice(&data);
        loop {
            match decode_capsule(&buf) {
                Ok(Some((capsule, consumed))) => {
                    buf.drain(..consumed);
                    if let Capsule::Datagram {
                        context_id: DEFAULT_CONTEXT_ID,
                        payload,
                    } = capsule
                    {
                        shared.deliver_udp(qsid, payload);
                    }
                }
                Ok(None) => break,
                Err(_) => return,
            }
        }
    }
    shared.remove_udp_stream(qsid);
}

async fn feed_connect_ip_packet(handle: &ConnectIpHandle, pkt: &[u8]) {
    match zero_stack::packet::ip_protocol(pkt) {
        Some(zero_stack::packet::IPPROTO_TCP) => {
            let _ = handle.tcp.feed_correlated(pkt).await;
        }
        Some(zero_stack::packet::IPPROTO_UDP) => {
            let _ = handle.udp.feed(pkt);
        }
        Some(zero_stack::packet::IPPROTO_ICMP | zero_stack::packet::IPPROTO_ICMPV6) => {
            let _ = handle.tcp.feed_correlated(pkt).await;
            let _ = handle.udp.feed(pkt);
        }
        _ => {}
    }
}

async fn send_connect_ip_packet(
    conn: &OwnedConnection,
    qsid: u64,
    peer_h3_datagram: bool,
    ip_send: &mut OwnedSendStream,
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
    // Automatic fallback to RFC 9297 DATAGRAM capsule on the CONNECT-IP stream.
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
    ip_send.write_all(&frame).await.is_ok()
}

pub(super) async fn run(args: DriverArgs) -> Result<(), ChannelError> {
    let DriverArgs {
        conn,
        shared,
        cancel,
        control_send,
        mut peer_unis,
        peer_h3_datagram,
        mut udp_reader_rx,
        mut connect_ip,
        zero_rtt,
    } = args;

    let mut zero_rtt_wait: Option<BoxFuture<'static, Result<bool, ChannelError>>> =
        zero_rtt.map(|accepted| Box::pin(accepted.wait()) as _);
    let mut udp_capsule_readers: FuturesUnordered<BoxFuture<'static, ()>> = FuturesUnordered::new();
    let mut tcp_workers: FuturesUnordered<StackWorkerFuture> = FuturesUnordered::new();

    let (
        mut ip_qsid,
        mut ip_send,
        mut ip_recv,
        mut ip_leftover,
        mut ip_outbound_rx,
        mut ip_workers_rx,
        mut ip_task_owner,
        mut ip_handle,
    ) = match connect_ip.take() {
        Some(ip) => (
            Some(ip.qsid),
            Some(ip.send),
            Some(ip.recv),
            ip.leftover_capsule_bytes,
            Some(ip.outbound_rx),
            Some(ip.workers_rx),
            Some(ip.task_owner),
            Some(ip.handle),
        ),
        None => (None, None, None, Vec::new(), None, None, None, None),
    };

    // Process any trailing capsule bytes received during CONNECT-IP setup.
    if let Some(handle) = ip_handle.as_ref() {
        while let Ok(Some((capsule, consumed))) = decode_capsule(&ip_leftover) {
            ip_leftover.drain(..consumed);
            match capsule {
                Capsule::Datagram {
                    context_id: DEFAULT_CONTEXT_ID,
                    payload,
                } => {
                    feed_connect_ip_packet(handle, &payload).await;
                }
                Capsule::AddressAssign(addrs) => shared.record_assigned_addresses(addrs),
                Capsule::RouteAdvertisement(routes) => shared.record_advertised_routes(routes),
                _ => {}
            }
        }
    }

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = conn.closed() => break,
            res = async { zero_rtt_wait.as_mut().unwrap().await }, if zero_rtt_wait.is_some() => {
                zero_rtt_wait = None;
                if let Ok(accepted) = res {
                    shared.record_zero_rtt(accepted);
                }
            }
            Some(reg) = udp_reader_rx.recv() => {
                let stream_cancel = reg.cancel;
                let shared_clone = shared.clone();
                udp_capsule_readers.push(Box::pin(run_udp_capsule_reader(
                    reg.qsid,
                    reg.recv,
                    shared_clone,
                    stream_cancel,
                )));
            }
            Some(()) = udp_capsule_readers.next(), if !udp_capsule_readers.is_empty() => {}
            Some(worker) = async {
                match ip_workers_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            }, if ip_workers_rx.is_some() => {
                tcp_workers.push(worker);
            }
            Some(()) = tcp_workers.next(), if !tcp_workers.is_empty() => {}
            pkt = async {
                match ip_outbound_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            }, if ip_outbound_rx.is_some() => {
                let Some(pkt) = pkt else {
                    break;
                };
                if let (Some(qsid), Some(send)) = (ip_qsid, ip_send.as_mut()) {
                    if !send_connect_ip_packet(&conn, qsid, peer_h3_datagram, send, &pkt).await {
                        break;
                    }
                }
            }
            frame = async {
                match ip_recv.as_mut() {
                    Some(recv) => read_data_frame_async(recv).await,
                    None => std::future::pending().await,
                }
            }, if ip_recv.is_some() => {
                match frame {
                    Ok(Some(data)) => {
                        if let Some(handle) = ip_handle.as_ref() {
                            ip_leftover.extend_from_slice(&data);
                            loop {
                                match decode_capsule(&ip_leftover) {
                                    Ok(Some((capsule, consumed))) => {
                                        ip_leftover.drain(..consumed);
                                        match capsule {
                                            Capsule::Datagram {
                                                context_id: DEFAULT_CONTEXT_ID,
                                                payload,
                                            } => {
                                                feed_connect_ip_packet(handle, &payload).await;
                                            }
                                            Capsule::AddressAssign(addrs) => {
                                                shared.record_assigned_addresses(addrs);
                                            }
                                            Capsule::RouteAdvertisement(routes) => {
                                                shared.record_advertised_routes(routes);
                                            }
                                            _ => {}
                                        }
                                    }
                                    Ok(None) => break,
                                    Err(_) => {
                                        conn.close(quinn::VarInt::from_u32(H3_NO_ERROR), b"bad capsule");
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
            dg = conn.read_datagram() => {
                match dg {
                    Ok(bytes) => {
                        if let Ok(frame) = decode_h3_datagram(&bytes) {
                            // RFC 9298 §5 / RFC 9484 §6: silently ignore non-zero context_id.
                            if frame.context_id != DEFAULT_CONTEXT_ID {
                                continue;
                            }
                            if let (Some(qsid), Some(handle)) = (ip_qsid, ip_handle.as_ref()) {
                                if frame.quarter_stream_id == qsid {
                                    feed_connect_ip_packet(handle, frame.payload).await;
                                    continue;
                                }
                            }
                            shared.deliver_udp(frame.quarter_stream_id, frame.payload.to_vec());
                        }
                    }
                    Err(_) => break,
                }
            }
            uni = conn.accept_uni() => {
                match uni {
                    Ok(mut recv) => {
                        if let Ok(Some(stream_type)) = varint::read_async(&mut recv).await {
                            if matches!(
                                stream_type,
                                UNI_STREAM_CONTROL | UNI_STREAM_QPACK_ENCODER | UNI_STREAM_QPACK_DECODER
                            ) && peer_unis.len() < 8 {
                                peer_unis.push(recv);
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }

    // Deterministic teardown: shut down user-space IP stacks and reap every worker future.
    if let Some(owner) = ip_task_owner.take() {
        owner.close();
    }
    if let Some(handle) = ip_handle.take() {
        handle.tcp.shutdown().await;
        handle.udp.shutdown();
    }
    ip_qsid.take();
    drop(ip_send);
    drop(ip_recv);
    drop(ip_outbound_rx);
    drop(ip_workers_rx);
    drop(tcp_workers);
    drop(udp_capsule_readers);
    shared.close_all();
    if conn.close_reason().is_none() {
        conn.close(quinn::VarInt::from_u32(H3_NO_ERROR), b"");
    }
    drop(peer_unis);
    drop(control_send);
    drop(conn);
    Ok(())
}
