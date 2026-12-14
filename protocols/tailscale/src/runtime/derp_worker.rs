//! Per-region DERP dialer, handshake, and split reader/writer worker tasks.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use zero_platform_tokio::contract::CancellationToken;

use crate::derp::{DerpClient, DerpFrame, READ_TIMEOUT_SECS};
use crate::key::{parse_hex32, NodePrivate};
use crate::tailcfg::{DerpNode, DerpRegion};

use super::derp_pool::{DerpEvent, DerpWriteQueue, OutboundItem};
use super::transport::{BoxNodeStream, NodeTaskSpawner, NodeTransport};

const DERP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DERP_READ_TIMEOUT: Duration = Duration::from_secs(READ_TIMEOUT_SECS);
const SHA256_RAW_PREFIX: &str = "sha256-raw:";

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_derp_region(
    region: DerpRegion,
    generation: u64,
    is_preferred: bool,
    node_priv: NodePrivate,
    transport: Arc<dyn NodeTransport>,
    spawner: Arc<dyn NodeTaskSpawner>,
    region_cancel: CancellationToken,
    queue: Arc<DerpWriteQueue>,
    inbound_tx: mpsc::Sender<DerpEvent>,
) {
    let region_id = region.region_id;
    let connect_res = connect_region_client(
        &region,
        is_preferred,
        &node_priv,
        transport.as_ref(),
        &region_cancel,
    )
    .await;

    let client = match connect_res {
        Ok(client) => client,
        Err(err) => {
            region_cancel.cancel();
            queue.close();
            let _ = inbound_tx.try_send(DerpEvent::Disconnected {
                region_id,
                generation,
                error: Some(err),
            });
            return;
        }
    };

    let (mut reader, mut writer) = client.into_split();

    let tx_cancel = region_cancel.clone();
    let tx_queue = Arc::clone(&queue);
    let tx_fut = async move {
        while let Some(item) = tx_queue.pop(&tx_cancel).await {
            let res = match item {
                OutboundItem::Pong(data) => tx_cancel
                    .run_until_cancelled(writer.send_pong(data))
                    .await
                    .transpose(),
                OutboundItem::NotePreferred(pref) => tx_cancel
                    .run_until_cancelled(writer.note_preferred(pref))
                    .await
                    .transpose(),
                OutboundItem::Packet { dst, data } => tx_cancel
                    .run_until_cancelled(writer.send_packet(dst, &data))
                    .await
                    .transpose()
                    .map(|opt| opt.map(|_| ())),
            };
            match res {
                Ok(Some(())) => {}
                Ok(None) => break,
                Err(err) => {
                    tracing::debug!(region_id, %err, "DERP writer error");
                    tx_cancel.cancel();
                    break;
                }
            }
        }
    };

    if let Err(err) = spawner.spawn("tailscale-derp-tx", Box::pin(tx_fut)) {
        region_cancel.cancel();
        queue.close();
        let _ = inbound_tx.try_send(DerpEvent::Disconnected {
            region_id,
            generation,
            error: Some(format!("spawn tailscale-derp-tx failed: {err}")),
        });
        return;
    }

    let _ = region_cancel
        .run_until_cancelled(inbound_tx.send(DerpEvent::Connected {
            region_id,
            generation,
        }))
        .await;

    let mut disconnect_err = None;
    loop {
        let next = region_cancel
            .run_until_cancelled(tokio::time::timeout(DERP_READ_TIMEOUT, reader.recv_frame()))
            .await;
        let frame = match next {
            None => break,
            Some(Err(_elapsed)) => {
                disconnect_err = Some("DERP read timeout (120s)".to_string());
                break;
            }
            Some(Ok(Err(err))) => {
                disconnect_err = Some(err.to_string());
                break;
            }
            Some(Ok(Ok(frame))) => frame,
        };

        match frame {
            DerpFrame::Ping(data) => {
                queue.push_control(OutboundItem::Pong(data));
            }
            DerpFrame::RecvPacket { src, data } => {
                if region_cancel
                    .run_until_cancelled(inbound_tx.send(DerpEvent::RecvPacket {
                        region_id,
                        src,
                        data,
                    }))
                    .await
                    .is_none_or(|res| res.is_err())
                {
                    break;
                }
            }
            DerpFrame::PeerGone { peer, .. } => {
                let _ = region_cancel
                    .run_until_cancelled(inbound_tx.send(DerpEvent::PeerGone { region_id, peer }))
                    .await;
            }
            DerpFrame::Restarting { .. } => {
                disconnect_err = Some("DERP server restarting".to_string());
                break;
            }
            DerpFrame::Health(msg) => {
                if !msg.is_empty() {
                    tracing::warn!(region_id, health = %msg, "DERP server health notice");
                }
            }
            DerpFrame::KeepAlive | DerpFrame::Pong(_) | DerpFrame::Unknown { .. } => {}
            DerpFrame::ServerKey { .. }
            | DerpFrame::ClientInfo { .. }
            | DerpFrame::ServerInfo { .. }
            | DerpFrame::SendPacket { .. }
            | DerpFrame::NotePreferred(_) => {}
        }
    }

    region_cancel.cancel();
    queue.close();
    let _ = inbound_tx.try_send(DerpEvent::Disconnected {
        region_id,
        generation,
        error: disconnect_err,
    });
}

async fn connect_region_client(
    region: &DerpRegion,
    is_preferred: bool,
    node_priv: &NodePrivate,
    transport: &dyn NodeTransport,
    cancel: &CancellationToken,
) -> Result<DerpClient<BoxNodeStream>, String> {
    let first_node_name = region
        .nodes
        .first()
        .map(|n| n.name.as_str())
        .filter(|s| !s.is_empty());
    let mut last_err = String::from("no usable DERP nodes in region");

    for (idx, node) in region.nodes.iter().enumerate() {
        if node.stun_only {
            continue;
        }
        if cancel.is_cancelled() {
            return Err("cancelled".to_string());
        }

        let candidates = candidate_dial_hosts(node);
        if candidates.is_empty() {
            continue;
        }
        let port = node.effective_derp_port();
        let sni = select_sni(node);
        let cert_pin = parse_cert_pin(&node.cert_name);
        let verify_cert = !node.insecure_for_tests;
        let ideal_node = if idx > 0 { first_node_name } else { None };
        let http_host = format_http_host(sni, port);
        let per_candidate_timeout = if candidates.len() > 1 {
            DERP_CONNECT_TIMEOUT / 2
        } else {
            DERP_CONNECT_TIMEOUT
        };

        for dial_host in candidates {
            if cancel.is_cancelled() {
                return Err("cancelled".to_string());
            }
            let attempt = async {
                let stream = transport
                    .dial_tls(dial_host, port, sni, verify_cert, cert_pin)
                    .await
                    .map_err(|err| format!("dial DERP {dial_host}:{port} failed: {err}"))?;
                DerpClient::connect(stream, &http_host, ideal_node, node_priv, is_preferred)
                    .await
                    .map_err(|err| format!("DERP handshake with {dial_host}:{port} failed: {err}"))
            };

            match cancel
                .run_until_cancelled(tokio::time::timeout(per_candidate_timeout, attempt))
                .await
            {
                None => return Err("cancelled".to_string()),
                Some(Err(_elapsed)) => {
                    last_err = format!("DERP connect to {dial_host}:{port} timed out");
                }
                Some(Ok(Ok(client))) => return Ok(client),
                Some(Ok(Err(err))) => last_err = err,
            }
        }
    }

    Err(last_err)
}

pub(super) fn candidate_dial_hosts(node: &DerpNode) -> Vec<&str> {
    let mut out = Vec::with_capacity(3);
    for raw in [&node.ipv4, &node.ipv6, &node.host_name] {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("none") && !out.contains(&trimmed) {
            out.push(trimmed);
        }
    }
    out
}

pub(super) fn select_sni(node: &DerpNode) -> &str {
    if !node.host_name.is_empty() {
        return &node.host_name;
    }
    if !node.cert_name.is_empty() && !node.cert_name.starts_with(SHA256_RAW_PREFIX) {
        return &node.cert_name;
    }
    candidate_dial_hosts(node).first().copied().unwrap_or("")
}

pub(super) fn parse_cert_pin(cert_name: &str) -> Option<[u8; 32]> {
    let hex_str = cert_name.strip_prefix(SHA256_RAW_PREFIX)?;
    parse_hex32(hex_str).ok()
}

fn format_http_host(host: &str, port: u16) -> String {
    let host_part = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == 443 {
        host_part
    } else {
        format!("{host_part}:{port}")
    }
}
