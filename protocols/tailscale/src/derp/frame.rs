//! Async DERP binary frame reader and writer.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::types::{
    DerpFrame, PeerGoneReason, DERP_MAGIC, FRAME_CLIENT_INFO, FRAME_HEADER_LEN, FRAME_HEALTH,
    FRAME_KEEP_ALIVE, FRAME_NOTE_PREFERRED, FRAME_PEER_GONE, FRAME_PING, FRAME_PONG,
    FRAME_RECV_PACKET, FRAME_RESTARTING, FRAME_SEND_PACKET, FRAME_SERVER_INFO, FRAME_SERVER_KEY,
    KEY_LEN, MAX_FRAME_SIZE, MAX_PACKET_SIZE, NONCE_LEN,
};
use super::DerpError;
use crate::key::NodePublic;

/// Reads and decodes a single DERP frame from `reader`.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<DerpFrame, DerpError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    reader.read_exact(&mut header).await?;

    let frame_type = header[0];
    let frame_len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if frame_len > MAX_FRAME_SIZE {
        return Err(DerpError::FrameTooLarge(frame_len));
    }

    let mut payload = vec![0u8; frame_len];
    if frame_len > 0 {
        reader.read_exact(&mut payload).await?;
    }

    decode_frame(frame_type, payload)
}

/// Encodes, writes, and flushes a single DERP frame to `writer`.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &DerpFrame,
) -> Result<(), DerpError> {
    match frame {
        DerpFrame::ServerKey { public_key } => {
            let mut body = Vec::with_capacity(DERP_MAGIC.len() + KEY_LEN);
            body.extend_from_slice(&DERP_MAGIC);
            body.extend_from_slice(public_key.as_bytes());
            write_raw_frame(writer, FRAME_SERVER_KEY, &body).await
        }
        DerpFrame::ClientInfo {
            public_key,
            nonce,
            sealed,
        } => {
            let mut body = Vec::with_capacity(KEY_LEN + NONCE_LEN + sealed.len());
            body.extend_from_slice(public_key.as_bytes());
            body.extend_from_slice(nonce);
            body.extend_from_slice(sealed);
            write_raw_frame(writer, FRAME_CLIENT_INFO, &body).await
        }
        DerpFrame::ServerInfo { nonce, sealed } => {
            let mut body = Vec::with_capacity(NONCE_LEN + sealed.len());
            body.extend_from_slice(nonce);
            body.extend_from_slice(sealed);
            write_raw_frame(writer, FRAME_SERVER_INFO, &body).await
        }
        DerpFrame::SendPacket { dst, data } => write_send_packet(writer, *dst, data).await,
        DerpFrame::RecvPacket { src, data } => {
            let mut body = Vec::with_capacity(KEY_LEN + data.len());
            body.extend_from_slice(src.as_bytes());
            body.extend_from_slice(data);
            write_raw_frame(writer, FRAME_RECV_PACKET, &body).await
        }
        DerpFrame::KeepAlive => write_raw_frame(writer, FRAME_KEEP_ALIVE, &[]).await,
        DerpFrame::NotePreferred(preferred) => {
            let flag = [u8::from(*preferred)];
            write_raw_frame(writer, FRAME_NOTE_PREFERRED, &flag).await
        }
        DerpFrame::PeerGone { peer, reason } => {
            let mut body = [0u8; KEY_LEN + 1];
            body[..KEY_LEN].copy_from_slice(peer.as_bytes());
            body[KEY_LEN] = reason.to_byte();
            write_raw_frame(writer, FRAME_PEER_GONE, &body).await
        }
        DerpFrame::Ping(data) => write_raw_frame(writer, FRAME_PING, data).await,
        DerpFrame::Pong(data) => write_raw_frame(writer, FRAME_PONG, data).await,
        DerpFrame::Health(problem) => {
            write_raw_frame(writer, FRAME_HEALTH, problem.as_bytes()).await
        }
        DerpFrame::Restarting {
            reconnect_in_ms,
            try_for_ms,
        } => {
            let mut body = [0u8; 8];
            body[0..4].copy_from_slice(&reconnect_in_ms.to_be_bytes());
            body[4..8].copy_from_slice(&try_for_ms.to_be_bytes());
            write_raw_frame(writer, FRAME_RESTARTING, &body).await
        }
        DerpFrame::Unknown {
            frame_type,
            payload,
        } => write_raw_frame(writer, *frame_type, payload).await,
    }
}

pub(crate) async fn write_send_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    dst: NodePublic,
    data: &[u8],
) -> Result<(), DerpError> {
    if data.len() > MAX_PACKET_SIZE {
        return Err(DerpError::PacketTooLarge(data.len()));
    }
    let body_len = KEY_LEN + data.len();
    let mut buf = Vec::with_capacity(FRAME_HEADER_LEN + body_len);
    buf.push(FRAME_SEND_PACKET);
    buf.extend_from_slice(&(body_len as u32).to_be_bytes());
    buf.extend_from_slice(dst.as_bytes());
    buf.extend_from_slice(data);
    writer.write_all(&buf).await?;
    writer.flush().await?;
    Ok(())
}

async fn write_raw_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame_type: u8,
    body: &[u8],
) -> Result<(), DerpError> {
    if body.len() > MAX_FRAME_SIZE {
        return Err(DerpError::FrameTooLarge(body.len()));
    }
    let mut buf = Vec::with_capacity(FRAME_HEADER_LEN + body.len());
    buf.push(frame_type);
    buf.extend_from_slice(&(body.len() as u32).to_be_bytes());
    buf.extend_from_slice(body);
    writer.write_all(&buf).await?;
    writer.flush().await?;
    Ok(())
}

fn decode_frame(frame_type: u8, payload: Vec<u8>) -> Result<DerpFrame, DerpError> {
    match frame_type {
        FRAME_SERVER_KEY => {
            if payload.len() < DERP_MAGIC.len() + KEY_LEN
                || payload[..DERP_MAGIC.len()] != DERP_MAGIC
            {
                return Err(DerpError::InvalidServerKey);
            }
            Ok(DerpFrame::ServerKey {
                public_key: read_key(&payload[DERP_MAGIC.len()..DERP_MAGIC.len() + KEY_LEN]),
            })
        }
        FRAME_CLIENT_INFO => {
            if payload.len() < KEY_LEN + NONCE_LEN {
                return Err(DerpError::InvalidFrame("short ClientInfo frame"));
            }
            let public_key = read_key(&payload[..KEY_LEN]);
            let nonce = read_nonce(&payload[KEY_LEN..KEY_LEN + NONCE_LEN]);
            let sealed = payload[KEY_LEN + NONCE_LEN..].to_vec();
            Ok(DerpFrame::ClientInfo {
                public_key,
                nonce,
                sealed,
            })
        }
        FRAME_SERVER_INFO => {
            if payload.len() < NONCE_LEN {
                return Err(DerpError::InvalidFrame("short ServerInfo frame"));
            }
            let nonce = read_nonce(&payload[..NONCE_LEN]);
            let sealed = payload[NONCE_LEN..].to_vec();
            Ok(DerpFrame::ServerInfo { nonce, sealed })
        }
        FRAME_SEND_PACKET => {
            if payload.len() < KEY_LEN {
                return Err(DerpError::InvalidFrame("short SendPacket frame"));
            }
            let dst = read_key(&payload[..KEY_LEN]);
            let data = payload[KEY_LEN..].to_vec();
            Ok(DerpFrame::SendPacket { dst, data })
        }
        FRAME_RECV_PACKET => {
            if payload.len() < KEY_LEN {
                return Err(DerpError::InvalidFrame("short RecvPacket frame"));
            }
            let src = read_key(&payload[..KEY_LEN]);
            let data = payload[KEY_LEN..].to_vec();
            Ok(DerpFrame::RecvPacket { src, data })
        }
        FRAME_KEEP_ALIVE => Ok(DerpFrame::KeepAlive),
        FRAME_NOTE_PREFERRED => {
            if payload.is_empty() {
                return Err(DerpError::InvalidFrame("empty NotePreferred frame"));
            }
            Ok(DerpFrame::NotePreferred(payload[0] != 0))
        }
        FRAME_PEER_GONE => {
            if payload.len() < KEY_LEN {
                return Err(DerpError::InvalidFrame("short PeerGone frame"));
            }
            let peer = read_key(&payload[..KEY_LEN]);
            let reason = payload
                .get(KEY_LEN)
                .copied()
                .map(PeerGoneReason::from_byte)
                .unwrap_or(PeerGoneReason::Disconnected);
            Ok(DerpFrame::PeerGone { peer, reason })
        }
        FRAME_PING => {
            if payload.len() < 8 {
                return Err(DerpError::InvalidFrame("short Ping frame"));
            }
            Ok(DerpFrame::Ping(read_u8_8(&payload[..8])))
        }
        FRAME_PONG => {
            if payload.len() < 8 {
                return Err(DerpError::InvalidFrame("short Pong frame"));
            }
            Ok(DerpFrame::Pong(read_u8_8(&payload[..8])))
        }
        FRAME_HEALTH => {
            let text = String::from_utf8(payload)
                .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned());
            Ok(DerpFrame::Health(text))
        }
        FRAME_RESTARTING => {
            if payload.len() < 8 {
                return Err(DerpError::InvalidFrame("short Restarting frame"));
            }
            let reconnect_in_ms =
                u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            let try_for_ms = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
            Ok(DerpFrame::Restarting {
                reconnect_in_ms,
                try_for_ms,
            })
        }
        other => Ok(DerpFrame::Unknown {
            frame_type: other,
            payload,
        }),
    }
}

fn read_key(slice: &[u8]) -> NodePublic {
    let mut raw = [0u8; KEY_LEN];
    raw.copy_from_slice(slice);
    NodePublic::from_bytes(raw)
}

fn read_nonce(slice: &[u8]) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(slice);
    nonce
}

fn read_u8_8(slice: &[u8]) -> [u8; 8] {
    let mut out = [0u8; 8];
    out.copy_from_slice(slice);
    out
}
