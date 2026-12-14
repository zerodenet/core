//! Streaming `[u32 LE len][payload]` decoder and encoder for `POST /machine/map`.

use std::io;

use bytes::{Buf, BytesMut};

use crate::tailcfg::MapResponse;

use super::{ControlError, MAX_MAP_DECOMPRESSED_BYTES, MAX_MAP_WIRE_BYTES};

const FRAME_LEN_PREFIX: usize = 4;

/// Streaming map-poll reader yielding decoded [`MapResponse`] deltas.
///
/// Releases HTTP/2 flow-control capacity as body chunks are consumed so long-lived
/// map polls never stall the control server's send window.
pub struct MapPollStream {
    recv: h2::RecvStream,
    buf: BytesMut,
    compressed: bool,
    max_wire_bytes: usize,
    max_decompressed_bytes: usize,
}

impl MapPollStream {
    pub(crate) fn new(recv: h2::RecvStream, compressed: bool) -> Self {
        Self {
            recv,
            buf: BytesMut::new(),
            compressed,
            max_wire_bytes: MAX_MAP_WIRE_BYTES,
            max_decompressed_bytes: MAX_MAP_DECOMPRESSED_BYTES,
        }
    }

    /// Reads the next framed [`MapResponse`], or `Ok(None)` on clean EOF.
    pub async fn next_response(&mut self) -> Result<Option<MapResponse>, ControlError> {
        while self.buf.len() < FRAME_LEN_PREFIX {
            match self.recv.data().await {
                Some(Ok(chunk)) => {
                    let len = chunk.len();
                    self.buf.extend_from_slice(&chunk);
                    if len > 0 {
                        self.recv.flow_control().release_capacity(len)?;
                    }
                }
                Some(Err(err)) => return Err(ControlError::H2(err)),
                None => {
                    if self.buf.is_empty() {
                        return Ok(None);
                    }
                    return Err(ControlError::TruncatedFrame);
                }
            }
        }

        let frame_len =
            u32::from_le_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
        if frame_len > self.max_wire_bytes {
            return Err(ControlError::FrameTooLarge {
                len: frame_len,
                limit: self.max_wire_bytes,
            });
        }
        let total_len = FRAME_LEN_PREFIX + frame_len;
        while self.buf.len() < total_len {
            match self.recv.data().await {
                Some(Ok(chunk)) => {
                    let len = chunk.len();
                    self.buf.extend_from_slice(&chunk);
                    if len > 0 {
                        self.recv.flow_control().release_capacity(len)?;
                    }
                }
                Some(Err(err)) => return Err(ControlError::H2(err)),
                None => return Err(ControlError::TruncatedFrame),
            }
        }

        self.buf.advance(FRAME_LEN_PREFIX);
        let payload = self.buf.split_to(frame_len);
        let decoded = if self.compressed {
            decompress_zstd_bounded(&payload, self.max_decompressed_bytes)?
        } else {
            payload.to_vec()
        };

        let response = serde_json::from_slice(&decoded)?;
        Ok(Some(response))
    }
}

pub(crate) fn decompress_zstd_bounded(input: &[u8], limit: usize) -> Result<Vec<u8>, ControlError> {
    let decoder = zstd::stream::read::Decoder::new(input).map_err(ControlError::Decompress)?;
    let mut bounded = io::Read::take(decoder, (limit as u64).saturating_add(1));
    let mut out = Vec::new();
    io::Read::read_to_end(&mut bounded, &mut out).map_err(ControlError::Decompress)?;
    if out.len() > limit {
        return Err(ControlError::DecompressedTooLarge { limit });
    }
    Ok(out)
}

/// Encodes a [`MapResponse`] into the wire `[u32 LE len][payload]` frame format,
/// optionally compressing the JSON payload with zstd.
pub fn encode_map_frame(resp: &MapResponse, compress_zstd: bool) -> Result<Vec<u8>, ControlError> {
    let json = serde_json::to_vec(resp)?;
    let payload = if compress_zstd {
        zstd::stream::encode_all(json.as_slice(), 0).map_err(ControlError::Io)?
    } else {
        json
    };
    if payload.len() > MAX_MAP_WIRE_BYTES {
        return Err(ControlError::FrameTooLarge {
            len: payload.len(),
            limit: MAX_MAP_WIRE_BYTES,
        });
    }
    let mut frame = Vec::with_capacity(FRAME_LEN_PREFIX + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}
