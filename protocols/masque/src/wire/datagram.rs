//! RFC 9297 §2.1 / RFC 9298 §5 / RFC 9484 §6 HTTP/3 QUIC Datagram framing.
//!
//! Wire layout:
//! `[varint(quarter_stream_id = bidi_stream_id / 4)][varint(context_id = 0)][payload]`

use crate::wire::varint::{self, VarIntError};
use std::fmt;

/// Default HTTP Datagram Context ID (`0`) used by both `CONNECT-UDP` and `CONNECT-IP`.
pub const DEFAULT_CONTEXT_ID: u64 = 0;

/// Decoded HTTP/3 QUIC datagram frame borrowing its payload slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H3Datagram<'a> {
    pub quarter_stream_id: u64,
    pub context_id: u64,
    pub payload: &'a [u8],
}

/// Errors returned while encoding or decoding HTTP/3 QUIC datagram frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatagramFrameError {
    VarInt(VarIntError),
}

impl From<VarIntError> for DatagramFrameError {
    fn from(err: VarIntError) -> Self {
        Self::VarInt(err)
    }
}

impl fmt::Display for DatagramFrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VarInt(e) => write!(f, "h3 datagram varint error: {e}"),
        }
    }
}

impl std::error::Error for DatagramFrameError {}

/// Compute the RFC 9297 Quarter Stream ID for a client-initiated bidirectional stream ID.
#[inline]
pub const fn quarter_stream_id(bidi_stream_id: u64) -> u64 {
    bidi_stream_id / 4
}

/// Compute the byte overhead of `[varint(quarter_stream_id)][varint(context_id)]`.
pub const fn header_overhead(
    quarter_stream_id: u64,
    context_id: u64,
) -> Result<usize, DatagramFrameError> {
    let a = match varint::encoded_len(quarter_stream_id) {
        Ok(n) => n,
        Err(e) => return Err(DatagramFrameError::VarInt(e)),
    };
    let b = match varint::encoded_len(context_id) {
        Ok(n) => n,
        Err(e) => return Err(DatagramFrameError::VarInt(e)),
    };
    Ok(a + b)
}

/// Encode an HTTP/3 QUIC datagram frame `[quarter_stream_id][context_id][payload]`.
pub fn encode_h3_datagram(
    quarter_stream_id: u64,
    context_id: u64,
    payload: &[u8],
) -> Result<Vec<u8>, DatagramFrameError> {
    let overhead = header_overhead(quarter_stream_id, context_id)?;
    let mut out = Vec::with_capacity(overhead + payload.len());
    varint::encode(quarter_stream_id, &mut out)?;
    varint::encode(context_id, &mut out)?;
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode an HTTP/3 QUIC datagram frame from `buf`.
///
/// Per RFC 9298 §5 and RFC 9484 §6, callers should silently discard datagrams
/// whose `context_id != 0` or whose `quarter_stream_id` is unknown.
pub fn decode_h3_datagram(buf: &[u8]) -> Result<H3Datagram<'_>, DatagramFrameError> {
    let (qsid, n1) = varint::decode(buf)?;
    let (context_id, n2) = varint::decode(&buf[n1..])?;
    Ok(H3Datagram {
        quarter_stream_id: qsid,
        context_id,
        payload: &buf[n1 + n2..],
    })
}
