//! Minimal RFC 9114 / RFC 9220 / RFC 9297 HTTP/3 frame and control stream codecs.

use crate::h3::qpack::{self, QpackError};
use crate::wire::varint::{self, VarIntError};
use std::collections::HashSet;
use std::fmt;

/// HTTP/3 `DATA` frame type (RFC 9114 §7.2.1).
pub const FRAME_DATA: u64 = 0x00;
/// HTTP/3 `HEADERS` frame type (RFC 9114 §7.2.2).
pub const FRAME_HEADERS: u64 = 0x01;
/// HTTP/3 `CANCEL_PUSH` frame type (RFC 9114 §7.2.3).
pub const FRAME_CANCEL_PUSH: u64 = 0x03;
/// HTTP/3 `SETTINGS` frame type (RFC 9114 §7.2.4).
pub const FRAME_SETTINGS: u64 = 0x04;
/// HTTP/3 `PUSH_PROMISE` frame type (RFC 9114 §7.2.5).
pub const FRAME_PUSH_PROMISE: u64 = 0x05;
/// HTTP/3 `GOAWAY` frame type (RFC 9114 §7.2.6).
pub const FRAME_GOAWAY: u64 = 0x07;
/// HTTP/3 `MAX_PUSH_ID` frame type (RFC 9114 §7.2.7).
pub const FRAME_MAX_PUSH_ID: u64 = 0x0d;

/// HTTP/3 Control unidirectional stream type (RFC 9114 §6.2.1).
pub const UNI_STREAM_CONTROL: u64 = 0x00;
/// HTTP/3 Push unidirectional stream type (RFC 9114 §6.2.2).
pub const UNI_STREAM_PUSH: u64 = 0x01;
/// QPACK Encoder unidirectional stream type (RFC 9204 §4.2).
pub const UNI_STREAM_QPACK_ENCODER: u64 = 0x02;
/// QPACK Decoder unidirectional stream type (RFC 9204 §4.2).
pub const UNI_STREAM_QPACK_DECODER: u64 = 0x03;

/// `SETTINGS_QPACK_MAX_TABLE_CAPACITY` (RFC 9204 §5).
pub const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
/// `SETTINGS_MAX_FIELD_SECTION_SIZE` (RFC 9114 §7.2.4.1).
pub const SETTINGS_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
/// `SETTINGS_QPACK_BLOCKED_STREAMS` (RFC 9204 §5).
pub const SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0x07;
/// `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 9220 §3).
pub const SETTINGS_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
/// `SETTINGS_H3_DATAGRAM` (RFC 9297 §2.1.1).
pub const SETTINGS_H3_DATAGRAM: u64 = 0x33;

/// HTTP/3 error codes (RFC 9114 §8.1).
pub const H3_NO_ERROR: u32 = 0x0100;
pub const H3_FRAME_UNEXPECTED: u32 = 0x0105;
pub const H3_FRAME_ERROR: u32 = 0x0106;
pub const H3_SETTINGS_ERROR: u32 = 0x0109;
pub const H3_MISSING_SETTINGS: u32 = 0x010a;
pub const H3_MESSAGE_ERROR: u32 = 0x010e;

/// Maximum single HTTP/3 frame payload accepted by async frame readers (256 KiB).
pub const MAX_H3_FRAME_PAYLOAD: usize = 256 * 1024;

/// Decoded HTTP/3 `SETTINGS` payload.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct H3Settings {
    pub qpack_max_table_capacity: u64,
    pub qpack_blocked_streams: u64,
    pub enable_connect_protocol: bool,
    pub h3_datagram: bool,
    pub max_field_section_size: Option<u64>,
}

impl H3Settings {
    /// Default MASQUE settings: static-only QPACK, Extended CONNECT enabled,
    /// HTTP/3 Datagrams enabled.
    pub const fn masque_default() -> Self {
        Self {
            qpack_max_table_capacity: 0,
            qpack_blocked_streams: 0,
            enable_connect_protocol: true,
            h3_datagram: true,
            max_field_section_size: Some(qpack::MAX_FIELD_SECTION_BYTES as u64),
        }
    }
}

/// Decoded HTTP/3 frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum H3Frame {
    Data(Vec<u8>),
    Headers(Vec<u8>),
    Settings(H3Settings),
    Goaway(u64),
    Unknown { frame_type: u64, payload: Vec<u8> },
}

/// Errors returned while encoding, decoding, or reading HTTP/3 frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum H3Error {
    VarInt(VarIntError),
    Qpack(QpackError),
    DuplicateSetting(u64),
    ReservedSetting(u64),
    InvalidSettingValue(u64),
    FrameTooLarge(usize),
    UnexpectedFrame(u64),
    UnexpectedEof,
    Io(String),
}

impl From<VarIntError> for H3Error {
    fn from(err: VarIntError) -> Self {
        Self::VarInt(err)
    }
}

impl From<QpackError> for H3Error {
    fn from(err: QpackError) -> Self {
        Self::Qpack(err)
    }
}

impl fmt::Display for H3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VarInt(e) => write!(f, "h3 varint error: {e}"),
            Self::Qpack(e) => write!(f, "h3 qpack error: {e}"),
            Self::DuplicateSetting(id) => write!(f, "duplicate HTTP/3 setting id: 0x{id:x}"),
            Self::ReservedSetting(id) => write!(f, "forbidden HTTP/2 setting id: 0x{id:x}"),
            Self::InvalidSettingValue(id) => {
                write!(f, "invalid boolean value for HTTP/3 setting id: 0x{id:x}")
            }
            Self::FrameTooLarge(len) => write!(f, "HTTP/3 frame payload too large: {len} bytes"),
            Self::UnexpectedFrame(ft) => write!(f, "unexpected HTTP/3 frame type: 0x{ft:x}"),
            Self::UnexpectedEof => f.write_str("unexpected EOF reading HTTP/3 frame"),
            Self::Io(msg) => write!(f, "HTTP/3 I/O error: {msg}"),
        }
    }
}

impl std::error::Error for H3Error {}

/// Returns `true` if `id` is an RFC 9114 GREASE identifier (`0x1f * N + 0x21`).
#[inline]
pub const fn is_grease_id(id: u64) -> bool {
    id >= 0x21 && (id - 0x21).is_multiple_of(0x1f)
}

/// Returns `true` if `frame_type` is an unknown/extension or GREASE frame type
/// that must be ignored per RFC 9114 §7.2.8.
#[inline]
pub const fn is_ignorable_frame_type(frame_type: u64) -> bool {
    !matches!(
        frame_type,
        FRAME_DATA
            | FRAME_HEADERS
            | FRAME_CANCEL_PUSH
            | FRAME_SETTINGS
            | FRAME_PUSH_PROMISE
            | FRAME_GOAWAY
            | FRAME_MAX_PUSH_ID
    )
}

/// Encode a raw HTTP/3 frame `[varint(type)][varint(len)][payload]` into `out`.
pub fn encode_frame(frame_type: u64, payload: &[u8], out: &mut Vec<u8>) -> Result<(), H3Error> {
    varint::encode(frame_type, out)?;
    varint::encode(payload.len() as u64, out)?;
    out.extend_from_slice(payload);
    Ok(())
}

/// Encode an HTTP/3 `DATA` frame.
pub fn encode_data_frame(payload: &[u8]) -> Result<Vec<u8>, H3Error> {
    let mut out = Vec::with_capacity(16 + payload.len());
    encode_frame(FRAME_DATA, payload, &mut out)?;
    Ok(out)
}

/// Encode an HTTP/3 `HEADERS` frame using static-only QPACK.
pub fn encode_headers_frame<K, V>(headers: &[(K, V)]) -> Result<Vec<u8>, H3Error>
where
    K: AsRef<str>,
    V: AsRef<str>,
{
    let qpack_payload = qpack::encode_field_section(headers);
    let mut out = Vec::with_capacity(16 + qpack_payload.len());
    encode_frame(FRAME_HEADERS, &qpack_payload, &mut out)?;
    Ok(out)
}

/// Encode an HTTP/3 `SETTINGS` frame payload (without frame header).
pub fn encode_settings_payload(settings: &H3Settings) -> Result<Vec<u8>, H3Error> {
    let mut payload = Vec::with_capacity(32);
    varint::encode(SETTINGS_QPACK_MAX_TABLE_CAPACITY, &mut payload)?;
    varint::encode(settings.qpack_max_table_capacity, &mut payload)?;
    varint::encode(SETTINGS_QPACK_BLOCKED_STREAMS, &mut payload)?;
    varint::encode(settings.qpack_blocked_streams, &mut payload)?;
    if let Some(max_size) = settings.max_field_section_size {
        varint::encode(SETTINGS_MAX_FIELD_SECTION_SIZE, &mut payload)?;
        varint::encode(max_size, &mut payload)?;
    }
    if settings.enable_connect_protocol {
        varint::encode(SETTINGS_ENABLE_CONNECT_PROTOCOL, &mut payload)?;
        varint::encode(1, &mut payload)?;
    }
    if settings.h3_datagram {
        varint::encode(SETTINGS_H3_DATAGRAM, &mut payload)?;
        varint::encode(1, &mut payload)?;
    }
    Ok(payload)
}

/// Encode an HTTP/3 `SETTINGS` frame.
pub fn encode_settings_frame(settings: &H3Settings) -> Result<Vec<u8>, H3Error> {
    let payload = encode_settings_payload(settings)?;
    let mut out = Vec::with_capacity(16 + payload.len());
    encode_frame(FRAME_SETTINGS, &payload, &mut out)?;
    Ok(out)
}

/// Encode the initial bytes of an HTTP/3 control unidirectional stream:
/// `[varint(UNI_STREAM_CONTROL = 0x00)][SETTINGS frame]`.
pub fn encode_control_stream_init(settings: &H3Settings) -> Result<Vec<u8>, H3Error> {
    let mut out = Vec::with_capacity(48);
    varint::encode(UNI_STREAM_CONTROL, &mut out)?;
    let payload = encode_settings_payload(settings)?;
    encode_frame(FRAME_SETTINGS, &payload, &mut out)?;
    Ok(out)
}

/// Decode an HTTP/3 `SETTINGS` frame payload per RFC 9114 §7.2.4, ignoring
/// unknown and GREASE setting identifiers.
pub fn decode_settings_payload(buf: &[u8]) -> Result<H3Settings, H3Error> {
    let mut pos = 0;
    let mut seen = HashSet::new();
    let mut settings = H3Settings::default();

    while pos < buf.len() {
        let (id, n1) = varint::decode(&buf[pos..])?;
        pos += n1;
        let (val, n2) = varint::decode(&buf[pos..])?;
        pos += n2;

        // RFC 9114 §7.2.4.1: HTTP/2 settings 0x02..=0x05 MUST NOT be sent.
        if matches!(id, 0x02..=0x05) {
            return Err(H3Error::ReservedSetting(id));
        }
        if !seen.insert(id) {
            return Err(H3Error::DuplicateSetting(id));
        }
        match id {
            SETTINGS_QPACK_MAX_TABLE_CAPACITY => settings.qpack_max_table_capacity = val,
            SETTINGS_QPACK_BLOCKED_STREAMS => settings.qpack_blocked_streams = val,
            SETTINGS_MAX_FIELD_SECTION_SIZE => settings.max_field_section_size = Some(val),
            SETTINGS_ENABLE_CONNECT_PROTOCOL => match val {
                0 => settings.enable_connect_protocol = false,
                1 => settings.enable_connect_protocol = true,
                _ => return Err(H3Error::InvalidSettingValue(id)),
            },
            SETTINGS_H3_DATAGRAM => match val {
                0 => settings.h3_datagram = false,
                1 => settings.h3_datagram = true,
                _ => return Err(H3Error::InvalidSettingValue(id)),
            },
            _ => {
                // Unknown and GREASE settings MUST be ignored (RFC 9114 §7.2.4).
            }
        }
    }

    Ok(settings)
}

/// Decode one complete HTTP/3 frame from `buf`.
///
/// Returns `Ok(None)` if `buf` does not yet contain a complete frame.
pub fn decode_frame(buf: &[u8]) -> Result<Option<(H3Frame, usize)>, H3Error> {
    let (frame_type, n1) = match varint::decode(buf) {
        Ok(res) => res,
        Err(VarIntError::Truncated) => return Ok(None),
        Err(e) => return Err(H3Error::VarInt(e)),
    };
    let (len_u64, n2) = match varint::decode(&buf[n1..]) {
        Ok(res) => res,
        Err(VarIntError::Truncated) => return Ok(None),
        Err(e) => return Err(H3Error::VarInt(e)),
    };
    let payload_len = usize::try_from(len_u64).map_err(|_| H3Error::FrameTooLarge(usize::MAX))?;
    if payload_len > MAX_H3_FRAME_PAYLOAD {
        return Err(H3Error::FrameTooLarge(payload_len));
    }
    let header_len = n1 + n2;
    if buf.len() < header_len + payload_len {
        return Ok(None);
    }
    let body = &buf[header_len..header_len + payload_len];
    let frame = match frame_type {
        FRAME_DATA => H3Frame::Data(body.to_vec()),
        FRAME_HEADERS => H3Frame::Headers(body.to_vec()),
        FRAME_SETTINGS => H3Frame::Settings(decode_settings_payload(body)?),
        FRAME_GOAWAY => {
            let (id, consumed) = varint::decode(body)?;
            if consumed != body.len() {
                return Err(H3Error::UnexpectedFrame(FRAME_GOAWAY));
            }
            H3Frame::Goaway(id)
        }
        other => H3Frame::Unknown {
            frame_type: other,
            payload: body.to_vec(),
        },
    };
    Ok(Some((frame, header_len + payload_len)))
}

/// Asynchronously read one raw HTTP/3 frame `(frame_type, payload)` from `reader`.
///
/// Returns `Ok(None)` on clean EOF at a frame boundary.
#[cfg(feature = "runtime")]
pub async fn read_raw_frame_async<R>(
    reader: &mut R,
    max_payload: usize,
) -> Result<Option<(u64, Vec<u8>)>, H3Error>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;

    let Some(frame_type) = varint::read_async(reader)
        .await
        .map_err(|e| H3Error::Io(e.to_string()))?
    else {
        return Ok(None);
    };
    let len_u64 = varint::read_async(reader)
        .await
        .map_err(|e| H3Error::Io(e.to_string()))?
        .ok_or(H3Error::UnexpectedEof)?;
    let len = usize::try_from(len_u64).map_err(|_| H3Error::FrameTooLarge(usize::MAX))?;
    if len > max_payload {
        return Err(H3Error::FrameTooLarge(len));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                H3Error::UnexpectedEof
            } else {
                H3Error::Io(e.to_string())
            }
        })?;
    }
    Ok(Some((frame_type, payload)))
}

/// Asynchronously read the next `HEADERS` frame on a request/response stream,
/// skipping any unknown or GREASE frames per RFC 9114 §7.2.8.
#[cfg(feature = "runtime")]
pub async fn read_headers_async<R>(reader: &mut R) -> Result<Vec<(String, String)>, H3Error>
where
    R: tokio::io::AsyncRead + Unpin,
{
    loop {
        let Some((frame_type, payload)) =
            read_raw_frame_async(reader, qpack::MAX_FIELD_SECTION_BYTES).await?
        else {
            return Err(H3Error::UnexpectedEof);
        };
        if frame_type == FRAME_HEADERS {
            return Ok(qpack::decode_field_section(&payload)?);
        }
        if is_ignorable_frame_type(frame_type) {
            continue;
        }
        return Err(H3Error::UnexpectedFrame(frame_type));
    }
}

/// Asynchronously read the next `DATA` frame payload on a bidi tunnel stream,
/// skipping unknown/GREASE frames and returning `Ok(None)` on clean EOF.
#[cfg(feature = "runtime")]
pub async fn read_data_frame_async<R>(reader: &mut R) -> Result<Option<Vec<u8>>, H3Error>
where
    R: tokio::io::AsyncRead + Unpin,
{
    loop {
        let Some((frame_type, payload)) =
            read_raw_frame_async(reader, MAX_H3_FRAME_PAYLOAD).await?
        else {
            return Ok(None);
        };
        if frame_type == FRAME_DATA {
            return Ok(Some(payload));
        }
        if is_ignorable_frame_type(frame_type) {
            continue;
        }
        return Err(H3Error::UnexpectedFrame(frame_type));
    }
}

/// Read the initial `SETTINGS` frame from an HTTP/3 control unidirectional stream
/// (after the `UNI_STREAM_CONTROL` type varint has already been read).
#[cfg(feature = "runtime")]
pub async fn read_control_settings_async<R>(reader: &mut R) -> Result<H3Settings, H3Error>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let Some((frame_type, payload)) = read_raw_frame_async(reader, 16 * 1024).await? else {
        return Err(H3Error::UnexpectedEof);
    };
    if frame_type != FRAME_SETTINGS {
        return Err(H3Error::UnexpectedFrame(frame_type));
    }
    decode_settings_payload(&payload)
}
