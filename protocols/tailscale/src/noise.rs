//! Tailscale ts2021 Noise IK handshake and encrypted transport stream.
//!
//! Wire layout follows Tailscale v1.106.4 (`control/controlbase` and
//! `control/ts2021`):
//! - Protocol: `Noise_IK_25519_ChaChaPoly_BLAKE2s`
//! - Prologue: `"Tailscale Control Protocol v<version>"`
//! - Initiation: 101 bytes sent base64-encoded in `X-Tailscale-Handshake`
//! - Response: 51 bytes (`0x02`) or unauthenticated UTF-8 error (`0x03`)
//! - Transport records: `[0x04][len u16 BE][ciphertext || tag]`, max 4096 bytes
//! - Transport nonce: `00 00 00 00 || u64_BE(counter)` (big-endian)

pub mod handshake;
pub mod stream;

use std::fmt;
use std::io;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

use crate::http1::{http1_upgrade, Http1Error, PrefixedStream};
use crate::key::{MachinePrivate, MachinePublic};

pub use self::handshake::{NoiseCipherState, NoiseInitiator, NoiseResponder};
pub use self::stream::NoiseStream;

/// Noise protocol name hashed into the initial handshake state.
pub const PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";

/// Handshake initiation record type.
pub const MSG_INITIATION: u8 = 0x01;
/// Handshake response record type.
pub const MSG_RESPONSE: u8 = 0x02;
/// Unauthenticated handshake error record type.
pub const MSG_ERROR: u8 = 0x03;
/// Encrypted transport data record type.
pub const MSG_TRANSPORT: u8 = 0x04;

/// Standard Noise frame header length (`type` + `len u16 BE`).
pub const HEADER_LEN: usize = 3;
/// Initiation header length (`version u16 BE` + `type` + `len u16 BE`).
pub const INITIATION_HEADER_LEN: usize = 5;
/// Total length of a client Noise initiation message.
pub const INITIATION_LEN: usize = 101;
/// Total length of a server Noise response message.
pub const RESPONSE_LEN: usize = 51;
/// Maximum total wire length of a transport record including header and tag.
pub const MAX_FRAME_LEN: usize = 4096;
/// Maximum plaintext payload length carried by a single transport record.
pub const MAX_PLAINTEXT_LEN: usize = 4077;

/// Magic prefix introducing an optional ts2021 encrypted early payload.
pub const EARLY_PAYLOAD_MAGIC: &[u8] = b"\xff\xff\xffTS";
/// Maximum allowed length of a ts2021 early payload (10 MiB).
pub const MAX_EARLY_PAYLOAD_LEN: usize = 10 * 1024 * 1024;

const EARLY_HEADER_LEN: usize = 9;
const UPGRADE_PATH: &str = "/ts2021";
const UPGRADE_TOKEN: &str = "tailscale-control-protocol";
const HANDSHAKE_HEADER: &str = "X-Tailscale-Handshake";

/// Errors returned by ts2021 Noise handshake and transport framing.
#[derive(Debug)]
pub enum NoiseError {
    /// Underlying HTTP/1.1 upgrade failed.
    Http1(Http1Error),
    /// Underlying stream I/O failure.
    Io(io::Error),
    /// Received frame violated wire length or structural invariants.
    InvalidFrame(&'static str),
    /// Received an unexpected Noise frame type byte.
    UnexpectedMessageType(u8),
    /// AEAD authentication failed during handshake or transport decryption.
    AuthFailed,
    /// X25519 produced an all-zero shared secret from a low-order key.
    LowOrderKey,
    /// Transport nonce counter reached `u64::MAX`.
    NonceOverflow,
    /// Peer returned an unauthenticated `0x03` error frame during handshake.
    RemoteError(String),
    /// Server advertised an early payload larger than [`MAX_EARLY_PAYLOAD_LEN`].
    EarlyPayloadTooLarge(usize),
}

impl fmt::Display for NoiseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http1(err) => write!(f, "ts2021 HTTP/1.1 upgrade failed: {err}"),
            Self::Io(err) => write!(f, "ts2021 Noise I/O error: {err}"),
            Self::InvalidFrame(msg) => write!(f, "invalid Noise frame: {msg}"),
            Self::UnexpectedMessageType(ty) => {
                write!(f, "unexpected Noise frame type 0x{ty:02x}")
            }
            Self::AuthFailed => f.write_str("Noise AEAD authentication failed"),
            Self::LowOrderKey => f.write_str("Noise X25519 produced a low-order shared secret"),
            Self::NonceOverflow => f.write_str("Noise transport nonce counter exhausted"),
            Self::RemoteError(msg) => write!(f, "control server handshake error: {msg}"),
            Self::EarlyPayloadTooLarge(len) => {
                write!(
                    f,
                    "ts2021 early payload length {len} exceeds {MAX_EARLY_PAYLOAD_LEN}"
                )
            }
        }
    }
}

impl std::error::Error for NoiseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Http1(err) => Some(err),
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<Http1Error> for NoiseError {
    fn from(err: Http1Error) -> Self {
        Self::Http1(err)
    }
}

impl From<io::Error> for NoiseError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Encodes an unauthenticated Noise handshake error frame (`0x03`).
pub fn encode_error_frame(message: &str) -> Result<Vec<u8>, NoiseError> {
    let bytes = message.as_bytes();
    if HEADER_LEN + bytes.len() > MAX_FRAME_LEN {
        return Err(NoiseError::InvalidFrame(
            "error message exceeds maximum frame size",
        ));
    }
    let mut frame = Vec::with_capacity(HEADER_LEN + bytes.len());
    frame.push(MSG_ERROR);
    frame.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    frame.extend_from_slice(bytes);
    Ok(frame)
}

/// Encodes a ts2021 early payload (`\xff\xff\xffTS` + `u32 BE len` + `payload`).
pub fn encode_early_payload(payload: &[u8]) -> Result<Vec<u8>, NoiseError> {
    if payload.len() > MAX_EARLY_PAYLOAD_LEN {
        return Err(NoiseError::EarlyPayloadTooLarge(payload.len()));
    }
    let mut out = Vec::with_capacity(EARLY_HEADER_LEN + payload.len());
    out.extend_from_slice(EARLY_PAYLOAD_MAGIC);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

impl NoiseInitiator {
    /// Performs the HTTP/1.1 `/ts2021` upgrade, completes the Noise IK handshake,
    /// and inspects the first 9 decrypted bytes for an optional early payload.
    ///
    /// If no early payload magic is present, those 9 bytes are preserved at the
    /// front of the returned [`NoiseStream`] so HTTP/2 reads them seamlessly.
    pub async fn upgrade_and_handshake<S: AsyncRead + AsyncWrite + Unpin>(
        stream: S,
        host: &str,
        version: u16,
        machine_priv: &MachinePrivate,
        control_pub: MachinePublic,
    ) -> Result<(NoiseStream<PrefixedStream<S>>, Option<Vec<u8>>), NoiseError> {
        Self::upgrade_and_handshake_at(stream, host, "", version, machine_priv, control_pub).await
    }

    /// Performs the HTTP/1.1 `{base_path}/ts2021` upgrade, completes the Noise IK
    /// handshake, and inspects the first 9 decrypted bytes for an optional early payload.
    pub async fn upgrade_and_handshake_at<S: AsyncRead + AsyncWrite + Unpin>(
        stream: S,
        host: &str,
        base_path: &str,
        version: u16,
        machine_priv: &MachinePrivate,
        control_pub: MachinePublic,
    ) -> Result<(NoiseStream<PrefixedStream<S>>, Option<Vec<u8>>), NoiseError> {
        let (initiator, init_msg) = Self::new(version, machine_priv, control_pub);
        let handshake_b64 = BASE64_STANDARD.encode(init_msg);
        let trimmed_base = base_path.trim().trim_matches('/');
        let upgrade_path = if trimmed_base.is_empty() {
            UPGRADE_PATH.to_string()
        } else {
            format!("/{trimmed_base}{UPGRADE_PATH}")
        };
        let (mut upgraded, _headers) = http1_upgrade(
            stream,
            "POST",
            &upgrade_path,
            host,
            UPGRADE_TOKEN,
            &[(HANDSHAKE_HEADER, handshake_b64.as_str())],
        )
        .await?;

        let mut hdr = [0u8; HEADER_LEN];
        upgraded.read_exact(&mut hdr).await?;
        let msg_type = hdr[0];
        let payload_len = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
        match msg_type {
            MSG_RESPONSE if payload_len == RESPONSE_LEN - HEADER_LEN => {}
            MSG_RESPONSE => {
                return Err(NoiseError::InvalidFrame(
                    "response payload must be 48 bytes",
                ));
            }
            MSG_ERROR if HEADER_LEN + payload_len <= MAX_FRAME_LEN => {}
            MSG_ERROR => {
                return Err(NoiseError::InvalidFrame("error frame exceeds 4096 bytes"));
            }
            other => return Err(NoiseError::UnexpectedMessageType(other)),
        }

        let mut frame = vec![0u8; HEADER_LEN + payload_len];
        frame[..HEADER_LEN].copy_from_slice(&hdr);
        upgraded.read_exact(&mut frame[HEADER_LEN..]).await?;

        let cipher = initiator.complete_response(&frame)?;
        let mut noise_stream = NoiseStream::new(upgraded, cipher);

        let mut header9 = [0u8; EARLY_HEADER_LEN];
        noise_stream.read_exact(&mut header9).await?;
        if &header9[..EARLY_PAYLOAD_MAGIC.len()] == EARLY_PAYLOAD_MAGIC {
            let early_len =
                u32::from_be_bytes([header9[5], header9[6], header9[7], header9[8]]) as usize;
            if early_len > MAX_EARLY_PAYLOAD_LEN {
                return Err(NoiseError::EarlyPayloadTooLarge(early_len));
            }
            let mut early = vec![0u8; early_len];
            noise_stream.read_exact(&mut early).await?;
            Ok((noise_stream, Some(early)))
        } else {
            noise_stream.prepend_read_plaintext(&header9);
            Ok((noise_stream, None))
        }
    }
}

/// Convenience free-function alias for [`NoiseInitiator::upgrade_and_handshake`].
pub async fn upgrade_and_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    host: &str,
    version: u16,
    machine_priv: &MachinePrivate,
    control_pub: MachinePublic,
) -> Result<(NoiseStream<PrefixedStream<S>>, Option<Vec<u8>>), NoiseError> {
    NoiseInitiator::upgrade_and_handshake(stream, host, version, machine_priv, control_pub).await
}
