//! Tailscale DERP (Designated Encrypted Relay for Packets) v2 client.
//!
//! Operates over caller-supplied streams (`AsyncRead + AsyncWrite + Unpin`) so
//! dial, DNS, and TLS verification remain owned by the runtime host.

mod frame;
mod rate_limit;
mod types;

use std::fmt;
use std::io;

use crypto_box::aead::Aead;
use crypto_box::{Nonce, PublicKey, SalsaBox, SecretKey};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf};

use crate::http1::{http1_upgrade, Http1Error, PrefixedStream};
use crate::key::{NodePrivate, NodePublic};
use rate_limit::TokenBucket;

pub use frame::{read_frame, write_frame};
pub use types::{
    ClientInfoPayload, DerpFrame, PeerGoneReason, ServerInfoPayload, DERP_MAGIC, FRAME_CLIENT_INFO,
    FRAME_CLOSE_PEER, FRAME_FORWARD_PACKET, FRAME_HEADER_LEN, FRAME_HEALTH, FRAME_KEEP_ALIVE,
    FRAME_NOTE_PREFERRED, FRAME_PEER_GONE, FRAME_PEER_PRESENT, FRAME_PING, FRAME_PONG,
    FRAME_RECV_PACKET, FRAME_RESTARTING, FRAME_SEND_PACKET, FRAME_SERVER_INFO, FRAME_SERVER_KEY,
    FRAME_WATCH_CONNS, IDEAL_NODE_HEADER, KEY_LEN, MAX_FRAME_SIZE, MAX_PACKET_SIZE, NONCE_LEN,
    PROTOCOL_VERSION, READ_TIMEOUT_SECS,
};

/// Errors returned by DERP framing and client operations.
#[derive(Debug)]
pub enum DerpError {
    /// Underlying stream I/O failure.
    Io(io::Error),
    /// HTTP/1.1 `Upgrade: DERP` negotiation failure.
    Http1(Http1Error),
    /// Frame exceeded [`MAX_FRAME_SIZE`].
    FrameTooLarge(usize),
    /// Outbound packet exceeded [`MAX_PACKET_SIZE`].
    PacketTooLarge(usize),
    /// Malformed or truncated frame body.
    InvalidFrame(&'static str),
    /// Server greeting had bad magic, truncated key, or zero key.
    InvalidServerKey,
    /// Handshake received an unexpected frame type.
    UnexpectedFrame(&'static str),
    /// NaCl box seal or open failure during `ClientInfo` / `ServerInfo`.
    Crypto,
    /// JSON serialization or deserialization failure in handshake payloads.
    Json(serde_json::Error),
}

impl fmt::Display for DerpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "DERP I/O error: {err}"),
            Self::Http1(err) => write!(f, "DERP HTTP/1.1 upgrade failed: {err}"),
            Self::FrameTooLarge(len) => write!(f, "DERP frame length {len} exceeds limit"),
            Self::PacketTooLarge(len) => write!(f, "DERP packet length {len} exceeds 64 KiB limit"),
            Self::InvalidFrame(msg) => write!(f, "invalid DERP frame: {msg}"),
            Self::InvalidServerKey => f.write_str("invalid DERP server greeting key"),
            Self::UnexpectedFrame(msg) => write!(f, "unexpected DERP handshake frame: {msg}"),
            Self::Crypto => f.write_str("DERP handshake NaCl box failed"),
            Self::Json(err) => write!(f, "DERP handshake JSON error: {err}"),
        }
    }
}

impl std::error::Error for DerpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Http1(err) => Some(err),
            Self::Json(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for DerpError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<Http1Error> for DerpError {
    fn from(err: Http1Error) -> Self {
        Self::Http1(err)
    }
}

impl From<serde_json::Error> for DerpError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

/// Reader half returned by [`DerpClient::into_split`].
pub type SplitDerpReader<S> = DerpReader<ReadHalf<PrefixedStream<S>>>;

/// Writer half returned by [`DerpClient::into_split`].
pub type SplitDerpWriter<S> = DerpWriter<WriteHalf<PrefixedStream<S>>>;

/// Connected DERP v2 client over an upgraded stream.
#[derive(Debug)]
pub struct DerpClient<S> {
    stream: PrefixedStream<S>,
    server_key: NodePublic,
    server_info: ServerInfoPayload,
    rate_limiter: Option<TokenBucket>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> DerpClient<S> {
    /// Performs the HTTP/1.1 `Upgrade: DERP` exchange and DERP v2 NaCl handshake.
    pub async fn connect(
        stream: S,
        host: &str,
        ideal_node: Option<&str>,
        node_priv: &NodePrivate,
        is_preferred: bool,
    ) -> Result<Self, DerpError> {
        let extra_storage = ideal_node.map(|node| [(IDEAL_NODE_HEADER, node)]);
        let extra_headers: &[(&str, &str)] = match &extra_storage {
            Some(pair) => pair.as_slice(),
            None => &[],
        };

        let (mut stream, _headers) =
            http1_upgrade(stream, "GET", "/derp", host, "DERP", extra_headers).await?;

        let server_key = match read_frame(&mut stream).await? {
            DerpFrame::ServerKey { public_key } if !public_key.is_zero() => public_key,
            DerpFrame::ServerKey { .. } => return Err(DerpError::InvalidServerKey),
            _ => return Err(DerpError::UnexpectedFrame("expected ServerKey")),
        };

        let salsa_box = SalsaBox::new(
            &PublicKey::from(*server_key.as_bytes()),
            &SecretKey::from(node_priv.to_bytes()),
        );

        let client_info = ClientInfoPayload {
            version: PROTOCOL_VERSION,
            can_ack_pings: true,
        };
        let client_json = serde_json::to_vec(&client_info)?;
        let mut nonce = [0u8; NONCE_LEN];
        rand::rng().fill_bytes(&mut nonce);
        let sealed = salsa_box
            .encrypt(Nonce::from_slice(&nonce), client_json.as_slice())
            .map_err(|_| DerpError::Crypto)?;

        write_frame(
            &mut stream,
            &DerpFrame::ClientInfo {
                public_key: node_priv.public(),
                nonce,
                sealed,
            },
        )
        .await?;

        let (info_nonce, info_sealed) = match read_frame(&mut stream).await? {
            DerpFrame::ServerInfo { nonce, sealed } => (nonce, sealed),
            _ => return Err(DerpError::UnexpectedFrame("expected ServerInfo")),
        };

        let server_json = salsa_box
            .decrypt(Nonce::from_slice(&info_nonce), info_sealed.as_slice())
            .map_err(|_| DerpError::Crypto)?;
        let server_info: ServerInfoPayload = serde_json::from_slice(&server_json)?;
        let rate_limiter = TokenBucket::from_server_info(
            server_info.token_bucket_bytes_per_second,
            server_info.token_bucket_bytes_burst,
        );

        if is_preferred {
            write_frame(&mut stream, &DerpFrame::NotePreferred(true)).await?;
        }

        Ok(Self {
            stream,
            server_key,
            server_info,
            rate_limiter,
        })
    }

    /// Returns the DERP server's Curve25519 public key.
    pub fn server_key(&self) -> NodePublic {
        self.server_key
    }

    /// Returns the server capabilities and optional rate-limit parameters.
    pub fn server_info(&self) -> &ServerInfoPayload {
        &self.server_info
    }

    /// Sends a packet to `dst`.
    ///
    /// Returns `Ok(false)` when silently dropped by the server-configured token
    /// bucket rate limiter, or `Ok(true)` when written to the stream.
    pub async fn send_packet(&mut self, dst: NodePublic, data: &[u8]) -> Result<bool, DerpError> {
        send_packet_inner(&mut self.stream, &mut self.rate_limiter, dst, data).await
    }

    /// Notifies the server whether this DERP region is our preferred home.
    pub async fn note_preferred(&mut self, preferred: bool) -> Result<(), DerpError> {
        write_frame(&mut self.stream, &DerpFrame::NotePreferred(preferred)).await
    }

    /// Sends an 8-byte DERP ping frame.
    pub async fn send_ping(&mut self, data: [u8; 8]) -> Result<(), DerpError> {
        write_frame(&mut self.stream, &DerpFrame::Ping(data)).await
    }

    /// Sends an 8-byte DERP pong frame echoing a received ping.
    pub async fn send_pong(&mut self, data: [u8; 8]) -> Result<(), DerpError> {
        write_frame(&mut self.stream, &DerpFrame::Pong(data)).await
    }

    /// Reads the next frame from the DERP server.
    pub async fn recv_frame(&mut self) -> Result<DerpFrame, DerpError> {
        read_frame(&mut self.stream).await
    }

    /// Splits the client into independent reader and writer halves for concurrent tasks.
    pub fn into_split(self) -> (SplitDerpReader<S>, SplitDerpWriter<S>) {
        let (read_half, write_half) = tokio::io::split(self.stream);
        (
            DerpReader {
                reader: read_half,
                server_key: self.server_key,
            },
            DerpWriter {
                writer: write_half,
                server_key: self.server_key,
                server_info: self.server_info,
                rate_limiter: self.rate_limiter,
            },
        )
    }

    /// Consumes the client and returns the underlying prefixed stream.
    pub fn into_inner(self) -> PrefixedStream<S> {
        self.stream
    }
}

/// Read half of a split [`DerpClient`].
#[derive(Debug)]
pub struct DerpReader<R> {
    reader: R,
    server_key: NodePublic,
}

impl<R: AsyncRead + Unpin> DerpReader<R> {
    /// Returns the DERP server's public key.
    pub fn server_key(&self) -> NodePublic {
        self.server_key
    }

    /// Reads the next frame from the DERP server.
    pub async fn recv_frame(&mut self) -> Result<DerpFrame, DerpError> {
        read_frame(&mut self.reader).await
    }
}

/// Write half of a split [`DerpClient`].
#[derive(Debug)]
pub struct DerpWriter<W> {
    writer: W,
    server_key: NodePublic,
    server_info: ServerInfoPayload,
    rate_limiter: Option<TokenBucket>,
}

impl<W: AsyncWrite + Unpin> DerpWriter<W> {
    /// Returns the DERP server's public key.
    pub fn server_key(&self) -> NodePublic {
        self.server_key
    }

    /// Returns the server capabilities and optional rate-limit parameters.
    pub fn server_info(&self) -> &ServerInfoPayload {
        &self.server_info
    }

    /// Sends a packet to `dst`, returning `Ok(false)` if dropped by rate limiting.
    pub async fn send_packet(&mut self, dst: NodePublic, data: &[u8]) -> Result<bool, DerpError> {
        send_packet_inner(&mut self.writer, &mut self.rate_limiter, dst, data).await
    }

    /// Notifies the server whether this DERP region is our preferred home.
    pub async fn note_preferred(&mut self, preferred: bool) -> Result<(), DerpError> {
        write_frame(&mut self.writer, &DerpFrame::NotePreferred(preferred)).await
    }

    /// Sends an 8-byte DERP ping frame.
    pub async fn send_ping(&mut self, data: [u8; 8]) -> Result<(), DerpError> {
        write_frame(&mut self.writer, &DerpFrame::Ping(data)).await
    }

    /// Sends an 8-byte DERP pong frame.
    pub async fn send_pong(&mut self, data: [u8; 8]) -> Result<(), DerpError> {
        write_frame(&mut self.writer, &DerpFrame::Pong(data)).await
    }
}

async fn send_packet_inner<W: AsyncWrite + Unpin>(
    writer: &mut W,
    rate_limiter: &mut Option<TokenBucket>,
    dst: NodePublic,
    data: &[u8],
) -> Result<bool, DerpError> {
    if data.len() > MAX_PACKET_SIZE {
        return Err(DerpError::PacketTooLarge(data.len()));
    }
    if let Some(limiter) = rate_limiter.as_mut() {
        let wire_bytes = FRAME_HEADER_LEN + KEY_LEN + data.len();
        if !limiter.allow(wire_bytes) {
            return Ok(false);
        }
    }
    frame::write_send_packet(writer, dst, data).await?;
    Ok(true)
}
