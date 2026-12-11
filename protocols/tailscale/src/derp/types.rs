//! DERP v2 wire constants, frame definitions, and handshake JSON payloads.

use serde::{Deserialize, Serialize};

use crate::key::NodePublic;

/// 8-byte DERP server greeting magic (`"DERP\u{1f511}"`).
pub const DERP_MAGIC: [u8; 8] = [0x44, 0x45, 0x52, 0x50, 0xF0, 0x9F, 0x94, 0x91];

/// DERP protocol version spoken by this client (`derp.ProtocolVersion = 2`).
pub const PROTOCOL_VERSION: u32 = 2;

/// Fixed frame header length: 1-byte type + 4-byte big-endian payload length.
pub const FRAME_HEADER_LEN: usize = 5;

/// Maximum packet payload bytes carried in a `SendPacket` / `RecvPacket` frame (64 KiB).
pub const MAX_PACKET_SIZE: usize = 65_536;

/// Maximum frame payload size accepted by the client reader (1 MiB).
pub const MAX_FRAME_SIZE: usize = 1024 * 1024;

/// Default DERP client read timeout in seconds (`2 * KeepAlive`).
pub const READ_TIMEOUT_SECS: u64 = 120;

/// Raw Curve25519 key length in DERP frames.
pub const KEY_LEN: usize = 32;

/// NaCl box nonce length in DERP handshake frames.
pub const NONCE_LEN: usize = 24;

/// HTTP header naming the preferred ideal DERP node when connecting to a fallback node.
pub const IDEAL_NODE_HEADER: &str = "Ideal-Node";

/// Frame type: server greeting carrying `DERP_MAGIC` and server public key (`0x01`).
pub const FRAME_SERVER_KEY: u8 = 0x01;
/// Frame type: client identity and NaCl-boxed `ClientInfo` JSON (`0x02`).
pub const FRAME_CLIENT_INFO: u8 = 0x02;
/// Frame type: NaCl-boxed `ServerInfo` JSON (`0x03`).
pub const FRAME_SERVER_INFO: u8 = 0x03;
/// Frame type: client-to-server packet send (`0x04`).
pub const FRAME_SEND_PACKET: u8 = 0x04;
/// Frame type: server-to-client packet delivery (`0x05`).
pub const FRAME_RECV_PACKET: u8 = 0x05;
/// Frame type: server-to-client empty keep-alive (`0x06`).
pub const FRAME_KEEP_ALIVE: u8 = 0x06;
/// Frame type: client home-region preference hint (`0x07`).
pub const FRAME_NOTE_PREFERRED: u8 = 0x07;
/// Frame type: server notification that a peer is no longer reachable here (`0x08`).
pub const FRAME_PEER_GONE: u8 = 0x08;
/// Frame type: mesh-only peer-present notification (`0x09`).
pub const FRAME_PEER_PRESENT: u8 = 0x09;
/// Frame type: mesh-only forwarded packet (`0x0a`).
pub const FRAME_FORWARD_PACKET: u8 = 0x0a;
/// Frame type: mesh-only connection watch request (`0x10`).
pub const FRAME_WATCH_CONNS: u8 = 0x10;
/// Frame type: mesh-only peer close request (`0x11`).
pub const FRAME_CLOSE_PEER: u8 = 0x11;
/// Frame type: bidirectional 8-byte ping (`0x12`).
pub const FRAME_PING: u8 = 0x12;
/// Frame type: bidirectional 8-byte pong (`0x13`).
pub const FRAME_PONG: u8 = 0x13;
/// Frame type: server-to-client health message (`0x14`).
pub const FRAME_HEALTH: u8 = 0x14;
/// Frame type: server-to-client restart advisory (`0x15`).
pub const FRAME_RESTARTING: u8 = 0x15;

/// Reason code attached to a [`DerpFrame::PeerGone`] notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerGoneReason {
    /// Peer disconnected from this DERP server (`0x00`).
    Disconnected,
    /// Server has no active route for the requested peer (`0x01`).
    NotHere,
    /// Forward-compatible unknown reason code.
    Other(u8),
}

impl PeerGoneReason {
    /// Converts a wire reason byte into a [`PeerGoneReason`].
    pub const fn from_byte(byte: u8) -> Self {
        match byte {
            0x00 => Self::Disconnected,
            0x01 => Self::NotHere,
            other => Self::Other(other),
        }
    }

    /// Encodes the reason back to its wire byte.
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Disconnected => 0x00,
            Self::NotHere => 0x01,
            Self::Other(byte) => byte,
        }
    }
}

/// Decoded DERP wire frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DerpFrame {
    ServerKey {
        public_key: NodePublic,
    },
    ClientInfo {
        public_key: NodePublic,
        nonce: [u8; NONCE_LEN],
        sealed: Vec<u8>,
    },
    ServerInfo {
        nonce: [u8; NONCE_LEN],
        sealed: Vec<u8>,
    },
    SendPacket {
        dst: NodePublic,
        data: Vec<u8>,
    },
    RecvPacket {
        src: NodePublic,
        data: Vec<u8>,
    },
    KeepAlive,
    NotePreferred(bool),
    PeerGone {
        peer: NodePublic,
        reason: PeerGoneReason,
    },
    Ping([u8; 8]),
    Pong([u8; 8]),
    Health(String),
    Restarting {
        reconnect_in_ms: u32,
        try_for_ms: u32,
    },
    Unknown {
        frame_type: u8,
        payload: Vec<u8>,
    },
}

/// JSON body encrypted inside [`DerpFrame::ClientInfo`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientInfoPayload {
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub version: u32,
    #[serde(rename = "CanAckPings", default)]
    pub can_ack_pings: bool,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// JSON body encrypted inside [`DerpFrame::ServerInfo`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerInfoPayload {
    #[serde(default)]
    pub version: u32,
    #[serde(rename = "TokenBucketBytesPerSecond", default)]
    pub token_bucket_bytes_per_second: u64,
    #[serde(rename = "TokenBucketBytesBurst", default)]
    pub token_bucket_bytes_burst: u64,
}
