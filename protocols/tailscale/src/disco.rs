//! Tailscale Disco (peer discovery) wire protocol (`disco/disco.go`).
//!
//! Wire format:
//! - `MAGIC[6]` (`"TS\u{1f4ac}"` = `54 53 F0 9F 92 AC`)
//! - `sender_disco_pub[32]`
//! - `nonce[24]`
//! - `nacl_box(16B Poly1305 tag || ciphertext)`
//!
//! Inner plaintext: `[type u8][version u8 = 0][payload...]`.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use crypto_box::aead::Aead;
use crypto_box::{Nonce, PublicKey, SalsaBox, SecretKey};
use rand::RngCore;

use crate::key::{DiscoPrivate, DiscoPublic, NodePublic};

/// 6-byte Disco packet magic (`"TS\u{1f4ac}"`).
pub const MAGIC: [u8; 6] = [0x54, 0x53, 0xF0, 0x9F, 0x92, 0xAC];

/// Length of a raw X25519 disco key in bytes.
pub const KEY_LEN: usize = 32;

/// Length of a NaCl box nonce in bytes.
pub const NONCE_LEN: usize = 24;

/// Length of a NaCl Poly1305 authentication tag in bytes.
pub const TAG_LEN: usize = 16;

/// Minimum length of a complete disco packet wrapper (`6 + 32 + 24`).
pub const MIN_PACKET_LEN: usize = 62;

/// Minimum prefix length required to identify a disco packet and its sender key (`6 + 32`).
pub const MIN_PREFIX_LEN: usize = 38;

/// Disco Ping message type (`0x01`).
pub const TYPE_PING: u8 = 0x01;

/// Disco Pong message type (`0x02`).
pub const TYPE_PONG: u8 = 0x02;

/// Disco CallMeMaybe message type (`0x03`).
pub const TYPE_CALL_ME_MAYBE: u8 = 0x03;

/// Disco message format version 0.
pub const VERSION_0: u8 = 0x00;

const TX_ID_LEN: usize = 12;
const ENDPOINT_LEN: usize = 18;
const PONG_PAYLOAD_LEN: usize = TX_ID_LEN + ENDPOINT_LEN;

/// Reports whether `buf` has the full disco wrapper header (`len >= 62` and magic prefix).
pub fn is_disco_packet(buf: &[u8]) -> bool {
    buf.len() >= MIN_PACKET_LEN && buf[..MAGIC.len()] == MAGIC
}

/// Reports whether `buf` starts with the disco magic and sender key (`len >= 38`),
/// matching magicsock's UDP demux classifier.
pub fn looks_like_disco_prefix(buf: &[u8]) -> bool {
    buf.len() >= MIN_PREFIX_LEN && buf[..MAGIC.len()] == MAGIC
}

/// Extracts the sender's disco public key from a disco packet prefix.
pub fn sender_key(buf: &[u8]) -> Option<DiscoPublic> {
    if !looks_like_disco_prefix(buf) {
        return None;
    }
    let mut raw = [0u8; KEY_LEN];
    raw.copy_from_slice(&buf[MAGIC.len()..MAGIC.len() + KEY_LEN]);
    Some(DiscoPublic::from_bytes(raw))
}

/// Errors produced when encoding, sealing, opening, or parsing disco messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoError {
    /// Packet is shorter than the disco wrapper + tag overhead.
    ShortPacket,
    /// Packet does not begin with [`MAGIC`].
    BadMagic,
    /// Zero disco key was supplied or received.
    ZeroKey,
    /// Sender disco public key was rejected by the caller's allowlist check.
    UnknownSender(DiscoPublic),
    /// NaCl box encryption or authentication failed.
    Crypto,
    /// Decrypted disco inner payload is truncated.
    ShortMessage,
    /// Decrypted disco inner message has an unsupported or peer-relay type byte.
    UnknownMessageType(u8),
}

impl fmt::Display for DiscoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ShortPacket => f.write_str("disco packet is too short"),
            Self::BadMagic => f.write_str("disco packet has invalid magic"),
            Self::ZeroKey => f.write_str("disco key must not be zero"),
            Self::UnknownSender(key) => write!(f, "disco packet from unknown sender {key}"),
            Self::Crypto => f.write_str("disco NaCl box encryption/decryption failed"),
            Self::ShortMessage => f.write_str("disco inner message is truncated"),
            Self::UnknownMessageType(ty) => write!(f, "unknown disco message type 0x{ty:02x}"),
        }
    }
}

impl std::error::Error for DiscoError {}

/// Decoded Tailscale Disco inner message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoMessage {
    /// Path liveness / MTU probe ping (`0x01`).
    Ping {
        tx_id: [u8; 12],
        node_key: Option<NodePublic>,
        padding: usize,
    },
    /// Reply to a Ping reporting the observed source address (`0x02`).
    Pong { tx_id: [u8; 12], src: SocketAddr },
    /// DERP-only advertisement of candidate UDP endpoints (`0x03`).
    CallMeMaybe { my_number: Vec<SocketAddr> },
}

impl DiscoMessage {
    /// Serializes the unencrypted inner disco payload (`[type][ver][body]`).
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Ping {
                tx_id,
                node_key,
                padding,
            } => {
                let valid_key = node_key.filter(|k| !k.is_zero());
                let key_bytes = if valid_key.is_some() { KEY_LEN } else { 0 };
                let mut out = Vec::with_capacity(2 + TX_ID_LEN + key_bytes + *padding);
                out.push(TYPE_PING);
                out.push(VERSION_0);
                out.extend_from_slice(tx_id);
                if let Some(nk) = valid_key {
                    out.extend_from_slice(nk.as_bytes());
                }
                if *padding > 0 {
                    out.resize(out.len() + *padding, 0);
                }
                out
            }
            Self::Pong { tx_id, src } => {
                let mut out = Vec::with_capacity(2 + PONG_PAYLOAD_LEN);
                out.push(TYPE_PONG);
                out.push(VERSION_0);
                out.extend_from_slice(tx_id);
                encode_endpoint(*src, &mut out);
                out
            }
            Self::CallMeMaybe { my_number } => {
                let mut out = Vec::with_capacity(2 + my_number.len() * ENDPOINT_LEN);
                out.push(TYPE_CALL_ME_MAYBE);
                out.push(VERSION_0);
                for addr in my_number {
                    encode_endpoint(*addr, &mut out);
                }
                out
            }
        }
    }

    /// Parses an unencrypted inner disco payload (`[type][ver][body]`).
    pub fn decode(buf: &[u8]) -> Result<Self, DiscoError> {
        if buf.len() < 2 {
            return Err(DiscoError::ShortMessage);
        }
        let msg_type = buf[0];
        let version = buf[1];
        let body = &buf[2..];

        match msg_type {
            TYPE_PING => decode_ping(body),
            TYPE_PONG => decode_pong(body),
            TYPE_CALL_ME_MAYBE => Ok(decode_call_me_maybe(version, body)),
            other => Err(DiscoError::UnknownMessageType(other)),
        }
    }
}

fn decode_ping(body: &[u8]) -> Result<DiscoMessage, DiscoError> {
    if body.len() < TX_ID_LEN {
        return Err(DiscoError::ShortMessage);
    }
    let mut tx_id = [0u8; TX_ID_LEN];
    tx_id.copy_from_slice(&body[..TX_ID_LEN]);
    let rest = &body[TX_ID_LEN..];

    let mut padding = rest.len();
    let mut node_key = None;
    if rest.len() >= KEY_LEN {
        let mut raw = [0u8; KEY_LEN];
        raw.copy_from_slice(&rest[..KEY_LEN]);
        let candidate = NodePublic::from_bytes(raw);
        if !candidate.is_zero() {
            node_key = Some(candidate);
            padding -= KEY_LEN;
        }
    }

    Ok(DiscoMessage::Ping {
        tx_id,
        node_key,
        padding,
    })
}

fn decode_pong(body: &[u8]) -> Result<DiscoMessage, DiscoError> {
    if body.len() < PONG_PAYLOAD_LEN {
        return Err(DiscoError::ShortMessage);
    }
    let mut tx_id = [0u8; TX_ID_LEN];
    tx_id.copy_from_slice(&body[..TX_ID_LEN]);
    let src = decode_endpoint(&body[TX_ID_LEN..PONG_PAYLOAD_LEN]);
    Ok(DiscoMessage::Pong { tx_id, src })
}

fn decode_call_me_maybe(version: u8, body: &[u8]) -> DiscoMessage {
    if version != VERSION_0 || body.is_empty() || !body.len().is_multiple_of(ENDPOINT_LEN) {
        return DiscoMessage::CallMeMaybe {
            my_number: Vec::new(),
        };
    }
    let (chunks, _) = body.as_chunks::<ENDPOINT_LEN>();
    let mut my_number = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        my_number.push(decode_endpoint(chunk));
    }
    DiscoMessage::CallMeMaybe { my_number }
}

fn encode_endpoint(addr: SocketAddr, out: &mut Vec<u8>) {
    let ip16 = match addr.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    };
    out.extend_from_slice(&ip16);
    out.extend_from_slice(&addr.port().to_be_bytes());
}

fn decode_endpoint(chunk: &[u8]) -> SocketAddr {
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&chunk[..16]);
    let v6 = Ipv6Addr::from(octets);
    let ip = match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    };
    let port = u16::from_be_bytes([chunk[16], chunk[17]]);
    SocketAddr::new(ip, port)
}

/// Stateful NaCl box sealer/opener with a precomputed shared-box cache per peer.
pub struct DiscoCodec {
    private_key: DiscoPrivate,
    public_key: DiscoPublic,
    boxes: HashMap<DiscoPublic, SalsaBox>,
}

impl fmt::Debug for DiscoCodec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscoCodec")
            .field("public_key", &self.public_key)
            .field("cached_peers", &self.boxes.len())
            .finish()
    }
}

impl DiscoCodec {
    /// Creates a new codec for the local node's disco keypair.
    pub fn new(private_key: DiscoPrivate) -> Self {
        let public_key = private_key.public();
        Self {
            private_key,
            public_key,
            boxes: HashMap::new(),
        }
    }

    /// Returns this codec's public disco key.
    pub fn public_key(&self) -> DiscoPublic {
        self.public_key
    }

    /// Removes a peer's precomputed shared key from the cache.
    pub fn evict(&mut self, peer: &DiscoPublic) {
        self.boxes.remove(peer);
    }

    /// Retains only peers for which `keep` returns `true`.
    pub fn retain(&mut self, mut keep: impl FnMut(&DiscoPublic) -> bool) {
        self.boxes.retain(|peer, _| keep(peer));
    }

    /// Number of currently cached peer shared keys.
    pub fn cached_peers(&self) -> usize {
        self.boxes.len()
    }

    /// Seals `msg` to `peer_disco` with a fresh random 24-byte nonce.
    pub fn seal(
        &mut self,
        peer_disco: DiscoPublic,
        msg: &DiscoMessage,
    ) -> Result<Vec<u8>, DiscoError> {
        let mut nonce = [0u8; NONCE_LEN];
        rand::rng().fill_bytes(&mut nonce);
        self.seal_with_nonce(peer_disco, nonce, msg)
    }

    /// Seals `msg` to `peer_disco` using a caller-specified 24-byte nonce.
    pub fn seal_with_nonce(
        &mut self,
        peer_disco: DiscoPublic,
        nonce: [u8; NONCE_LEN],
        msg: &DiscoMessage,
    ) -> Result<Vec<u8>, DiscoError> {
        let plaintext = msg.encode();
        let our_pub = self.public_key;
        let salsa_box = self.shared_box(peer_disco)?;
        let ciphertext = salsa_box
            .encrypt(Nonce::from_slice(&nonce), plaintext.as_slice())
            .map_err(|_| DiscoError::Crypto)?;

        let mut out = Vec::with_capacity(MIN_PACKET_LEN + ciphertext.len());
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(our_pub.as_bytes());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Validates, authenticates, and parses a wire disco packet.
    ///
    /// `allowed_sender` is invoked before any X25519 key agreement or decryption
    /// so packets from unknown disco keys are dropped cheaply without polluting
    /// the shared-key cache.
    pub fn open(
        &mut self,
        packet: &[u8],
        allowed_sender: impl FnOnce(DiscoPublic) -> bool,
    ) -> Result<(DiscoPublic, DiscoMessage), DiscoError> {
        if packet.len() < MAGIC.len() {
            return Err(DiscoError::ShortPacket);
        }
        if packet[..MAGIC.len()] != MAGIC {
            return Err(DiscoError::BadMagic);
        }
        if packet.len() < MIN_PACKET_LEN + TAG_LEN {
            return Err(DiscoError::ShortPacket);
        }

        let mut sender_raw = [0u8; KEY_LEN];
        sender_raw.copy_from_slice(&packet[MAGIC.len()..MAGIC.len() + KEY_LEN]);
        let sender = DiscoPublic::from_bytes(sender_raw);
        if sender.is_zero() {
            return Err(DiscoError::ZeroKey);
        }
        if !allowed_sender(sender) {
            return Err(DiscoError::UnknownSender(sender));
        }

        let nonce = Nonce::from_slice(&packet[MIN_PREFIX_LEN..MIN_PACKET_LEN]);
        let ciphertext = &packet[MIN_PACKET_LEN..];
        let salsa_box = self.shared_box(sender)?;
        let plaintext = salsa_box
            .decrypt(nonce, ciphertext)
            .map_err(|_| DiscoError::Crypto)?;
        let msg = DiscoMessage::decode(&plaintext)?;
        Ok((sender, msg))
    }

    fn shared_box(&mut self, peer: DiscoPublic) -> Result<&SalsaBox, DiscoError> {
        if peer.is_zero() {
            return Err(DiscoError::ZeroKey);
        }
        Ok(self.boxes.entry(peer).or_insert_with(|| {
            let peer_pk = PublicKey::from(*peer.as_bytes());
            let our_sk = SecretKey::from(self.private_key.to_bytes());
            SalsaBox::new(&peer_pk, &our_sk)
        }))
    }
}
