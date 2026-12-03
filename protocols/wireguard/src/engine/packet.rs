//! WireGuard wire packet framing and native prepaid `PacketBuffer` custody.
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::{Deref, DerefMut},
    sync::Arc,
};

use bytes::BytesMut;
use zero_traits::{PacketBatch, PacketBuffer, PacketDeriveError, PacketStorage};

pub(crate) const TYPE_HANDSHAKE_INIT: u32 = 1;
pub(crate) const TYPE_HANDSHAKE_RESP: u32 = 2;
pub(crate) const TYPE_COOKIE_REPLY: u32 = 3;
pub(crate) const TYPE_DATA: u32 = 4;

pub(crate) const HANDSHAKE_INIT_LEN: usize = 148;
pub(crate) const HANDSHAKE_RESP_LEN: usize = 92;
pub(crate) const COOKIE_REPLY_LEN: usize = 64;
pub(crate) const DATA_HEADER_LEN: usize = 16;
pub(crate) const DATA_OVERHEAD: usize = 32; // 16-byte header + 16-byte Poly1305 tag

#[derive(Debug, Default)]
struct OwnedCustody {
    custody: Option<PacketBuffer>,
    prior: Option<Box<Packet>>,
    cipher: Option<Box<Packet>>,
    source: Option<Arc<PacketBuffer>>,
    owned_padding: Option<usize>,
}

#[derive(Debug, Default)]
pub(crate) struct Packet {
    pub(crate) buf: BytesMut,
    owned: Option<Box<OwnedCustody>>,
}

impl Packet {
    pub(crate) fn copy_from(bytes: &[u8]) -> Self {
        Self {
            buf: BytesMut::from(bytes),
            owned: None,
        }
    }

    pub(crate) fn from_bytes(buf: BytesMut) -> Self {
        Self { buf, owned: None }
    }

    pub(crate) fn from_owned_buffer(mut custody: PacketBuffer) -> Result<Self, PacketBuffer> {
        let Some(bytes) = custody.take_vec_allocation() else {
            return Err(custody);
        };
        let bytes = bytes::Bytes::from(bytes)
            .try_into_mut()
            .expect("same newly moved unique Vec");
        Ok(Self {
            buf: bytes,
            owned: Some(Box::new(OwnedCustody {
                custody: Some(custody),
                ..OwnedCustody::default()
            })),
        })
    }

    pub(crate) fn buf_mut(&mut self) -> &mut BytesMut {
        &mut self.buf
    }

    pub(crate) fn truncate(&mut self, len: usize) {
        self.buf.truncate(len);
    }

    pub(crate) fn owned_padding(&self) -> Option<usize> {
        self.owned.as_ref().and_then(|o| o.owned_padding)
    }

    pub(crate) fn has_owned_custody(&self) -> bool {
        self.owned.as_ref().is_some_and(|o| {
            o.custody.is_some() || o.prior.is_some() || o.cipher.is_some() || o.source.is_some()
        })
    }

    pub(crate) fn prepare_owned_transmit(
        &mut self,
        frames: usize,
        bytes: usize,
    ) -> Result<(), PacketDeriveError> {
        self.owned
            .as_mut()
            .and_then(|o| o.custody.as_mut())
            .ok_or(PacketDeriveError::Unreserved)?
            .prepare_transmit(frames, bytes)
    }

    pub(crate) fn try_derive_owned_buffers(
        &self,
        lengths: &[usize],
    ) -> Result<Vec<PacketBuffer>, PacketDeriveError> {
        self.owned
            .as_ref()
            .and_then(|o| o.custody.as_ref())
            .ok_or(PacketDeriveError::Unreserved)?
            .try_derive_zeroed(lengths)
    }

    pub(crate) fn try_derive_owned_batch(
        &self,
        lengths: &[usize],
    ) -> Result<PacketBatch, PacketDeriveError> {
        self.owned
            .as_ref()
            .and_then(|o| o.custody.as_ref())
            .ok_or(PacketDeriveError::Unreserved)?
            .try_derive_owned(lengths)
    }

    #[cfg(test)]
    pub(crate) fn install_owned_padding(&mut self, padded: usize) -> Result<(), ()> {
        if !self.has_owned_custody()
            || padded < self.len()
            || padded - self.len() >= 16
            || !padded.is_multiple_of(16)
        {
            return Err(());
        }
        self.owned
            .get_or_insert_with(Default::default)
            .owned_padding = Some(padded);
        Ok(())
    }

    pub(crate) fn install_owned_plaintext(
        &mut self,
        source: PacketBuffer,
        padded: usize,
    ) -> Result<(), PacketBuffer> {
        if !self.buf.is_empty()
            || self.owned.as_ref().is_some_and(|o| o.source.is_some())
            || source.is_empty()
            || padded < source.len()
            || padded - source.len() >= 16
            || !padded.is_multiple_of(16)
        {
            return Err(source);
        }
        let owned = self.owned.get_or_insert_with(Default::default);
        owned.source = Some(Arc::new(source));
        owned.owned_padding = Some(padded);
        Ok(())
    }

    pub(crate) fn owned_plaintext(&self) -> &[u8] {
        if let Some(owned) = &self.owned {
            if owned.owned_padding.is_some() {
                if let Some(source) = &owned.source {
                    return source.as_ref().as_ref();
                }
            }
        }
        &self.buf
    }

    pub(crate) fn install_prepaid_cipher(&mut self, cipher: Packet) -> Result<(), Packet> {
        if self.owned.as_ref().is_some_and(|o| o.cipher.is_some()) {
            return Err(cipher);
        }
        self.owned.get_or_insert_with(Default::default).cipher = Some(Box::new(cipher));
        Ok(())
    }

    pub(crate) fn take_prepaid_cipher(&mut self, length: usize) -> Result<Option<Packet>, ()> {
        let Some(owned) = self.owned.as_mut() else {
            return Ok(None);
        };
        let Some(mut cipher) = owned.cipher.take() else {
            return Ok(None);
        };
        if cipher.len() < length {
            owned.cipher = Some(cipher);
            return Err(());
        }
        cipher.truncate(length);
        Ok(Some(*cipher))
    }

    pub(crate) fn retain_shared_source(
        &mut self,
        source: Arc<PacketBuffer>,
    ) -> Result<(), Arc<PacketBuffer>> {
        if self.owned.as_ref().is_some_and(|o| o.source.is_some()) {
            return Err(source);
        }
        self.owned.get_or_insert_with(Default::default).source = Some(source);
        Ok(())
    }

    pub(crate) fn retain_prior(&mut self, prior: Packet) {
        let owned = self.owned.get_or_insert_with(Default::default);
        assert!(owned.prior.is_none(), "one actual prior plaintext");
        owned.prior = Some(Box::new(prior));
    }

    pub(crate) fn retained_allocation_bytes(&self) -> usize {
        self.owned
            .as_ref()
            .and_then(|o| o.custody.as_ref())
            .map(|c| c.allocation_bytes())
            .unwrap_or_else(|| self.buf.capacity())
    }

    pub(crate) fn try_into_unpooled_buffer(self) -> Result<BytesMut, Self> {
        if self.has_owned_custody() {
            Err(self)
        } else {
            Ok(self.buf)
        }
    }

    pub(crate) fn into_packet_buffer(self) -> PacketBuffer {
        match self.try_into_unpooled_buffer() {
            Ok(bytes) => bytes.into(),
            Err(packet) => PacketBuffer::from_owner(OwnedPacketStorage(packet)),
        }
    }

    pub(crate) fn try_into_wg(self) -> Result<WgKind, ()> {
        if self.buf.len() < 4 {
            return Err(());
        }
        let kind = u32::from_le_bytes(self.buf[0..4].try_into().unwrap());
        match kind {
            TYPE_HANDSHAKE_INIT if self.buf.len() == HANDSHAKE_INIT_LEN => {
                Ok(WgKind::HandshakeInit(WgHandshakeInit(self)))
            }
            TYPE_HANDSHAKE_RESP if self.buf.len() == HANDSHAKE_RESP_LEN => {
                Ok(WgKind::HandshakeResp(WgHandshakeResp(self)))
            }
            TYPE_COOKIE_REPLY if self.buf.len() == COOKIE_REPLY_LEN => {
                Ok(WgKind::CookieReply(WgCookieReply(self)))
            }
            TYPE_DATA if self.buf.len() >= DATA_OVERHEAD => Ok(WgKind::Data(WgData(self))),
            _ => Err(()),
        }
    }

    /// Validate IPv4/IPv6 header, truncate wire padding to the IP total length,
    /// and return `(truncated_packet, source_ip)`.
    pub(crate) fn try_into_ip(mut self) -> Result<(Self, IpAddr), ()> {
        if self.buf.is_empty() {
            return Err(());
        }
        let version = self.buf[0] >> 4;
        match version {
            4 => {
                if self.buf.len() < 20 {
                    return Err(());
                }
                let ihl = usize::from(self.buf[0] & 0x0f) * 4;
                let total_len = usize::from(u16::from_be_bytes([self.buf[2], self.buf[3]]));
                if ihl < 20 || total_len < ihl || total_len > self.buf.len() {
                    return Err(());
                }
                let src = Ipv4Addr::new(self.buf[12], self.buf[13], self.buf[14], self.buf[15]);
                self.buf.truncate(total_len);
                Ok((self, IpAddr::V4(src)))
            }
            6 => {
                if self.buf.len() < 40 {
                    return Err(());
                }
                let payload_len = usize::from(u16::from_be_bytes([self.buf[4], self.buf[5]]));
                let total_len = 40usize.checked_add(payload_len).ok_or(())?;
                if total_len > self.buf.len() {
                    return Err(());
                }
                let src_bytes: [u8; 16] = self.buf[8..24].try_into().unwrap();
                let src = Ipv6Addr::from(src_bytes);
                self.buf.truncate(total_len);
                Ok((self, IpAddr::V6(src)))
            }
            _ => Err(()),
        }
    }
}

impl Deref for Packet {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.buf
    }
}

impl DerefMut for Packet {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.buf
    }
}

impl AsRef<[u8]> for Packet {
    fn as_ref(&self) -> &[u8] {
        &self.buf
    }
}

struct OwnedPacketStorage(Packet);

impl AsRef<[u8]> for OwnedPacketStorage {
    fn as_ref(&self) -> &[u8] {
        &self.0.buf
    }
}

impl AsMut<[u8]> for OwnedPacketStorage {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.0.buf
    }
}

impl PacketStorage for OwnedPacketStorage {
    fn prepare_transmit(&mut self, frames: usize, bytes: usize) -> Result<(), PacketDeriveError> {
        self.0.prepare_owned_transmit(frames, bytes)
    }
    fn try_derive_owned(&self, lengths: &[usize]) -> Result<PacketBatch, PacketDeriveError> {
        self.0.try_derive_owned_batch(lengths)
    }
    fn try_derive_zeroed(&self, lengths: &[usize]) -> Result<Vec<PacketBuffer>, PacketDeriveError> {
        self.0.try_derive_owned_buffers(lengths)
    }
    fn allocation_bytes(&self) -> usize {
        self.0.retained_allocation_bytes()
    }
    fn into_vec(mut self: Box<Self>) -> Vec<u8> {
        let bytes = std::mem::take(&mut self.0.buf);
        Vec::from(bytes)
    }
}

pub(crate) enum WgKind {
    HandshakeInit(WgHandshakeInit),
    HandshakeResp(WgHandshakeResp),
    CookieReply(WgCookieReply),
    Data(WgData),
}

impl From<WgHandshakeInit> for WgKind {
    fn from(init: WgHandshakeInit) -> Self {
        Self::HandshakeInit(init)
    }
}

impl From<WgKind> for Packet {
    fn from(kind: WgKind) -> Self {
        match kind {
            WgKind::HandshakeInit(p) => p.0,
            WgKind::HandshakeResp(p) => p.0,
            WgKind::CookieReply(p) => p.0,
            WgKind::Data(p) => p.0,
        }
    }
}

pub(crate) struct WgHandshakeInit(pub(crate) Packet);

impl WgHandshakeInit {
    pub(crate) fn sender_idx(&self) -> u32 {
        u32::from_le_bytes(self.0.buf[4..8].try_into().unwrap())
    }
    pub(crate) fn unencrypted_ephemeral(&self) -> &[u8; 32] {
        self.0.buf[8..40].try_into().unwrap()
    }
    pub(crate) fn encrypted_static(&self) -> &[u8; 48] {
        self.0.buf[40..88].try_into().unwrap()
    }
    pub(crate) fn encrypted_timestamp(&self) -> &[u8; 28] {
        self.0.buf[88..116].try_into().unwrap()
    }
    pub(crate) fn mac1(&self) -> &[u8; 16] {
        self.0.buf[116..132].try_into().unwrap()
    }
    pub(crate) fn mac2(&self) -> &[u8; 16] {
        self.0.buf[132..148].try_into().unwrap()
    }
    pub(crate) fn before_mac1(&self) -> &[u8] {
        &self.0.buf[..116]
    }
    pub(crate) fn before_mac2(&self) -> &[u8] {
        &self.0.buf[..132]
    }
}

pub(crate) struct WgHandshakeResp(pub(crate) Packet);

impl WgHandshakeResp {
    pub(crate) fn sender_idx(&self) -> u32 {
        u32::from_le_bytes(self.0.buf[4..8].try_into().unwrap())
    }
    pub(crate) fn receiver_idx(&self) -> u32 {
        u32::from_le_bytes(self.0.buf[8..12].try_into().unwrap())
    }
    pub(crate) fn unencrypted_ephemeral(&self) -> &[u8; 32] {
        self.0.buf[12..44].try_into().unwrap()
    }
    pub(crate) fn encrypted_nothing(&self) -> &[u8; 16] {
        self.0.buf[44..60].try_into().unwrap()
    }
    pub(crate) fn mac1(&self) -> &[u8; 16] {
        self.0.buf[60..76].try_into().unwrap()
    }
    pub(crate) fn mac2(&self) -> &[u8; 16] {
        self.0.buf[76..92].try_into().unwrap()
    }
    pub(crate) fn before_mac1(&self) -> &[u8] {
        &self.0.buf[..60]
    }
    pub(crate) fn before_mac2(&self) -> &[u8] {
        &self.0.buf[..76]
    }
}

pub(crate) struct WgCookieReply(pub(crate) Packet);

impl WgCookieReply {
    pub(crate) fn receiver_idx(&self) -> u32 {
        u32::from_le_bytes(self.0.buf[4..8].try_into().unwrap())
    }
    pub(crate) fn nonce(&self) -> &[u8; 24] {
        self.0.buf[8..32].try_into().unwrap()
    }
    pub(crate) fn encrypted_cookie(&self) -> &[u8; 32] {
        self.0.buf[32..64].try_into().unwrap()
    }
}

pub(crate) struct WgData(pub(crate) Packet);

impl WgData {
    pub(crate) const OVERHEAD: usize = DATA_OVERHEAD;

    pub(crate) fn receiver_idx(&self) -> u32 {
        u32::from_le_bytes(self.0.buf[4..8].try_into().unwrap())
    }
    pub(crate) fn counter(&self) -> u64 {
        u64::from_le_bytes(self.0.buf[8..16].try_into().unwrap())
    }
    pub(crate) fn into_packet(self) -> Packet {
        self.0
    }
}
