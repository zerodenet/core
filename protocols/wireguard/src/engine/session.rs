//! WireGuard transport data session with ASM-accelerated ChaCha20-Poly1305 and deferred replay commit.
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Mutex,
};

use bytes::{Buf, BufMut};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use zeroize::Zeroize;

use super::{
    crypto::TAG_LEN,
    errors::WireGuardError,
    packet::{Packet, WgData, DATA_HEADER_LEN, DATA_OVERHEAD, TYPE_DATA},
    replay::{ReplayWindow, REJECT_AFTER_MESSAGES},
};

pub(crate) const REKEY_AFTER_MESSAGES: u64 = 1u64 << 60;

#[inline]
fn ring_counter_nonce(counter: u64) -> Nonce {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    Nonce::assume_unique_for_key(nonce)
}

pub(crate) struct Session {
    pub(crate) receiving_index: u32,
    pub(crate) sending_index: u32,
    sending_key: LessSafeKey,
    receiving_key: LessSafeKey,
    sending_counter: AtomicU64,
    replay: Mutex<ReplayWindow>,
}

impl Session {
    pub(crate) fn new(
        receiving_index: u32,
        sending_index: u32,
        mut sending_key: [u8; 32],
        mut receiving_key: [u8; 32],
    ) -> Self {
        let send_unbound = UnboundKey::new(&CHACHA20_POLY1305, &sending_key)
            .expect("32-byte ChaCha20Poly1305 key");
        let recv_unbound = UnboundKey::new(&CHACHA20_POLY1305, &receiving_key)
            .expect("32-byte ChaCha20Poly1305 key");
        sending_key.zeroize();
        receiving_key.zeroize();
        Self {
            receiving_index,
            sending_index,
            sending_key: LessSafeKey::new(send_unbound),
            receiving_key: LessSafeKey::new(recv_unbound),
            sending_counter: AtomicU64::new(0),
            replay: Mutex::new(ReplayWindow::new()),
        }
    }

    pub(crate) fn sending_counter(&self) -> u64 {
        self.sending_counter.load(Ordering::Relaxed)
    }

    /// Encrypt `plaintext` (with optional prepaid cipher & owned padding) into a WireGuard Data packet.
    /// Returns `Err(plaintext)` without consuming a nonce if an owned packet lacks its prepaid cipher
    /// or if the message limit is reached.
    pub(crate) fn encrypt_packet(&self, mut plaintext: Packet) -> Result<WgData, Packet> {
        let padded_len = plaintext.owned_padding().unwrap_or(plaintext.len());
        let wire_len = DATA_OVERHEAD + padded_len;

        let counter = self.sending_counter.fetch_add(1, Ordering::Relaxed);
        if counter >= REJECT_AFTER_MESSAGES {
            self.sending_counter.fetch_sub(1, Ordering::Relaxed);
            return Err(plaintext);
        }

        let mut out = if plaintext.has_owned_custody() {
            match plaintext.take_prepaid_cipher(wire_len) {
                Ok(Some(mut cipher)) => {
                    let src = plaintext.owned_plaintext();
                    debug_assert!(src.len() <= padded_len);
                    cipher.buf[0..4].copy_from_slice(&TYPE_DATA.to_le_bytes());
                    cipher.buf[4..8].copy_from_slice(&self.sending_index.to_le_bytes());
                    cipher.buf[8..16].copy_from_slice(&counter.to_le_bytes());
                    cipher.buf[DATA_HEADER_LEN..DATA_HEADER_LEN + src.len()].copy_from_slice(src);
                    cipher.buf[DATA_HEADER_LEN + src.len()..DATA_HEADER_LEN + padded_len].fill(0);
                    cipher
                }
                Ok(None) | Err(()) => {
                    self.sending_counter.fetch_sub(1, Ordering::Relaxed);
                    return Err(plaintext);
                }
            }
        } else {
            // Write header, plaintext, zero padding, and tag slot directly without
            // pre-zeroing the full ciphertext buffer.
            let src = plaintext.owned_plaintext();
            debug_assert!(src.len() <= padded_len);
            let mut buf = bytes::BytesMut::with_capacity(wire_len);
            buf.put_slice(&TYPE_DATA.to_le_bytes());
            buf.put_slice(&self.sending_index.to_le_bytes());
            buf.put_slice(&counter.to_le_bytes());
            buf.put_slice(src);
            buf.put_bytes(0, padded_len - src.len() + TAG_LEN);
            Packet::from_bytes(buf)
        };

        let tag = self
            .sending_key
            .seal_in_place_separate_tag(
                ring_counter_nonce(counter),
                Aad::empty(),
                &mut out.buf[DATA_HEADER_LEN..DATA_HEADER_LEN + padded_len],
            )
            .expect("ChaCha20Poly1305 data encrypt");
        out.buf[DATA_HEADER_LEN + padded_len..wire_len].copy_from_slice(tag.as_ref());

        if plaintext.has_owned_custody() {
            out.retain_prior(plaintext);
        }

        Ok(WgData(out))
    }

    /// Encrypt an empty 0-byte keepalive Data packet into `control` (or a fresh buffer).
    pub(crate) fn encrypt_keepalive(
        &self,
        control: Option<Packet>,
    ) -> Result<WgData, WireGuardError> {
        let counter = self.sending_counter.fetch_add(1, Ordering::Relaxed);
        if counter >= REJECT_AFTER_MESSAGES {
            self.sending_counter.fetch_sub(1, Ordering::Relaxed);
            return Err(WireGuardError::InvalidCounter);
        }
        let mut out = match control {
            Some(mut packet) if packet.len() >= DATA_OVERHEAD => {
                packet.truncate(DATA_OVERHEAD);
                packet
            }
            _ => Packet::from_bytes(bytes::BytesMut::zeroed(DATA_OVERHEAD)),
        };
        out.buf[0..4].copy_from_slice(&TYPE_DATA.to_le_bytes());
        out.buf[4..8].copy_from_slice(&self.sending_index.to_le_bytes());
        out.buf[8..16].copy_from_slice(&counter.to_le_bytes());
        let tag = self
            .sending_key
            .seal_in_place_separate_tag(ring_counter_nonce(counter), Aad::empty(), &mut [])
            .expect("ChaCha20Poly1305 keepalive encrypt");
        out.buf[DATA_HEADER_LEN..DATA_OVERHEAD].copy_from_slice(tag.as_ref());
        Ok(WgData(out))
    }

    /// Check replay window and decrypt `data` in place WITHOUT mutating replay state.
    /// Returns `(counter, decrypted_packet)`.
    pub(crate) fn prepare_decrypt(&self, data: WgData) -> Result<(u64, Packet), WireGuardError> {
        let counter = data.counter();
        if !self.replay.lock().unwrap().check_only(counter) {
            return Err(WireGuardError::InvalidCounter);
        }
        let mut packet = data.into_packet();
        if packet.buf.len() < DATA_OVERHEAD {
            return Err(WireGuardError::InvalidPacket);
        }
        let payload_len = packet.buf.len() - DATA_OVERHEAD;
        let tag_offset = DATA_HEADER_LEN + payload_len;
        if self
            .receiving_key
            .open_in_place(
                ring_counter_nonce(counter),
                Aad::empty(),
                &mut packet.buf[DATA_HEADER_LEN..],
            )
            .is_err()
        {
            packet.buf[DATA_HEADER_LEN..tag_offset].zeroize();
            return Err(WireGuardError::InvalidAeadTag);
        }
        // Advance past the 16-byte WireGuard header in O(1) without memmove so
        // the underlying allocation and prepaid custody remain intact.
        packet.buf.advance(DATA_HEADER_LEN);
        packet.buf.truncate(payload_len);
        Ok((counter, packet))
    }

    /// Commit `counter` into the replay window after decryption/admission succeeded.
    pub(crate) fn commit_replay(&self, counter: u64) -> Result<(), WireGuardError> {
        if self.replay.lock().unwrap().update(counter) {
            Ok(())
        } else {
            Err(WireGuardError::InvalidCounter)
        }
    }
}
