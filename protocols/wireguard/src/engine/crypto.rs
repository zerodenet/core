//! WireGuard cryptographic primitives (BLAKE2s, HMAC-BLAKE2s, HKDF, AEAD, Tai64n).
//!
//! Uses `chacha20poly1305` (with `poly1305/zeroize`), `blake2`, `x25519-dalek`
//! (with `zeroize`), and `zeroize::Zeroizing` so every derived key and secret
//! buffer is wiped on drop.
use std::time::{SystemTime, UNIX_EPOCH};

use blake2::{
    digest::{consts::U16, FixedOutput, KeyInit as DigestKeyInit, Update},
    Blake2s256, Blake2sMac, Digest,
};
use chacha20poly1305::{
    aead::AeadInPlace, ChaCha20Poly1305, Nonce, Tag, XChaCha20Poly1305, XNonce,
};
use rand::RngCore;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

pub(crate) const LABEL_MAC1: &[u8; 8] = b"mac1----";
pub(crate) const LABEL_COOKIE: &[u8; 8] = b"cookie--";
pub(crate) const KEY_LEN: usize = 32;
pub(crate) const TAG_LEN: usize = 16;
pub(crate) const TIMESTAMP_LEN: usize = 12;
pub(crate) type SecretKey = Zeroizing<[u8; KEY_LEN]>;

/// `BLAKE2s256("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s")`
pub(crate) const INITIAL_CHAIN_KEY: [u8; KEY_LEN] = [
    96, 226, 109, 174, 243, 39, 239, 192, 46, 195, 53, 226, 160, 37, 210, 208, 22, 235, 66, 6, 248,
    114, 119, 245, 45, 56, 209, 152, 139, 120, 205, 54,
];

/// `BLAKE2s256(INITIAL_CHAIN_KEY || "WireGuard v1 zx2c4 Jason@zx2c4.com")`
pub(crate) const INITIAL_CHAIN_HASH: [u8; KEY_LEN] = [
    34, 17, 179, 97, 8, 26, 197, 102, 105, 18, 67, 219, 69, 138, 213, 50, 45, 156, 108, 102, 34,
    147, 232, 183, 14, 225, 156, 101, 186, 7, 158, 243,
];

pub(crate) fn b2s_hash(data1: &[u8], data2: &[u8]) -> [u8; 32] {
    let mut hash = Blake2s256::new();
    Digest::update(&mut hash, data1);
    Digest::update(&mut hash, data2);
    hash.finalize().into()
}

pub(crate) fn b2s_hmac2(key: &[u8], data1: &[u8], data2: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key_block = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        let mut h = Blake2s256::new();
        Digest::update(&mut h, key);
        key_block[..32].copy_from_slice(&h.finalize());
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5cu8; 64]);
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Blake2s256::new();
    Digest::update(&mut inner, *ipad);
    Digest::update(&mut inner, data1);
    Digest::update(&mut inner, data2);
    let inner_hash = Zeroizing::new(<[u8; 32]>::from(inner.finalize()));

    let mut outer = Blake2s256::new();
    Digest::update(&mut outer, *opad);
    Digest::update(&mut outer, *inner_hash);
    Zeroizing::new(outer.finalize().into())
}

pub(crate) fn b2s_keyed_mac_16(key: &[u8], data1: &[u8]) -> [u8; 16] {
    let mut mac = Blake2sMac::<U16>::new_from_slice(key).expect("32-byte or 16-byte MAC key");
    Update::update(&mut mac, data1);
    mac.finalize_fixed().into()
}

pub(crate) fn b2s_keyed_mac_16_2(key: &[u8], data1: &[u8], data2: &[u8]) -> [u8; 16] {
    let mut mac = Blake2sMac::<U16>::new_from_slice(key).expect("32-byte or 16-byte MAC key");
    Update::update(&mut mac, data1);
    Update::update(&mut mac, data2);
    mac.finalize_fixed().into()
}

pub(crate) fn kdf1(key: &[u8; 32], input: &[u8]) -> SecretKey {
    let prk = b2s_hmac2(key, input, &[]);
    b2s_hmac2(prk.as_slice(), &[0x01], &[])
}

pub(crate) fn kdf2(key: &[u8; 32], input: &[u8]) -> (SecretKey, SecretKey) {
    let prk = b2s_hmac2(key, input, &[]);
    let t1 = b2s_hmac2(prk.as_slice(), &[0x01], &[]);
    let t2 = b2s_hmac2(prk.as_slice(), t1.as_slice(), &[0x02]);
    (t1, t2)
}

pub(crate) fn kdf3(key: &[u8; 32], input: &[u8]) -> (SecretKey, SecretKey, SecretKey) {
    let prk = b2s_hmac2(key, input, &[]);
    let t1 = b2s_hmac2(prk.as_slice(), &[0x01], &[]);
    let t2 = b2s_hmac2(prk.as_slice(), t1.as_slice(), &[0x02]);
    let t3 = b2s_hmac2(prk.as_slice(), t2.as_slice(), &[0x03]);
    (t1, t2, t3)
}

pub(crate) fn random_secret() -> StaticSecret {
    let mut bytes = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(&mut *bytes);
    StaticSecret::from(*bytes)
}

pub(crate) fn dh(secret: &StaticSecret, public: &PublicKey) -> Option<Zeroizing<[u8; 32]>> {
    let shared = secret.diffie_hellman(public);
    let bytes = Zeroizing::new(*shared.as_bytes());
    let mut acc = 0u8;
    for b in bytes.iter() {
        acc |= *b;
    }
    if acc == 0 {
        None
    } else {
        Some(bytes)
    }
}

pub(crate) fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[inline]
pub(crate) fn counter_nonce(counter: u64) -> Nonce {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    Nonce::from(nonce)
}

pub(crate) fn aead_encrypt_detached(
    key: &[u8; 32],
    counter: u64,
    aad: &[u8],
    plaintext: &[u8],
    out: &mut [u8],
) {
    debug_assert_eq!(out.len(), plaintext.len() + TAG_LEN);
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = counter_nonce(counter);
    out[..plaintext.len()].copy_from_slice(plaintext);
    let tag = cipher
        .encrypt_in_place_detached(&nonce, aad, &mut out[..plaintext.len()])
        .expect("ChaCha20Poly1305 encryption with valid buffer");
    out[plaintext.len()..].copy_from_slice(&tag);
}

pub(crate) fn aead_decrypt_detached(
    key: &[u8; 32],
    counter: u64,
    aad: &[u8],
    ciphertext_and_tag: &[u8],
    out: &mut [u8],
) -> Result<(), ()> {
    if ciphertext_and_tag.len() < TAG_LEN || out.len() != ciphertext_and_tag.len() - TAG_LEN {
        return Err(());
    }
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = counter_nonce(counter);
    let (ct, tag_bytes) = ciphertext_and_tag.split_at(out.len());
    out.copy_from_slice(ct);
    let tag = Tag::from_slice(tag_bytes);
    if cipher
        .decrypt_in_place_detached(&nonce, aad, out, tag)
        .is_err()
    {
        out.zeroize();
        return Err(());
    }
    Ok(())
}

pub(crate) fn xaead_encrypt_detached(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
    out: &mut [u8],
) {
    debug_assert_eq!(out.len(), plaintext.len() + TAG_LEN);
    let cipher = XChaCha20Poly1305::new(key.into());
    let xnonce = XNonce::from_slice(nonce);
    out[..plaintext.len()].copy_from_slice(plaintext);
    let tag = cipher
        .encrypt_in_place_detached(xnonce, aad, &mut out[..plaintext.len()])
        .expect("XChaCha20Poly1305 encryption with valid buffer");
    out[plaintext.len()..].copy_from_slice(&tag);
}

pub(crate) fn xaead_decrypt_detached(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
    out: &mut [u8],
) -> Result<(), ()> {
    if ciphertext_and_tag.len() < TAG_LEN || out.len() != ciphertext_and_tag.len() - TAG_LEN {
        return Err(());
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    let xnonce = XNonce::from_slice(nonce);
    let (ct, tag_bytes) = ciphertext_and_tag.split_at(out.len());
    out.copy_from_slice(ct);
    let tag = Tag::from_slice(tag_bytes);
    if cipher
        .decrypt_in_place_detached(xnonce, aad, out, tag)
        .is_err()
    {
        out.zeroize();
        return Err(());
    }
    Ok(())
}

/// Strictly monotonic TAI64N timestamp generator for WireGuard handshakes.
pub(crate) struct Tai64n {
    last: [u8; TIMESTAMP_LEN],
}

impl Tai64n {
    pub(crate) fn new() -> Self {
        Self {
            last: [0u8; TIMESTAMP_LEN],
        }
    }

    pub(crate) fn now(&mut self) -> [u8; TIMESTAMP_LEN] {
        const TAI64_EPOCH: u64 = 4_611_686_018_427_387_914;
        let duration = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let mut secs = TAI64_EPOCH.wrapping_add(duration.as_secs());
        let mut nanos = duration.subsec_nanos();

        let mut ts = [0u8; TIMESTAMP_LEN];
        ts[..8].copy_from_slice(&secs.to_be_bytes());
        ts[8..12].copy_from_slice(&nanos.to_be_bytes());

        if ts <= self.last {
            secs = u64::from_be_bytes(self.last[..8].try_into().unwrap());
            nanos = u32::from_be_bytes(self.last[8..12].try_into().unwrap());
            if nanos >= 999_999_999 {
                secs = secs.wrapping_add(1);
                nanos = 0;
            } else {
                nanos += 1;
            }
            ts[..8].copy_from_slice(&secs.to_be_bytes());
            ts[8..12].copy_from_slice(&nanos.to_be_bytes());
        }
        self.last = ts;
        ts
    }
}
