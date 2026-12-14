//! ShadowTLS v3 cryptography: rolling HMAC-SHA1 tags and decoy record XOR masking.

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Truncated HMAC-SHA1 tag size in bytes (ShadowTLS v3).
pub const HMAC_SIZE: usize = 4;

/// Maximum TLS ApplicationData record payload size (16 KiB).
pub const MAX_TLS_RECORD_PAYLOAD: usize = 16_384;

/// Maximum plaintext bytes per ShadowTLS v3 ApplicationData record (`16384 - 4`).
pub const MAX_PLAIN_CHUNK: usize = MAX_TLS_RECORD_PAYLOAD - HMAC_SIZE;

type HmacSha1 = Hmac<Sha1>;

/// Rolling HMAC-SHA1 engine used by ShadowTLS v3 (`ihciah/shadow-tls` v0.2.25).
#[derive(Clone)]
pub struct HmacEngine {
    inner: Box<HmacSha1>,
}

impl std::fmt::Debug for HmacEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HmacEngine").finish_non_exhaustive()
    }
}

impl HmacEngine {
    /// Initializes an HMAC-SHA1 engine keyed with `password`, feeding each
    /// slice in `init_data` sequentially.
    pub fn new(password: &[u8], init_data: &[&[u8]]) -> Self {
        let mut inner =
            Box::new(HmacSha1::new_from_slice(password).expect("HMAC accepts keys of any length"));
        for chunk in init_data {
            inner.update(chunk);
        }
        Self { inner }
    }

    /// Feeds additional bytes into the rolling HMAC state.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Computes the 4-byte truncated tag by cloning the current rolling state.
    pub fn finalize_tag(&self) -> [u8; HMAC_SIZE] {
        let digest = self.inner.clone().finalize().into_bytes();
        let mut tag = [0u8; HMAC_SIZE];
        tag.copy_from_slice(&digest[..HMAC_SIZE]);
        tag
    }

    /// Constant-time comparison against the current 4-byte tag.
    pub fn verify_tag(&self, tag: &[u8]) -> bool {
        if tag.len() != HMAC_SIZE {
            return false;
        }
        let expected = self.finalize_tag();
        bool::from(tag.ct_eq(&expected))
    }

    /// Advances the rolling HMAC over `payload`, computes the 4-byte tag, and
    /// chains the tag itself into the rolling state.
    pub fn sign_and_advance(&mut self, payload: &[u8]) -> [u8; HMAC_SIZE] {
        self.update(payload);
        let tag = self.finalize_tag();
        self.update(&tag);
        tag
    }

    /// Atomically verifies `(tag, payload)` against a cloned rolling state.
    /// Only advances `self` if `tag` matches in constant time.
    pub fn verify_and_advance(&mut self, tag: &[u8], payload: &[u8]) -> bool {
        if tag.len() != HMAC_SIZE {
            return false;
        }
        let mut next = self.clone();
        next.update(payload);
        let expected = next.finalize_tag();
        if bool::from(tag.ct_eq(&expected)) {
            next.update(&expected);
            *self = next;
            true
        } else {
            false
        }
    }

    /// Returns the full 20-byte SHA-1 HMAC digest of the current state.
    pub fn to_xor_key(&self) -> [u8; 20] {
        let digest = self.inner.clone().finalize().into_bytes();
        let mut key = [0u8; 20];
        key.copy_from_slice(&digest);
        key
    }
}

/// Derives the 32-byte XOR mask `SHA-256(password || server_random)` used for
/// masking decoy TLS 1.3 `0x17` handshake records.
pub fn derive_xor_key(password: &[u8], server_random: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(password);
    hasher.update(server_random);
    hasher.finalize().into()
}

/// Applies repeating XOR masking in place using `key_stream`.
pub fn xor_slice(data: &mut [u8], key_stream: &[u8]) {
    if key_stream.is_empty() {
        return;
    }
    for (byte, key_byte) in data.iter_mut().zip(key_stream.iter().cycle()) {
        *byte ^= *key_byte;
    }
}

/// Per-connection ShadowTLS v3 rolling HMAC contexts and decoy XOR key derived
/// from `(password, ServerHello.random)`.
#[derive(Clone, Debug)]
pub struct SessionKeys {
    /// Rolling HMAC for authenticating decoy server `0x17` handshake records.
    pub hmac_sr: HmacEngine,
    /// Rolling HMAC for Client -> Server authenticated proxy records.
    pub hmac_sr_c: HmacEngine,
    /// Rolling HMAC for Server -> Client authenticated proxy records.
    pub hmac_sr_s: HmacEngine,
    /// 32-byte XOR mask for decoy server `0x17` handshake records.
    pub xor_key: [u8; 32],
}

impl SessionKeys {
    pub fn from_server_random(password: &[u8], server_random: &[u8; 32]) -> Self {
        Self {
            hmac_sr: HmacEngine::new(password, &[server_random]),
            hmac_sr_c: HmacEngine::new(password, &[server_random, b"C"]),
            hmac_sr_s: HmacEngine::new(password, &[server_random, b"S"]),
            xor_key: derive_xor_key(password, server_random),
        }
    }
}

/// Masks a decoy server `0x17` record body (`XOR` + prepend 4-byte `hmac_sr` tag).
pub fn transform_decoy_app_data(
    payload: &[u8],
    xor_key: &[u8],
    hmac_sr: &mut HmacEngine,
) -> Vec<u8> {
    let mut xored = payload.to_vec();
    xor_slice(&mut xored, xor_key);
    let tag = hmac_sr.sign_and_advance(&xored);
    let mut out = Vec::with_capacity(HMAC_SIZE + xored.len());
    out.extend_from_slice(&tag);
    out.extend_from_slice(&xored);
    out
}

/// Verifies and unmasks a decoy server `0x17` record body, returning the
/// original TLS 1.3 ciphertext on valid `hmac_sr` tag.
pub fn recover_decoy_app_data(
    record_body: &[u8],
    xor_key: &[u8],
    hmac_sr: &mut HmacEngine,
) -> Option<Vec<u8>> {
    if record_body.len() < HMAC_SIZE {
        return None;
    }
    let (tag, xored) = record_body.split_at(HMAC_SIZE);
    if !hmac_sr.verify_and_advance(tag, xored) {
        return None;
    }
    let mut restored = xored.to_vec();
    xor_slice(&mut restored, xor_key);
    Some(restored)
}
