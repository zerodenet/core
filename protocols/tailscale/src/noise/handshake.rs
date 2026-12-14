//! Tailscale ts2021 Noise IK handshake state machine and AEAD cipher state.
//!
//! Implements `Noise_IK_25519_ChaChaPoly_BLAKE2s` with Tailscale's prologue
//! (`"Tailscale Control Protocol v<version>"`) and big-endian transport nonces
//! (`00 00 00 00 || u64_BE(counter)`).

use core::fmt;

use blake2::{Blake2s256, Digest};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use hmac::{Mac, SimpleHmac};
use zeroize::Zeroize;

use crate::key::{MachinePrivate, MachinePublic};

use super::{
    NoiseError, HEADER_LEN, INITIATION_LEN, MSG_ERROR, MSG_INITIATION, MSG_RESPONSE, PROTOCOL_NAME,
    RESPONSE_LEN,
};

const TAG_LEN: usize = 16;
const INITIATION_PAYLOAD_LEN: usize = 96;
const RESPONSE_PAYLOAD_LEN: usize = 48;

type HmacBlake2s = SimpleHmac<Blake2s256>;

fn blake2s(data: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2s256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn mix_hash(h: &mut [u8; 32], data: &[u8]) {
    let mut hasher = Blake2s256::new();
    hasher.update(*h);
    hasher.update(data);
    *h = hasher.finalize().into();
}

fn hmac_blake2s(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac =
        <HmacBlake2s as Mac>::new_from_slice(key).expect("HMAC accepts arbitrary key sizes");
    for part in parts {
        mac.update(part);
    }
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// RFC 5869 HKDF over HMAC-BLAKE2s with empty info and 64-byte output `(ck, k)`.
fn hkdf2(ck: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut prk = hmac_blake2s(ck, &[ikm]);
    let t1 = hmac_blake2s(&prk, &[&[1u8]]);
    let t2 = hmac_blake2s(&prk, &[&t1, &[2u8]]);
    prk.zeroize();
    (t1, t2)
}

fn is_all_zero(bytes: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

fn handshake_seal(key: &[u8; 32], ad: &[u8], plaintext: &[u8], out: &mut [u8]) {
    debug_assert_eq!(out.len(), plaintext.len() + TAG_LEN);
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = Nonce::default();
    let (ct, tag_slot) = out.split_at_mut(plaintext.len());
    ct.copy_from_slice(plaintext);
    let tag = cipher
        .encrypt_in_place_detached(&nonce, ad, ct)
        .expect("handshake ChaCha20-Poly1305 encryption cannot fail for small inputs");
    tag_slot.copy_from_slice(tag.as_slice());
}

fn handshake_open(
    key: &[u8; 32],
    ad: &[u8],
    ciphertext_and_tag: &[u8],
    out_plain: &mut [u8],
) -> Result<(), NoiseError> {
    if ciphertext_and_tag.len() != out_plain.len() + TAG_LEN {
        return Err(NoiseError::InvalidFrame(
            "handshake ciphertext length mismatch",
        ));
    }
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = Nonce::default();
    let (ct, tag_bytes) = ciphertext_and_tag.split_at(out_plain.len());
    out_plain.copy_from_slice(ct);
    let tag = Tag::from_slice(tag_bytes);
    cipher
        .decrypt_in_place_detached(&nonce, ad, out_plain, tag)
        .map_err(|_| NoiseError::AuthFailed)
}

fn transport_nonce(counter: u64) -> Result<Nonce, NoiseError> {
    if counter == u64::MAX {
        return Err(NoiseError::NonceOverflow);
    }
    let mut bytes = [0u8; 12];
    bytes[4..12].copy_from_slice(&counter.to_be_bytes());
    Ok(Nonce::from(bytes))
}

fn init_handshake_state(version: u16, control_pub: &MachinePublic) -> ([u8; 32], [u8; 32]) {
    let mut h = blake2s(PROTOCOL_NAME);
    let ck = h;
    let prologue = format!("Tailscale Control Protocol v{version}");
    mix_hash(&mut h, prologue.as_bytes());
    mix_hash(&mut h, control_pub.as_bytes());
    (ck, h)
}

/// Bidirectional Noise transport cipher state using big-endian 64-bit counters.
pub struct NoiseCipherState {
    tx_cipher: ChaCha20Poly1305,
    tx_counter: u64,
    rx_cipher: ChaCha20Poly1305,
    rx_counter: u64,
}

impl fmt::Debug for NoiseCipherState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseCipherState")
            .field("tx_counter", &self.tx_counter)
            .field("rx_counter", &self.rx_counter)
            .finish_non_exhaustive()
    }
}

impl NoiseCipherState {
    /// Creates a transport cipher state from directional 32-byte AEAD keys.
    pub fn from_keys(mut tx_key: [u8; 32], mut rx_key: [u8; 32]) -> Self {
        let tx_cipher = ChaCha20Poly1305::new((&tx_key).into());
        let rx_cipher = ChaCha20Poly1305::new((&rx_key).into());
        tx_key.zeroize();
        rx_key.zeroize();
        Self {
            tx_cipher,
            tx_counter: 0,
            rx_cipher,
            rx_counter: 0,
        }
    }

    /// Creates a transport cipher state with explicit starting counters.
    pub fn from_keys_with_counters(
        tx_key: [u8; 32],
        rx_key: [u8; 32],
        tx_counter: u64,
        rx_counter: u64,
    ) -> Self {
        let mut state = Self::from_keys(tx_key, rx_key);
        state.tx_counter = tx_counter;
        state.rx_counter = rx_counter;
        state
    }

    /// Current outbound counter value (next nonce to be used).
    pub fn tx_counter(&self) -> u64 {
        self.tx_counter
    }

    /// Current inbound counter value (next nonce expected).
    pub fn rx_counter(&self) -> u64 {
        self.rx_counter
    }

    /// Encrypts `plaintext` into `dst` (which must have length `plaintext.len() + 16`).
    pub fn encrypt_record(&mut self, plaintext: &[u8], dst: &mut [u8]) -> Result<(), NoiseError> {
        if dst.len() != plaintext.len() + TAG_LEN {
            return Err(NoiseError::InvalidFrame(
                "encrypt output buffer length mismatch",
            ));
        }
        let nonce = transport_nonce(self.tx_counter)?;
        let (ct, tag_slot) = dst.split_at_mut(plaintext.len());
        ct.copy_from_slice(plaintext);
        let tag = self
            .tx_cipher
            .encrypt_in_place_detached(&nonce, &[], ct)
            .map_err(|_| NoiseError::AuthFailed)?;
        tag_slot.copy_from_slice(tag.as_slice());
        self.tx_counter += 1;
        Ok(())
    }

    /// Decrypts a ciphertext+tag buffer in place, returning the plaintext length.
    pub fn decrypt_record_in_place(&mut self, buf: &mut [u8]) -> Result<usize, NoiseError> {
        if buf.len() < TAG_LEN {
            return Err(NoiseError::InvalidFrame(
                "transport record shorter than AEAD tag",
            ));
        }
        let nonce = transport_nonce(self.rx_counter)?;
        let plain_len = buf.len() - TAG_LEN;
        let (ct, tag_bytes) = buf.split_at_mut(plain_len);
        let tag = Tag::from_slice(tag_bytes);
        self.rx_cipher
            .decrypt_in_place_detached(&nonce, &[], ct, tag)
            .map_err(|_| NoiseError::AuthFailed)?;
        self.rx_counter += 1;
        Ok(plain_len)
    }
}

/// Client-side Noise IK handshake state awaiting the server's 51-byte response.
pub struct NoiseInitiator {
    ck: [u8; 32],
    h: [u8; 32],
    ephemeral_priv: MachinePrivate,
    machine_priv: MachinePrivate,
}

impl Drop for NoiseInitiator {
    fn drop(&mut self) {
        self.ck.zeroize();
        self.h.zeroize();
    }
}

impl NoiseInitiator {
    /// Generates a fresh ephemeral key and produces the 101-byte initiation message.
    pub fn new(
        version: u16,
        machine_priv: &MachinePrivate,
        control_pub: MachinePublic,
    ) -> (Self, [u8; INITIATION_LEN]) {
        let ephemeral = MachinePrivate::generate();
        Self::new_with_ephemeral(version, machine_priv, ephemeral, control_pub)
    }

    /// Builds an initiation message using a caller-supplied ephemeral key (for test vectors).
    pub fn new_with_ephemeral(
        version: u16,
        machine_priv: &MachinePrivate,
        ephemeral_priv: MachinePrivate,
        control_pub: MachinePublic,
    ) -> (Self, [u8; INITIATION_LEN]) {
        let (mut ck, mut h) = init_handshake_state(version, &control_pub);
        let e_pub = ephemeral_priv.public();
        mix_hash(&mut h, e_pub.as_bytes());

        // es
        let mut dh_es = ephemeral_priv.shared_secret(control_pub.as_bytes());
        let (next_ck, mut k1) = hkdf2(&ck, &dh_es);
        dh_es.zeroize();
        ck = next_ck;

        // c1 = AEAD(k1, 0, ad=h, machine_pub)
        let mut c1 = [0u8; 48];
        handshake_seal(&k1, &h, machine_priv.public().as_bytes(), &mut c1);
        k1.zeroize();
        mix_hash(&mut h, &c1);

        // ss
        let mut dh_ss = machine_priv.shared_secret(control_pub.as_bytes());
        let (next_ck, mut k2) = hkdf2(&ck, &dh_ss);
        dh_ss.zeroize();
        ck = next_ck;

        // tag = AEAD(k2, 0, ad=h, "")
        let mut tag = [0u8; TAG_LEN];
        handshake_seal(&k2, &h, &[], &mut tag);
        k2.zeroize();
        mix_hash(&mut h, &tag);

        let mut msg = [0u8; INITIATION_LEN];
        msg[0..2].copy_from_slice(&version.to_be_bytes());
        msg[2] = MSG_INITIATION;
        msg[3..5].copy_from_slice(&(INITIATION_PAYLOAD_LEN as u16).to_be_bytes());
        msg[5..37].copy_from_slice(e_pub.as_bytes());
        msg[37..85].copy_from_slice(&c1);
        msg[85..101].copy_from_slice(&tag);

        let state = Self {
            ck,
            h,
            ephemeral_priv,
            machine_priv: machine_priv.clone(),
        };
        (state, msg)
    }

    /// Processes the server response frame (`0x02` response or `0x03` error).
    pub fn complete_response(mut self, response: &[u8]) -> Result<NoiseCipherState, NoiseError> {
        if response.len() < HEADER_LEN {
            return Err(NoiseError::InvalidFrame(
                "response frame shorter than 3-byte header",
            ));
        }
        let msg_type = response[0];
        let payload_len = u16::from_be_bytes([response[1], response[2]]) as usize;
        if response.len() != HEADER_LEN + payload_len {
            return Err(NoiseError::InvalidFrame(
                "response frame length does not match header",
            ));
        }
        if msg_type == MSG_ERROR {
            let text = String::from_utf8_lossy(&response[HEADER_LEN..]).into_owned();
            return Err(NoiseError::RemoteError(text));
        }
        if msg_type != MSG_RESPONSE {
            return Err(NoiseError::UnexpectedMessageType(msg_type));
        }
        if payload_len != RESPONSE_PAYLOAD_LEN {
            return Err(NoiseError::InvalidFrame(
                "response payload must be 48 bytes",
            ));
        }

        let mut re = [0u8; 32];
        re.copy_from_slice(&response[3..35]);
        let resp_tag = &response[35..RESPONSE_LEN];

        mix_hash(&mut self.h, &re);

        // ee (k discarded)
        let mut dh_ee = self.ephemeral_priv.shared_secret(&re);
        if is_all_zero(&dh_ee) {
            return Err(NoiseError::LowOrderKey);
        }
        let (next_ck, mut discarded_k) = hkdf2(&self.ck, &dh_ee);
        dh_ee.zeroize();
        discarded_k.zeroize();
        self.ck = next_ck;

        // se
        let mut dh_se = self.machine_priv.shared_secret(&re);
        if is_all_zero(&dh_se) {
            return Err(NoiseError::LowOrderKey);
        }
        let (next_ck, mut k) = hkdf2(&self.ck, &dh_se);
        dh_se.zeroize();
        self.ck = next_ck;

        let open_res = handshake_open(&k, &self.h, resp_tag, &mut []);
        k.zeroize();
        open_res?;
        mix_hash(&mut self.h, resp_tag);

        let (k1, k2) = hkdf2(&self.ck, &[]);
        // Initiator: TX = k1, RX = k2.
        Ok(NoiseCipherState::from_keys(k1, k2))
    }
}

/// Server-side Noise IK responder (used by loopback tests and mock control servers).
pub struct NoiseResponder;

impl NoiseResponder {
    /// Accepts a 101-byte client initiation using a freshly generated server ephemeral key.
    pub fn accept_initiation(
        control_priv: &MachinePrivate,
        init: &[u8],
    ) -> Result<(u16, MachinePublic, [u8; RESPONSE_LEN], NoiseCipherState), NoiseError> {
        let ephemeral = MachinePrivate::generate();
        Self::accept_initiation_with_ephemeral(control_priv, &ephemeral, init)
    }

    /// Accepts a 101-byte client initiation using a caller-supplied server ephemeral key.
    pub fn accept_initiation_with_ephemeral(
        control_priv: &MachinePrivate,
        ephemeral_priv: &MachinePrivate,
        init: &[u8],
    ) -> Result<(u16, MachinePublic, [u8; RESPONSE_LEN], NoiseCipherState), NoiseError> {
        if init.len() != INITIATION_LEN {
            return Err(NoiseError::InvalidFrame(
                "initiation message must be 101 bytes",
            ));
        }
        let version = u16::from_be_bytes([init[0], init[1]]);
        if init[2] != MSG_INITIATION {
            return Err(NoiseError::UnexpectedMessageType(init[2]));
        }
        let payload_len = u16::from_be_bytes([init[3], init[4]]) as usize;
        if payload_len != INITIATION_PAYLOAD_LEN {
            return Err(NoiseError::InvalidFrame(
                "initiation payload must be 96 bytes",
            ));
        }

        let mut client_e = [0u8; 32];
        client_e.copy_from_slice(&init[5..37]);
        let c1 = &init[37..85];
        let client_tag = &init[85..101];

        let (mut ck, mut h) = init_handshake_state(version, &control_priv.public());
        mix_hash(&mut h, &client_e);

        // es
        let mut dh_es = control_priv.shared_secret(&client_e);
        if is_all_zero(&dh_es) {
            return Err(NoiseError::LowOrderKey);
        }
        let (next_ck, mut k1) = hkdf2(&ck, &dh_es);
        dh_es.zeroize();
        ck = next_ck;

        let mut client_static = [0u8; 32];
        let open_s = handshake_open(&k1, &h, c1, &mut client_static);
        k1.zeroize();
        open_s?;
        mix_hash(&mut h, c1);

        // ss
        let mut dh_ss = control_priv.shared_secret(&client_static);
        if is_all_zero(&dh_ss) {
            return Err(NoiseError::LowOrderKey);
        }
        let (next_ck, mut k2) = hkdf2(&ck, &dh_ss);
        dh_ss.zeroize();
        ck = next_ck;

        let open_tag = handshake_open(&k2, &h, client_tag, &mut []);
        k2.zeroize();
        open_tag?;
        mix_hash(&mut h, client_tag);

        // Server response: -> e, ee, se
        let server_e_pub = ephemeral_priv.public();
        mix_hash(&mut h, server_e_pub.as_bytes());

        let mut dh_ee = ephemeral_priv.shared_secret(&client_e);
        if is_all_zero(&dh_ee) {
            return Err(NoiseError::LowOrderKey);
        }
        let (next_ck, mut discarded_k) = hkdf2(&ck, &dh_ee);
        dh_ee.zeroize();
        discarded_k.zeroize();
        ck = next_ck;

        let mut dh_se = ephemeral_priv.shared_secret(&client_static);
        if is_all_zero(&dh_se) {
            return Err(NoiseError::LowOrderKey);
        }
        let (next_ck, mut k3) = hkdf2(&ck, &dh_se);
        dh_se.zeroize();
        ck = next_ck;

        let mut resp_tag = [0u8; TAG_LEN];
        handshake_seal(&k3, &h, &[], &mut resp_tag);
        k3.zeroize();
        mix_hash(&mut h, &resp_tag);

        let mut resp = [0u8; RESPONSE_LEN];
        resp[0] = MSG_RESPONSE;
        resp[1..3].copy_from_slice(&(RESPONSE_PAYLOAD_LEN as u16).to_be_bytes());
        resp[3..35].copy_from_slice(server_e_pub.as_bytes());
        resp[35..RESPONSE_LEN].copy_from_slice(&resp_tag);

        let (k_c2s, k_s2c) = hkdf2(&ck, &[]);
        ck.zeroize();

        // Responder: TX = k2 (s2c), RX = k1 (c2s).
        let cipher = NoiseCipherState::from_keys(k_s2c, k_c2s);
        Ok((
            version,
            MachinePublic::from_bytes(client_static),
            resp,
            cipher,
        ))
    }
}
