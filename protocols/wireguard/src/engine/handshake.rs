//! WireGuard `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` handshake state machine.
use std::time::{Duration, Instant};

use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use super::{
    crypto::{
        aead_decrypt_detached, aead_encrypt_detached, b2s_hash, b2s_keyed_mac_16, dh, kdf1, kdf2,
        kdf3, random_secret, xaead_decrypt_detached, Tai64n, INITIAL_CHAIN_HASH, INITIAL_CHAIN_KEY,
        KEY_LEN, LABEL_COOKIE, LABEL_MAC1, TIMESTAMP_LEN,
    },
    errors::WireGuardError,
    index_table::IndexTable,
    packet::{
        Packet, WgCookieReply, WgHandshakeInit, WgHandshakeResp, HANDSHAKE_INIT_LEN,
        HANDSHAKE_RESP_LEN, TYPE_HANDSHAKE_INIT, TYPE_HANDSHAKE_RESP,
    },
    session::Session,
};

const ZERO_PSK: [u8; KEY_LEN] = [0u8; KEY_LEN];

pub(crate) struct HalfHandshake {
    pub(crate) peer_static_public: [u8; 32],
}

/// Parse an incoming Handshake Initiation anonymously to identify the peer's
/// static public key for multi-peer inbound demuxing.
pub(crate) fn parse_handshake_anon(
    static_private: &StaticSecret,
    static_public: &PublicKey,
    init: &WgHandshakeInit,
) -> Result<HalfHandshake, WireGuardError> {
    let mut c = Zeroizing::new(INITIAL_CHAIN_KEY);
    let mut h = b2s_hash(&INITIAL_CHAIN_HASH, static_public.as_bytes());

    let e_pub_bytes = init.unencrypted_ephemeral();
    let e_pub = PublicKey::from(*e_pub_bytes);
    c = kdf1(&c, e_pub_bytes);
    h = b2s_hash(&h, e_pub_bytes);

    let shared = dh(static_private, &e_pub).ok_or(WireGuardError::InvalidKey)?;
    let (next_c, k) = kdf2(&c, &*shared);
    let _ = next_c;

    let mut peer_static_public = [0u8; 32];
    aead_decrypt_detached(&k, 0, &h, init.encrypted_static(), &mut peer_static_public)
        .map_err(|()| WireGuardError::InvalidAeadTag)?;

    Ok(HalfHandshake { peer_static_public })
}

struct InitiatorState {
    local_index: u32,
    ephemeral_private: StaticSecret,
    chaining_key: Zeroizing<[u8; KEY_LEN]>,
    hash: [u8; KEY_LEN],
    sent_at: Option<Instant>,
}

pub(crate) struct Handshake {
    static_private: StaticSecret,
    static_public: PublicKey,
    peer_static_public: PublicKey,
    static_shared: Zeroizing<[u8; KEY_LEN]>,
    preshared_key: Zeroizing<[u8; KEY_LEN]>,
    peer_mac1_key: [u8; KEY_LEN],
    peer_cookie_key: [u8; KEY_LEN],
    index_table: IndexTable,
    tai64n: Tai64n,
    last_peer_timestamp: [u8; TIMESTAMP_LEN],
    last_sent_mac1: Option<[u8; 16]>,
    cookie: Option<Zeroizing<[u8; 16]>>,
    initiator: Option<InitiatorState>,
    expired: bool,
    last_handshake_completed: Option<Instant>,
}

impl Handshake {
    pub(crate) fn new(
        static_private: StaticSecret,
        peer_static_public: PublicKey,
        preshared_key: Option<[u8; KEY_LEN]>,
        index_table: IndexTable,
    ) -> Result<Self, WireGuardError> {
        let static_public = PublicKey::from(&static_private);
        let static_shared =
            dh(&static_private, &peer_static_public).ok_or(WireGuardError::InvalidKey)?;
        let peer_mac1_key = b2s_hash(LABEL_MAC1, peer_static_public.as_bytes());
        let peer_cookie_key = b2s_hash(LABEL_COOKIE, peer_static_public.as_bytes());
        Ok(Self {
            static_private,
            static_public,
            peer_static_public,
            static_shared,
            preshared_key: Zeroizing::new(preshared_key.unwrap_or(ZERO_PSK)),
            peer_mac1_key,
            peer_cookie_key,
            index_table,
            tai64n: Tai64n::new(),
            last_peer_timestamp: [0u8; TIMESTAMP_LEN],
            last_sent_mac1: None,
            cookie: None,
            initiator: None,
            expired: false,
            last_handshake_completed: None,
        })
    }

    pub(crate) fn is_expired(&self) -> bool {
        self.expired
    }

    pub(crate) fn set_expired(&mut self) {
        self.expired = true;
        self.initiator = None;
    }

    pub(crate) fn clear_expired(&mut self) {
        self.expired = false;
    }

    pub(crate) fn disarm_initiator_timer(&mut self) {
        if let Some(state) = &mut self.initiator {
            state.sent_at = None;
        }
    }

    pub(crate) fn timer(&self) -> Option<Instant> {
        self.initiator.as_ref().and_then(|state| state.sent_at)
    }

    pub(crate) fn has_cookie(&self) -> bool {
        self.cookie.is_some()
    }

    pub(crate) fn clear_cookie(&mut self) {
        self.cookie = None;
    }

    pub(crate) fn time_since_last_handshake(&self) -> Option<Duration> {
        self.last_handshake_completed.map(|at| at.elapsed())
    }

    #[cfg(test)]
    pub(crate) fn advance_clock_for_test(&mut self, delta: Duration) {
        if let Some(state) = &mut self.initiator {
            if let Some(sent_at) = &mut state.sent_at {
                *sent_at = sent_at.checked_sub(delta).unwrap_or(*sent_at);
            }
        }
        if let Some(completed) = &mut self.last_handshake_completed {
            *completed = completed.checked_sub(delta).unwrap_or(*completed);
        }
    }

    pub(crate) fn format_handshake_initiation(
        &mut self,
        control: Option<Packet>,
    ) -> Result<WgHandshakeInit, WireGuardError> {
        self.format_handshake_initiation_mode(control, true)
    }

    pub(crate) fn format_handshake_initiation_preserving_expired(
        &mut self,
        control: Option<Packet>,
    ) -> Result<WgHandshakeInit, WireGuardError> {
        self.format_handshake_initiation_mode(control, false)
    }

    fn format_handshake_initiation_mode(
        &mut self,
        control: Option<Packet>,
        clear_expired: bool,
    ) -> Result<WgHandshakeInit, WireGuardError> {
        if clear_expired {
            self.expired = false;
        }
        let local_index = self.index_table.next_index();
        let ephemeral_private = random_secret();
        let ephemeral_public = PublicKey::from(&ephemeral_private);

        let mut c = Zeroizing::new(INITIAL_CHAIN_KEY);
        let mut h = b2s_hash(&INITIAL_CHAIN_HASH, self.peer_static_public.as_bytes());

        c = kdf1(&c, ephemeral_public.as_bytes());
        h = b2s_hash(&h, ephemeral_public.as_bytes());

        let es =
            dh(&ephemeral_private, &self.peer_static_public).ok_or(WireGuardError::InvalidKey)?;
        let (next_c, k) = kdf2(&c, &*es);
        c = next_c;

        let mut packet = match control {
            Some(mut p) if p.len() >= HANDSHAKE_INIT_LEN => {
                p.truncate(HANDSHAKE_INIT_LEN);
                p
            }
            _ => Packet::from_bytes(bytes::BytesMut::zeroed(HANDSHAKE_INIT_LEN)),
        };

        packet.buf[0..4].copy_from_slice(&TYPE_HANDSHAKE_INIT.to_le_bytes());
        packet.buf[4..8].copy_from_slice(&local_index.to_le_bytes());
        packet.buf[8..40].copy_from_slice(ephemeral_public.as_bytes());

        aead_encrypt_detached(
            &k,
            0,
            &h,
            self.static_public.as_bytes(),
            &mut packet.buf[40..88],
        );
        h = b2s_hash(&h, &packet.buf[40..88]);

        let (next_c, k) = kdf2(&c, &*self.static_shared);
        c = next_c;

        let timestamp = self.tai64n.now();
        aead_encrypt_detached(&k, 0, &h, &timestamp, &mut packet.buf[88..116]);
        h = b2s_hash(&h, &packet.buf[88..116]);

        let mac1 = b2s_keyed_mac_16(&self.peer_mac1_key, &packet.buf[..116]);
        packet.buf[116..132].copy_from_slice(&mac1);
        if let Some(cookie) = &self.cookie {
            let mac2 = b2s_keyed_mac_16(&**cookie, &packet.buf[..132]);
            packet.buf[132..148].copy_from_slice(&mac2);
        } else {
            packet.buf[132..148].fill(0);
        }

        self.last_sent_mac1 = Some(mac1);
        self.initiator = Some(InitiatorState {
            local_index,
            ephemeral_private,
            chaining_key: c,
            hash: h,
            sent_at: Some(Instant::now()),
        });

        Ok(WgHandshakeInit(packet))
    }

    pub(crate) fn receive_handshake_initiation(
        &mut self,
        init: &WgHandshakeInit,
        control: &mut Option<Packet>,
    ) -> Result<(WgHandshakeResp, Session), WireGuardError> {
        let mut c = Zeroizing::new(INITIAL_CHAIN_KEY);
        let mut h = b2s_hash(&INITIAL_CHAIN_HASH, self.static_public.as_bytes());

        let peer_ephemeral_bytes = init.unencrypted_ephemeral();
        let peer_ephemeral = PublicKey::from(*peer_ephemeral_bytes);
        c = kdf1(&c, peer_ephemeral_bytes);
        h = b2s_hash(&h, peer_ephemeral_bytes);

        let se = dh(&self.static_private, &peer_ephemeral).ok_or(WireGuardError::InvalidKey)?;
        let (next_c, k) = kdf2(&c, &*se);
        c = next_c;

        let mut peer_static = [0u8; 32];
        aead_decrypt_detached(&k, 0, &h, init.encrypted_static(), &mut peer_static)
            .map_err(|()| WireGuardError::InvalidAeadTag)?;
        if &peer_static != self.peer_static_public.as_bytes() {
            return Err(WireGuardError::WrongKey);
        }
        h = b2s_hash(&h, init.encrypted_static());

        let (next_c, k) = kdf2(&c, &*self.static_shared);
        c = next_c;

        let mut timestamp = [0u8; TIMESTAMP_LEN];
        aead_decrypt_detached(&k, 0, &h, init.encrypted_timestamp(), &mut timestamp)
            .map_err(|()| WireGuardError::InvalidAeadTag)?;
        if timestamp <= self.last_peer_timestamp {
            return Err(WireGuardError::WrongTai64nTimestamp);
        }
        h = b2s_hash(&h, init.encrypted_timestamp());
        self.last_peer_timestamp = timestamp;
        self.expired = false;

        // Build HandshakeResp
        let local_index = self.index_table.next_index();
        let remote_index = init.sender_idx();
        let ephemeral_private = random_secret();
        let ephemeral_public = PublicKey::from(&ephemeral_private);

        c = kdf1(&c, ephemeral_public.as_bytes());
        h = b2s_hash(&h, ephemeral_public.as_bytes());

        let ee = dh(&ephemeral_private, &peer_ephemeral).ok_or(WireGuardError::InvalidKey)?;
        c = kdf1(&c, &*ee);

        let es =
            dh(&ephemeral_private, &self.peer_static_public).ok_or(WireGuardError::InvalidKey)?;
        c = kdf1(&c, &*es);

        let (next_c, tau, k) = kdf3(&c, &*self.preshared_key);
        c = next_c;
        h = b2s_hash(&h, &*tau);

        let mut packet = match control.take() {
            Some(mut p) if p.len() >= HANDSHAKE_RESP_LEN => {
                p.truncate(HANDSHAKE_RESP_LEN);
                p
            }
            other => {
                *control = other;
                Packet::from_bytes(bytes::BytesMut::zeroed(HANDSHAKE_RESP_LEN))
            }
        };

        packet.buf[0..4].copy_from_slice(&TYPE_HANDSHAKE_RESP.to_le_bytes());
        packet.buf[4..8].copy_from_slice(&local_index.to_le_bytes());
        packet.buf[8..12].copy_from_slice(&remote_index.to_le_bytes());
        packet.buf[12..44].copy_from_slice(ephemeral_public.as_bytes());

        aead_encrypt_detached(&k, 0, &h, &[], &mut packet.buf[44..60]);

        let mac1 = b2s_keyed_mac_16(&self.peer_mac1_key, &packet.buf[..60]);
        packet.buf[60..76].copy_from_slice(&mac1);
        if let Some(cookie) = &self.cookie {
            let mac2 = b2s_keyed_mac_16(&**cookie, &packet.buf[..76]);
            packet.buf[76..92].copy_from_slice(&mac2);
        } else {
            packet.buf[76..92].fill(0);
        }
        self.last_sent_mac1 = Some(mac1);

        // Responder transport keys: (T_recv, T_send) = KDF2(C, empty)
        let (recv_key, send_key) = kdf2(&c, &[]);
        let session = Session::new(local_index, remote_index, *send_key, *recv_key);
        self.last_handshake_completed = Some(Instant::now());

        Ok((WgHandshakeResp(packet), session))
    }

    pub(crate) fn receive_handshake_response(
        &mut self,
        resp: &WgHandshakeResp,
    ) -> Result<Session, WireGuardError> {
        let Some(state) = &self.initiator else {
            return Err(WireGuardError::UnexpectedPacket);
        };
        if resp.receiver_idx() != state.local_index {
            return Err(WireGuardError::WrongIndex);
        }

        let peer_ephemeral_bytes = resp.unencrypted_ephemeral();
        let peer_ephemeral = PublicKey::from(*peer_ephemeral_bytes);

        let mut c = kdf1(&state.chaining_key, peer_ephemeral_bytes);
        let mut h = b2s_hash(&state.hash, peer_ephemeral_bytes);

        let ee = dh(&state.ephemeral_private, &peer_ephemeral).ok_or(WireGuardError::InvalidKey)?;
        c = kdf1(&c, &*ee);

        let se = dh(&self.static_private, &peer_ephemeral).ok_or(WireGuardError::InvalidKey)?;
        c = kdf1(&c, &*se);

        let (next_c, tau, k) = kdf3(&c, &*self.preshared_key);
        c = next_c;
        h = b2s_hash(&h, &*tau);

        aead_decrypt_detached(&k, 0, &h, resp.encrypted_nothing(), &mut [])
            .map_err(|()| WireGuardError::InvalidAeadTag)?;

        // Initiator transport keys: (T_send, T_recv) = KDF2(C, empty)
        let (send_key, recv_key) = kdf2(&c, &[]);
        let local_index = state.local_index;
        let remote_index = resp.sender_idx();

        self.initiator = None;
        self.expired = false;
        self.last_handshake_completed = Some(Instant::now());

        Ok(Session::new(
            local_index,
            remote_index,
            *send_key,
            *recv_key,
        ))
    }

    pub(crate) fn receive_cookie_reply(
        &mut self,
        reply: &WgCookieReply,
    ) -> Result<(), WireGuardError> {
        let Some(last_mac1) = self.last_sent_mac1 else {
            return Err(WireGuardError::UnexpectedPacket);
        };
        if let Some(state) = &self.initiator {
            if reply.receiver_idx() != state.local_index {
                return Err(WireGuardError::WrongIndex);
            }
        }
        let mut cookie = Zeroizing::new([0u8; 16]);
        xaead_decrypt_detached(
            &self.peer_cookie_key,
            reply.nonce(),
            &last_mac1,
            reply.encrypted_cookie(),
            &mut *cookie,
        )
        .map_err(|()| {
            cookie.zeroize();
            WireGuardError::InvalidAeadTag
        })?;
        self.cookie = Some(cookie);
        Ok(())
    }
}
