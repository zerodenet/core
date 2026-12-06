//! WireGuard handshake MAC1/MAC2 verification and stateless cookie rate limiter.
use std::{
    net::SocketAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

use rand::RngCore;
use x25519_dalek::PublicKey;
use zeroize::Zeroizing;

use super::{
    crypto::{
        b2s_hash, b2s_keyed_mac_16, b2s_keyed_mac_16_2, ct_eq_16, xaead_encrypt_detached,
        LABEL_COOKIE, LABEL_MAC1,
    },
    errors::WireGuardError,
    packet::{Packet, WgCookieReply, WgKind, COOKIE_REPLY_LEN, TYPE_COOKIE_REPLY},
    tunn::TunnResult,
};

const COOKIE_SECRET_LIFETIME: Duration = Duration::from_secs(120);

pub(crate) struct RateLimiter {
    mac1_key: [u8; 32],
    cookie_key: [u8; 32],
    limit_per_sec: u64,
    state: Mutex<RateLimiterState>,
}

struct RateLimiterState {
    secret: Zeroizing<[u8; 32]>,
    secret_rotated_at: Instant,
    window_started_at: Instant,
    count: u64,
}

impl RateLimiterState {
    fn reset_window(&mut self, now: Instant) {
        if now.duration_since(self.window_started_at) >= Duration::from_secs(1) {
            self.window_started_at = now;
            self.count = 0;
        }
    }

    fn count_handshake(&mut self, now: Instant) -> u64 {
        self.reset_window(now);
        self.count = self.count.saturating_add(1);
        self.count
    }
}

impl RateLimiter {
    pub(crate) fn new(public_key: &PublicKey, limit_per_sec: u64) -> Self {
        let mac1_key = b2s_hash(LABEL_MAC1, public_key.as_bytes());
        let cookie_key = b2s_hash(LABEL_COOKIE, public_key.as_bytes());
        let mut secret = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(&mut *secret);
        let now = Instant::now();
        Self {
            mac1_key,
            cookie_key,
            limit_per_sec,
            state: Mutex::new(RateLimiterState {
                secret,
                secret_rotated_at: now,
                window_started_at: now,
                count: 0,
            }),
        }
    }

    pub(crate) fn try_reset_count(&self) {
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        state.reset_window(now);
        if now.duration_since(state.secret_rotated_at) >= COOKIE_SECRET_LIFETIME {
            rand::rng().fill_bytes(&mut *state.secret);
            state.secret_rotated_at = now;
        }
    }

    /// Parse and validate MAC1 (and MAC2 when under load) on incoming WireGuard datagrams.
    /// Non-handshake packets pass straight through.
    pub(crate) fn verify_packet(
        &self,
        src_addr: SocketAddr,
        packet: Packet,
    ) -> Result<WgKind, TunnResult> {
        let kind = packet
            .try_into_wg()
            .map_err(|()| TunnResult::Err(WireGuardError::InvalidPacket))?;
        match &kind {
            WgKind::Data(_) | WgKind::CookieReply(_) => Ok(kind),
            WgKind::HandshakeInit(init) => {
                let expected_mac1 = b2s_keyed_mac_16(&self.mac1_key, init.before_mac1());
                if !ct_eq_16(&expected_mac1, init.mac1()) {
                    return Err(TunnResult::Err(WireGuardError::InvalidMac));
                }
                if self.check_load_or_cookie(src_addr, init.before_mac2(), init.mac2()) {
                    Ok(kind)
                } else {
                    let reply = self.make_cookie_reply(src_addr, init.sender_idx(), init.mac1());
                    Err(TunnResult::WriteToNetwork(WgKind::CookieReply(reply)))
                }
            }
            WgKind::HandshakeResp(resp) => {
                let expected_mac1 = b2s_keyed_mac_16(&self.mac1_key, resp.before_mac1());
                if !ct_eq_16(&expected_mac1, resp.mac1()) {
                    return Err(TunnResult::Err(WireGuardError::InvalidMac));
                }
                if self.check_load_or_cookie(src_addr, resp.before_mac2(), resp.mac2()) {
                    Ok(kind)
                } else {
                    let reply = self.make_cookie_reply(src_addr, resp.sender_idx(), resp.mac1());
                    Err(TunnResult::WriteToNetwork(WgKind::CookieReply(reply)))
                }
            }
        }
    }

    fn check_load_or_cookie(
        &self,
        src_addr: SocketAddr,
        before_mac2: &[u8],
        mac2: &[u8; 16],
    ) -> bool {
        let mut state = self.state.lock().unwrap();
        if state.count_handshake(Instant::now()) <= self.limit_per_sec {
            return true;
        }
        let cookie = Self::compute_cookie(&state.secret, src_addr);
        let expected_mac2 = b2s_keyed_mac_16(&cookie, before_mac2);
        ct_eq_16(&expected_mac2, mac2)
    }

    fn make_cookie_reply(
        &self,
        src_addr: SocketAddr,
        receiver_idx: u32,
        mac1: &[u8; 16],
    ) -> WgCookieReply {
        let cookie = {
            let state = self.state.lock().unwrap();
            Self::compute_cookie(&state.secret, src_addr)
        };
        let mut nonce = [0u8; 24];
        rand::rng().fill_bytes(&mut nonce);

        let mut buf = bytes::BytesMut::zeroed(COOKIE_REPLY_LEN);
        buf[0..4].copy_from_slice(&TYPE_COOKIE_REPLY.to_le_bytes());
        buf[4..8].copy_from_slice(&receiver_idx.to_le_bytes());
        buf[8..32].copy_from_slice(&nonce);
        xaead_encrypt_detached(&self.cookie_key, &nonce, mac1, &cookie, &mut buf[32..64]);
        WgCookieReply(Packet::from_bytes(buf))
    }

    fn compute_cookie(secret: &[u8; 32], addr: SocketAddr) -> [u8; 16] {
        let port = addr.port().to_be_bytes();
        match addr {
            SocketAddr::V4(v4) => b2s_keyed_mac_16_2(secret, &v4.ip().octets(), &port),
            SocketAddr::V6(v6) => b2s_keyed_mac_16_2(secret, &v6.ip().octets(), &port),
        }
    }
}

#[cfg(test)]
#[path = "../../tests/runtime/rate_limiter.rs"]
mod tests;
