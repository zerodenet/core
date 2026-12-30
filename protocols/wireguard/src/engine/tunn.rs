//! Core WireGuard peer tunnel (`Tunn`) orchestrating handshake, sessions,
//! prepaid packet queues, deferred replay commitment, and protocol timers.
use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Weak,
    },
    time::{Duration, Instant},
};

use x25519_dalek::{PublicKey, StaticSecret};

use super::{
    errors::WireGuardError,
    handshake::Handshake,
    index_table::IndexTable,
    packet::{Packet, WgData, WgHandshakeInit, WgKind, HANDSHAKE_INIT_LEN},
    rate_limiter::RateLimiter,
    session::{Session, REKEY_AFTER_MESSAGES},
    timers::Timers,
};

pub(crate) const N_SESSIONS: usize = 3;
const MAX_QUEUE_PACKETS: usize = 128;

static NEXT_TUNN_ID: AtomicU64 = AtomicU64::new(1);

pub(crate) enum TunnResult {
    Done,
    Err(#[allow(dead_code)] WireGuardError),
    WriteToNetwork(WgKind),
    WriteToTunnel(Packet),
}

pub(crate) struct PreparedDataCommit {
    tunn_id: u64,
    slot: usize,
    session: Weak<Session>,
    counter: u64,
    plain_len: usize,
}

pub(crate) struct Tunn {
    tunn_id: u64,
    pub(crate) handshake: Handshake,
    pub(crate) sessions: [Option<Arc<Session>>; N_SESSIONS],
    current: usize,
    next: Option<usize>,
    packet_queue: VecDeque<Packet>,
    pub(crate) owned_control: Option<Packet>,
    pub(crate) timers: Timers,
    tx_bytes: usize,
    rx_bytes: usize,
    last_authenticated_keepalive: Option<Instant>,
    _rate_limiter: Arc<RateLimiter>,
}

impl Tunn {
    pub(crate) fn new(
        static_private: StaticSecret,
        peer_static_public: PublicKey,
        preshared_key: Option<[u8; 32]>,
        persistent_keepalive: Option<u16>,
        index_table: IndexTable,
        rate_limiter: Arc<RateLimiter>,
    ) -> Result<Self, WireGuardError> {
        let handshake = Handshake::new(
            static_private,
            peer_static_public,
            preshared_key,
            index_table,
        )?;
        Ok(Self {
            tunn_id: NEXT_TUNN_ID.fetch_add(1, Ordering::Relaxed),
            handshake,
            sessions: [None, None, None],
            current: 0,
            next: None,
            packet_queue: VecDeque::new(),
            owned_control: None,
            timers: Timers::new(persistent_keepalive),
            tx_bytes: 0,
            rx_bytes: 0,
            last_authenticated_keepalive: None,
            _rate_limiter: rate_limiter,
        })
    }

    pub(crate) fn current_session(&self) -> Option<Arc<Session>> {
        self.sessions[self.current].clone()
    }

    pub(crate) fn clear_all(&mut self) {
        self.sessions = [None, None, None];
        self.next = None;
        self.packet_queue.clear();
    }

    #[cfg(test)]
    pub(crate) fn is_expired(&self) -> bool {
        self.handshake.is_expired()
    }

    pub(crate) fn time_since_last_handshake(&self) -> Option<Duration> {
        self.handshake.time_since_last_handshake()
    }

    pub(crate) fn time_since_last_authenticated_keepalive(&self) -> Option<Duration> {
        self.last_authenticated_keepalive.map(|at| at.elapsed())
    }

    pub(crate) fn queued_packet_count(&self) -> usize {
        self.packet_queue.len()
    }

    pub(crate) fn set_persistent_keepalive(&mut self, keepalive_secs: Option<u16>) {
        self.timers.set_persistent_keepalive(keepalive_secs);
    }

    #[cfg(test)]
    pub(crate) fn stats(&self) -> (Option<Duration>, usize, usize, f32, Option<u32>) {
        (
            self.time_since_last_handshake(),
            self.tx_bytes,
            self.rx_bytes,
            0.0,
            None,
        )
    }

    pub(crate) fn install_owned_control(&mut self, control: Packet) -> Result<(), Packet> {
        if self.owned_control.is_some() || control.len() < HANDSHAKE_INIT_LEN {
            return Err(control);
        }
        self.owned_control = Some(control);
        Ok(())
    }

    pub(crate) fn take_unused_owned_control(&mut self) -> Option<Packet> {
        self.owned_control.take()
    }

    #[cfg(test)]
    pub(crate) fn advance_clock_for_test(&mut self, delta: Duration) {
        self.timers.advance_clock_for_test(delta);
        self.handshake.advance_clock_for_test(delta);
        if let Some(at) = self.last_authenticated_keepalive {
            self.last_authenticated_keepalive = Some(at.checked_sub(delta).unwrap_or(at));
        }
    }

    pub(crate) fn format_expired_keepalive_probe(
        &mut self,
    ) -> Result<Option<WgHandshakeInit>, WireGuardError> {
        let control = self.owned_control.take();
        let init = self
            .handshake
            .format_handshake_initiation_preserving_expired(control)?;
        Ok(Some(init))
    }

    pub(crate) fn format_handshake_initiation(
        &mut self,
        force_resend: bool,
    ) -> Option<WgHandshakeInit> {
        self.format_handshake_initiation_inner(force_resend, true)
            .ok()
            .flatten()
    }

    pub(crate) fn format_handshake_initiation_inner(
        &mut self,
        force_resend: bool,
        first_attempt: bool,
    ) -> Result<Option<WgHandshakeInit>, WireGuardError> {
        let now = self.timers.now();
        if self.defer_outbound() {
            return Ok(None);
        }
        if self.handshake.is_expired() {
            self.handshake.clear_expired();
            self.timers.reset_for_revival(now);
        }
        if !force_resend {
            if let Some(sent) = self.handshake.timer() {
                if sent.elapsed() < self.timers.rekey_timeout {
                    return Ok(None);
                }
            }
        }
        let in_flight = self.handshake.timer().is_some();
        let control = self.owned_control.take();
        let init = self.handshake.format_handshake_initiation(control)?;
        self.timers
            .handshake_started(now, first_attempt && !in_flight);
        Ok(Some(init))
    }

    /// Encrypt one outgoing IP packet with the currently established session,
    /// returning `Err(packet)` untouched if there is no session or the owned
    /// packet lacks its prepaid cipher buffer.
    #[cfg(test)]
    pub(crate) fn encapsulate_with_session(&mut self, packet: Packet) -> Result<WgData, Packet> {
        let now = self.timers.now();
        if self.refresh_expiration_at(now) {
            return Err(packet);
        }
        let Some(session) = self.current_session() else {
            return Err(packet);
        };
        let plain_len = packet.owned_plaintext().len();
        let data = session.encrypt_packet(packet)?;
        self.tx_bytes = self.tx_bytes.saturating_add(plain_len);
        self.timers.data_sent(now, false);
        Ok(data)
    }

    /// Encrypt one outgoing IP packet if a session is active, or enqueue it
    /// and initiate a WireGuard handshake.
    pub(crate) fn handle_outgoing_packet(&mut self, packet: Packet) -> Option<WgKind> {
        let now = self.timers.now();
        if self.defer_outbound() {
            return None;
        }
        let revived_from_expired = self.handshake.is_expired();
        if revived_from_expired {
            self.handshake.clear_expired();
            self.timers.reset_for_revival(now);
            self.timers.last_transition_reason = "outbound_demand_revived";
        }
        if let Some(session) = self.current_session() {
            let need_rekey = session.sending_counter() >= REKEY_AFTER_MESSAGES;
            let plain_len = packet.owned_plaintext().len();
            match session.encrypt_packet(packet) {
                Ok(data) => {
                    self.tx_bytes = self.tx_bytes.saturating_add(plain_len);
                    self.timers.data_sent(now, false);
                    if need_rekey {
                        self.timers.want_handshake = Some(Duration::ZERO);
                    }
                    return Some(WgKind::Data(data));
                }
                Err(_) => return None,
            }
        }
        if self.packet_queue.len() >= MAX_QUEUE_PACKETS {
            self.packet_queue.pop_front();
        }
        self.packet_queue.push_back(packet);
        if !revived_from_expired && self.handshake.timer().is_none() {
            self.timers.last_transition_reason = "outbound_demand";
        }
        self.format_handshake_initiation(revived_from_expired)
            .map(WgKind::HandshakeInit)
    }

    /// Drain packets queued while waiting for the handshake to complete.
    pub(crate) fn drain_queued_packets(&mut self) -> Vec<WgKind> {
        let Some(session) = self.current_session() else {
            return Vec::new();
        };
        let now = self.timers.now();
        let mut out = Vec::with_capacity(self.packet_queue.len());
        while let Some(packet) = self.packet_queue.pop_front() {
            let plain_len = packet.owned_plaintext().len();
            if let Ok(data) = session.encrypt_packet(packet) {
                self.tx_bytes = self.tx_bytes.saturating_add(plain_len);
                self.timers.data_sent(now, false);
                out.push(WgKind::Data(data));
            }
        }
        out
    }

    /// Handle one verified WireGuard wire packet (HandshakeInit, HandshakeResp,
    /// CookieReply, or Data).
    pub(crate) fn handle_incoming_packet(&mut self, packet: WgKind) -> TunnResult {
        match packet {
            WgKind::HandshakeInit(init) => {
                let now = self.timers.now();
                let was_expired = self.handshake.is_expired();
                let (resp, session) = match self
                    .handshake
                    .receive_handshake_initiation(&init, &mut self.owned_control)
                {
                    Ok(pair) => pair,
                    Err(err) => return TunnResult::Err(err),
                };
                if was_expired {
                    self.handshake.disarm_initiator_timer();
                    self.timers.reset_for_revival(now);
                }
                let next_slot = (self.current + 1) % N_SESSIONS;
                self.sessions[next_slot] = Some(Arc::new(session));
                self.next = Some(next_slot);
                self.timers.session_timers[next_slot] = now;
                if self.sessions[self.current].is_none() {
                    self.timers.session_established(next_slot, now, false);
                }
                self.timers.last_transition_reason = if was_expired {
                    "authenticated_handshake_init_revived"
                } else {
                    "authenticated_handshake_init"
                };
                TunnResult::WriteToNetwork(WgKind::HandshakeResp(resp))
            }
            WgKind::HandshakeResp(resp) => {
                let now = self.timers.now();
                let was_expired = self.handshake.is_expired();
                let session = match self.handshake.receive_handshake_response(&resp) {
                    Ok(session) => session,
                    Err(err) => return TunnResult::Err(err),
                };
                let mut new_slot = (self.current + 1) % N_SESSIONS;
                if self.next == Some(new_slot) {
                    // A crossed initiation already installed the responder key
                    // there. Keep it until the peer's first Data confirms it.
                    new_slot = (new_slot + 1) % N_SESSIONS;
                }
                self.sessions[new_slot] = Some(Arc::new(session));
                self.current = new_slot;
                self.timers.session_established(new_slot, now, true);
                self.timers.last_transition_reason = if was_expired {
                    "authenticated_handshake_response_revived"
                } else {
                    "authenticated_handshake_response"
                };

                let control = self.owned_control.take();
                let keepalive = match self.sessions[self.current]
                    .as_ref()
                    .unwrap()
                    .encrypt_keepalive(control)
                {
                    Ok(data) => data,
                    Err(err) => return TunnResult::Err(err),
                };
                self.timers.data_sent(now, true);
                TunnResult::WriteToNetwork(WgKind::Data(keepalive))
            }
            WgKind::CookieReply(reply) => {
                let now = self.timers.now();
                match self.handshake.receive_cookie_reply(&reply) {
                    Ok(()) => {
                        self.timers.cookie_received(now);
                        TunnResult::Done
                    }
                    Err(err) => TunnResult::Err(err),
                }
            }
            WgKind::Data(data) => match self.prepare_owned_data(data) {
                Ok((commit, plain)) => match self.commit_owned_data(commit) {
                    Ok(()) => TunnResult::WriteToTunnel(plain),
                    Err(err) => TunnResult::Err(err),
                },
                Err(err) => TunnResult::Err(err),
            },
        }
    }

    /// Decrypt one Data packet in place without committing replay state, stats,
    /// or session promotion.
    pub(crate) fn prepare_owned_data(
        &self,
        data: WgData,
    ) -> Result<(PreparedDataCommit, Packet), WireGuardError> {
        let now = self.timers.now();
        let recv_idx = data.receiver_idx();
        let (slot, session) = self
            .sessions
            .iter()
            .enumerate()
            .find_map(|(idx, slot)| {
                slot.as_ref()
                    .filter(|s| s.receiving_index == recv_idx)
                    .map(|s| (idx, Arc::clone(s)))
            })
            .ok_or(WireGuardError::WrongIndex)?;

        if !self.prepared_data_session_live(slot, now) {
            return Err(WireGuardError::ConnectionExpired);
        }

        let (counter, plain) = session.prepare_decrypt(data)?;
        let commit = PreparedDataCommit {
            tunn_id: self.tunn_id,
            slot,
            session: Arc::downgrade(&session),
            counter,
            plain_len: plain.len(),
        };
        Ok((commit, plain))
    }

    /// Atomically commit replay state, responder session promotion, stats, and
    /// timers for a previously prepared Data packet.
    pub(crate) fn commit_owned_data(
        &mut self,
        commit: PreparedDataCommit,
    ) -> Result<(), WireGuardError> {
        if commit.tunn_id != self.tunn_id {
            return Err(WireGuardError::WrongIndex);
        }
        let now = self.timers.now();
        if self.refresh_expiration_at(now) {
            return Err(WireGuardError::ConnectionExpired);
        }
        let Some(token_session) = commit.session.upgrade() else {
            return Err(WireGuardError::NoCurrentSession);
        };
        let Some(live_session) = self.sessions[commit.slot % N_SESSIONS].as_ref() else {
            return Err(WireGuardError::NoCurrentSession);
        };
        if !Arc::ptr_eq(live_session, &token_session) {
            return Err(WireGuardError::WrongIndex);
        }
        live_session.commit_replay(commit.counter)?;

        // Responder promotes its pending `next` session on first authenticated Data/keepalive.
        if self.next == Some(commit.slot) {
            self.current = commit.slot;
            self.next = None;
            if self.handshake.timer().is_some() {
                self.handshake.disarm_initiator_timer();
                if !matches!(
                    self.timers.last_transition_reason,
                    "authenticated_handshake_init" | "authenticated_handshake_init_revived"
                ) {
                    self.timers.last_transition_reason = "authenticated_handshake_init";
                }
            }
            self.timers.session_established(commit.slot, now, false);
        }
        self.rx_bytes = self.rx_bytes.saturating_add(commit.plain_len);
        if commit.plain_len == 0 {
            self.last_authenticated_keepalive = Some(Instant::now());
        }
        self.timers.data_received(now, commit.plain_len == 0);
        Ok(())
    }
}
