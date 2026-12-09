//! WireGuard session/handshake/keepalive timers with exact next-deadline projection.
use std::time::{Duration, Instant};

use rand::Rng;

use super::{
    errors::WireGuardError,
    packet::WgKind,
    tunn::{Tunn, N_SESSIONS},
};

pub(crate) const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
pub(crate) const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
pub(crate) const REKEY_ATTEMPT_TIME: Duration = Duration::from_secs(90);
pub(crate) const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const COOKIE_EXPIRATION_TIME: Duration = Duration::from_secs(120);

pub(crate) struct Timers {
    origin: Instant,
    is_initiator: bool,
    pub(crate) time_current: Duration,
    pub(crate) time_session_established: Duration,
    pub(crate) time_last_handshake_started: Duration,
    pub(crate) time_last_data_sent: Duration,
    pub(crate) time_last_data_received: Duration,
    pub(crate) time_cookie_received: Duration,
    pub(crate) time_persistent_keepalive: Duration,
    pub(crate) session_timers: [Duration; N_SESSIONS],
    pub(crate) want_handshake: Option<Duration>,
    pub(crate) want_keepalive: Option<Duration>,
    pub(crate) persistent_keepalive: Option<Duration>,
    pub(crate) persistent_keepalive_due: bool,
    pub(crate) rekey_timeout: Duration,
    pub(crate) rekey_after_time: Duration,
    pub(crate) keepalive_timeout: Duration,
    pub(crate) new_handshake_timeout: Duration,
}

impl Timers {
    pub(crate) fn new(persistent_keepalive_secs: Option<u16>) -> Self {
        let persistent_keepalive =
            persistent_keepalive_secs.map(|s| Duration::from_secs(u64::from(s)));
        let mut timers = Self {
            origin: Instant::now(),
            is_initiator: false,
            time_current: Duration::ZERO,
            time_session_established: Duration::ZERO,
            time_last_handshake_started: Duration::ZERO,
            time_last_data_sent: Duration::ZERO,
            time_last_data_received: Duration::ZERO,
            time_cookie_received: Duration::ZERO,
            time_persistent_keepalive: Duration::ZERO,
            session_timers: [Duration::ZERO; N_SESSIONS],
            want_handshake: None,
            want_keepalive: None,
            persistent_keepalive,
            persistent_keepalive_due: persistent_keepalive.is_some(),
            rekey_timeout: REKEY_TIMEOUT,
            rekey_after_time: REKEY_AFTER_TIME,
            keepalive_timeout: KEEPALIVE_TIMEOUT,
            new_handshake_timeout: KEEPALIVE_TIMEOUT + REKEY_TIMEOUT,
        };
        timers.resample_rekey_timeout();
        timers
    }

    pub(crate) fn now(&self) -> Duration {
        self.origin.elapsed()
    }

    pub(crate) fn is_initiator(&self) -> bool {
        self.is_initiator
    }

    pub(crate) fn resample_rekey_timeout(&mut self) {
        let jitter_ms: u64 = rand::rng().random_range(0..334);
        self.rekey_timeout = REKEY_TIMEOUT + Duration::from_millis(jitter_ms);
        self.new_handshake_timeout = self.keepalive_timeout + self.rekey_timeout;
    }

    pub(crate) fn handshake_started(&mut self, now: Duration, first_attempt: bool) {
        self.time_current = now;
        if first_attempt {
            self.time_last_handshake_started = now;
        }
        self.want_handshake = None;
        self.resample_rekey_timeout();
    }

    pub(crate) fn session_established(&mut self, slot: usize, now: Duration, as_initiator: bool) {
        self.time_current = now;
        self.is_initiator = as_initiator;
        self.time_session_established = now;
        self.session_timers[slot % N_SESSIONS] = now;
        self.want_handshake = None;
        self.want_keepalive = None;
    }

    pub(crate) fn data_sent(&mut self, now: Duration, is_keepalive: bool) {
        self.time_current = now;
        self.time_persistent_keepalive = now;
        self.persistent_keepalive_due = false;
        self.want_keepalive = None;
        if !is_keepalive {
            self.time_last_data_sent = now;
            if self.want_handshake.is_none() {
                self.want_handshake = Some(now);
            }
        }
    }

    pub(crate) fn data_received(&mut self, now: Duration, is_keepalive: bool) {
        self.time_current = now;
        self.want_handshake = None;
        if !is_keepalive {
            self.time_last_data_received = now;
            if self.want_keepalive.is_none() {
                self.want_keepalive = Some(now);
            }
        }
    }

    pub(crate) fn cookie_received(&mut self, now: Duration) {
        self.time_current = now;
        self.time_cookie_received = now;
    }

    pub(crate) fn reset_for_revival(&mut self, now: Duration) {
        self.time_current = now;
        self.time_session_established = now;
        self.time_last_handshake_started = now;
        self.time_persistent_keepalive = now;
        self.want_handshake = None;
        self.want_keepalive = None;
    }

    pub(crate) fn set_persistent_keepalive(&mut self, keepalive_secs: Option<u16>) {
        let next = keepalive_secs.map(|s| Duration::from_secs(u64::from(s)));
        if self.persistent_keepalive == next {
            return;
        }
        let was_disabled = self.persistent_keepalive.is_none();
        self.persistent_keepalive = next;
        if next.is_none() {
            self.persistent_keepalive_due = false;
        } else if was_disabled {
            self.persistent_keepalive_due = true;
        }
    }
}

impl Tunn {
    pub(crate) fn prepared_data_session_live(&self, slot: usize, now: Duration) -> bool {
        !self.handshake.is_expired()
            && now.saturating_sub(self.timers.session_timers[slot % N_SESSIONS])
                <= REJECT_AFTER_TIME
            && now.saturating_sub(self.timers.time_session_established) < REJECT_AFTER_TIME * 3
            && !(self.handshake.timer().is_some()
                && now.saturating_sub(self.timers.time_last_handshake_started)
                    >= REKEY_ATTEMPT_TIME)
    }

    pub(crate) fn refresh_expiration_at(&mut self, now: Duration) -> bool {
        self.timers.time_current = now;
        self.wipe_expired_sessions(now);
        if self.handshake.is_expired() {
            return true;
        }
        if self.handshake.has_cookie()
            && now.saturating_sub(self.timers.time_cookie_received) >= COOKIE_EXPIRATION_TIME
        {
            self.handshake.clear_cookie();
        }
        let old_keys =
            now.saturating_sub(self.timers.time_session_established) >= REJECT_AFTER_TIME * 3;
        let attempts_exhausted = self.handshake.timer().is_some()
            && now.saturating_sub(self.timers.time_last_handshake_started) >= REKEY_ATTEMPT_TIME;
        if old_keys || attempts_exhausted {
            self.handshake.set_expired();
            self.clear_all();
            return true;
        }
        false
    }

    fn wipe_expired_sessions(&mut self, now: Duration) {
        for slot in 0..N_SESSIONS {
            if self.sessions[slot].is_some()
                && now.saturating_sub(self.timers.session_timers[slot]) > REJECT_AFTER_TIME
            {
                self.sessions[slot] = None;
            }
        }
    }

    /// Exact protocol-owned delay until `update_timers` next has work, or `None`
    /// when expired and only incoming authentication or outgoing demand can revive it.
    pub(crate) fn next_timer_delay(&self) -> Option<Duration> {
        if self.handshake.is_expired() {
            return None;
        }
        let now = self.timers.now();
        let established = self.timers.time_session_established;
        let mut delay = (established + REJECT_AFTER_TIME * 3).saturating_sub(now);
        let mut include = |deadline: Duration| {
            delay = delay.min(deadline.saturating_sub(now));
        };
        for (slot, session) in self.sessions.iter().enumerate() {
            if session.is_some() {
                include(
                    self.timers.session_timers[slot] + REJECT_AFTER_TIME + Duration::from_nanos(1),
                );
            }
        }
        if self.handshake.has_cookie() {
            include(self.timers.time_cookie_received + COOKIE_EXPIRATION_TIME);
        }
        if let Some(sent) = self.handshake.timer() {
            include(self.timers.time_last_handshake_started + REKEY_ATTEMPT_TIME);
            return Some(delay.min(self.timers.rekey_timeout.saturating_sub(sent.elapsed())));
        }
        if self.timers.is_initiator() {
            if established < self.timers.time_last_data_sent {
                include(established + self.timers.rekey_after_time);
            }
            if established < self.timers.time_last_data_received {
                include(established + REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT);
            }
        }
        if let Some(since) = self.timers.want_handshake {
            include(since + self.timers.new_handshake_timeout);
        }
        if let Some(since) = self.timers.want_keepalive {
            include(since + self.timers.keepalive_timeout);
        }
        if let Some(interval) = self.timers.persistent_keepalive {
            if self.timers.persistent_keepalive_due {
                return Some(Duration::ZERO);
            }
            include(self.timers.time_persistent_keepalive + interval);
        }
        Some(delay)
    }

    pub(crate) fn update_timers(&mut self) -> Result<Option<WgKind>, WireGuardError> {
        let now = self.timers.now();
        if self.refresh_expiration_at(now) {
            return Err(WireGuardError::ConnectionExpired);
        }

        // Retransmit an in-flight handshake initiation after rekey_timeout.
        if let Some(sent) = self.handshake.timer() {
            if sent.elapsed() >= self.timers.rekey_timeout {
                return self
                    .format_handshake_initiation_inner(true, false)
                    .map(|opt| opt.map(WgKind::HandshakeInit));
            }
            return Ok(None);
        }

        // Initiator time-based rekeying.
        let established = self.timers.time_session_established;
        if self.timers.is_initiator() {
            let need_rekey_send = established < self.timers.time_last_data_sent
                && now.saturating_sub(established) >= self.timers.rekey_after_time;
            let need_rekey_recv = established < self.timers.time_last_data_received
                && now.saturating_sub(established)
                    >= REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT;
            if need_rekey_send || need_rekey_recv {
                return self
                    .format_handshake_initiation_inner(false, true)
                    .map(|opt| opt.map(WgKind::HandshakeInit));
            }
        }

        // Unanswered outgoing data triggers a new handshake.
        if let Some(since) = self.timers.want_handshake {
            if now.saturating_sub(since) >= self.timers.new_handshake_timeout {
                self.timers.want_handshake = None;
                return self
                    .format_handshake_initiation_inner(false, true)
                    .map(|opt| opt.map(WgKind::HandshakeInit));
            }
        }

        // Passive keepalive after receiving data without replying.
        if let Some(since) = self.timers.want_keepalive {
            if now.saturating_sub(since) >= self.timers.keepalive_timeout {
                self.timers.want_keepalive = None;
                return self.emit_keepalive(now);
            }
        }

        // Persistent keepalive.
        if let Some(interval) = self.timers.persistent_keepalive {
            let due = self.timers.persistent_keepalive_due
                || now.saturating_sub(self.timers.time_persistent_keepalive) >= interval;
            if due {
                self.timers.persistent_keepalive_due = false;
                if self.current_session().is_some() {
                    return self.emit_keepalive(now);
                }
                return self
                    .format_handshake_initiation_inner(false, true)
                    .map(|opt| opt.map(WgKind::HandshakeInit));
            }
        }

        Ok(None)
    }

    fn emit_keepalive(&mut self, now: Duration) -> Result<Option<WgKind>, WireGuardError> {
        let Some(session) = self.current_session() else {
            return Ok(None);
        };
        let control = self.owned_control.take();
        let data = session.encrypt_keepalive(control)?;
        self.timers.data_sent(now, true);
        Ok(Some(WgKind::Data(data)))
    }
}
