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

/// Observable protocol-level scheduling phase of a WireGuard peer timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerTimerPhase {
    /// Active session or idle waiting on normal session timers.
    Active,
    /// Handshake initiation or rekey is in flight and retrying on `rekey_timeout`.
    Retrying,
    /// Session expired and persistent keepalive is disabled; parked until I/O revives it.
    ParkedExpired,
    /// Session expired; bounded persistent-keepalive probes are active.
    KeepaliveProbing,
}

impl PeerTimerPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Retrying => "retrying",
            Self::ParkedExpired => "parked_expired",
            Self::KeepaliveProbing => "keepalive_probing",
        }
    }
}

/// Secret-free snapshot of a peer's timer phase, failure rounds, and backoff schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerTimerObservation {
    pub phase: PeerTimerPhase,
    pub reason: &'static str,
    pub consecutive_failed_rounds: u32,
    pub backoff_active: bool,
    pub next_probe_in: Option<Duration>,
}

pub(crate) struct Timers {
    origin: Instant,
    failures: u32,
    idle_probe_started: Option<Duration>,
    probe_at: Option<Duration>,
    demand: bool,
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
    pub(crate) last_transition_reason: &'static str,
}

impl Timers {
    pub(crate) fn new(persistent_keepalive_secs: Option<u16>) -> Self {
        let persistent_keepalive =
            persistent_keepalive_secs.map(|s| Duration::from_secs(u64::from(s)));
        let mut timers = Self {
            origin: Instant::now(),
            failures: 0,
            idle_probe_started: None,
            probe_at: None,
            demand: false,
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
            last_transition_reason: "initial",
        };
        timers.resample_rekey_timeout();
        timers
    }

    pub(crate) fn now(&self) -> Duration {
        self.origin.elapsed()
    }

    #[cfg(test)]
    pub(crate) fn advance_clock_for_test(&mut self, delta: Duration) {
        self.origin = self.origin.checked_sub(delta).unwrap_or(self.origin);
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
        self.failures = 0;
        self.idle_probe_started = None;
        self.probe_at = None;
        self.demand = false;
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
        self.idle_probe_started = None;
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

impl Timers {
    fn schedule_probe(&mut self, now: Duration) {
        // Full first retry window, then one probe per jittered interval.
        let seconds = (10u64 << self.failures.saturating_sub(2).min(3)).min(60);
        let delay = Duration::from_millis(rand::rng().random_range(seconds * 900..=seconds * 1000));
        // Idle probes must never speed up relative to the configured keepalive.
        let floor = self
            .idle_probe_started
            .and(self.persistent_keepalive)
            .unwrap_or_default();
        self.probe_at = Some(now + delay.max(floor));
        self.last_transition_reason = "handshake_backoff";
    }
}

impl Tunn {
    // Coalesce demand without retaining plaintext or spending a cipher grant.
    pub(crate) fn defer_outbound(&mut self) -> bool {
        self.refresh_expiration_at(self.timers.now());
        if self.timers.probe_at.is_some() {
            self.timers.demand = true;
            return true;
        }
        false
    }

    pub(crate) fn recovery_schedule(&self) -> Option<(u32, Duration)> {
        self.timers
            .probe_at
            .map(|at| (self.timers.failures, at.saturating_sub(self.timers.now())))
    }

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
            self.timers.time_persistent_keepalive = now;
            self.timers.persistent_keepalive_due = false;
            self.timers.last_transition_reason = if attempts_exhausted {
                "rekey_attempts_exhausted"
            } else {
                "session_keys_expired"
            };
            if attempts_exhausted {
                self.timers.failures = self.timers.failures.saturating_add(1);
                if self.timers.failures >= 2 {
                    self.timers.schedule_probe(now);
                }
            }
            return true;
        }
        false
    }

    pub(crate) fn timer_phase(&self) -> (PeerTimerPhase, &'static str) {
        let phase = if self.handshake.is_expired() {
            if self.timers.persistent_keepalive.is_some() {
                PeerTimerPhase::KeepaliveProbing
            } else {
                PeerTimerPhase::ParkedExpired
            }
        } else if self.handshake.timer().is_some() {
            PeerTimerPhase::Retrying
        } else {
            PeerTimerPhase::Active
        };
        (phase, self.timers.last_transition_reason)
    }

    pub(crate) fn timer_observation(&self) -> PeerTimerObservation {
        let (phase, reason) = self.timer_phase();
        let next_probe_in = if self.handshake.is_expired() {
            self.next_timer_delay()
        } else {
            None
        };
        PeerTimerObservation {
            phase,
            reason,
            consecutive_failed_rounds: self.timers.failures,
            backoff_active: self.timers.probe_at.is_some(),
            next_probe_in,
        }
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
    /// when expired without persistent keepalive (only incoming auth or outgoing
    /// demand can revive it).
    pub(crate) fn next_timer_delay(&self) -> Option<Duration> {
        let now = self.timers.now();
        if self.handshake.is_expired() {
            if let Some(at) = self.timers.probe_at {
                return (self.timers.demand || self.timers.persistent_keepalive.is_some())
                    .then(|| at.saturating_sub(now));
            }
            let interval = self.timers.persistent_keepalive?;
            if self.timers.persistent_keepalive_due {
                return Some(Duration::ZERO);
            }
            return Some((self.timers.time_persistent_keepalive + interval).saturating_sub(now));
        }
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
        let keepalive_sent_since_established = self.timers.persistent_keepalive.is_some()
            && self.current_session().is_some()
            && established < self.timers.time_persistent_keepalive;
        if self.timers.is_initiator() {
            if established < self.timers.time_last_data_sent || keepalive_sent_since_established {
                include(established + self.timers.rekey_after_time);
            }
            if established < self.timers.time_last_data_received {
                include(established + REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT);
            }
        } else if keepalive_sent_since_established {
            include(established + REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT);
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
            if let Some(at) = self.timers.probe_at {
                if now < at || !(self.timers.demand || self.timers.persistent_keepalive.is_some()) {
                    return Ok(None);
                }
                let probe = self.format_expired_keepalive_probe()?;
                self.timers.demand = false;
                self.timers.failures = self.timers.failures.saturating_add(1);
                self.timers.schedule_probe(now);
                return Ok(probe.map(WgKind::HandshakeInit));
            }
            if let Some(interval) = self.timers.persistent_keepalive {
                let due = self.timers.persistent_keepalive_due
                    || now.saturating_sub(self.timers.time_persistent_keepalive) >= interval;
                if due {
                    self.timers.persistent_keepalive_due = false;
                    self.timers.time_persistent_keepalive = now;
                    let probe = self.format_expired_keepalive_probe()?;
                    // While idle the handshake stays expired, so it cannot
                    // exhaust a normal retry timer. Count a full unanswered
                    // probe window before extending the quiet interval.
                    let start = *self.timers.idle_probe_started.get_or_insert(now);
                    if now.saturating_sub(start) >= REKEY_ATTEMPT_TIME {
                        self.timers.failures = self.timers.failures.saturating_add(1);
                        self.timers.schedule_probe(now);
                    }
                    return Ok(probe.map(WgKind::HandshakeInit));
                }
                return Ok(None);
            }
            return Err(WireGuardError::ConnectionExpired);
        }

        // Retransmit an in-flight handshake initiation after rekey_timeout.
        if let Some(sent) = self.handshake.timer() {
            if sent.elapsed() >= self.timers.rekey_timeout {
                self.timers.last_transition_reason = "rekey_timeout_retry";
                return self
                    .format_handshake_initiation_inner(true, false)
                    .map(|opt| opt.map(WgKind::HandshakeInit));
            }
            return Ok(None);
        }

        // Time-based rekeying. Persistent keepalive frames encrypt under the
        // current session key, so an idle peer with keepalive enabled must
        // proactively rekey before the 180s session rejection cliff.
        let established = self.timers.time_session_established;
        let keepalive_sent_since_established = self.timers.persistent_keepalive.is_some()
            && self.current_session().is_some()
            && established < self.timers.time_persistent_keepalive;
        if self.timers.is_initiator() {
            let need_rekey_send = (established < self.timers.time_last_data_sent
                || keepalive_sent_since_established)
                && now.saturating_sub(established) >= self.timers.rekey_after_time;
            let need_rekey_recv = established < self.timers.time_last_data_received
                && now.saturating_sub(established)
                    >= REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT;
            if need_rekey_send || need_rekey_recv {
                self.timers.last_transition_reason = if need_rekey_send {
                    "rekey_after_time"
                } else {
                    "rekey_after_recv_time"
                };
                return self
                    .format_handshake_initiation_inner(false, true)
                    .map(|opt| opt.map(WgKind::HandshakeInit));
            }
        } else if keepalive_sent_since_established
            && now.saturating_sub(established)
                >= REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT
        {
            self.timers.last_transition_reason = "responder_keepalive_rekey";
            return self
                .format_handshake_initiation_inner(false, true)
                .map(|opt| opt.map(WgKind::HandshakeInit));
        }

        // Unanswered outgoing data triggers a new handshake.
        if let Some(since) = self.timers.want_handshake {
            if now.saturating_sub(since) >= self.timers.new_handshake_timeout {
                self.timers.want_handshake = None;
                self.timers.last_transition_reason = "unanswered_outbound_data";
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
                self.timers.last_transition_reason = "persistent_keepalive_handshake";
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
