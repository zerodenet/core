//! Outbound failure observations used by URLTest candidate selection.
//!
//! Kernel primitive: records connection failures per outbound tag.  When
//! enough failures accumulate within a short window, automatic selection
//! temporarily avoids the candidate. This is not a socket admission gate:
//! fixed traffic and policy probes remain free to dial and observe recovery.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use zero_core::Address;

use crate::error::EngineError;

/// Failure count within the sliding window that triggers unhealthy state.
const FAILURE_THRESHOLD: u64 = 5;

/// Sliding window for counting failures.
const FAILURE_WINDOW: Duration = Duration::from_secs(30);

/// How long automatic selection avoids a repeatedly failing carrier.
const QUARANTINE_DURATION: Duration = Duration::from_secs(60);
const PRIOR_RELAY_EOFS: usize = 2;

#[derive(Debug)]
struct FailureWindow {
    count: u64,
    since: Instant,
}

#[derive(Debug, Default)]
pub(crate) struct OutboundHealth {
    entries: Mutex<HashMap<String, OutboundHealthEntry>>,
}

#[derive(Debug, Default)]
struct OutboundHealthEntry {
    carrier_failures: Option<FailureWindow>,
    carrier_quarantine: Option<Instant>,
    relay_eof: RelayEofWindow,
}

#[derive(Debug, Default)]
struct RelayEofWindow {
    previous: VecDeque<(Instant, Address)>,
    quarantined_at: Option<Instant>,
}

impl RelayEofWindow {
    fn record(&mut self, target: &Address, now: Instant) -> bool {
        if self.quarantined_at.is_some_and(|at| in_quarantine(at, now)) {
            return false;
        }
        self.quarantined_at = None;
        self.previous
            .retain(|(at, _)| now.duration_since(*at) <= FAILURE_WINDOW);
        if self.previous.len() == PRIOR_RELAY_EOFS {
            if self
                .previous
                .iter()
                .any(|(_, old)| !same_target(target, old))
            {
                self.previous.clear();
                self.quarantined_at = Some(now);
                return true;
            }
            // Until the threshold is met, older failures only repeat this host.
            self.previous.pop_front();
        }
        self.previous.push_back((now, target.clone()));
        false
    }

    fn has_evidence(&self) -> bool {
        self.quarantined_at.is_some() || !self.previous.is_empty()
    }
}

fn same_target(left: &Address, right: &Address) -> bool {
    match (left, right) {
        (Address::Domain(left), Address::Domain(right)) => left
            .trim_end_matches('.')
            .eq_ignore_ascii_case(right.trim_end_matches('.')),
        _ => left == right,
    }
}

fn in_quarantine(since: Instant, now: Instant) -> bool {
    now.duration_since(since) < QUARANTINE_DURATION
}

impl OutboundHealth {
    pub fn new() -> Self {
        Self::default()
    }

    /// Check whether automatic selection should currently avoid a carrier.
    ///
    /// After expiry all concurrent readers regain eligibility. Only the
    /// destination-specific passive relay guard reserves a half-open flow.
    /// Dial executors must not reject fixed traffic or probes on this basis.
    pub fn check(&self, tag: &str) -> Result<(), EngineError> {
        self.check_with_clock(tag, Instant::now)
    }

    fn check_with_clock(
        &self,
        tag: &str,
        clock: impl FnOnce() -> Instant,
    ) -> Result<(), EngineError> {
        let entries = self.entries.lock().expect("outbound health lock poisoned");
        let now = clock();
        if entries.get(tag).is_some_and(|entry| {
            [entry.carrier_quarantine, entry.relay_eof.quarantined_at]
                .into_iter()
                .flatten()
                .any(|at| in_quarantine(at, now))
        }) {
            return Err(EngineError::UnhealthyOutbound {
                tag: tag.to_owned(),
            });
        }
        Ok(())
    }

    /// Record a connection failure for the given outbound tag.
    ///
    /// If the failure count within `FAILURE_WINDOW` reaches
    /// `FAILURE_THRESHOLD`, the outbound is marked unhealthy.
    /// Returns whether the threshold was reached and selection needs checking.
    pub fn record_failure(&self, tag: &str) -> bool {
        let mut entries = self.entries.lock().expect("outbound health lock poisoned");
        let now = Instant::now();
        let entry = entries.entry(tag.to_owned()).or_default();
        let failures = entry.carrier_failures.get_or_insert(FailureWindow {
            count: 0,
            since: now,
        });
        if now.duration_since(failures.since) > FAILURE_WINDOW {
            failures.count = 0;
            failures.since = now;
        }
        failures.count += 1;
        if failures.count < FAILURE_THRESHOLD {
            return false;
        }
        failures.count = 0;
        failures.since = now;
        entry.carrier_quarantine = Some(now);
        true
    }

    /// A successful connection or probe only clears carrier failures.
    pub fn record_success(&self, tag: &str) {
        let mut entries = self.entries.lock().expect("outbound health lock poisoned");
        if let Some(entry) = entries.get_mut(tag) {
            entry.carrier_failures = None;
            entry.carrier_quarantine = None;
            if !entry.relay_eof.has_evidence() {
                entries.remove(tag);
            }
        }
    }

    pub fn record_relay_eof(&self, tag: &str, target: &Address) -> Option<Duration> {
        let mut entries = self.entries.lock().expect("outbound health lock poisoned");
        entries
            .entry(tag.to_owned())
            .or_default()
            .relay_eof
            .record(target, Instant::now())
            .then_some(QUARANTINE_DURATION)
    }

    pub fn clear_relay_eofs(&self) {
        let mut entries = self.entries.lock().expect("outbound health lock poisoned");
        entries.retain(|_, entry| {
            entry.relay_eof = RelayEofWindow::default();
            entry.carrier_failures.is_some() || entry.carrier_quarantine.is_some()
        });
    }
}

#[cfg(test)]
mod tests;
