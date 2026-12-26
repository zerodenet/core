//! Passive relay health observation, quarantine, and half-open recovery.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use zero_core::Address;

const OBSERVATION_WINDOW: Duration = Duration::from_secs(30);
const MIN_FAILURES: usize = 3;
const MIN_FAILURE_PERCENT: usize = 50;
const INITIAL_QUARANTINE: Duration = Duration::from_secs(15);
const MAX_QUARANTINE: Duration = Duration::from_secs(60);
const CLEANUP_INTERVAL: Duration = OBSERVATION_WINDOW;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PassiveRelayHealthKey {
    pub policy_tag: String,
    pub member_tag: String,
    pub target: Address,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassiveRelaySelection {
    pub policy_tag: String,
    pub member_tag: String,
    pub half_open: bool,
    pub(crate) admission: RelayAdmission,
}

/// Only a recovery trial allocates. The flow (including any clones) owns
/// the lease; the health table must never keep a cancelled flow alive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RelayAdmission {
    Regular,
    Trial(Arc<()>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassiveRelayOutcome {
    Success,
    Failure,
    Neutral,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PassiveRelayHealthTransition {
    Quarantined(Duration),
    Healthy,
}

#[derive(Debug, Clone, Copy)]
struct Observation {
    at: Instant,
    succeeded: bool,
}

#[derive(Debug)]
struct Entry {
    observations: VecDeque<Observation>,
    quarantined_until: Option<Instant>,
    quarantine_duration: Duration,
    trial: Weak<()>,
}

impl Entry {
    fn new() -> Self {
        Self {
            observations: VecDeque::new(),
            quarantined_until: None,
            quarantine_duration: INITIAL_QUARANTINE,
            trial: Weak::new(),
        }
    }

    fn retain_recent(&mut self, now: Instant) {
        while self
            .observations
            .front()
            .is_some_and(|item| now.duration_since(item.at) > OBSERVATION_WINDOW)
        {
            self.observations.pop_front();
        }
    }

    fn is_idle(&self) -> bool {
        self.observations.is_empty() && self.quarantined_until.is_none()
    }

    fn allow_flow(&mut self, now: Instant) -> Option<RelayAdmission> {
        self.retain_recent(now);
        let Some(until) = self.quarantined_until else {
            return Some(RelayAdmission::Regular);
        };
        if now < until || self.trial.strong_count() != 0 {
            return None;
        }
        let trial = Arc::new(());
        self.trial = Arc::downgrade(&trial);
        Some(RelayAdmission::Trial(trial))
    }

    fn record(
        &mut self,
        now: Instant,
        outcome: PassiveRelayOutcome,
        admission: &RelayAdmission,
    ) -> Option<PassiveRelayHealthTransition> {
        // Only the current lease may end a trial, once. Late completions
        // from pre-quarantine flows cannot extend or overwrite recovery.
        let half_open = match admission {
            RelayAdmission::Trial(trial) if self.trial.ptr_eq(&Arc::downgrade(trial)) => {
                self.trial = Weak::new();
                true
            }
            RelayAdmission::Regular if self.quarantined_until.is_none() => false,
            _ => return None,
        };
        self.retain_recent(now);
        match outcome {
            PassiveRelayOutcome::Success => {
                self.observations.push_back(Observation {
                    at: now,
                    succeeded: true,
                });
                if half_open {
                    self.quarantined_until = None;
                    self.quarantine_duration = INITIAL_QUARANTINE;
                    self.observations.clear();
                }
                half_open.then_some(PassiveRelayHealthTransition::Healthy)
            }
            PassiveRelayOutcome::Neutral => {
                if half_open {
                    self.quarantined_until = Some(now + self.quarantine_duration);
                }
                None
            }
            PassiveRelayOutcome::Failure => {
                self.observations.push_back(Observation {
                    at: now,
                    succeeded: false,
                });
                if half_open {
                    self.quarantine_duration = (self.quarantine_duration * 2).min(MAX_QUARANTINE);
                    self.quarantined_until = Some(now + self.quarantine_duration);
                    return Some(PassiveRelayHealthTransition::Quarantined(
                        self.quarantine_duration,
                    ));
                }

                let failures = self
                    .observations
                    .iter()
                    .filter(|item| !item.succeeded)
                    .count();
                let failure_percent = failures * 100 / self.observations.len();
                if failures >= MIN_FAILURES && failure_percent >= MIN_FAILURE_PERCENT {
                    self.quarantined_until = Some(now + self.quarantine_duration);
                    return Some(PassiveRelayHealthTransition::Quarantined(
                        self.quarantine_duration,
                    ));
                }
                None
            }
        }
    }
}

#[derive(Debug)]
struct PassiveRelayHealthInner {
    entries: HashMap<PassiveRelayHealthKey, Entry>,
    next_cleanup: Instant,
}

impl PassiveRelayHealthInner {
    fn new(now: Instant) -> Self {
        Self {
            entries: HashMap::new(),
            next_cleanup: now + CLEANUP_INTERVAL,
        }
    }

    fn cleanup_if_due(&mut self, now: Instant) {
        if now < self.next_cleanup {
            return;
        }
        self.cleanup(now);
    }

    fn cleanup(&mut self, now: Instant) {
        self.entries.retain(|_, entry| {
            entry.retain_recent(now);
            !entry.is_idle()
        });
        self.next_cleanup = now + CLEANUP_INTERVAL;
    }
}

#[derive(Debug)]
pub(crate) struct PassiveRelayHealth {
    inner: Mutex<PassiveRelayHealthInner>,
}

impl Default for PassiveRelayHealth {
    fn default() -> Self {
        Self {
            inner: Mutex::new(PassiveRelayHealthInner::new(Instant::now())),
        }
    }
}

impl PassiveRelayHealth {
    pub(crate) fn allow_flow(&self, key: &PassiveRelayHealthKey) -> Option<RelayAdmission> {
        self.allow_flow_at(key, Instant::now())
    }

    pub(crate) fn record(
        &self,
        key: PassiveRelayHealthKey,
        outcome: PassiveRelayOutcome,
        admission: &RelayAdmission,
    ) -> Option<PassiveRelayHealthTransition> {
        let transition = self.record_at(key.clone(), outcome, admission, Instant::now());
        if matches!(
            transition,
            Some(PassiveRelayHealthTransition::Quarantined(_))
        ) {
            tracing::warn!(
                policy_tag = key.policy_tag,
                member_tag = key.member_tag,
                target = ?key.target,
                port = key.port,
                "urltest member temporarily quarantined after early relay failures"
            );
        }
        transition
    }

    pub(crate) fn clear(&self) {
        self.inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .entries
            .clear();
    }

    fn allow_flow_at(&self, key: &PassiveRelayHealthKey, now: Instant) -> Option<RelayAdmission> {
        let mut inner = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        inner.cleanup_if_due(now);
        inner
            .entries
            .get_mut(key)
            .map_or(Some(RelayAdmission::Regular), |entry| entry.allow_flow(now))
    }

    fn record_at(
        &self,
        key: PassiveRelayHealthKey,
        outcome: PassiveRelayOutcome,
        admission: &RelayAdmission,
        now: Instant,
    ) -> Option<PassiveRelayHealthTransition> {
        let mut inner = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        inner.cleanup_if_due(now);
        let entry = match admission {
            RelayAdmission::Regular => inner.entries.entry(key).or_insert_with(Entry::new),
            RelayAdmission::Trial(_) => inner.entries.get_mut(&key)?,
        };
        entry.record(now, outcome, admission)
    }

    #[cfg(test)]
    fn cleanup_at(&self, now: Instant) {
        self.inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .cleanup(now);
    }

    #[cfg(test)]
    fn entry_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .entries
            .len()
    }
}

#[cfg(test)]
mod tests;
