//! Exclusive LIFO idle-session pool policy and storage matching `anytls-go` v0.0.13.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const DEFAULT_IDLE_SESSION_CHECK_INTERVAL: Duration = Duration::from_secs(30);
pub const DEFAULT_IDLE_SESSION_TIMEOUT: Duration = Duration::from_secs(30);
pub const MIN_CLAMPED_IDLE_DURATION: Duration = Duration::from_secs(5);

/// Idle session pool timing & retention policy (`anytls-go` `client.go:44-68`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PoolTimingPolicy {
    pub idle_session_check_interval: Duration,
    pub idle_session_timeout: Duration,
    pub min_idle_session: usize,
    pub disable_reuse: bool,
}

impl Default for PoolTimingPolicy {
    fn default() -> Self {
        Self {
            idle_session_check_interval: DEFAULT_IDLE_SESSION_CHECK_INTERVAL,
            idle_session_timeout: DEFAULT_IDLE_SESSION_TIMEOUT,
            min_idle_session: 0,
            disable_reuse: false,
        }
    }
}

impl PoolTimingPolicy {
    /// Creates a policy applying `anytls-go`'s standard clamping:
    /// values `<= 5s` are clamped to `30s`.
    pub fn clamped(
        idle_session_check_interval: Duration,
        idle_session_timeout: Duration,
        min_idle_session: usize,
        disable_reuse: bool,
    ) -> Self {
        let check = if idle_session_check_interval <= MIN_CLAMPED_IDLE_DURATION {
            DEFAULT_IDLE_SESSION_CHECK_INTERVAL
        } else {
            idle_session_check_interval
        };
        let timeout = if idle_session_timeout <= MIN_CLAMPED_IDLE_DURATION {
            DEFAULT_IDLE_SESSION_TIMEOUT
        } else {
            idle_session_timeout
        };
        Self {
            idle_session_check_interval: check,
            idle_session_timeout: timeout,
            min_idle_session,
            disable_reuse,
        }
    }

    /// Creates a policy without the `<= 5s` clamp (for deterministic fast tests).
    pub fn unclamped(
        idle_session_check_interval: Duration,
        idle_session_timeout: Duration,
        min_idle_session: usize,
        disable_reuse: bool,
    ) -> Self {
        Self {
            idle_session_check_interval: idle_session_check_interval.max(Duration::from_millis(1)),
            idle_session_timeout,
            min_idle_session,
            disable_reuse,
        }
    }
}

struct IdleEntry<T> {
    seq: u64,
    idle_since: Instant,
    item: T,
}

/// Exclusive LIFO idle-session pool keyed by `u64::MAX - seq` (newest `seq` first).
pub struct IdlePool<T> {
    timing: PoolTimingPolicy,
    seq_counter: AtomicU64,
    closed: AtomicBool,
    idle: Mutex<BTreeMap<u64, IdleEntry<T>>>,
}

impl<T> IdlePool<T> {
    pub fn new(timing: PoolTimingPolicy) -> Self {
        Self {
            timing,
            seq_counter: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            idle: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn timing(&self) -> PoolTimingPolicy {
        self.timing
    }

    pub fn next_seq(&self) -> u64 {
        self.seq_counter.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn idle_len(&self) -> usize {
        self.idle.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Pops the newest usable idle session (highest `seq`), discarding any entries
    /// that fail `is_usable` (returning rejected entries so the caller can close them outside lock).
    pub fn pop_newest<F>(&self, mut is_usable: F) -> (Option<T>, Vec<T>)
    where
        F: FnMut(&T) -> bool,
    {
        if self.timing.disable_reuse || self.is_closed() {
            return (None, Vec::new());
        }
        let mut rejected = Vec::new();
        let mut map = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        while let Some((_, entry)) = map.pop_first() {
            if is_usable(&entry.item) {
                return (Some(entry.item), rejected);
            }
            rejected.push(entry.item);
        }
        (None, rejected)
    }

    /// Returns a session to the idle pool with `idle_since = now`.
    /// Returns `Some(item)` if the pool is closed or reuse is disabled (caller should close `item`).
    pub fn return_idle(&self, seq: u64, item: T) -> Option<T> {
        if self.timing.disable_reuse || self.is_closed() {
            return Some(item);
        }
        let key = u64::MAX - seq;
        let mut map = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_closed() {
            return Some(item);
        }
        map.insert(
            key,
            IdleEntry {
                seq,
                idle_since: Instant::now(),
                item,
            },
        );
        None
    }

    pub fn remove_seq(&self, seq: u64) -> Option<T> {
        let key = u64::MAX - seq;
        self.idle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key)
            .map(|entry| entry.item)
    }

    /// Runs `anytls-go`'s exact idle eviction scan (newest `seq` -> oldest `seq`):
    /// keeps non-expired sessions, refreshes up to `min_idle_session` newest expired sessions,
    /// and evicts older expired sessions (returned to caller to close outside lock).
    pub fn reap_expired(&self) -> Vec<T> {
        self.reap_expired_at(Instant::now())
    }

    pub fn reap_expired_at(&self, now: Instant) -> Vec<T> {
        let exp_time = now.checked_sub(self.timing.idle_session_timeout);
        let min_idle = self.timing.min_idle_session;

        let mut evicted_keys = Vec::new();
        let mut map = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        let mut active_count = 0usize;

        for (&key, entry) in map.iter_mut() {
            let not_expired = exp_time.is_none_or(|exp| entry.idle_since >= exp);
            if not_expired {
                active_count += 1;
            } else if active_count < min_idle {
                entry.idle_since = now;
                active_count += 1;
            } else {
                evicted_keys.push(key);
            }
        }

        let mut evicted = Vec::with_capacity(evicted_keys.len());
        for key in evicted_keys {
            if let Some(entry) = map.remove(&key) {
                let _ = entry.seq;
                evicted.push(entry.item);
            }
        }
        evicted
    }

    pub fn drain_matching<F>(&self, mut pred: F) -> Vec<T>
    where
        F: FnMut(&T) -> bool,
    {
        let mut map = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        let keys: Vec<u64> = map
            .iter()
            .filter_map(|(&k, v)| pred(&v.item).then_some(k))
            .collect();
        let mut removed = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(entry) = map.remove(&key) {
                removed.push(entry.item);
            }
        }
        removed
    }

    pub fn close_all(&self) -> Vec<T> {
        self.closed.store(true, Ordering::Release);
        let mut map = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        let mut all = Vec::with_capacity(map.len());
        while let Some((_, entry)) = map.pop_first() {
            all.push(entry.item);
        }
        all
    }
}
