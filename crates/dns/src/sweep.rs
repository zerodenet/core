//! Conservative lower bound for expiry scans under the owning table lock.
//! Refresh/removal can leave an earlier bound, never a later one. Rebuild
//! during the next due scan; no per-refresh nodes or background work.
use std::{collections::HashMap, time::Instant};

#[derive(Debug, Default)]
pub(crate) struct Sweep(Option<Instant>);

impl Sweep {
    pub(crate) fn include(&mut self, deadline: Instant) {
        self.0 = Some(self.0.map_or(deadline, |old| old.min(deadline)));
    }

    pub(crate) fn due(&self, now: Instant) -> bool {
        self.0.is_some_and(|deadline| deadline <= now)
    }

    pub(crate) fn prune<K, V>(
        &mut self,
        map: &mut HashMap<K, V>,
        now: Instant,
        expiry: impl Fn(&V) -> Instant,
    ) {
        if !self.due(now) {
            return;
        }
        self.0 = None;
        map.retain(|_, value| {
            let deadline = expiry(value);
            if deadline <= now {
                return false;
            }
            self.include(deadline);
            true
        });
    }
}
