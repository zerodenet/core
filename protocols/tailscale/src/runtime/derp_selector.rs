//! Home DERP region selection, cross-region failover, per-region failure cooldown,
//! and RTT hysteresis scoring for [`NodeDriver`](super::driver::NodeDriver).

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use crate::tailcfg::{DerpMap, DerpRegion};

pub(crate) const INITIAL_HOME_RETRY_BACKOFF: Duration = Duration::from_secs(1);
pub(crate) const MAX_HOME_RETRY_BACKOFF: Duration = Duration::from_secs(30);
const INITIAL_REGION_COOLDOWN: Duration = Duration::from_secs(15);
const MAX_REGION_COOLDOWN: Duration = Duration::from_secs(300);
/// Switch away from an already-connected home DERP only when another region is
/// at least 20% faster and beats it by at least 20 ms (hysteresis).
const SWITCH_HYSTERESIS_RATIO: f64 = 0.80;
const SWITCH_MIN_IMPROVEMENT: Duration = Duration::from_millis(20);

/// Result of probing one DERP region during a Netcheck cycle.
#[derive(Debug, Clone)]
pub(crate) struct DerpProbeOutcome {
    pub region_id: u16,
    pub latency: Option<Duration>,
    pub error: Option<String>,
}

/// Decision returned when the current home DERP disconnects or fails to connect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HomeDisconnectDecision {
    /// Switch immediately to another healthy/non-cooled DERP region.
    Failover {
        next_region: u16,
        reason: &'static str,
    },
    /// Retry the current home DERP after `delay` (transient drop or all regions in cooldown).
    RetryAfter {
        region_id: u16,
        delay: Duration,
        reason: &'static str,
    },
    /// No eligible DERP regions remain in the current DERPMap.
    NoEligibleRegion,
}

#[derive(Debug, Clone, Default)]
struct RegionHealth {
    consecutive_failures: u32,
    cooldown_until: Option<Instant>,
    last_connected_at: Option<Instant>,
    measured_rtt: Option<Duration>,
    last_error: Option<String>,
}

/// Stateful home DERP region selector with failover, cooldowns, and backoff.
#[derive(Debug, Default)]
pub(crate) struct DerpSelector {
    regions: HashMap<u16, RegionHealth>,
    retry_backoff: Option<Duration>,
}

impl DerpSelector {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Prunes removed regions and returns `Some(new_home)` if the current
    /// `home_derp` must be initialized or replaced (missing, `stun_only`,
    /// `no_measure_no_home`, or `avoid` while a non-`avoid` region exists).
    pub(crate) fn reconcile_derp_map(
        &mut self,
        derp_map: &DerpMap,
        now: Instant,
        current_home: u16,
        self_node_home_derp: u16,
    ) -> Option<u16> {
        let eligible = eligible_regions(derp_map);
        let eligible_ids: Vec<u16> = eligible.iter().map(|r| r.region_id).collect();
        self.regions.retain(|id, _| eligible_ids.contains(id));

        if eligible.is_empty() {
            return None;
        }

        let has_non_avoid = eligible.iter().any(|r| !r.avoid);
        let current_valid = current_home != 0
            && eligible
                .iter()
                .find(|r| r.region_id == current_home)
                .is_some_and(|r| !r.avoid || !has_non_avoid);

        if current_valid {
            return None;
        }

        self.pick_best_candidate(
            derp_map,
            &eligible,
            now,
            Some(self_node_home_derp).filter(|&id| id != 0),
            None,
        )
    }

    /// Records a successful DERP connection handshake, clearing region cooldown
    /// and global retry backoff.
    pub(crate) fn on_connected(&mut self, region_id: u16, now: Instant) {
        let health = self.regions.entry(region_id).or_default();
        health.consecutive_failures = 0;
        health.cooldown_until = None;
        health.last_connected_at = Some(now);
        health.last_error = None;
        self.retry_backoff = None;
    }

    /// Handles a disconnect or failed connect for the current `home_derp`.
    pub(crate) fn on_home_disconnected(
        &mut self,
        region_id: u16,
        was_connected: bool,
        error: Option<String>,
        now: Instant,
        derp_map: &DerpMap,
    ) -> HomeDisconnectDecision {
        let health = self.regions.entry(region_id).or_default();
        health.consecutive_failures = health.consecutive_failures.saturating_add(1);
        health.last_error = error;

        let eligible = eligible_regions(derp_map);
        if eligible.is_empty() {
            return HomeDisconnectDecision::NoEligibleRegion;
        }

        // A previously healthy connection gets 1 fast local reconnect attempt
        // before triggering cross-region failover (handles DERP restarts cleanly).
        if was_connected && health.consecutive_failures == 1 {
            let delay = self.next_backoff();
            return HomeDisconnectDecision::RetryAfter {
                region_id,
                delay,
                reason: "transient_disconnect_fast_retry",
            };
        }

        // Connection failed before handshake completed (offline/unreachable region)
        // or dropped repeatedly: place region in exponential cooldown and fail over.
        let shift = health.consecutive_failures.saturating_sub(1).min(5);
        let cooldown = INITIAL_REGION_COOLDOWN
            .saturating_mul(1_u32 << shift)
            .min(MAX_REGION_COOLDOWN);
        health.cooldown_until = Some(now + cooldown);
        health.measured_rtt = None;

        if let Some(next_region) =
            self.pick_best_candidate(derp_map, &eligible, now, None, Some(region_id))
        {
            self.retry_backoff = None;
            return HomeDisconnectDecision::Failover {
                next_region,
                reason: if !was_connected {
                    "connect_failed_failover"
                } else {
                    "repeated_disconnect_failover"
                },
            };
        }

        // All eligible regions are currently in cooldown or this is the only region.
        // Rotate across regions if multiple exist, using bounded exponential backoff.
        let delay = self.next_backoff();
        let next_target = if eligible.len() > 1 {
            self.pick_earliest_cooldown(&eligible, region_id)
                .unwrap_or(region_id)
        } else {
            region_id
        };
        if next_target != region_id {
            HomeDisconnectDecision::RetryAfter {
                region_id: next_target,
                delay,
                reason: "all_regions_degraded_rotate",
            }
        } else {
            HomeDisconnectDecision::RetryAfter {
                region_id,
                delay,
                reason: "all_regions_degraded_backoff",
            }
        }
    }

    /// Applies Netcheck probe outcomes and returns `Some(new_home)` if the node
    /// should switch home DERP (immediately when disconnected, or with hysteresis
    /// when already connected).
    pub(crate) fn apply_probe_results(
        &mut self,
        outcomes: &[DerpProbeOutcome],
        now: Instant,
        current_home: u16,
        current_connected: bool,
        derp_map: &DerpMap,
    ) -> Option<u16> {
        for outcome in outcomes {
            let health = self.regions.entry(outcome.region_id).or_default();
            if let Some(latency) = outcome.latency {
                health.measured_rtt = Some(latency);
                // Do not clear an active handshake-failure cooldown via TLS probe alone
                // (guards against reverse proxies accepting TLS while returning HTTP 502).
            } else {
                health.measured_rtt = None;
                health.last_error = outcome.error.clone();
                if health.cooldown_until.is_none_or(|until| until <= now) {
                    health.cooldown_until = Some(now + INITIAL_REGION_COOLDOWN);
                }
            }
        }

        let eligible = eligible_regions(derp_map);
        if eligible.is_empty() {
            return None;
        }

        let has_reachable_non_avoid = eligible.iter().any(|r| {
            !r.avoid
                && !self.is_in_cooldown(r.region_id, now)
                && self
                    .regions
                    .get(&r.region_id)
                    .is_some_and(|h| h.measured_rtt.is_some())
        });

        let best = eligible
            .iter()
            .filter(|r| !has_reachable_non_avoid || !r.avoid)
            .filter(|r| !self.is_in_cooldown(r.region_id, now))
            .filter_map(|r| {
                let rtt = self.regions.get(&r.region_id)?.measured_rtt?;
                let score = effective_score(derp_map, r.region_id, rtt);
                Some((r.region_id, rtt, score))
            })
            .min_by(|a, b| a.2.total_cmp(&b.2).then_with(|| a.0.cmp(&b.0)))?;

        if best.0 == current_home {
            return None;
        }

        if current_home == 0 {
            return Some(best.0);
        }

        // If current home is marked `avoid` and we found a reachable non-`avoid` region, switch.
        let current_is_avoid = eligible
            .iter()
            .find(|r| r.region_id == current_home)
            .is_none_or(|r| r.avoid);
        if current_is_avoid && has_reachable_non_avoid {
            return Some(best.0);
        }

        let current_rtt = if self.is_in_cooldown(current_home, now) {
            None
        } else {
            self.regions.get(&current_home).and_then(|h| h.measured_rtt)
        };

        // If current home is not connected and failed the probe (or is in cooldown),
        // switch immediately to the best reachable region.
        if !current_connected && current_rtt.is_none() {
            return Some(best.0);
        }

        // If current home is reachable (connected or currently connecting cleanly),
        // require meaningful RTT improvement to avoid needless churn over sub-ms jitter.
        if let Some(cur_rtt) = current_rtt {
            let cur_score = effective_score(derp_map, current_home, cur_rtt);
            let improved_ratio = best.2 < cur_score * SWITCH_HYSTERESIS_RATIO;
            let improved_abs = cur_rtt.saturating_sub(best.1) >= SWITCH_MIN_IMPROVEMENT;
            if improved_ratio && improved_abs {
                return Some(best.0);
            }
        }

        None
    }

    /// Clears cooldowns and retry backoff when host network topology changes.
    pub(crate) fn on_network_change(&mut self) {
        for health in self.regions.values_mut() {
            health.consecutive_failures = 0;
            health.cooldown_until = None;
            health.measured_rtt = None;
        }
        self.retry_backoff = None;
    }

    /// Formats measured per-region latencies for `tailcfg::NetInfo.DERPLatency` (in seconds).
    pub(crate) fn netinfo_latencies(&self) -> BTreeMap<String, f64> {
        let mut out = BTreeMap::new();
        for (&region_id, health) in &self.regions {
            if let Some(rtt) = health.measured_rtt {
                out.insert(format!("{region_id}-v4"), rtt.as_secs_f64());
            }
        }
        out
    }

    /// Returns measured per-region latencies in milliseconds for local endpoint snapshots.
    pub(crate) fn latencies_ms(&self) -> BTreeMap<u16, u64> {
        let mut out = BTreeMap::new();
        for (&region_id, health) in &self.regions {
            if let Some(rtt) = health.measured_rtt {
                out.insert(region_id, rtt.as_millis() as u64);
            }
        }
        out
    }

    /// Returns region IDs ordered by preference for STUN fallback probing.
    pub(crate) fn ordered_stun_regions(&self, derp_map: &DerpMap, home_derp: u16) -> Vec<u16> {
        let Some(regions) = derp_map.regions.as_ref() else {
            return Vec::new();
        };
        let now = Instant::now();
        let mut ordered = Vec::new();
        if home_derp != 0 && regions.get(&home_derp).is_some_and(|r| r.is_some()) {
            ordered.push(home_derp);
        }

        let mut others: Vec<(bool, bool, u64, u16)> = regions
            .iter()
            .filter_map(|(&id, maybe_r)| {
                let r = maybe_r.as_ref()?;
                if id == 0 || id == home_derp {
                    return None;
                }
                let in_cooldown = self.is_in_cooldown(id, now);
                let rtt_ms = self
                    .regions
                    .get(&id)
                    .and_then(|h| h.measured_rtt)
                    .map_or(u64::MAX, |d| d.as_millis() as u64);
                Some((r.avoid, in_cooldown, rtt_ms, id))
            })
            .collect();
        others.sort_unstable();
        ordered.extend(others.into_iter().map(|(_, _, _, id)| id));
        ordered
    }

    /// Returns eligible regions from `derp_map` suitable for background Netcheck probing.
    pub(crate) fn probe_candidates(&self, derp_map: &DerpMap) -> Vec<DerpRegion> {
        eligible_regions(derp_map).into_iter().cloned().collect()
    }

    fn is_in_cooldown(&self, region_id: u16, now: Instant) -> bool {
        self.regions
            .get(&region_id)
            .and_then(|h| h.cooldown_until)
            .is_some_and(|until| now < until)
    }

    fn next_backoff(&mut self) -> Duration {
        let next = match self.retry_backoff {
            None => INITIAL_HOME_RETRY_BACKOFF,
            Some(prev) => prev.saturating_mul(2).min(MAX_HOME_RETRY_BACKOFF),
        };
        self.retry_backoff = Some(next);
        next
    }

    fn pick_best_candidate(
        &self,
        derp_map: &DerpMap,
        eligible: &[&DerpRegion],
        now: Instant,
        preferred_hint: Option<u16>,
        exclude: Option<u16>,
    ) -> Option<u16> {
        let available: Vec<&DerpRegion> = eligible
            .iter()
            .copied()
            .filter(|r| Some(r.region_id) != exclude)
            .filter(|r| !self.is_in_cooldown(r.region_id, now))
            .collect();

        if available.is_empty() {
            return None;
        }

        let has_non_avoid = available.iter().any(|r| !r.avoid);
        let pool: Vec<&DerpRegion> = available
            .into_iter()
            .filter(|r| !has_non_avoid || !r.avoid)
            .collect();

        // 1. Prefer measured reachable region with lowest weighted RTT.
        if let Some((best_id, _)) = pool
            .iter()
            .filter_map(|r| {
                let rtt = self.regions.get(&r.region_id)?.measured_rtt?;
                Some((r.region_id, effective_score(derp_map, r.region_id, rtt)))
            })
            .min_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)))
        {
            return Some(best_id);
        }

        // 2. Otherwise honor control hint if eligible and not in cooldown.
        if let Some(hint) = preferred_hint {
            if pool.iter().any(|r| r.region_id == hint) {
                return Some(hint);
            }
        }

        // 3. Deterministic lowest region_id fallback.
        pool.iter().map(|r| r.region_id).min()
    }

    fn pick_earliest_cooldown(&self, eligible: &[&DerpRegion], exclude: u16) -> Option<u16> {
        let has_non_avoid = eligible.iter().any(|r| !r.avoid && r.region_id != exclude);
        eligible
            .iter()
            .filter(|r| r.region_id != exclude)
            .filter(|r| !has_non_avoid || !r.avoid)
            .min_by_key(|r| {
                let until = self
                    .regions
                    .get(&r.region_id)
                    .and_then(|h| h.cooldown_until);
                (until, r.region_id)
            })
            .map(|r| r.region_id)
    }
}

pub(crate) fn eligible_regions(derp_map: &DerpMap) -> Vec<&DerpRegion> {
    let Some(regions) = derp_map.regions.as_ref() else {
        return Vec::new();
    };
    regions
        .iter()
        .filter_map(|(&id, maybe_region)| {
            let region = maybe_region.as_ref()?;
            if id == 0 || region.no_measure_no_home {
                return None;
            }
            if !region.nodes.iter().any(|n| !n.stun_only) {
                return None;
            }
            Some(region)
        })
        .collect()
}

fn effective_score(derp_map: &DerpMap, region_id: u16, rtt: Duration) -> f64 {
    let multiplier = derp_map
        .home_params
        .as_ref()
        .and_then(|hp| hp.region_score.get(&region_id))
        .copied()
        .filter(|m| m.is_finite() && *m > 0.0)
        .unwrap_or(1.0);
    rtt.as_secs_f64() * multiplier
}
