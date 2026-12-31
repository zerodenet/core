//! Bounded return-round fair admission coordinator coupled to `CarrierOriginalTotals`.
use super::*;
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Bounded window during which an under-share contending outbound retains its
/// fair-handover claim without sending new requests. Prevents stale claims from
/// starving active siblings once demand subsides.
const CONTENDER_TTL: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug)]
struct OwnerUsage {
    in_use: usize,
    soft_limit: usize,
    standard: bool,
}

#[derive(Clone, Copy, Debug)]
struct Contender {
    last_seen_at: Instant,
}

#[derive(Default)]
pub(in crate::controlled_carrier::totals) struct FairCoordinator {
    owners: HashMap<usize, OwnerUsage>,
    contenders: HashMap<usize, Contender>,
    returns_since_contention: usize,
    handover_credits: usize,
    total_handovers: u64,
    total_borrowed_admissions: u64,
}

impl FairCoordinator {
    pub(in crate::controlled_carrier::totals) fn reset(&mut self) {
        self.owners.clear();
        self.contenders.clear();
        self.returns_since_contention = 0;
        self.handover_credits = 0;
        self.total_handovers = 0;
        self.total_borrowed_admissions = 0;
    }

    pub(in crate::controlled_carrier::totals) fn clear_contender(&mut self, owner_key: usize) {
        if self.contenders.remove(&owner_key).is_some() && self.contenders.is_empty() {
            self.returns_since_contention = 0;
            self.handover_credits = 0;
        }
    }

    fn owner_in_use(&self, owner_key: usize) -> usize {
        self.owners.get(&owner_key).map_or(0, |usage| usage.in_use)
    }

    fn active_standard_owners(&self, incoming: Option<usize>) -> usize {
        let mut count = self
            .owners
            .iter()
            .filter(|(_, usage)| usage.standard && usage.in_use > 0)
            .count();
        for &contender in self.contenders.keys() {
            let already_counted = self
                .owners
                .get(&contender)
                .is_some_and(|usage| usage.standard && usage.in_use > 0);
            if !already_counted {
                count += 1;
            }
        }
        if let Some(owner_key) = incoming {
            let already_counted = self.contenders.contains_key(&owner_key)
                || self
                    .owners
                    .get(&owner_key)
                    .is_some_and(|usage| usage.standard && usage.in_use > 0);
            if !already_counted {
                count += 1;
            }
        }
        count.max(1)
    }

    fn fair_share(&self, standard_ceiling: usize, incoming: Option<usize>) -> usize {
        (standard_ceiling / self.active_standard_owners(incoming)).max(1)
    }

    fn prune_contenders(&mut self, now: Instant, standard_ceiling: usize) {
        if self.contenders.is_empty() {
            return;
        }
        let share = self.fair_share(standard_ceiling, None);
        let owners = &self.owners;
        self.contenders.retain(|&owner_key, contender| {
            let in_use = owners.get(&owner_key).map_or(0, |usage| usage.in_use);
            now.saturating_duration_since(contender.last_seen_at) <= CONTENDER_TTL && in_use < share
        });
        if self.contenders.is_empty() {
            self.returns_since_contention = 0;
            self.handover_credits = 0;
        } else {
            let total_deficit = self.total_contender_deficit(standard_ceiling);
            self.handover_credits = self.handover_credits.min(total_deficit);
        }
    }

    fn total_contender_deficit(&self, standard_ceiling: usize) -> usize {
        let share = self.fair_share(standard_ceiling, None);
        self.contenders
            .keys()
            .map(|&owner_key| share.saturating_sub(self.owner_in_use(owner_key)))
            .sum()
    }

    fn record_contender(&mut self, owner_key: usize, now: Instant) {
        self.contenders
            .insert(owner_key, Contender { last_seen_at: now });
    }

    /// Evaluate admission for `owner_key` before inserting into `originals`.
    /// Does not mutate `owners` until admission succeeds; registers an
    /// under-share standard contender on saturation so subsequent returns
    /// deterministically hand over capacity within `fair_rebalance_rounds`.
    pub(in crate::controlled_carrier::totals) fn try_admit(
        &mut self,
        owner_key: usize,
        owner_policy: CarrierOwnerPolicy,
        totals_policy: CarrierTotalsPolicy,
        total_charged: usize,
    ) -> Result<(), LocalCapacityDenial> {
        let host_limit = totals_policy.limit.get();
        let standard_ceiling = totals_policy.standard_ceiling();
        let rounds = totals_policy.fair_rebalance_rounds.get();
        let is_standard = owner_policy.class == CarrierAdmissionClass::Standard;

        if total_charged >= host_limit {
            if is_standard {
                let now = Instant::now();
                self.prune_contenders(now, standard_ceiling);
                let share = self.fair_share(standard_ceiling, Some(owner_key));
                if self.owner_in_use(owner_key) < share {
                    self.record_contender(owner_key, now);
                }
                return Err(LocalCapacityDenial {
                    scope: CapacityDenialScope::HostHardLimit,
                    limit: host_limit,
                    in_use: total_charged,
                    fair_share: Some(share),
                    rebalance_rounds: Some(rounds),
                    breakdown: None,
                });
            }
            return Err(LocalCapacityDenial {
                scope: CapacityDenialScope::HostHardLimit,
                limit: host_limit,
                in_use: total_charged,
                fair_share: None,
                rebalance_rounds: None,
                breakdown: None,
            });
        }

        if !is_standard {
            let entry = self.owners.entry(owner_key).or_insert(OwnerUsage {
                in_use: 0,
                soft_limit: owner_policy.soft_limit.get(),
                standard: false,
            });
            entry.in_use += 1;
            return Ok(());
        }

        let now = Instant::now();
        self.prune_contenders(now, standard_ceiling);
        let owner_in_use = self.owner_in_use(owner_key);
        let share = self.fair_share(standard_ceiling, Some(owner_key));

        if !owner_policy.borrowable && owner_in_use >= owner_policy.soft_limit.get() {
            return Err(LocalCapacityDenial {
                scope: CapacityDenialScope::LocalHardLimit,
                limit: owner_policy.soft_limit.get(),
                in_use: owner_in_use,
                fair_share: Some(share),
                rebalance_rounds: Some(rounds),
                breakdown: None,
            });
        }

        if total_charged >= standard_ceiling {
            if owner_in_use < share {
                self.record_contender(owner_key, now);
            }
            let scope = if totals_policy.reserved_critical > 0 {
                CapacityDenialScope::CriticalReserve
            } else {
                CapacityDenialScope::HostHardLimit
            };
            return Err(LocalCapacityDenial {
                scope,
                limit: standard_ceiling,
                in_use: total_charged,
                fair_share: Some(share),
                rebalance_rounds: Some(rounds),
                breakdown: None,
            });
        }

        let other_under_share = self
            .contenders
            .keys()
            .any(|&other| other != owner_key && self.owner_in_use(other) < share);
        if other_under_share {
            let free_standard = standard_ceiling.saturating_sub(total_charged);
            let over_fair_or_soft =
                owner_in_use >= share || owner_in_use >= owner_policy.soft_limit.get();
            if over_fair_or_soft
                && self.handover_credits > 0
                && free_standard <= self.handover_credits
            {
                return Err(LocalCapacityDenial {
                    scope: CapacityDenialScope::FairRebalance,
                    limit: standard_ceiling,
                    in_use: owner_in_use,
                    fair_share: Some(share),
                    rebalance_rounds: Some(rounds),
                    breakdown: None,
                });
            }
        }

        let entry = self.owners.entry(owner_key).or_insert(OwnerUsage {
            in_use: 0,
            soft_limit: owner_policy.soft_limit.get(),
            standard: true,
        });
        entry.in_use += 1;
        let new_in_use = entry.in_use;
        let soft_limit = entry.soft_limit;

        if new_in_use > soft_limit {
            self.total_borrowed_admissions = self.total_borrowed_admissions.saturating_add(1);
        }
        if self.contenders.contains_key(&owner_key) {
            if self.handover_credits > 0 {
                self.handover_credits -= 1;
                self.total_handovers = self.total_handovers.saturating_add(1);
            }
            if new_in_use >= share {
                self.contenders.remove(&owner_key);
                if self.contenders.is_empty() {
                    self.returns_since_contention = 0;
                    self.handover_credits = 0;
                }
            } else {
                self.record_contender(owner_key, now);
            }
        }
        Ok(())
    }

    /// Record the confirmed retirement of one real original belonging to
    /// `owner_key`. Must be called only when `state.originals` actually
    /// removed that entry.
    pub(in crate::controlled_carrier::totals) fn on_release(
        &mut self,
        owner_key: usize,
        totals_policy: CarrierTotalsPolicy,
    ) {
        let mut released_standard = false;
        if let Some(entry) = self.owners.get_mut(&owner_key) {
            released_standard = entry.standard;
            entry.in_use = entry
                .in_use
                .checked_sub(1)
                .expect("carrier coordinator conservation");
            if entry.in_use == 0 {
                self.owners.remove(&owner_key);
            }
        }
        if !self.contenders.is_empty() && released_standard {
            let standard_ceiling = totals_policy.standard_ceiling();
            self.prune_contenders(Instant::now(), standard_ceiling);
            if !self.contenders.is_empty() {
                self.returns_since_contention += 1;
                let rounds = totals_policy.fair_rebalance_rounds.get();
                if self.returns_since_contention >= rounds {
                    self.returns_since_contention = 0;
                    let deficit = self.total_contender_deficit(standard_ceiling);
                    self.handover_credits = (self.handover_credits + 1).min(deficit);
                }
            }
        }
    }

    pub(in crate::controlled_carrier::totals) fn snapshot(
        &self,
        policy: CarrierTotalsPolicy,
        charged: usize,
        originals_charged: usize,
        other_charged: usize,
    ) -> CarrierBudgetSnapshot {
        let mut per_owner_originals_sum = 0usize;
        let mut standard_charged = 0usize;
        let mut active_standard_owners = 0usize;
        for usage in self.owners.values() {
            per_owner_originals_sum += usage.in_use;
            if usage.standard && usage.in_use > 0 {
                standard_charged += usage.in_use;
                active_standard_owners += 1;
            }
        }
        CarrierBudgetSnapshot {
            policy,
            charged,
            originals_charged,
            per_owner_originals_sum,
            other_charged,
            standard_charged,
            active_standard_owners,
            contending_owners: self.contenders.len(),
            handover_credits: self.handover_credits,
            total_handovers: self.total_handovers,
            total_borrowed_admissions: self.total_borrowed_admissions,
        }
    }
}
