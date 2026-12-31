//! Bounded return-round fair admission coordinator coupled to `CarrierOriginalTotals`.
//! Uses a strict FIFO rotating contender queue gated by live redeemable
//! standard capacity (`free_standard`), preventing intermediate owners or
//! concurrent critical occupancy (before or after returns) from starving the
//! head recipient while preserving per-request critical/standard accounting.
use super::*;
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// Bounded window during which an under-share contending outbound retains its
/// fair-handover claim without sending new requests. Prevents stale claims from
/// starving active siblings once demand subsides.
const CONTENDER_TTL: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug)]
struct OwnerUsage {
    standard_in_use: usize,
    critical_in_use: usize,
    soft_limit: usize,
}

impl OwnerUsage {
    fn total(self) -> usize {
        self.standard_in_use + self.critical_in_use
    }
}

#[derive(Clone, Copy, Debug)]
struct Contender {
    owner_key: usize,
    last_seen_at: Instant,
}

#[derive(Default)]
pub(in crate::controlled_carrier::totals) struct FairCoordinator {
    owners: HashMap<usize, OwnerUsage>,
    contenders: VecDeque<Contender>,
    returns_since_contention: usize,
    pending_handovers: usize,
    total_handovers: u64,
    total_borrowed_admissions: u64,
}

impl FairCoordinator {
    pub(in crate::controlled_carrier::totals) fn reset(&mut self) {
        self.owners.clear();
        self.contenders.clear();
        self.returns_since_contention = 0;
        self.pending_handovers = 0;
        self.total_handovers = 0;
        self.total_borrowed_admissions = 0;
    }

    pub(in crate::controlled_carrier::totals) fn clear_contender(
        &mut self,
        owner_key: usize,
        standard_ceiling: usize,
    ) {
        if let Some(pos) = self.contender_index(owner_key) {
            self.contenders.remove(pos);
            if self.contenders.is_empty() {
                self.returns_since_contention = 0;
                self.pending_handovers = 0;
            } else {
                let deficit = self.total_contender_deficit(standard_ceiling);
                self.pending_handovers = self.pending_handovers.min(deficit);
            }
        }
    }

    fn standard_in_use(&self, owner_key: usize) -> usize {
        self.owners
            .get(&owner_key)
            .map_or(0, |usage| usage.standard_in_use)
    }

    fn total_in_use(&self, owner_key: usize) -> usize {
        self.owners.get(&owner_key).map_or(0, |usage| usage.total())
    }

    fn contender_index(&self, owner_key: usize) -> Option<usize> {
        self.contenders
            .iter()
            .position(|entry| entry.owner_key == owner_key)
    }

    fn active_standard_owners(&self, incoming: Option<usize>) -> usize {
        let mut count = self
            .owners
            .iter()
            .filter(|(_, usage)| usage.standard_in_use > 0)
            .count();
        for entry in &self.contenders {
            let already_counted = self
                .owners
                .get(&entry.owner_key)
                .is_some_and(|usage| usage.standard_in_use > 0);
            if !already_counted {
                count += 1;
            }
        }
        if let Some(owner_key) = incoming {
            let already_counted = self.contender_index(owner_key).is_some()
                || self
                    .owners
                    .get(&owner_key)
                    .is_some_and(|usage| usage.standard_in_use > 0);
            if !already_counted {
                count += 1;
            }
        }
        count.max(1)
    }

    fn fair_share(&self, standard_ceiling: usize, incoming: Option<usize>) -> usize {
        (standard_ceiling / self.active_standard_owners(incoming)).max(1)
    }

    fn total_contender_deficit(&self, standard_ceiling: usize) -> usize {
        let share = self.fair_share(standard_ceiling, None);
        self.contenders
            .iter()
            .map(|entry| share.saturating_sub(self.standard_in_use(entry.owner_key)))
            .sum()
    }

    /// Handover slots currently redeemable against live standard headroom.
    fn redeemable_handovers(&self, standard_ceiling: usize, total_charged: usize) -> usize {
        if self.contenders.is_empty() || self.pending_handovers == 0 {
            return 0;
        }
        let free_standard = standard_ceiling.saturating_sub(total_charged);
        let deficit = self.total_contender_deficit(standard_ceiling);
        self.pending_handovers.min(free_standard).min(deficit)
    }

    fn prune_contenders(&mut self, now: Instant, standard_ceiling: usize) {
        if self.contenders.is_empty() {
            self.returns_since_contention = 0;
            self.pending_handovers = 0;
            return;
        }
        let share = self.fair_share(standard_ceiling, None);
        let owners = &self.owners;
        self.contenders.retain(|entry| {
            let in_use = owners
                .get(&entry.owner_key)
                .map_or(0, |usage| usage.standard_in_use);
            now.saturating_duration_since(entry.last_seen_at) <= CONTENDER_TTL && in_use < share
        });
        if self.contenders.is_empty() {
            self.returns_since_contention = 0;
            self.pending_handovers = 0;
        } else {
            let deficit = self.total_contender_deficit(standard_ceiling);
            self.pending_handovers = self.pending_handovers.min(deficit);
        }
    }

    fn record_contender(&mut self, owner_key: usize, now: Instant) {
        if let Some(idx) = self.contender_index(owner_key) {
            self.contenders[idx].last_seen_at = now;
        } else {
            self.contenders.push_back(Contender {
                owner_key,
                last_seen_at: now,
            });
        }
    }

    /// Evaluate admission for `owner_key` before inserting into `originals`.
    /// `request_class` is per-request (allowing trusted Runtime critical
    /// services on a Standard outbound to use the critical reserve without
    /// upgrading the whole outbound or bypassing local/Host hard caps).
    pub(in crate::controlled_carrier::totals) fn try_admit(
        &mut self,
        owner_key: usize,
        request_class: CarrierAdmissionClass,
        owner_policy: CarrierOwnerPolicy,
        totals_policy: CarrierTotalsPolicy,
        total_charged: usize,
    ) -> Result<(), LocalCapacityDenial> {
        let host_limit = totals_policy.limit.get();
        let standard_ceiling = totals_policy.standard_ceiling();
        let rounds = totals_policy.fair_rebalance_rounds.get();
        let is_standard = request_class == CarrierAdmissionClass::Standard;
        let owner_total = self.total_in_use(owner_key);
        let at_local_hard_limit =
            !owner_policy.borrowable && owner_total >= owner_policy.soft_limit.get();

        if is_standard && at_local_hard_limit {
            let now = Instant::now();
            self.prune_contenders(now, standard_ceiling);
            self.clear_contender(owner_key, standard_ceiling);
            let share = self.fair_share(standard_ceiling, Some(owner_key));
            return Err(LocalCapacityDenial {
                scope: CapacityDenialScope::LocalHardLimit,
                limit: owner_policy.soft_limit.get(),
                in_use: owner_total,
                fair_share: Some(share),
                rebalance_rounds: Some(rounds),
                breakdown: None,
            });
        }

        if total_charged >= host_limit {
            if is_standard {
                let now = Instant::now();
                self.prune_contenders(now, standard_ceiling);
                let share = self.fair_share(standard_ceiling, Some(owner_key));
                if self.standard_in_use(owner_key) < share {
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
                standard_in_use: 0,
                critical_in_use: 0,
                soft_limit: owner_policy.soft_limit.get(),
            });
            entry.critical_in_use += 1;
            return Ok(());
        }

        let now = Instant::now();
        self.prune_contenders(now, standard_ceiling);
        let owner_std = self.standard_in_use(owner_key);
        let share = self.fair_share(standard_ceiling, Some(owner_key));

        if total_charged >= standard_ceiling {
            if owner_std < share {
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

        let free_standard = standard_ceiling.saturating_sub(total_charged);
        let redeemable = self.redeemable_handovers(standard_ceiling, total_charged);
        let is_head_recipient = redeemable > 0
            && self
                .contenders
                .front()
                .is_some_and(|head| head.owner_key == owner_key);

        if !is_head_recipient && redeemable > 0 && free_standard <= redeemable {
            if owner_std < share {
                self.record_contender(owner_key, now);
            }
            return Err(LocalCapacityDenial {
                scope: CapacityDenialScope::FairRebalance,
                limit: standard_ceiling,
                in_use: owner_std,
                fair_share: Some(share),
                rebalance_rounds: Some(rounds),
                breakdown: None,
            });
        }

        let entry = self.owners.entry(owner_key).or_insert(OwnerUsage {
            standard_in_use: 0,
            critical_in_use: 0,
            soft_limit: owner_policy.soft_limit.get(),
        });
        entry.standard_in_use += 1;
        let new_std = entry.standard_in_use;
        let soft_limit = entry.soft_limit;

        if new_std > soft_limit {
            self.total_borrowed_admissions = self.total_borrowed_admissions.saturating_add(1);
        }
        if is_head_recipient {
            self.pending_handovers = self.pending_handovers.saturating_sub(1);
            self.total_handovers = self.total_handovers.saturating_add(1);
            let mut head = self.contenders.pop_front().unwrap();
            if new_std < share {
                head.last_seen_at = now;
                self.contenders.push_back(head);
            }
            if self.contenders.is_empty() {
                self.returns_since_contention = 0;
                self.pending_handovers = 0;
            } else {
                let deficit = self.total_contender_deficit(standard_ceiling);
                self.pending_handovers = self.pending_handovers.min(deficit);
            }
        } else if let Some(idx) = self.contender_index(owner_key) {
            if new_std >= share {
                self.contenders.remove(idx);
                if self.contenders.is_empty() {
                    self.returns_since_contention = 0;
                    self.pending_handovers = 0;
                } else {
                    let deficit = self.total_contender_deficit(standard_ceiling);
                    self.pending_handovers = self.pending_handovers.min(deficit);
                }
            } else {
                self.contenders[idx].last_seen_at = now;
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
        slot_class: CarrierAdmissionClass,
        totals_policy: CarrierTotalsPolicy,
    ) {
        if let Some(entry) = self.owners.get_mut(&owner_key) {
            match slot_class {
                CarrierAdmissionClass::Standard => {
                    entry.standard_in_use = entry
                        .standard_in_use
                        .checked_sub(1)
                        .expect("standard carrier coordinator conservation");
                }
                CarrierAdmissionClass::Critical => {
                    entry.critical_in_use = entry
                        .critical_in_use
                        .checked_sub(1)
                        .expect("critical carrier coordinator conservation");
                }
            }
            if entry.total() == 0 {
                self.owners.remove(&owner_key);
            }
        }
        if !self.contenders.is_empty() && slot_class == CarrierAdmissionClass::Standard {
            let standard_ceiling = totals_policy.standard_ceiling();
            self.prune_contenders(Instant::now(), standard_ceiling);
            if !self.contenders.is_empty() {
                self.returns_since_contention += 1;
                let rounds = totals_policy.fair_rebalance_rounds.get();
                if self.returns_since_contention >= rounds {
                    self.returns_since_contention = 0;
                    let deficit = self.total_contender_deficit(standard_ceiling);
                    self.pending_handovers = (self.pending_handovers + 1).min(deficit);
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
            per_owner_originals_sum += usage.total();
            if usage.standard_in_use > 0 {
                standard_charged += usage.standard_in_use;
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
            handover_credits: self.redeemable_handovers(policy.standard_ceiling(), charged),
            total_handovers: self.total_handovers,
            total_borrowed_admissions: self.total_borrowed_admissions,
        }
    }
}
