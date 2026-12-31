//! Bounded return-round fair admission coordinator coupled to `CarrierOriginalTotals`.
//! Uses a rotating FIFO queue of assigned handover recipients so neither
//! intermediate owners nor sibling under-share outbounds can starve or deadlock
//! one another, while preserving strict per-request critical/standard accounting.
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
    assigned_credits: usize,
}

#[derive(Default)]
pub(in crate::controlled_carrier::totals) struct FairCoordinator {
    owners: HashMap<usize, OwnerUsage>,
    contenders: VecDeque<Contender>,
    returns_since_contention: usize,
    total_handovers: u64,
    total_borrowed_admissions: u64,
}

impl FairCoordinator {
    pub(in crate::controlled_carrier::totals) fn reset(&mut self) {
        self.owners.clear();
        self.contenders.clear();
        self.returns_since_contention = 0;
        self.total_handovers = 0;
        self.total_borrowed_admissions = 0;
    }

    pub(in crate::controlled_carrier::totals) fn clear_contender(
        &mut self,
        owner_key: usize,
        standard_ceiling: usize,
    ) {
        if let Some(pos) = self
            .contenders
            .iter()
            .position(|entry| entry.owner_key == owner_key)
        {
            let removed = self.contenders.remove(pos).unwrap();
            if self.contenders.is_empty() {
                self.returns_since_contention = 0;
            } else if removed.assigned_credits > 0 {
                self.redistribute_credits(removed.assigned_credits, standard_ceiling);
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

    fn total_assigned_credits(&self) -> usize {
        self.contenders.iter().map(|c| c.assigned_credits).sum()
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

    fn redistribute_credits(&mut self, mut credits: usize, standard_ceiling: usize) {
        while credits > 0 && !self.contenders.is_empty() {
            if !self.assign_one_round_robin(standard_ceiling) {
                break;
            }
            credits -= 1;
        }
    }

    fn assign_one_round_robin(&mut self, standard_ceiling: usize) -> bool {
        let share = self.fair_share(standard_ceiling, None);
        let len = self.contenders.len();
        for offset in 0..len {
            let entry = self.contenders[offset];
            let deficit = share.saturating_sub(self.standard_in_use(entry.owner_key));
            if entry.assigned_credits < deficit {
                let mut recipient = self.contenders.remove(offset).unwrap();
                recipient.assigned_credits += 1;
                self.contenders.push_back(recipient);
                return true;
            }
        }
        false
    }

    fn prune_contenders(&mut self, now: Instant, standard_ceiling: usize) {
        if self.contenders.is_empty() {
            return;
        }
        let share = self.fair_share(standard_ceiling, None);
        let mut reclaimed = 0usize;
        let mut retained = VecDeque::with_capacity(self.contenders.len());
        while let Some(mut entry) = self.contenders.pop_front() {
            let in_use = self.standard_in_use(entry.owner_key);
            let fresh = now.saturating_duration_since(entry.last_seen_at) <= CONTENDER_TTL;
            if fresh && in_use < share {
                let deficit = share - in_use;
                if entry.assigned_credits > deficit {
                    reclaimed += entry.assigned_credits - deficit;
                    entry.assigned_credits = deficit;
                }
                retained.push_back(entry);
            } else {
                reclaimed += entry.assigned_credits;
            }
        }
        self.contenders = retained;
        if self.contenders.is_empty() {
            self.returns_since_contention = 0;
        } else if reclaimed > 0 {
            self.redistribute_credits(reclaimed, standard_ceiling);
        }
    }

    fn record_contender(&mut self, owner_key: usize, now: Instant) {
        if let Some(idx) = self.contender_index(owner_key) {
            self.contenders[idx].last_seen_at = now;
        } else {
            self.contenders.push_back(Contender {
                owner_key,
                last_seen_at: now,
                assigned_credits: 0,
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
        let owner_total = self.total_in_use(owner_key);
        let share = self.fair_share(standard_ceiling, Some(owner_key));

        if !owner_policy.borrowable && owner_total >= owner_policy.soft_limit.get() {
            return Err(LocalCapacityDenial {
                scope: CapacityDenialScope::LocalHardLimit,
                limit: owner_policy.soft_limit.get(),
                in_use: owner_total,
                fair_share: Some(share),
                rebalance_rounds: Some(rounds),
                breakdown: None,
            });
        }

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

        let assigned_idx = self
            .contender_index(owner_key)
            .filter(|&idx| self.contenders[idx].assigned_credits > 0);
        let total_assigned = self.total_assigned_credits();
        let free_standard = standard_ceiling.saturating_sub(total_charged);

        if assigned_idx.is_none() && total_assigned > 0 && free_standard <= total_assigned {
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
        if let Some(idx) = assigned_idx {
            self.contenders[idx].assigned_credits -= 1;
            self.total_handovers = self.total_handovers.saturating_add(1);
        }
        if let Some(idx) = self.contender_index(owner_key) {
            if new_std >= share {
                let removed = self.contenders.remove(idx).unwrap();
                if self.contenders.is_empty() {
                    self.returns_since_contention = 0;
                } else if removed.assigned_credits > 0 {
                    self.redistribute_credits(removed.assigned_credits, standard_ceiling);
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
                    let _ = self.assign_one_round_robin(standard_ceiling);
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
            handover_credits: self.total_assigned_credits(),
            total_handovers: self.total_handovers,
            total_borrowed_admissions: self.total_borrowed_admissions,
        }
    }
}
