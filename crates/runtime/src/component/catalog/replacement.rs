//! One retained target and exact retirement subset, installed before any await.
use super::*;
pub(super) mod order;
pub(super) mod packet_source;
mod publication;
use std::collections::BTreeSet;
use zero_core::component::ComponentInstanceId;

struct Part {
    plan: Arc<ComponentPlan>,
    instances: BTreeSet<ComponentInstanceId>,
}
/// This terminal contains no slots, recipes, configuration or Engine owners.
/// Complete slot reports include lifecycle, transferred-user, task and original
/// provider proof. A missing or Unknown native proof never seals this terminal.
#[derive(Debug)]
pub(crate) struct DeclaredComponentTerminal {
    instances: Box<[ComponentInstanceId]>,
    failures: Box<[Arc<plan::PlanFailure>]>,
}
impl DeclaredComponentTerminal {
    pub(super) fn failure(&self) -> Option<&Arc<plan::PlanFailure>> {
        self.failures().first()
    }
    pub(super) fn instances(&self) -> &[ComponentInstanceId] {
        &self.instances
    }
    pub(super) fn failures(&self) -> &[Arc<plan::PlanFailure>] {
        &self.failures
    }
}
/// Only this retirement can issue or consume its non-Clone capability. A waiter
/// may be cancelled and receive another capability for the same terminal nonce.
pub(super) struct DeclaredCloseReceipt(Arc<DeclaredComponentTerminal>);

pub(super) struct Replacement {
    pub(super) candidate: Arc<ComponentPlan>,
    // The whole diff seals commit ownership; the retirement parts additionally
    // contain affected shared/native owners and their transitive consumers.
    affected_current: Box<[ComponentInstanceId]>,
    started: std::time::Instant,
    parts: Vec<Part>,
    waves: Vec<Vec<Vec<ComponentInstanceId>>>,
    dependencies: BTreeMap<ComponentInstanceId, BTreeSet<ComponentInstanceId>>,
    terminal: OnceLock<Arc<DeclaredComponentTerminal>>,
    released: Mutex<publication::Publication>,
    budget_pause: OnceLock<Arc<ReplacementUsersPause>>,
}
impl Replacement {
    pub(super) fn new(
        candidate: Arc<ComponentPlan>,
        current: Option<&Arc<ComponentPlan>>,
        old: impl IntoIterator<Item = Arc<ComponentPlan>>,
    ) -> Result<Self, ChannelError> {
        let affected_current: Box<[ComponentInstanceId]> = current
            .into_iter()
            .flat_map(|plan| &plan.order)
            .filter(|slot| !candidate.order.iter().any(|next| Arc::ptr_eq(slot, next)))
            .map(|slot| slot.instance_id())
            .collect();
        // Resource-free protocol settings may leave their transferred sessions
        // with the session owner. Rebuilding shared/native state must first
        // close every dependent user, even if that consumer owns no native I/O.
        let mut stop_current = BTreeSet::new();
        if let Some(current) = current {
            loop {
                let before = stop_current.len();
                for slot in &current.order {
                    let spec = slot.recipe.spec();
                    if !candidate.order.iter().any(|next| Arc::ptr_eq(slot, next))
                        && (spec.roles.is_empty()
                            || !spec.resources.is_empty()
                            || spec.task_limit.is_some()
                            || current
                                .borrowing
                                .loan_snapshot()
                                .1
                                .iter()
                                .any(|(_, donor)| *donor == slot.instance_id())
                            || current
                                .retirement_dependencies(slot)
                                .iter()
                                .any(|id| stop_current.contains(id)))
                    {
                        stop_current.insert(slot.instance_id());
                    }
                }
                for slot in &current.order {
                    if slot
                        .lifecycle_group()
                        .is_some_and(|group| group.iter().any(|id| stop_current.contains(id)))
                    {
                        stop_current.extend(slot.lifecycle_group().unwrap().iter().copied());
                    }
                }
                if stop_current.len() == before {
                    break;
                }
            }
            if candidate.order.iter().any(|slot| {
                slot.dependency_instances()
                    .iter()
                    .any(|id| stop_current.contains(id))
            }) {
                return Err(invalid(
                    Reason::StalePlan,
                    "candidate retained a dependency selected for retirement",
                ));
            }
        }
        let mut seen: BTreeMap<ComponentInstanceId, Arc<ComponentSlot>> = BTreeMap::new();
        let mut parts = Vec::new();
        for plan in current.into_iter().cloned().chain(old) {
            if Arc::ptr_eq(&plan, &candidate) {
                continue;
            }
            let mut instances = BTreeSet::new();
            for slot in &plan.order {
                if candidate.order.iter().any(|keep| Arc::ptr_eq(keep, slot))
                    || current.is_some_and(|active| {
                        active.order.iter().any(|keep| Arc::ptr_eq(keep, slot))
                            && !stop_current.contains(&slot.instance_id())
                    })
                {
                    continue;
                }
                if let Some(known) = seen.get(&slot.instance_id()) {
                    if !Arc::ptr_eq(known, slot) {
                        return Err(invalid(
                            Reason::InvalidConfig,
                            "different owners repeated a retiring instance identity",
                        ));
                    }
                    continue;
                }
                seen.insert(slot.instance_id(), slot.clone());
                instances.insert(slot.instance_id());
            }
            if !instances.is_empty() {
                parts.push(Part { plan, instances });
            }
        }
        let loans = candidate.borrowing.loan_snapshot().1;
        let dependencies = seen
            .iter()
            .map(|(id, slot)| {
                (
                    *id,
                    slot.dependency_instances()
                        .iter()
                        .copied()
                        .chain(
                            loans
                                .iter()
                                .filter(|(from, _)| from == id)
                                .map(|(_, to)| *to),
                        )
                        .collect(),
                )
            })
            .collect();
        let waves = order::close_waves(&seen, &loans)?;
        Ok(Self {
            candidate,
            affected_current,
            started: std::time::Instant::now(),
            parts,
            waves,
            dependencies,
            terminal: OnceLock::new(),
            released: Mutex::new(publication::Publication::Pending),
            budget_pause: OnceLock::new(),
        })
    }
    pub(super) fn cleanup_wait(&self) -> (Option<ComponentInstanceId>, std::time::Duration, usize) {
        let mut first = None;
        let mut confirmed = 0;
        for part in &self.parts {
            let closed = part
                .plan
                .confirmed_declared_close
                .lock()
                .expect("component close proof poisoned");
            for instance in &part.instances {
                if closed.contains(instance) {
                    confirmed += 1;
                } else {
                    first.get_or_insert(*instance);
                }
            }
        }
        (first, self.started.elapsed(), confirmed)
    }
    pub(super) fn owned_plans(&self) -> impl Iterator<Item = &Arc<ComponentPlan>> {
        std::iter::once(&self.candidate).chain(self.parts.iter().map(|part| &part.plan))
    }
    pub(super) fn owned_ids(&self) -> impl Iterator<Item = ComponentId> + '_ {
        self.owned_plans()
            .flat_map(|plan| plan.order.iter().map(|slot| slot.id))
    }
    pub(super) fn affected_current(&self) -> &[ComponentInstanceId] {
        &self.affected_current
    }
    pub(super) fn matches_current(&self, current: Option<&Arc<ComponentPlan>>) -> bool {
        let actual: Vec<_> = current
            .into_iter()
            .flat_map(|plan| &plan.order)
            .filter(|slot| {
                !self
                    .candidate
                    .order
                    .iter()
                    .any(|next| Arc::ptr_eq(slot, next))
            })
            .map(|slot| slot.instance_id())
            .collect();
        self.affected_current() == actual.as_slice()
    }
    pub(super) async fn confirm(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<DeclaredCloseReceipt, ChannelError> {
        // Fence new acquisition and cancel Business before the first await.
        // Actual donor revocation follows confirmed consumer cleanup below;
        // otherwise a live HTTP driver would lose its borrowed input mid-EOF.
        for part in &self.parts {
            for slot in &part.plan.order {
                if part.instances.contains(&slot.instance_id()) {
                    slot.fence_retirement();
                }
            }
        }
        let mut pending = None;
        let mut blocked: BTreeSet<ComponentInstanceId> = BTreeSet::new();
        for (wave_index, wave) in self.waves.iter().enumerate() {
            if pending.is_some() && tokio::time::Instant::now() >= deadline {
                tracing::warn!(
                    wave_index,
                    remaining_ms = 0_u64,
                    deferred_groups = ?wave,
                    "skipping subsequent retirement wave after prior component exhausted shutdown deadline"
                );
                break;
            }
            let mut by_part: BTreeMap<usize, Vec<&Vec<ComponentInstanceId>>> = BTreeMap::new();
            for group in wave {
                let part_index = self
                    .parts
                    .iter()
                    .position(|part| part.instances.contains(&group[0]))
                    .unwrap();
                let part = &self.parts[part_index];
                if group.iter().any(|id| !part.instances.contains(id)) {
                    return Err(invalid(
                        Reason::StalePlan,
                        "actual lifecycle group is split across retirement plans",
                    ));
                }
                if group.iter().any(|identity| blocked.contains(identity)) {
                    for identity in group {
                        blocked.extend(self.dependencies[identity].iter());
                    }
                    continue;
                }
                by_part.entry(part_index).or_default().push(group);
            }
            if by_part.is_empty() {
                continue;
            }
            use futures_util::{stream::FuturesUnordered, StreamExt};
            let mut closing = FuturesUnordered::new();
            for (part_index, groups) in by_part {
                let part = &self.parts[part_index];
                let exact: BTreeSet<_> = groups.iter().flat_map(|g| g.iter().copied()).collect();
                closing.push(async move {
                    let result = part.plan.confirm_instances(&exact, deadline).await;
                    (part_index, groups, result)
                });
            }
            while let Some((part_index, groups, result)) = closing.next().await {
                if let Err(error) = result {
                    let part = &self.parts[part_index];
                    for group in groups {
                        let group_set: BTreeSet<_> = group.iter().copied().collect();
                        if !part.plan.confirmed(&group_set) {
                            for identity in group {
                                blocked.extend(self.dependencies[identity].iter());
                            }
                        }
                    }
                    pending.get_or_insert(error);
                }
            }
        }
        if let Some(error) = pending {
            return Err(error);
        }
        if self
            .parts
            .iter()
            .any(|part| !part.plan.confirmed(&part.instances))
        {
            return Err(invalid(
                Reason::Timeout,
                "replacement declared closure remains unconfirmed",
            ));
        }
        let terminal = self.terminal.get_or_init(|| {
            let mut failures = BTreeMap::new();
            let mut instances = BTreeSet::new();
            for part in &self.parts {
                instances.extend(part.instances.iter().copied());
                for failure in part.plan.retirement_faults(&part.instances) {
                    if !failure.reported() {
                        failures.entry(failure.key()).or_insert(failure);
                    }
                }
            }
            Arc::new(DeclaredComponentTerminal {
                instances: instances.into_iter().collect(),
                failures: failures.into_values().collect(),
            })
        });
        Ok(DeclaredCloseReceipt(terminal.clone()))
    }
}

#[cfg(test)]
#[path = "../tests/replacement.rs"]
mod tests;

impl Replacement {
    pub(super) fn terminal(&self) -> Option<&Arc<DeclaredComponentTerminal>> {
        self.terminal.get()
    }
    pub(super) fn budget_pause(&self) -> Option<Arc<ReplacementUsersPause>> {
        self.budget_pause.get().cloned()
    }
    pub(super) fn retains_budget_pause(&self) -> bool {
        self.budget_pause.get().is_some()
    }
    pub(super) fn retain_budget_pause(&self, pause: Arc<ReplacementUsersPause>) {
        assert!(
            self.budget_pause.set(pause).is_ok(),
            "same actual replacement owns its pause once"
        );
    }
}
