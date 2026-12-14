//! Declared completion and sticky task faults are different retained facts.
//! Native declarations remain unconfirmed without provider-level physical proof.
mod receive;
use super::*;
use futures_util::{stream::FuturesUnordered, StreamExt};
use std::collections::BTreeSet;
use zero_core::component::ComponentInstanceId;

#[cfg(feature = "raw-ip-runtime")]
impl ComponentCatalog {
    /// Published device originals can also be retained by an external
    /// Source or the device inventory. Close their catalog borrowers before
    /// those owners receive the global stop request.
    pub async fn shutdown_device_borrowers(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<(), ChannelError> {
        self.drive_supervised(async {
            let _transition = tokio::time::timeout_at(deadline, self.transition.lock())
                .await
                .map_err(|_| invalid(Reason::Timeout, "component transition remains owned"))?;
            let plans = self.shutdown_plans();
            let donors = plans
                .iter()
                .flat_map(|plan| plan.device_instances())
                .collect();
            if BTreeSet::is_empty(&donors) {
                return Ok(());
            }
            self.admission.freeze_loans().retain();
            let mut failure = None;
            for plan in plans {
                let borrowers = plan.device_borrowers(&donors);
                if borrowers.is_empty() {
                    continue;
                }
                if let Err(error) = plan.confirm_instances(&borrowers, deadline).await {
                    failure.get_or_insert(error);
                }
            }
            failure.map_or(Ok(()), Err)
        })
        .await
    }

    /// Progress only independent catalog owners while the external device
    /// publication still owes a borrower receipt. Retain the published graph
    /// and its donors; this is not a full catalog shutdown receipt.
    pub async fn shutdown_independent_of_devices(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<(), ChannelError> {
        self.drive_supervised(async {
            let _transition = tokio::time::timeout_at(deadline, self.transition.lock())
                .await
                .map_err(|_| invalid(Reason::Timeout, "component transition remains owned"))?;
            self.admission.close();
            let plans = self.shutdown_plans();
            let donors: BTreeSet<_> = plans
                .iter()
                .flat_map(|plan| plan.device_instances())
                .collect();
            let mut keep = donors.clone();
            for plan in &plans {
                let confirmed = plan
                    .confirmed_declared_close
                    .lock()
                    .expect("component close proof poisoned");
                keep.extend(
                    plan.device_borrowers(&donors)
                        .into_iter()
                        .filter(|id| !confirmed.contains(id)),
                );
            }
            loop {
                let before = keep.len();
                for (plan, slot) in plans
                    .iter()
                    .flat_map(|plan| plan.order.iter().map(move |slot| (plan, slot)))
                {
                    if keep.contains(&slot.instance_id()) {
                        keep.extend(plan.retirement_dependencies(slot));
                    }
                }
                if keep.len() == before {
                    break;
                }
            }
            let mut failure = None;
            for plan in plans {
                let independent = plan
                    .order
                    .iter()
                    .map(|slot| slot.instance_id())
                    .filter(|instance| !keep.contains(instance))
                    .collect();
                if let Err(error) = plan.confirm_instances(&independent, deadline).await {
                    failure.get_or_insert(error);
                }
                if let Some(error) = plan.retirement_faults(&independent).first() {
                    failure.get_or_insert_with(|| error.retained());
                }
            }
            failure.map_or(Ok(()), Err)
        })
        .await
    }
}

impl ComponentPlan {
    #[cfg(feature = "raw-ip-runtime")]
    fn device_instances(&self) -> impl Iterator<Item = ComponentInstanceId> + '_ {
        self.order
            .iter()
            .filter(|slot| self.deferred_devices.contains(&slot.id))
            .map(|slot| slot.instance_id())
    }

    #[cfg(feature = "raw-ip-runtime")]
    fn device_borrowers(
        &self,
        donors: &BTreeSet<ComponentInstanceId>,
    ) -> BTreeSet<ComponentInstanceId> {
        let loans = self.borrowing.loan_snapshot().1;
        // A loan edge to a deferred device was recorded only after its
        // actual carrier provider admitted the generation.
        let mut consumers = loans
            .iter()
            .filter(|(_, donor)| donors.contains(donor))
            .map(|(consumer, _)| *consumer)
            .filter(|consumer| {
                self.order
                    .iter()
                    .any(|slot| slot.instance_id() == *consumer)
            })
            .collect::<BTreeSet<_>>();
        if consumers.is_empty() {
            return consumers;
        }
        loop {
            let before = consumers.len();
            for slot in &self.order {
                if self
                    .retirement_dependencies(slot)
                    .iter()
                    .any(|dependency| consumers.contains(dependency))
                {
                    consumers.insert(slot.instance_id());
                }
            }
            if consumers.len() == before {
                break;
            }
        }
        consumers
    }

    /// The slot combines actual protocol/task receipts with declaration-wide
    /// provider evidence before returning a complete report. Unknown native or
    /// transferred users therefore remain charged here.
    pub(super) async fn confirm_instances(
        &self,
        instances: &BTreeSet<ComponentInstanceId>,
        deadline: tokio::time::Instant,
    ) -> Result<(), ChannelError> {
        let _closing = tokio::time::timeout_at(deadline, self.closing.lock())
            .await
            .map_err(|_| invalid(Reason::Timeout, "component close collection remains owned"))?;
        let nodes: BTreeMap<_, _> = self
            .order
            .iter()
            .filter(|slot| instances.contains(&slot.instance_id()))
            .map(|slot| (slot.instance_id(), slot.clone()))
            .collect();
        let waves =
            super::replacement::order::close_waves(&nodes, &self.borrowing.loan_snapshot().1)?;
        if nodes.len() != instances.len() {
            return Err(invalid(
                Reason::InvalidConfig,
                "retirement contains an unknown owner",
            ));
        }
        for slot in nodes.values() {
            slot.fence_retirement();
        }
        let mut pending = None;
        let mut blocked: BTreeSet<ComponentInstanceId> = BTreeSet::new();
        for (wave_index, wave) in waves.into_iter().enumerate() {
            if pending.is_some() && tokio::time::Instant::now() >= deadline {
                tracing::warn!(
                    wave_index,
                    remaining_ms = 0_u64,
                    deferred_groups = ?wave,
                    "skipping subsequent plan retirement wave after prior component exhausted shutdown deadline"
                );
                break;
            }
            let mut active_groups = Vec::new();
            for group in wave {
                if group.iter().any(|id| blocked.contains(id)) {
                    for id in &group {
                        blocked.extend(self.retirement_dependencies(&nodes[id]));
                    }
                    continue;
                }
                active_groups.push(group);
            }
            let mut closing = FuturesUnordered::new();
            for (group_index, group) in active_groups.iter().enumerate() {
                for identity in group {
                    if self
                        .confirmed_declared_close
                        .lock()
                        .expect("component close proof poisoned")
                        .contains(identity)
                    {
                        continue;
                    }
                    let slot = nodes[identity].clone();
                    closing.push(async move {
                        let started = tokio::time::Instant::now();
                        let stage_remaining_ms =
                            deadline.saturating_duration_since(started).as_millis() as u64;
                        let result = slot.shutdown(deadline).await;
                        let elapsed_ms = started.elapsed().as_millis() as u64;
                        // Archive inside the awaited original, before it becomes a
                        // completed stream item that an observer could discard.
                        let outcome = self.receive_instance_close(&slot, result);
                        if let Err(error) = &outcome {
                            tracing::warn!(
                                instance = ?slot.instance_id(),
                                owner = ?slot.recipe.spec().owner,
                                stage_remaining_ms,
                                elapsed_ms,
                                error = %error,
                                "component retirement failed"
                            );
                        }
                        (group_index, outcome)
                    });
                }
            }
            let mut failed_groups = BTreeSet::new();
            while let Some((group_index, result)) = closing.next().await {
                if let Err(error) = result {
                    failed_groups.insert(group_index);
                    pending.get_or_insert(error);
                }
            }
            for group_index in failed_groups {
                for id in &active_groups[group_index] {
                    blocked.extend(self.retirement_dependencies(&nodes[id]));
                }
            }
        }
        pending.map_or(Ok(()), Err)
    }

    pub(super) fn confirmed(&self, instances: &BTreeSet<ComponentInstanceId>) -> bool {
        let closed = self
            .confirmed_declared_close
            .lock()
            .expect("component close proof poisoned");
        instances.is_subset(&closed)
    }

    pub(super) fn retirement_faults(
        &self,
        instances: &BTreeSet<ComponentInstanceId>,
    ) -> Vec<Arc<plan::PlanFailure>> {
        self.failures
            .lock()
            .expect("component failures poisoned")
            .values()
            .filter(|failure| instances.contains(&failure.instance()))
            .cloned()
            .collect()
    }
}
