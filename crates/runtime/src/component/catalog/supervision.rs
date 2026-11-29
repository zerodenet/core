//! One inline join consumer, shared by runtime, maintenance and nested callers.
use super::*;
mod scoped;
use crate::component::instance::{ComponentTaskFault, WaitTarget};
pub use scoped::{
    safe_component_source, safely_component_scoped, SupervisionFailure, SupervisionFailureKind,
};
use std::{
    future::{poll_fn, Future},
    task::Poll,
};
use zero_core::component::ComponentInstanceId;
use zero_platform_tokio::contract::lifecycle::ResourceFailure;

/// Read-only snapshot of the original receiver's retained branches.
/// This neither consumes acknowledgements nor creates a separate fault ledger.
#[doc(hidden)]
pub fn original_failure_branches(
    source: &(dyn std::error::Error + 'static),
) -> Option<Vec<zero_platform_tokio::contract::RetainedError>> {
    crate::component::instance::original_failure_branches(source).map(|(_, branches)| branches)
}

fn carrier_faults(
    originals: &crate::HostOriginalBudgets,
) -> BTreeMap<ComponentInstanceId, Vec<Arc<ResourceFailure>>> {
    let mut by_instance: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for fault in originals.carrier.resource_failures() {
        by_instance.entry(fault.instance).or_default().push(fault);
    }
    by_instance
}

fn receive_resource_fault(
    slot: &ComponentSlot,
    faults: &mut BTreeMap<ComponentInstanceId, Vec<Arc<ResourceFailure>>>,
) -> Option<Arc<ResourceFailure>> {
    slot.observe_resource_faults(faults.remove(&slot.instance_id()).into_iter().flatten())
}

fn poll_component_slots<'a>(
    slots: impl IntoIterator<Item = &'a ComponentSlot> + Clone,
    target: &Arc<WaitTarget>,
    originals: &crate::HostOriginalBudgets,
) {
    for slot in slots.clone() {
        slot.poll_tasks(target);
    }
    // All slots share one original book. Receive its current sources once per
    // pass and deliver them only to the matching generation's own receiver.
    let mut faults = carrier_faults(originals);
    for slot in slots {
        if receive_resource_fault(slot, &mut faults).is_some() {
            slot.revoke();
        }
    }
}

#[derive(Default)]
pub(in crate::component) struct InlineSupervisor(tokio::sync::Mutex<()>);

impl InlineSupervisor {
    pub(in crate::component) async fn drive<T>(
        &self,
        signal: &tokio::sync::Notify,
        mut scan: impl FnMut(&Arc<WaitTarget>),
        work: impl Future<Output = T>,
    ) -> T {
        let target = Arc::new(WaitTarget::default());
        tokio::pin!(work);
        let lease = self.0.lock();
        tokio::pin!(lease);
        let mut held = None;
        let mut changed = Box::pin(signal.notified());
        poll_fn(|cx| {
            target.register(cx);
            // A nested caller must poll its real work while the outer driver
            // owns the lease. Waiting exclusively for the lease deadlocks it.
            if held.is_none() {
                if let Poll::Ready(guard) = lease.as_mut().poll(cx) {
                    held = Some(guard);
                }
            }
            if held.is_some() {
                changed.as_mut().enable();
                if changed.as_mut().poll(cx).is_ready() {
                    changed.set(signal.notified());
                    changed.as_mut().enable();
                    // enable() enqueues the new waiter without publishing its
                    // waker. Arm it before work can request another scan. If
                    // another notification already won, schedule a bounded
                    // follow-up poll rather than lose the only driver wake.
                    if changed.as_mut().poll(cx).is_ready() {
                        cx.waker().wake_by_ref();
                    }
                }
                scan(&target);
            }
            let result = work.as_mut().poll(cx);
            if result.is_ready() && held.is_some() {
                // The final work poll may have consumed an original Slot's
                // Native/Users/Scope ACK. Let the same elected owner actually
                // observe it before returning; only its existing receipt gates
                // may reclaim custody. No new task or guessed ACK is issued.
                scan(&target);
            }
            result
        })
        .await
    }
}

impl ComponentCatalog {
    fn first_resource_fault(
        &self,
    ) -> Option<Arc<zero_platform_tokio::contract::lifecycle::ResourceFailure>> {
        let mut faults = carrier_faults(&self.original_budgets());
        self.supervised_slots()
            .iter()
            .find_map(|slot| receive_resource_fault(slot, &mut faults))
    }
    fn first_task_fault(&self) -> Option<Arc<ComponentTaskFault>> {
        self.supervised_slots()
            .iter()
            .find_map(|slot| slot.task_fault())
    }
    pub async fn drive_supervised<T>(&self, work: impl Future<Output = T>) -> T {
        self.supervisor
            .drive(
                self.admission.signal(),
                |target| {
                    // This census is temporary. No permanent task/slot registry or
                    // historical configuration owner is kept by the driver.
                    let slots = self.supervised_slots();
                    let originals = self.original_budgets();
                    poll_component_slots(slots.iter().map(Arc::as_ref), target, &originals);
                    if let Some(probes) = self.probes.get().and_then(std::sync::Weak::upgrade) {
                        probes.poll(target);
                    }
                    // One scan per actual Host, including retained orphaned
                    // Carrier originals outside the current protocol census.
                    originals.poll_carrier_originals(target);
                },
                work,
            )
            .await
    }

    fn supervised_slots(&self) -> Vec<Arc<ComponentSlot>> {
        let state = self.state.lock().expect("component catalog poisoned");
        let mut slots = BTreeMap::new();
        for plan in state
            .current
            .iter()
            .chain(state.cold.iter())
            .chain(state.staged.iter())
            .filter_map(|entry| entry.plan.as_ref().ok())
            .chain(state.retired.iter())
            .chain(
                state
                    .replacement
                    .iter()
                    .flat_map(|pending| pending.owned_plans()),
            )
        {
            for slot in &plan.order {
                if let Some(previous) = slots.insert(slot.instance_id(), slot.clone()) {
                    assert!(
                        Arc::ptr_eq(&previous, slot),
                        "different owners repeated a supervised identity"
                    );
                }
            }
        }
        slots.into_values().collect()
    }

    /// Return the same typed fault, without consuming a publication flag.
    /// Cancelling this waiter cannot erase it; its actual slot and charged exit
    /// remain owned until cleanup persists the original source and ACKs it.
    pub async fn next_failure(&self) -> ChannelError {
        loop {
            let changed = self.admission.signal().notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            // Same existing ProbeOwner ledger and this actual supervisor; no
            // new task, registry or synthetic TaskFailure for post-join IO.
            if let Some(fault) = self
                .probes
                .get()
                .and_then(std::sync::Weak::upgrade)
                .and_then(|owner| owner.original_failure())
            {
                return fault;
            }
            if let Some(fault) = self
                .embedded_commands
                .get()
                .and_then(std::sync::Weak::upgrade)
                .and_then(|owner| owner.original_failure())
            {
                return fault;
            }
            if let Some(fault) = self.first_resource_fault() {
                return crate::component::instance::retained(fault.source.clone());
            }
            if let Some(fault) = self.first_task_fault() {
                return fault.error();
            }
            if let Some(fault) = self
                .supervised_slots()
                .iter()
                .find_map(|slot| slot.owned_start_failure())
            {
                return crate::component::instance::retained(fault);
            }
            let embedded = self
                .embedded_commands
                .get()
                .and_then(std::sync::Weak::upgrade);
            tokio::select! {
                _ = &mut changed => {},
                failure = self.observe_resource_failure() => return failure,
                failure = async {
                    match embedded { Some(owner) => owner.observe_failure().await, None => std::future::pending().await }
                } => return failure,
            }
        }
    }

    async fn observe_resource_failure(&self) -> ChannelError {
        let target = Arc::new(WaitTarget::default());
        let relay = Arc::new(crate::component::instance::MonitorWake::default());
        relay.bind(&target);
        poll_fn(|cx| {
            target.register(cx);
            let waker = std::task::Waker::from(relay.clone());
            let mut local = std::task::Context::from_waker(&waker);
            self.original_budgets()
                .carrier
                .poll_cancelled_retirements(&mut local);
            let mut faults = carrier_faults(&self.original_budgets());
            for slot in self.supervised_slots() {
                if let Some(fault) = receive_resource_fault(&slot, &mut faults) {
                    slot.revoke();
                    return Poll::Ready(crate::component::instance::retained(fault.source.clone()));
                }
            }
            // Unknown/orphan ownership remains charged in the same Root. It is
            // reported without inventing a live Slot/generation or acceptance.
            if let Some(fault) = self
                .original_budgets()
                .carrier
                .failures_with_instances()
                .into_iter()
                .next()
            {
                return Poll::Ready(crate::component::instance::retained(fault.source));
            }
            Poll::Pending
        })
        .await
    }
    pub async fn scan_candidate(
        &self,
        config: &Arc<RuntimeConfig>,
        deadline: tokio::time::Instant,
    ) -> Result<(), ChannelError> {
        let plan = {
            let state = self.state.lock().expect("component catalog poisoned");
            state
                .staged
                .iter()
                .chain(state.current.iter())
                .find(|entry| entry.matches(config))
                .map(|entry| entry.ready().clone())
                .ok_or_else(|| {
                    invalid(
                        Reason::StalePlan,
                        "no installed component candidate to scan",
                    )
                })?
        };
        self.drive_supervised(plan.scan_tasks(deadline)).await
    }
}

#[cfg(any(test, feature = "test-support"))]
pub mod testing;

#[cfg(test)]
#[path = "../tests/supervision_wake.rs"]
mod wake_tests;

impl ComponentCatalog {
    pub(crate) fn attach_probe_owner(
        &self,
        owner: std::sync::Weak<crate::probe_owner::ProbeOwner>,
    ) {
        self.admission.bind_probe_owner(owner.clone());
        assert!(
            self.probes.set(owner).is_ok(),
            "one diagnostic owner per actual host"
        );
    }
    pub(crate) fn probe_registrar(
        &self,
        config: &Arc<RuntimeConfig>,
        tag: Option<&str>,
    ) -> Result<zero_platform_tokio::contract::scope::TaskRegistrar, ChannelError> {
        let plan = {
            let state = self.state.lock().expect("component catalog poisoned");
            state
                .current
                .iter()
                .chain(state.staged.iter())
                .find(|entry| entry.matches(config))
                .and_then(|entry| entry.plan.as_ref().ok())
                .cloned()
                .ok_or_else(|| {
                    invalid(Reason::StalePlan, "probe lacks its accepted started plan")
                })?
        };
        plan.direct(tag)?.probe_registrar()
    }
}

impl ComponentCatalog {
    pub(crate) fn attach_embedded_commands(
        &self,
        owner: std::sync::Weak<crate::EmbeddedCommandOwner>,
    ) {
        assert!(
            self.embedded_commands.set(owner).is_ok(),
            "one embedded control owner per Host"
        );
    }
}
