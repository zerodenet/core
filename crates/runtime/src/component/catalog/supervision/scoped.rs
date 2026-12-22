//! Scoped observation is separate from receipt consumption and fatal maintenance.
use super::*;

#[derive(Clone, Debug)]
pub enum SupervisionFailureKind {
    Task(Arc<ComponentTaskFault>),
    Resource(Arc<ResourceFailure>),
    Start,
    Host,
}

/// Exact original identity and source survive even after the owner is fenced.
#[derive(Clone, Debug)]
pub struct SupervisionFailure {
    pub instance: Option<ComponentInstanceId>,
    pub source: SharedError,
    pub kind: SupervisionFailureKind,
    /// False means Host-wide or unsafe ownership: callers must remain fatal.
    pub isolated: bool,
}

mod evidence;
pub use evidence::{safe_component_source, safely_component_scoped};

impl ComponentCatalog {
    pub fn get_isolation_failure(&self, instance: ComponentInstanceId) -> Option<SharedError> {
        self.supervised_slots()
            .iter()
            .find(|slot| slot.instance_id() == instance)
            .and_then(|slot| slot.faulted_failure().cloned())
    }

    /// Exact generations already fenced by scoped faults, including consumers.
    /// This temporary diagnostic census owns no Slot or historical plan.
    pub fn faulted_instances(&self) -> Vec<ComponentInstanceId> {
        self.supervised_slots()
            .iter()
            .filter(|slot| slot.faulted_failure().is_some())
            .map(|slot| slot.instance_id())
            .collect()
    }

    /// Exact generations already fenced by scoped faults, including consumers,
    /// paired with the original scoped error that caused isolation.
    pub fn faulted_instance_failures(&self) -> BTreeMap<ComponentInstanceId, SharedError> {
        self.supervised_slots()
            .iter()
            .filter_map(|slot| {
                slot.faulted_failure()
                    .map(|failure| (slot.instance_id(), failure.clone()))
            })
            .collect()
    }

    /// True when the catalog currently retains an unconfirmed replacement or
    /// retired plan awaiting physical shutdown confirmation.
    pub fn has_pending_cleanup(&self) -> bool {
        self.component_cleanup_wait().is_some()
    }

    /// First actual blocker, elapsed time and number of confirmed originals.
    /// A released replacement can retain resource-free settings for transferred
    /// sessions until the next transaction. They have no StopOld receipt due.
    pub fn component_cleanup_wait(
        &self,
    ) -> Option<(Option<ComponentInstanceId>, std::time::Duration, usize)> {
        let state = self.state.lock().expect("component catalog poisoned");
        if let Some(pending) = state.replacement.as_ref().filter(|p| !p.released()) {
            return Some(pending.cleanup_wait());
        }
        let retired = state.retired.as_ref()?;
        let active = state.current.as_ref().map(Current::ready);
        let closed = retired
            .confirmed_declared_close
            .lock()
            .expect("component close proof poisoned");
        let pending = retired.order.iter().find(|slot| {
            if closed.contains(&slot.instance_id())
                || active.is_some_and(|plan| plan.order.iter().any(|keep| Arc::ptr_eq(keep, slot)))
            {
                return false;
            }
            // Same deferral rule as Replacement::new. A real task, original
            // resource, or a fenced owner still requires exact generation proof.
            let spec = slot.recipe.spec();
            spec.roles.is_empty()
                || !spec.resources.is_empty()
                || spec.task_limit.is_some()
                || retired.slot_retired(slot.instance_id())
        })?;
        Some((
            Some(pending.instance_id()),
            state.retired_since.map(|t| t.elapsed()).unwrap_or_default(),
            closed.len(),
        ))
    }

    /// True when the active replacement has completed full physical `StopOld`
    /// closure and durably published its terminal faults to `ApplyOwner`, AND
    /// every published fault matches a component generation that was already
    /// isolated prior to this reload attempt (same scoped `(stage, reason, impact)`
    /// with no Host-impact or native cleanup failure receipt). Removes those
    /// retired instances from `pre_isolated` so each retired generation grants
    /// at most one bounded continuation into `BuildNew`.
    pub fn consume_released_pre_isolated_replacement(
        &self,
        pre_isolated: &mut BTreeMap<ComponentInstanceId, SharedError>,
    ) -> bool {
        let replacement = {
            let state = self.state.lock().expect("component catalog poisoned");
            state.replacement.clone()
        };
        let Some(pending) = replacement else {
            return false;
        };
        if !pending.released() {
            return false;
        }
        let Some(terminal) = pending.terminal() else {
            return false;
        };
        let failures = terminal.failures();
        if failures.is_empty() {
            return false;
        }
        let all_pre_isolated = failures.iter().all(|failure| {
            let Some(prior) = pre_isolated.get(&failure.instance()) else {
                return false;
            };
            let original = failure.original();
            safely_component_scoped(original)
                && original.cleanup_failure_receipt().is_none()
                && original.stage == prior.stage
                && original.reason == prior.reason
                && original.impact == prior.impact
        });
        if !all_pre_isolated {
            return false;
        }
        for failure in failures {
            pre_isolated.remove(&failure.instance());
        }
        true
    }

    /// Caller MUST have verified and fenced the original external Source owner
    /// at this exact instance (not a component-only ID). No Source owner is
    /// registered here. An empty dependent closure is a successful isolation.
    pub fn isolate_source_dependents(
        &self,
        instance: ComponentInstanceId,
        source: SharedError,
    ) -> bool {
        // The original fault may belong to a verified Source dependency.
        // Preserve that donor identity and Arc rather than rewriting it as Source.
        if !safely_component_scoped(&source) {
            return false;
        }
        self.state
            .lock()
            .expect("component catalog poisoned")
            .isolated_sources
            .insert(instance);
        self.fence_failure_dependents(instance, source);
        true
    }

    fn fence_failure_dependents(&self, instance: ComponentInstanceId, source: SharedError) {
        let slots = self.supervised_slots();
        let declared = slots
            .iter()
            .flat_map(|slot| {
                slot.dependency_instances()
                    .iter()
                    .copied()
                    .chain(slot.lifecycle_group().into_iter().flatten().copied())
                    .map(|donor| (slot.instance_id(), donor))
            })
            .collect();
        let affected = self.admission.fence_component_fault(instance, &declared);
        for slot in &slots {
            if affected.contains(&slot.instance_id()) {
                slot.fence_retirement();
            }
        }
        for slot in &slots {
            if affected.contains(&slot.instance_id()) {
                slot.mark_faulted(source.clone());
            }
        }
    }

    /// Fence only the exact generation and its real transitive consumers.
    /// Keep every lifecycle owner, original native receipt and TaskScope exit
    /// installed for the existing explicit shutdown/replacement machinery.
    /// False grants no isolation: unknown ownership/Host impact stays fatal.
    pub fn isolate_component_failure(
        &self,
        instance: ComponentInstanceId,
        source: SharedError,
    ) -> bool {
        if !safely_component_scoped(&source)
            || source.component.is_some_and(|id| id != instance.component)
            || !self
                .supervised_slots()
                .iter()
                .any(|slot| slot.instance_id() == instance)
        {
            return false;
        }
        self.fence_failure_dependents(instance, source);
        true
    }

    fn scoped_event(
        &self,
        slot: &ComponentSlot,
        source: SharedError,
        kind: SupervisionFailureKind,
    ) -> Option<SupervisionFailure> {
        // The first component fault already fenced this exact owner. Replaying
        // its retained source would immediately complete every new waiter.
        // Host faults must NEVER be suppressed by this scoped marker.
        if safely_component_scoped(&source)
            && source
                .component
                .is_none_or(|id| id == slot.instance_id().component)
            && slot.faulted_failure().is_some()
        {
            return None;
        }
        let instance = slot.instance_id();
        let isolated = self.isolate_component_failure(instance, source.clone());
        Some(SupervisionFailure {
            instance: Some(instance),
            source,
            kind,
            isolated,
        })
    }

    fn scan_scoped_failure(&self) -> Option<SupervisionFailure> {
        if let Some(source) = [
            self.probes
                .get()
                .and_then(std::sync::Weak::upgrade)
                .and_then(|owner| owner.original_failure()),
            self.embedded_commands
                .get()
                .and_then(std::sync::Weak::upgrade)
                .and_then(|owner| owner.original_failure()),
        ]
        .into_iter()
        .flatten()
        .next()
        {
            return Some(SupervisionFailure {
                instance: None,
                source: Arc::new(source),
                kind: SupervisionFailureKind::Host,
                isolated: false,
            });
        }
        let slots = self.supervised_slots();
        // Highest priority across every owner, even if a prior Component fault
        // is isolated or another slot still has an undelivered safe fault.
        for slot in &slots {
            if let Some((source, fault)) = slot.unsafe_resource_fault() {
                return Some(SupervisionFailure {
                    instance: Some(slot.instance_id()),
                    source: source
                        .library_arc()
                        .cloned()
                        .unwrap_or_else(|| Arc::new(crate::component::instance::retained(source))),
                    kind: SupervisionFailureKind::Resource(fault),
                    isolated: false,
                });
            }
            if let Some(fault) = slot.unsafe_task_fault() {
                return self.scoped_event(
                    slot,
                    fault.source.clone(),
                    SupervisionFailureKind::Task(fault),
                );
            }
        }
        let mut faults = carrier_faults(&self.original_budgets());
        for slot in &slots {
            if let Some(fault) = receive_resource_fault(slot, &mut faults) {
                if let Some(event) = self.scoped_event(
                    slot,
                    fault.source.library_arc().cloned().unwrap_or_else(|| {
                        Arc::new(crate::component::instance::retained(fault.source.clone()))
                    }),
                    SupervisionFailureKind::Resource(fault),
                ) {
                    return Some(event);
                }
            }
            if let Some(fault) = slot.task_fault() {
                if let Some(event) = self.scoped_event(
                    slot,
                    fault.source.clone(),
                    SupervisionFailureKind::Task(fault),
                ) {
                    return Some(event);
                }
            }
            if let Some(source) = slot.owned_start_failure() {
                if let Some(event) = self.scoped_event(slot, source, SupervisionFailureKind::Start)
                {
                    return Some(event);
                }
            }
        }
        let carrier_failures = self.original_budgets().carrier.failures_with_instances();
        let isolated_sources = {
            let mut state = self.state.lock().expect("component catalog poisoned");
            state.isolated_sources.retain(|id| {
                carrier_failures
                    .iter()
                    .any(|fault| fault.instance == Some(*id))
            });
            state.isolated_sources.clone()
        };
        for fault in carrier_failures {
            let source = Arc::new(crate::component::instance::retained(fault.source));
            // Known Component originals are observed through their own Slot
            // above, and already-isolated external Sources are owned by
            // InboundOwnerRegistry; unknown/orphan originals still escalate.
            if safely_component_scoped(&source)
                && fault.instance.is_some_and(|id| {
                    source
                        .component
                        .is_none_or(|component| component == id.component)
                        && (slots.iter().any(|slot| {
                            slot.instance_id() == id && slot.faulted_failure().is_some()
                        }) || isolated_sources.contains(&id))
                })
            {
                continue;
            }
            return Some(SupervisionFailure {
                instance: fault.instance,
                source,
                kind: SupervisionFailureKind::Host,
                isolated: false,
            });
        }
        None
    }

    /// Use inside drive_supervised. Unlike next_failure(), scoped component
    /// notifications are edge-triggered by the original Slot's Faulted state.
    /// This never accepts a failure publication or acknowledges cleanup debt.
    pub async fn next_supervision_failure(&self) -> SupervisionFailure {
        let target = Arc::new(WaitTarget::default());
        let relay = Arc::new(crate::component::instance::MonitorWake::default());
        relay.bind(&target);
        let mut changed = Box::pin(self.admission.signal().notified());
        let observe = poll_fn(|cx| {
            target.register(cx);
            changed.as_mut().enable();
            if changed.as_mut().poll(cx).is_ready() {
                changed.set(self.admission.signal().notified());
                cx.waker().wake_by_ref();
            }
            let waker = std::task::Waker::from(relay.clone());
            self.original_budgets()
                .carrier
                .poll_cancelled_retirements(&mut std::task::Context::from_waker(&waker));
            match self.scan_scoped_failure() {
                Some(event) => Poll::Ready(event),
                None => Poll::Pending,
            }
        });
        let embedded = self
            .embedded_commands
            .get()
            .and_then(std::sync::Weak::upgrade);
        tokio::select! {
            event = observe => event,
            source = async {
                match embedded { Some(owner) => owner.observe_failure().await, None => std::future::pending().await }
            } => SupervisionFailure { instance: None, source: Arc::new(source), kind: SupervisionFailureKind::Host, isolated: false },
        }
    }
}
