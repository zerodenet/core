//! The same actual component slot, separated without changing ownership.
use super::*;
use zero_platform_tokio::contract::lifecycle::ResourceFailure;

pub(in crate::component) fn original_failure_branches(
    source: &(dyn std::error::Error + 'static),
) -> Option<(*const (), Vec<zero_platform_tokio::contract::RetainedError>)> {
    let branches = resources::DeclaredReceiver::source_branches(source);
    #[cfg(all(feature = "raw-ip-runtime", target_os = "macos"))]
    let branches = branches.or_else(|| resources::original_failure_branches(source));
    branches
}
impl ComponentSlot {
    /// The original scoped fault retained by this exact generation.
    pub fn faulted_failure(&self) -> Option<&SharedError> {
        self.faulted.get()
    }
    pub(in crate::component) fn mark_faulted(&self, source: SharedError) {
        let _ = self.faulted.set(source);
        self.revoke();
    }

    pub(in crate::component) fn declared_sources_for_original(
        &self,
    ) -> Option<zero_platform_tokio::contract::lifecycle::DeclaredResourceSources> {
        let live = self.live.get()?.as_ref().ok()?;
        zero_platform_tokio::contract::component::ResourceAccess::declared_resource_sources(
            live.resources.as_ref(),
        )
    }
    pub(in crate::component) fn unsafe_resource_fault(
        &self,
    ) -> Option<(
        zero_platform_tokio::contract::RetainedError,
        Arc<ResourceFailure>,
    )> {
        self.declared_failures
            .unsafe_failure()
            .or_else(|| self.protocol_failures.unsafe_failure())
    }
    pub(in crate::component) fn resource_fault(
        &self,
    ) -> Option<Arc<zero_platform_tokio::contract::lifecycle::ResourceFailure>> {
        self.declared_failures
            .get()
            .or_else(|| self.protocol_failures.get())
    }
    /// Pure observations only; callers may hold the catalog metadata lock.
    fn original_fault_present(&self) -> bool {
        self.resource_fault().is_some()
            || self.originals.get().is_some_and(|root| {
                root.carrier
                    .resource_failures()
                    .iter()
                    .any(|fault| fault.instance == self.instance_id())
            })
    }
    /// Existing elected supervisor/start/cleanup calls this outside catalog
    /// metadata locks. Only this path installs receiver ownership and cancels.
    pub(in crate::component) fn observe_resource_fault(
        &self,
    ) -> Option<Arc<zero_platform_tokio::contract::lifecycle::ResourceFailure>> {
        let faults = self
            .originals
            .get()
            .map_or_else(Vec::new, |root| root.carrier.resource_failures());
        self.observe_resource_faults(
            faults
                .into_iter()
                .filter(|fault| fault.instance == self.instance_id()),
        )
    }
    pub(in crate::component) fn observe_resource_faults(
        &self,
        faults: impl IntoIterator<Item = Arc<ResourceFailure>>,
    ) -> Option<Arc<ResourceFailure>> {
        for fault in faults {
            debug_assert_eq!(fault.instance, self.instance_id());
            self.cancel.cancel();
            self.declared_failures.child(self.instance_id(), fault);
        }
        if let Some(Ok(live)) = self.live.get() {
            live.resources.observe_local_resource_faults();
        }
        self.resource_fault()
    }
    /// Cold recipes remain reusable; revoked or failed runtime owners do not.
    /// This observes the actual persistent initializer, not a synthetic health flag.
    pub(in crate::component) fn can_reuse(&self) -> bool {
        !self.original_fault_present()
            && !self.cancel.is_cancelled()
            && self.owned_start_failure().is_none()
            && match self.live.get() {
                None => true,
                Some(Err(_)) => false,
                Some(Ok(live)) => !matches!(live.started.get(), Some(Err(_))),
            }
    }
    pub(in crate::component) fn matches_scope_identity(
        &self,
        expected: Option<&zero_platform_tokio::contract::scope::TaskScopeIdentity>,
    ) -> bool {
        match (self.live.get(), expected) {
            (None, None) => true,
            (Some(Ok(live)), Some(expected)) => live.tasks.scope_identity().same_scope(expected),
            _ => false,
        }
    }
    /// Actual successful lifecycle start, never a cold spec or a close proof.
    pub(in crate::component) fn has_started(&self) -> bool {
        !self.original_fault_present()
            && !self.cancel.is_cancelled()
            && self.task_fault().is_none()
            && matches!(self.live.get(), Some(Ok(live)) if matches!(live.started.get(), Some(Ok(()))))
    }
    /// Cold activation policy only. This mints no Process/native capability.
    pub(in crate::component) fn demand_process_endpoint_ordinal(&self) -> Option<usize> {
        demand_process_endpoint_ordinal(self.recipe.spec())
    }

    pub(in crate::component) fn is_unbuilt_demand_process(&self) -> bool {
        self.demand_process_endpoint_ordinal().is_some()
            && self.live.get().is_none()
            && !self.cancel.is_cancelled()
            && self.task_fault().is_none()
    }
    pub fn instance_id(&self) -> ComponentInstanceId {
        ComponentInstanceId {
            component: self.id,
            generation: self.generation,
        }
    }
}
