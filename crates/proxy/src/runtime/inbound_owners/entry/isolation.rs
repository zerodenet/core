//! Fault fencing retains the same Source, Scope and native close obligations.
use super::*;

impl InboundOwner {
    // Read only the original pending evidence. Keep the first-fault Arc intact,
    // but never let that Component fault conceal a later Critical Host fault.
    pub(super) fn unsafe_retained_failure(&self) -> Option<RetainedError> {
        let resources: Vec<_> = self
            .report
            .lock()
            .expect("inbound close report poisoned")
            .resource_failures
            .iter()
            .map(|failure| failure.source.clone())
            .collect();
        // Classification may call a foreign Error::source or inspect another
        // original receiver. Never keep an owner lock across those callbacks.
        resources
            .into_iter()
            .find(|source| {
                !zero_runtime::component::catalog::supervision::safely_component_scoped(source)
            })
            .or_else(|| {
                let tasks: Vec<_> = self
                    .task_failures
                    .lock()
                    .expect("inbound task faults poisoned")
                    .values()
                    .filter(|failure| failure.class == TaskClass::Critical)
                    .map(|failure| failure.source.clone())
                    .collect();
                tasks
                    .into_iter()
                    .find(|source| {
                        !zero_runtime::component::catalog::supervision::safely_component_scoped(
                            source,
                        )
                    })
                    .map(Into::into)
            })
    }

    pub(in crate::runtime::inbound_owners) fn source_stop_receiver(&self) -> watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    pub(crate) fn is_faulted(&self) -> bool {
        self.failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    pub(crate) fn is_externally_isolated(&self) -> bool {
        self.externally_isolated.load(Ordering::Acquire)
    }

    /// True when shutdown or cancellation has been requested for this owner but
    /// physical closure has not yet produced a confirmed terminal receipt.
    pub(in crate::runtime::inbound_owners) fn is_closing_pending(&self) -> bool {
        (self.cancel.is_cancelled() || *self.shutdown.borrow())
            && !self.physically_closed.load(Ordering::Acquire)
    }

    pub(in crate::runtime::inbound_owners) fn cleanup_wait(&self) -> Option<zero_api::CleanupWait> {
        if !self.is_closing_pending() {
            return None;
        }
        let resources = self.resources.lock().expect("inbound resources poisoned");
        let pending = resources
            .iter()
            .rev()
            .find(|r| !r.stopped.load(Ordering::Acquire));
        let id = pending.map_or(self.identity, |r| r.identity);
        let stage = if pending.is_some() {
            "native_close"
        } else if !self.scope_closed.load(Ordering::Acquire) {
            "task_scope"
        } else {
            "source_terminal"
        };
        Some(zero_api::CleanupWait {
            source: "inbound".into(),
            component: Some(id.component.0),
            generation: Some(id.generation.0),
            stage: stage.into(),
            elapsed_ms: self
                .stop_started
                .get()
                .map(|t| t.elapsed().as_millis() as u64),
            confirmed: resources
                .iter()
                .filter(|r| r.stopped.load(Ordering::Acquire))
                .count(),
        })
    }

    pub(in crate::runtime::inbound_owners) fn isolate_failure(
        &self,
        source: Arc<ChannelError>,
        external: bool,
    ) -> bool {
        if !zero_runtime::component::catalog::supervision::safely_component_scoped(&source) {
            return false;
        }
        let mut slot = self.failure.lock().expect("inbound failure poisoned");
        if slot.is_none() {
            *slot = Some(source.into());
        }
        // A later dependency/manual fence overrides queued recovery without
        // replacing the first retained source.
        if external {
            self.externally_isolated.store(true, Ordering::Release);
        }
        drop(slot);
        self.stop();
        true
    }
}
