//! Query original pending Critical receipts without changing first-fault policy.
use super::*;

impl ComponentSlot {
    /// Scoped continuation cannot let the legacy first-fault cache conceal a
    /// later unsafe Critical original. Read its existing pending receipt only.
    pub(in crate::component) fn unsafe_task_fault(&self) -> Option<Arc<ComponentTaskFault>> {
        let live = self.live.get()?.as_ref().ok()?;
        let originals = {
            let tasks = live.tasks.lock();
            tasks
                .pending
                .iter()
                .filter(|receipt| receipt.class() == TaskClass::Critical)
                .filter_map(|receipt| {
                    receipt
                        .result()
                        .err()
                        .map(|source| (receipt.id(), receipt.class(), source))
                })
                .collect::<Vec<_>>()
        };
        // Protocol Error::source implementations must not run under Scope locks.
        originals.into_iter().find_map(|(id, class, source)| {
            if crate::component::catalog::supervision::safely_component_scoped(&source)
                && source
                    .component
                    .is_none_or(|id| id == self.instance_id().component)
            {
                return None;
            }
            Some(Arc::new(ComponentTaskFault {
                instance: self.instance_id(),
                id,
                class,
                source,
            }))
        })
    }
}
