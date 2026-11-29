//! Exact-generation bridge between original Sources and catalog dependents.
use super::*;
use zero_platform_tokio::contract::ChannelError;

impl InboundOwnerRegistry {
    /// Fence only an original owner still retained by this registry. Never
    /// infer a generation from a tag, nor consume any native/Scope receipt.
    pub(crate) fn isolate_source_failure(
        &self,
        instance: ComponentInstanceId,
        source: Arc<ChannelError>,
    ) -> bool {
        let owner = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .find(|owner| owner.identity() == instance)
            .cloned()
            .or_else(|| {
                self.reservations
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .entries
                    .values()
                    .find(|owner| owner.identity() == instance)
                    .cloned()
            });
        let Some(owner) = owner else {
            return false;
        };
        // Original notifications must not wake drivers under a registry lock.
        owner.isolate_failure(source)
    }

    /// Propagate failures only along each original Source's frozen dependency
    /// generations, retaining the catalog's original first-failure Arc. The
    /// transient visited set is not an owner or a second failure registry.
    pub(crate) fn stop_faulted_dependencies(&self, protocols: &ProtocolInventory) -> bool {
        let mut owners = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect::<Vec<_>>();
        owners.extend(
            self.reservations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .entries
                .values()
                .cloned(),
        );
        let mut visited = std::collections::BTreeSet::new();
        loop {
            let mut progress = false;
            for owner in &owners {
                let instance = owner.identity();
                if visited.contains(&instance) {
                    continue;
                }
                let failure = owner.source_dependencies.get().and_then(|dependencies| {
                    dependencies
                        .iter()
                        .find_map(|dependency| protocols.isolation_failure(*dependency))
                });
                let Some(failure) = failure else {
                    continue;
                };
                if !self.isolate_source_failure(instance, failure.clone())
                    || !protocols.isolate_source_dependents(instance, failure)
                {
                    return false;
                }
                visited.insert(instance);
                progress = true;
            }
            if !progress {
                return true;
            }
        }
    }
}

#[cfg(test)]
mod tests;
