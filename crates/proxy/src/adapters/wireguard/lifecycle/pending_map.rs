//! One actual candidate map, retained across cancellation until its originals end.
use super::{invalid, PendingEndpointMap, PendingLinkedEndpoint};
use std::{collections::HashMap, sync::Arc};
use zero_engine::EngineError;

pub(in crate::adapters::wireguard) struct PendingEntries {
    entries: HashMap<String, Arc<PendingLinkedEndpoint>>,
    pub(super) standalone: std::sync::Mutex<HashMap<String, super::standalone::Candidate>>,
    candidate: Option<std::sync::Weak<zero_config::RuntimeConfig>>,
    pub(super) traffic: std::sync::Mutex<HashMap<String, zero_engine::PreparedEndpointTraffic>>,
    pub(super) invocations:
        tokio::sync::Mutex<HashMap<String, super::recipe::retained::RetainedInvocation>>,
    prepared_generations: std::sync::Mutex<HashMap<String, u64>>,
}
impl PendingEntries {
    pub(in crate::adapters::wireguard) fn new(
        entries: HashMap<String, Arc<PendingLinkedEndpoint>>,
    ) -> Self {
        Self {
            entries,
            standalone: std::sync::Mutex::new(HashMap::new()),
            candidate: None,
            traffic: std::sync::Mutex::new(HashMap::new()),
            invocations: tokio::sync::Mutex::new(HashMap::new()),
            prepared_generations: std::sync::Mutex::new(HashMap::new()),
        }
    }
    pub(super) fn record_generation(&self, tag: String, generation: u64) {
        self.prepared_generations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tag, generation);
    }
    pub(super) fn prepared_generation(&self, tag: &str) -> Option<u64> {
        self.prepared_generations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(tag)
            .copied()
    }
    pub(super) fn candidate_matches(&self, config: &zero_config::RuntimeConfig) -> bool {
        self.candidate
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
            .is_some_and(|candidate| std::ptr::eq(candidate.as_ref(), config))
    }
    pub(super) fn cold(
        config: &Arc<zero_config::RuntimeConfig>,
        entries: HashMap<String, Arc<PendingLinkedEndpoint>>,
    ) -> Self {
        let mut candidate = Self::new(entries);
        candidate.candidate = Some(Arc::downgrade(config));
        candidate
    }
}
impl std::ops::Deref for PendingEntries {
    type Target = HashMap<String, Arc<PendingLinkedEndpoint>>;
    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}
type Entries = PendingEntries;
pub(super) struct PendingEndpoints {
    owner: PendingEndpointMap,
    expected: Arc<Entries>,
    published: bool,
}
impl PendingEndpoints {
    pub(super) fn staged(
        owner: &PendingEndpointMap,
        config: &zero_config::RuntimeConfig,
    ) -> Option<Arc<PendingEntries>> {
        owner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|entry| entry.candidate_matches(config))
            .cloned()
    }
    pub(super) fn stage(
        owner: &PendingEndpointMap,
        candidate: PendingEntries,
    ) -> Result<Arc<PendingEntries>, EngineError> {
        let mut current = owner.lock().unwrap_or_else(|e| e.into_inner());
        if current.is_some() {
            return Err(invalid(
                "previous WireGuard candidate still owns its transition",
            ));
        }
        let expected = Arc::new(candidate);
        *current = Some(expected.clone());
        Ok(expected)
    }
    pub(super) fn adopt(
        owner: PendingEndpointMap,
        expected: Arc<PendingEntries>,
    ) -> Result<Self, EngineError> {
        if !owner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|entry| Arc::ptr_eq(entry, &expected))
        {
            return Err(invalid(
                "actual cold device candidate changed before BuildNew",
            ));
        }
        Ok(Self {
            owner,
            expected,
            published: false,
        })
    }
    pub(super) fn ensure_available(owner: &PendingEndpointMap) -> Result<(), EngineError> {
        if owner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .is_some()
        {
            return Err(invalid(
                "previous WireGuard candidate still owns its transition",
            ));
        }
        Ok(())
    }
    #[cfg(test)]
    pub(super) fn install(
        owner: PendingEndpointMap,
        entries: HashMap<String, Arc<PendingLinkedEndpoint>>,
    ) -> Result<Self, EngineError> {
        let expected = Arc::new(PendingEntries::new(entries));
        let mut current = owner.lock().unwrap_or_else(|error| error.into_inner());
        if current.is_some() {
            return Err(invalid(
                "previous WireGuard candidate still owns its transition",
            ));
        }
        *current = Some(expected.clone());
        drop(current);
        Ok(Self {
            owner,
            expected,
            published: false,
        })
    }
    /// The exact candidate has been cleaned (or was genuinely never started).
    /// Fence it even when empty so a delayed first poll cannot acquire later.
    pub(super) fn release_closed(
        owner: &PendingEndpointMap,
        expected: &Arc<Entries>,
    ) -> Result<(), EngineError> {
        if !owner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, expected))
        {
            return Err(invalid(
                "WireGuard cleanup belongs to another actual candidate",
            ));
        }
        let standalone = expected
            .standalone
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .values()
            .cloned()
            .collect::<Vec<_>>();
        for pending in expected.values() {
            pending.revoke();
        }
        for candidate in &standalone {
            candidate.revoke();
        }
        if standalone.iter().any(|candidate| candidate.needs_cleanup())
            || expected.values().any(|pending| pending.needs_cleanup())
        {
            return Err(invalid(
                "WireGuard candidate still retains original resources",
            ));
        }
        let mut current = owner.lock().unwrap_or_else(|error| error.into_inner());
        if !current
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, expected))
        {
            return Err(invalid(
                "WireGuard cleanup candidate changed during original retirement",
            ));
        }
        *current = None;
        Ok(())
    }
    /// Caller has published the exact ready Links, which now retain the same
    /// PeerResources. This does not stop, close or reconstruct any original.
    pub(super) fn published(&mut self) {
        self.published = true;
    }
}
impl Drop for PendingEndpoints {
    fn drop(&mut self) {
        if !self
            .owner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &self.expected))
        {
            return;
        }
        let standalone = self
            .expected
            .standalone
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .values()
            .cloned()
            .collect::<Vec<_>>();
        if !self.published {
            for pending in self.expected.values() {
                pending.revoke();
            }
            for candidate in &standalone {
                candidate.revoke();
            }
        }
        let clean = !standalone.iter().any(|candidate| candidate.needs_cleanup())
            && !self
                .expected
                .values()
                .any(|pending| pending.needs_cleanup());
        if self.published || clean {
            let mut current = self.owner.lock().unwrap_or_else(|error| error.into_inner());
            if current
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &self.expected))
            {
                *current = None;
            }
        }
    }
}

#[cfg(test)]
mod tests;
