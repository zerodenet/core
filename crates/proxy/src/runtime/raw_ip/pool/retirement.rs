use super::*;
use futures_util::stream::{FuturesUnordered, StreamExt};

impl RawIpDevicePool {
    /// Drain only originals already abandoned by a dropped staging guard.
    /// Published healthy entries stay admitted; no replacement is allocated.
    pub(crate) async fn close_discarded(&self) -> Result<(), EngineError> {
        self.drain_retired().await
    }
    /// Fence and retain affected originals BEFORE any candidate allocation.
    pub(crate) async fn retire_changed(
        &self,
        desired: &HashMap<String, ([u8; 32], u64, usize)>,
    ) -> Result<(), EngineError> {
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let keys = state
                .entries
                .iter()
                .filter(|((tag, peer), entry)| {
                    !desired
                        .get(tag)
                        .is_some_and(|(identity, generation, count)| {
                            entry.identity == *identity
                                && entry.egress_generation == *generation
                                && peer < count
                                && entry.cell.get().is_some_and(|d| d.is_usable())
                        })
                })
                .map(|(key, _)| key.clone())
                .collect::<Vec<_>>();
            for key in keys {
                if let Some(device) = state
                    .entries
                    .remove(&key)
                    .and_then(|entry| entry.cell.get().cloned())
                {
                    device.close_now();
                    state.retiring.push_back(device);
                }
            }
        }
        self.drain_retired().await
    }
    async fn drain_retired(&self) -> Result<(), EngineError> {
        // Only one drain may drive a given original. A cancelled drain leaves
        // all unconfirmed originals in the pool for the next caller.
        let _retirement = self.retirement.lock().await;
        loop {
            let batch = {
                let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let mut seen = std::collections::HashSet::new();
                state
                    .retiring
                    .iter()
                    .filter(|original| seen.insert(Arc::as_ptr(original)))
                    .cloned()
                    .collect::<Vec<_>>()
            };
            if batch.is_empty() {
                return Ok(());
            }
            let mut closing: FuturesUnordered<_> = batch
                .into_iter()
                .map(|original| async move {
                    // Keep the peer's worker/view/native receipt order. Shared
                    // dependencies still have to release each actual receipt.
                    let result = original.wait_closed().await;
                    (original, result)
                })
                .collect();
            let mut first_failure = None;
            while let Some((original, result)) = closing.next().await {
                match result {
                    Ok(()) => self
                        .state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .retiring
                        .retain(|pending| !Arc::ptr_eq(pending, &original)),
                    Err(error) => {
                        first_failure.get_or_insert(error);
                    }
                }
            }
            if let Some(error) = first_failure {
                return Err(error);
            }
        }
    }
    pub(crate) fn request_shutdown(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.shutdown = true;
        let entries = std::mem::take(&mut state.entries);
        for entry in entries.into_values() {
            if let Some(device) = entry.cell.get() {
                device.close_now();
                state.retiring.push_back(device.clone());
            }
        }
        for device in &state.retiring {
            device.close_now();
        }
    }
    pub(crate) async fn close_all(&self) -> Result<(), EngineError> {
        self.request_shutdown();
        self.drain_retired().await
    }
}
