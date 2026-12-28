//! Concrete metadata and Bound original records share this one finite root.
use super::*;

impl CarrierOriginalTotals {
    pub(crate) fn reserve_metadata(
        &self,
        original: Arc<crate::controlled_datagram::metadata_pool::MetadataTotalsOriginal>,
    ) -> Result<(), ChannelError> {
        let mut state = self.lock();
        let admitted = state.meter.start();
        if state.charged() >= state.limit.get() {
            state
                .meter
                .reject(Rejection::Capacity, Some(original.instance()));
            return Err(error(
                original.instance(),
                Stage::Prepare,
                Reason::Capacity,
                DeliveryState::NotSubmitted,
            ));
        }
        let instance = Some(original.instance());
        state.metadata.push(fault::Retained::new(
            original as Arc<dyn MetadataCustody>,
            instance,
        ));
        state.meter.set(state.charged(), admitted);
        Ok(())
    }
    pub(super) fn release_metadata(&self, original: &Arc<fault::Retained<dyn MetadataCustody>>) {
        let removed = {
            let mut state = self.lock();
            let removed = state
                .metadata
                .iter()
                .position(|actual| Arc::ptr_eq(actual, original))
                .map(|index| state.metadata.swap_remove(index));
            if removed.is_some() {
                state.meter.set(state.charged(), None);
            }
            removed
        };
        let changed = removed.is_some();
        if changed {
            original.root_released();
        }
        drop(removed);
        if changed {
            self.changed.notify_waiters();
        }
    }
}

impl CarrierOriginalTotals {
    pub(crate) fn reserve_bound(
        &self,
        original: Arc<crate::controlled_datagram::BoundTotalsOriginal>,
    ) -> Result<(), ChannelError> {
        let mut state = self.lock();
        let admitted = state.meter.start();
        if state.charged() >= state.limit.get() {
            state
                .meter
                .reject(Rejection::Capacity, Some(original.instance()));
            return Err(error(
                original.instance(),
                Stage::Prepare,
                Reason::Capacity,
                DeliveryState::NotSubmitted,
            ));
        }
        let instance = Some(original.instance());
        state.bound.push(fault::Retained::new(
            original as Arc<dyn BoundCustody>,
            instance,
        ));
        state.meter.set(state.charged(), admitted);
        Ok(())
    }
    pub(super) fn release_bound(&self, original: &Arc<fault::Retained<dyn BoundCustody>>) {
        let removed = {
            let mut state = self.lock();
            let removed = state
                .bound
                .iter()
                .position(|actual| Arc::ptr_eq(actual, original))
                .map(|index| state.bound.swap_remove(index));
            if removed.is_some() {
                state.meter.set(state.charged(), None);
            }
            removed
        };
        let changed = removed.is_some();
        drop(removed);
        if changed {
            self.changed.notify_waiters();
        }
    }
}

#[cfg(test)]
impl CarrierOriginalTotals {
    #[cfg(test)]
    pub(crate) fn snapshot_without_reconcile(&self) -> CarrierOriginalTotalsSnapshot {
        let state = self.lock();
        CarrierOriginalTotalsSnapshot {
            limit: state.limit,
            charged: state.charged(),
        }
    }
}
