//! Application-owned logical Datagram controllers, reserved before actual open.
mod entry;
#[cfg(any(test, feature = "managed-datagram-runtime"))]
mod lease;
#[cfg(any(test, feature = "managed-datagram-runtime"))]
mod registration;
#[cfg(any(test, feature = "managed-datagram-runtime"))]
pub(crate) use registration::DatagramRegistration;
#[cfg(any(test, feature = "managed-datagram-runtime"))]
mod opening;
mod operations;
#[cfg(any(test, feature = "managed-datagram-runtime"))]
pub(crate) use opening::{DatagramOpening, PendingOpenWeak};
mod poll;
mod progress;
mod returns;
mod snapshot;
mod wake;
use entry::Entry;
#[cfg(any(test, feature = "managed-datagram-runtime"))]
pub(crate) use lease::DatagramReservation;
pub(crate) use returns::DatagramReturns;
use std::{
    collections::BTreeMap,
    num::NonZeroUsize,
    sync::{Arc, Mutex},
};
use tokio::sync::Mutex as AsyncMutex;
use wake::{RetirementWake, WaitTarget};
use zero_platform_tokio::contract::{
    lifecycle::CloseReport, ChannelError, CloseReason, DeliveryState, Impact, Reason, Stage,
};
// One bounded progress attempt, also used by the application supervisor.
// Expiry retains original controllers and capacity; it never closes them.
pub(crate) const PROGRESS_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);
pub(crate) struct RetiredDatagrams {
    capacity: NonZeroUsize,
    state: Mutex<State>,
    waiter: AsyncMutex<()>,
    changed: tokio::sync::Notify,
    wake: Arc<RetirementWake>,
}
struct State {
    #[cfg(any(test, feature = "managed-datagram-runtime"))]
    next: u64,
    entries: BTreeMap<u64, Arc<Mutex<Entry>>>,
    stopping: bool,
}
impl std::fmt::Debug for RetiredDatagrams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state.lock().expect("Datagram owner poisoned");
        let (mut reserved, mut active, mut retiring, mut completed) = (0, 0, 0, 0);
        for entry in state.entries.values() {
            let entry = entry.lock().expect("Datagram entry poisoned");
            if entry.reserved {
                reserved += 1;
            } else if entry.active {
                active += 1;
            } else if !entry.closed {
                retiring += 1;
            } else {
                completed += 1;
            }
        }
        f.debug_struct("RetiredDatagrams")
            .field("capacity", &self.capacity)
            .field("reserved", &reserved)
            .field("active", &active)
            .field("retiring", &retiring)
            .field("awaiting_receipt", &completed)
            .field("stopping", &state.stopping)
            .finish_non_exhaustive()
    }
}
impl RetiredDatagrams {
    #[cfg(all(test, feature = "socks5"))]
    pub(crate) fn hold_single_active_controller_for_test(
        &self,
    ) -> tokio::sync::OwnedMutexGuard<
        Option<zero_platform_tokio::contract::lifecycle::BoxChannelControl>,
    > {
        let mut controllers = self.entries().into_iter().filter_map(|(_, entry)| {
            let entry = entry.lock().expect("Datagram entry poisoned");
            if entry.active {
                entry.control.clone()
            } else {
                None
            }
        });
        let actual = controllers.next().expect("installed Datagram controller");
        assert!(controllers.next().is_none(), "one active association");
        let guard = actual
            .try_lock_owned()
            .expect("unborrowed original controller");
        assert!(guard.is_some(), "the original control is still installed");
        guard
    }

    #[cfg(any(test, feature = "managed-datagram-runtime"))]
    pub(crate) fn capacity(&self) -> usize {
        self.capacity.get()
    }
    pub(crate) fn new(capacity: NonZeroUsize) -> Self {
        Self {
            capacity,
            state: Mutex::new(State {
                #[cfg(any(test, feature = "managed-datagram-runtime"))]
                next: 0,
                entries: BTreeMap::new(),
                stopping: false,
            }),
            waiter: AsyncMutex::new(()),
            changed: tokio::sync::Notify::new(),
            wake: Arc::default(),
        }
    }
    #[cfg(any(test, feature = "managed-datagram-runtime"))]
    pub(crate) fn reserve(self: &Arc<Self>) -> Result<DatagramReservation, ChannelError> {
        self.reserve_with_returns(None)
    }
    #[cfg(any(test, feature = "managed-datagram-runtime"))]
    pub(crate) fn reserve_with_returns(
        self: &Arc<Self>,
        returns: Option<&Arc<DatagramReturns>>,
    ) -> Result<DatagramReservation, ChannelError> {
        let mut state = self.state.lock().expect("Datagram owner poisoned");
        let reason = if state.stopping || returns.is_some_and(|returns| returns.is_closed()) {
            Some(Reason::Revoked)
        } else if state.entries.len() >= self.capacity.get() {
            Some(Reason::Capacity)
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(admission_error(reason));
        }
        let id = state
            .next
            .checked_add(1)
            .ok_or_else(|| admission_error(Reason::Capacity))?;
        state.next = id;
        let mut entry = Entry::reserved();
        if let Some(returns) = returns {
            returns.reserve();
            entry.returns = Some(returns.clone());
        }
        let entry = Arc::new(Mutex::new(entry));
        state.entries.insert(id, entry.clone());
        Ok(DatagramReservation::new(self.clone(), id, entry))
    }
}

fn admission_error(reason: Reason) -> ChannelError {
    let mut error = ChannelError::new(Stage::Prepare, reason, Impact::Session);
    error.delivery = DeliveryState::NotSubmitted;
    error
}
#[cfg(test)]
#[path = "tests/datagram_retirement.rs"]
mod tests;
