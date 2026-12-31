use super::{error, grant::CarrierGrants, slot::Slot};
use crate::contract::{
    lifecycle::{BuildError, ChannelControl, CloseReport, ResourceLifecycle, Unfinished},
    CancellationToken, CloseReason, DeliveryState, Reason, Stage,
};
use std::{
    num::NonZeroUsize,
    sync::{Arc, Mutex},
};
use tokio::time::{timeout_at, Instant};
use zero_core::component::ComponentInstanceId;
pub(super) struct Shared {
    pub(super) instance: ComponentInstanceId,
    pub(super) limit: NonZeroUsize,
    pub(super) policy: super::CarrierOwnerPolicy,
    pub(super) cancel: CancellationToken,
    pub(super) state: Mutex<State>,
    pub(super) totals: std::sync::OnceLock<Arc<super::CarrierOriginalTotals>>,
    pub(super) completion: Arc<super::registration::Completion>,
    // The existing Root scan owns cleanup progress even before any slot was
    // cancelled. This is one fixed wake registration for this actual owner.
    pub(super) retirement_waker: Mutex<Option<std::task::Waker>>,
    pub(super) capacity_changed: tokio::sync::Notify,
}
#[derive(Default)]
pub(super) struct State {
    pub(super) live: bool,
    pub(super) stopped: bool,
    pub(super) next: u64,
    pub(super) binding: Option<Arc<super::binding::BoundAuthority>>,
    pub(super) slots: Vec<Arc<Slot>>,
    pub(super) confirmed: CloseReport,
}
impl State {
    pub(super) fn contains(&self, slot: &Arc<Slot>) -> bool {
        let index = slot.index.load(std::sync::atomic::Ordering::Relaxed);
        self.slots
            .get(index)
            .is_some_and(|stored| Arc::ptr_eq(stored, slot))
    }
}
impl Shared {
    pub(super) fn state(&self) -> std::sync::MutexGuard<'_, State> {
        #[cfg(feature = "test-support")]
        let start = std::time::Instant::now();
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        #[cfg(feature = "test-support")]
        super::measurement::locked(start);
        guard
    }
}
/// Sole cleanup owner. Construction is cold; explicit lifecycle start grants
/// finite admission. Roleless pools use their actual component generation.
pub struct CarrierOwner(pub(super) Arc<Shared>);
impl CarrierOwner {
    pub fn new(
        instance: ComponentInstanceId,
        limit: NonZeroUsize,
        parent: &CancellationToken,
    ) -> Self {
        Self::with_policy(
            instance,
            limit,
            super::CarrierOwnerPolicy::critical(limit),
            parent,
        )
    }
    pub fn with_policy(
        instance: ComponentInstanceId,
        limit: NonZeroUsize,
        policy: super::CarrierOwnerPolicy,
        parent: &CancellationToken,
    ) -> Self {
        Self(Arc::new(Shared {
            instance,
            limit,
            policy,
            cancel: parent.child_token(),
            state: Mutex::new(State::default()),
            totals: Default::default(),
            completion: Arc::new(super::registration::Completion::default()),
            retirement_waker: Mutex::new(None),
            capacity_changed: tokio::sync::Notify::new(),
        }))
    }
    pub fn registration(&self) -> super::CarrierOwnerRegistration {
        super::CarrierOwnerRegistration::new(&self.0)
    }
    pub fn grants(&self) -> CarrierGrants {
        CarrierGrants(self.0.clone())
    }
    pub fn instance(&self) -> ComponentInstanceId {
        self.0.instance
    }
    pub fn retained(&self) -> usize {
        self.0.state().slots.len()
    }
    pub fn revoke(&self) {
        let slots = {
            let mut state = self.0.state();
            state.live = false;
            state.stopped = true;
            state.slots.clone()
        };
        if let Some(totals) = self.0.totals.get() {
            totals.clear_contender(Arc::as_ptr(&self.0) as usize);
        }
        self.0.cancel.cancel();
        for slot in slots {
            slot.cancel.cancel();
            slot.notify();
        }
    }
}
impl Drop for CarrierOwner {
    fn drop(&mut self) {
        self.revoke();
    }
}
impl ResourceLifecycle for CarrierOwner {
    async fn start(&mut self, deadline: Instant) -> Result<(), BuildError> {
        let bound = { self.0.state().binding.clone() };
        if bound.is_some_and(|bound| !bound.available()) {
            return Err(error(
                self.instance(),
                Stage::Prepare,
                Reason::Revoked,
                DeliveryState::NotSubmitted,
            ));
        }
        let mut state = self.0.state();
        if state.stopped
            || self.0.cancel.is_cancelled()
            || state
                .binding
                .as_ref()
                .is_some_and(|bound| bound.host_cancelled())
        {
            return Err(error(
                self.instance(),
                Stage::Prepare,
                Reason::Revoked,
                DeliveryState::NotSubmitted,
            ));
        }
        if Instant::now() >= deadline {
            return Err(error(
                self.instance(),
                Stage::Prepare,
                Reason::Timeout,
                DeliveryState::NotSubmitted,
            ));
        }
        state.live = true;
        Ok(())
    }
    fn revoke(&self, _: CloseReason) {
        CarrierOwner::revoke(self);
    }
    async fn shutdown(&mut self, deadline: Instant) -> Result<CloseReport, BuildError> {
        self.revoke();
        let slots = self.0.state().slots.clone();
        let mut unfinished = CloseReport::default();
        let mut failure = None;
        for slot in slots {
            match close_slot(&slot, deadline).await {
                Ok(report) if report.is_complete() => {
                    self.0.state().confirmed.append(report);
                }
                Ok(report) => unfinished.append(report),
                Err(source) => {
                    if failure.is_none() {
                        failure = Some(source);
                    }
                }
            }
        }
        if let Some(failure) = failure {
            return Err(failure);
        }
        let mut report = std::mem::take(&mut self.0.state().confirmed);
        report.append(unfinished);
        if report.is_complete() && !self.0.state().slots.is_empty() {
            report.unfinished.push(Unfinished::Resource(
                "original carrier registration credit remains retained".into(),
            ));
        }
        if report.is_complete() {
            // Revoke preceded the exact original-slot close loop. No new
            // reservation can race this generation's explicit confirmation.
            self.0.completion.confirm();
        }
        Ok(report)
    }
}
mod close;
mod ready;
mod task_report;
pub(super) use close::{close_native_slot, close_slot};
pub(super) use ready::{try_close_native_slot, try_close_slot};
