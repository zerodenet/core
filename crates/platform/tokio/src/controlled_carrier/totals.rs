//! One Host's finite custody of exact Carrier originals, not another carrier pool.
use super::{error, owner::Shared, slot::Slot};
use crate::contract::{BoxFuture, ChannelError, DeliveryState, Reason, Stage};
use crate::resource_metrics::{Kind, Meter, Registry, Rejection};
use std::{
    collections::HashMap,
    num::NonZeroUsize,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    task::Context,
};

/// Original fault identity from its retained provider, never reconstructed from
/// a component-only error. None is unknown ownership, not an absent fault or a
/// successful close. No task/native capability or Scope is issued here.
#[derive(Clone, Debug)]
pub struct CarrierOriginalFailure {
    pub instance: Option<zero_core::component::ComponentInstanceId>,
    pub source: crate::contract::RetainedError,
}
/// Counts original reservation/custody records. An adopted logical LoanOwner
/// is a record too; this count must never be advertised as native FD count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CarrierOriginalTotalsSnapshot {
    pub limit: NonZeroUsize,
    pub charged: usize,
}
pub struct CarrierOriginalTotals {
    metrics: Registry,
    state: Mutex<State>,
    changed: tokio::sync::Notify,
    buffers: super::CarrierBufferBudget,
}
struct State {
    meter: Meter,
    limit: NonZeroUsize,
    policy: CarrierTotalsPolicy,
    coordinator: coordination::FairCoordinator,
    preparation_limits: [NonZeroUsize; 2],
    originals: HashMap<usize, Arc<fault::Retained<dyn custody::CarrierCustody>>>,
    metadata: Vec<Arc<fault::Retained<dyn MetadataCustody>>>,
    bound: Vec<Arc<fault::Retained<dyn BoundCustody>>>,
    source: Vec<Arc<fault::Retained<dyn SourceCustody>>>,
}
struct Original {
    // Strong custody is deliberate until actual native/users/registration
    // settlement. Owner Drop or a disappearing observer cannot refund credit.
    owner: Arc<Shared>,
    slot: Arc<Slot>,
    class: CarrierAdmissionClass,
    waiting: Mutex<Option<BoxFuture<'static, ()>>>,
    polling: AtomicBool,
    repoll: AtomicBool,
    first_fault: Mutex<Option<Arc<ChannelError>>>,
}
impl Default for CarrierOriginalTotals {
    fn default() -> Self {
        Self::with_policy_inner(CarrierTotalsPolicy::default(), true)
    }
}
impl std::fmt::Debug for CarrierOriginalTotals {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CarrierOriginalTotals")
            .field("snapshot", &self.snapshot())
            .finish()
    }
}
impl CarrierOriginalTotals {
    pub fn new(limit: NonZeroUsize) -> Arc<Self> {
        Arc::new(Self::with_policy_inner(
            CarrierTotalsPolicy::unreserved(limit),
            true,
        ))
    }

    pub fn with_policy(policy: CarrierTotalsPolicy) -> Arc<Self> {
        Arc::new(Self::with_policy_inner(policy, true))
    }

    #[cfg(feature = "test-support")]
    pub fn unobserved_for_test(limit: NonZeroUsize) -> Arc<Self> {
        Arc::new(Self::with_policy_inner(
            CarrierTotalsPolicy::unreserved(limit),
            false,
        ))
    }

    pub fn metrics(&self) -> &Registry {
        &self.metrics
    }

    fn with_policy_inner(policy: CarrierTotalsPolicy, enabled: bool) -> Self {
        let limit = policy.limit;
        let metrics = Registry::default();
        let meter = if enabled {
            metrics
                .recorder()
                .register(Kind::HostCarrier, None, limit.get())
        } else {
            Meter::default()
        };
        Self {
            metrics,
            changed: tokio::sync::Notify::new(),
            buffers: Default::default(),
            state: Mutex::new(State {
                meter,
                limit,
                policy,
                coordinator: coordination::FairCoordinator::default(),
                preparation_limits: [
                    NonZeroUsize::new(64).unwrap(),
                    NonZeroUsize::new(32).unwrap(),
                ],
                originals: HashMap::new(),
                metadata: Vec::new(),
                bound: Vec::new(),
                source: Vec::new(),
            }),
        }
    }

    /// All actual protocol queues receive this one pure byte book.
    pub fn buffer_budget(&self) -> super::CarrierBufferBudget {
        self.buffers.clone()
    }
    pub fn check_buffer_limits_after_retirement(
        &self,
        limits: super::CarrierBufferLimits,
    ) -> std::io::Result<()> {
        self.reconcile();
        let state = self.lock();
        if self.buffers.limits() != limits && state.charged() != 0 {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        self.buffers.check_limits(limits)
    }
    pub fn install_buffer_limits_after_retirement(
        &self,
        limits: super::CarrierBufferLimits,
    ) -> std::io::Result<()> {
        self.reconcile();
        let state = self.lock();
        if self.buffers.limits() != limits && state.charged() != 0 {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        let wake = self.buffers.install_limits_deferred(limits)?;
        drop(state);
        self.buffers.publish_capacity(wake);
        Ok(())
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        #[cfg(feature = "test-support")]
        let start = std::time::Instant::now();
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        #[cfg(feature = "test-support")]
        super::measurement::locked(start);
        guard
    }
    fn originals(&self) -> Vec<(usize, Arc<fault::Retained<dyn custody::CarrierCustody>>)> {
        let state = self.lock();
        #[cfg(feature = "test-support")]
        super::measurement::record(|s| s.root_rows += state.originals.len());
        state
            .originals
            .iter()
            .map(|(id, value)| (*id, value.clone()))
            .collect()
    }
    pub fn policy(&self) -> CarrierTotalsPolicy {
        self.lock().policy
    }

    /// Only the existing StopOld transaction may install a changed limit.
    /// This native custody check is necessary, never substitute StopOld proof.
    pub fn install_after_retirement(&self, limit: NonZeroUsize) -> std::io::Result<()> {
        let current = self.policy();
        let reserved = current.reserved_critical.min(limit.get().saturating_sub(1));
        self.install_policy_after_retirement(CarrierTotalsPolicy {
            limit,
            reserved_critical: reserved,
            fair_rebalance_rounds: current.fair_rebalance_rounds,
        })
    }

    /// Only the existing StopOld transaction may install a changed coordination
    /// policy. Retained originals/metadata/bound/source debts block mutation.
    pub fn install_policy_after_retirement(
        &self,
        policy: CarrierTotalsPolicy,
    ) -> std::io::Result<()> {
        CarrierTotalsPolicy::new(
            policy.limit,
            policy.reserved_critical,
            policy.fair_rebalance_rounds,
        )?;
        self.reconcile();
        let mut state = self.lock();
        if state.policy != policy
            && (!state.originals.is_empty()
                || !state.metadata.is_empty()
                || !state.bound.is_empty()
                || !state.source.is_empty())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "original Carrier native/users/registration debts remain retained",
            ));
        }
        if state.policy != policy {
            if state.limit != policy.limit {
                state.meter =
                    self.metrics
                        .recorder()
                        .register(Kind::HostCarrier, None, policy.limit.get());
            }
            state.limit = policy.limit;
            state.policy = policy;
            state.coordinator.reset();
        }
        drop(state);
        self.changed.notify_waiters();
        Ok(())
    }

    /// Read-only actual original retirement check; Host must retain its
    /// existing acquisition fence through the later installation.
    pub fn check_install_after_retirement(&self, limit: NonZeroUsize) -> std::io::Result<()> {
        let current = self.policy();
        let reserved = current.reserved_critical.min(limit.get().saturating_sub(1));
        self.check_install_policy_after_retirement(CarrierTotalsPolicy {
            limit,
            reserved_critical: reserved,
            fair_rebalance_rounds: current.fair_rebalance_rounds,
        })
    }

    pub fn check_install_policy_after_retirement(
        &self,
        policy: CarrierTotalsPolicy,
    ) -> std::io::Result<()> {
        CarrierTotalsPolicy::new(
            policy.limit,
            policy.reserved_critical,
            policy.fair_rebalance_rounds,
        )?;
        self.reconcile();
        let state = self.lock();
        if state.policy != policy
            && (!state.originals.is_empty()
                || !state.metadata.is_empty()
                || !state.bound.is_empty()
                || !state.source.is_empty())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "original Carrier native/users/registration debts remain retained",
            ));
        }
        Ok(())
    }

    pub fn snapshot(&self) -> CarrierOriginalTotalsSnapshot {
        self.reconcile();
        let state = self.lock();
        CarrierOriginalTotalsSnapshot {
            limit: state.limit,
            charged: state.charged(),
        }
    }

    pub fn budget_snapshot(&self) -> CarrierBudgetSnapshot {
        self.reconcile();
        let state = self.lock();
        let charged = state.charged();
        let originals_charged = state.originals.len();
        let other_charged = charged - originals_charged;
        state
            .coordinator
            .snapshot(state.policy, charged, originals_charged, other_charged)
    }

    pub(super) fn clear_contender(&self, owner_key: usize) {
        let mut state = self.lock();
        let standard_ceiling = state.policy.standard_ceiling();
        state
            .coordinator
            .clear_contender(owner_key, standard_ceiling);
    }

    pub(super) fn reserve_with_class(
        &self,
        owner: &Arc<Shared>,
        slot: &Arc<Slot>,
        request_class: CarrierAdmissionClass,
    ) -> Result<(), ChannelError> {
        // Caller holds the actual owner lock. No witness getter, external wake,
        // source Drop or close operation occurs while this root lock is held.
        let mut state = self.lock();
        let admitted = state.meter.start();
        let total_charged = state.charged();
        let policy = state.policy;
        let owner_key = Arc::as_ptr(owner) as usize;
        if let Err(denial) = state.coordinator.try_admit(
            owner_key,
            request_class,
            owner.policy,
            owner.limit.get(),
            policy,
            total_charged,
        ) {
            state
                .meter
                .reject(Rejection::Capacity, Some(owner.instance));
            return Err(error(
                owner.instance,
                Stage::Prepare,
                Reason::Capacity,
                DeliveryState::NotSubmitted,
            )
            .with_source(denial));
        }
        let id = Arc::as_ptr(slot) as usize;
        assert!(
            !state.originals.contains_key(&id),
            "one root charge per actual original"
        );
        state.originals.insert(
            id,
            fault::Retained::new(
                Arc::new(Original {
                    owner: owner.clone(),
                    slot: slot.clone(),
                    class: request_class,
                    waiting: Mutex::default(),
                    polling: AtomicBool::new(false),
                    repoll: AtomicBool::new(false),
                    first_fault: Mutex::default(),
                }) as Arc<dyn custody::CarrierCustody>,
                Some(owner.instance),
            ),
        );
        state.meter.set(state.charged(), admitted);
        Ok(())
    }
    fn release(&self, id: usize, original: &Arc<fault::Retained<dyn custody::CarrierCustody>>) {
        let released = {
            let mut state = self.lock();
            if state
                .originals
                .get(&id)
                .is_some_and(|actual| Arc::ptr_eq(actual, original))
            {
                let owner_key = original.owner_identity();
                let slot_class = original.admission_class();
                let removed = state.originals.remove(&id);
                let policy = state.policy;
                state.coordinator.on_release(owner_key, slot_class, policy);
                state.meter.set(state.charged(), None);
                removed
            } else {
                None
            }
        };
        // The exact original's controllers, typed faults and captured close
        // continuation may have destructors/wakers. Never drop under root lock.
        let changed = released.is_some();
        if changed {
            original.root_released();
        }
        drop(released);
        if changed {
            self.changed.notify_waiters();
        }
    }
    // Slot::remove runs outside owner/slot metadata guards. Never resolve a
    // fault, wake a waiter or drop the retained original under the Root lock.
    pub(super) fn reconcile_return(&self, slot: &Arc<Slot>) {
        let id = Arc::as_ptr(slot) as usize;
        let original = self.lock().originals.get(&id).cloned();
        if let Some(original) = original {
            if original.received(original.failure(), original.resource_failure())
                && original.released()
            {
                self.release(id, &original);
            }
        }
    }

    pub(super) fn reconcile_other_if_full(&self) {
        let state = self.lock();
        if state.charged() < state.limit.get() || state.originals.len() == state.charged() {
            return;
        }
        drop(state);
        self.reconcile_other();
    }

    pub(crate) fn reconcile(&self) {
        for (id, original) in self.originals() {
            if original.received(original.failure(), original.resource_failure())
                && original.released()
            {
                self.release(id, &original);
            }
        }
        self.reconcile_other();
    }

    fn reconcile_other(&self) {
        let metadata = self.lock().metadata.clone();
        for original in metadata {
            if original.received(original.failure(), original.resource_failure())
                && original.released()
            {
                self.release_metadata(&original);
            }
        }
        let source = self.lock().source.clone();
        for original in source {
            if original.received(original.failure(), original.resource_failure())
                && original.released()
            {
                self.release_source(&original);
            }
        }
        let bound = self.lock().bound.clone();
        for original in bound {
            if original.received(original.failure(), original.resource_failure())
                && original.released()
            {
                self.release_bound(&original);
            }
        }
    }
}
mod failures;
mod fault;
mod original;
mod retirement;

mod datagram;

mod custody;
pub(crate) use custody::{BoundCustody, MetadataCustody};

mod source;
pub(crate) use source::SourceCustody;

mod capacity;
mod coordination;
pub use coordination::{
    local_capacity_denial, CapacityDenialScope, CarrierAdmissionClass, CarrierBudgetSnapshot,
    CarrierOwnerPolicy, CarrierTotalsPolicy, LocalCapacityDenial, StreamCapacityBreakdown,
};

pub(crate) mod preparation;
