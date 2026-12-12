//! The actual Source's paid pure client-fault receiver. It owns no native IO,
//! task, registrar, Source/controller, policy setter or background worker.
use crate::contract::{
    component::{PacketDriverMetadataView, PacketMetadataVec},
    scope::{TaskJoinWitness, TaskJoined, TaskRegistrar, TaskScopeIdentity},
    ChannelError, DeliveryState, Impact, Reason, Stage,
};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Mutex,
};
use zero_core::component::ComponentInstanceId;
use zero_traits::packet_metadata::{PacketMemoryError, PacketMetadataArc, PacketMetadataLayout};
mod cursor;
mod liability;
mod plan;
mod receive;
mod rows;
mod success;
mod wait;
pub use cursor::{AcceptedTaskFailureCursor, AcceptedTaskFailureView};
pub use rows::{AcceptedTaskFailureRegistration, AcceptedTaskFailureReservation};

/// Read-only point-in-time snapshot of a listener's paid accepted-task failure book.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AcceptedTaskFailureStats {
    pub retained_failures: usize,
    pub unhanded_off_failures: usize,
    pub handed_off_failures: usize,
    pub reserved_cells: usize,
    pub total_cells: usize,
    pub retained_failure_limit: Option<usize>,
    pub total_received_failures: u64,
    pub total_handed_off_failures: u64,
    pub total_reclaimed_failures: u64,
}

#[derive(Clone)]
pub struct AcceptedTaskFailures(PacketMetadataArc<Original>);
struct Original {
    instance: ComponentInstanceId,
    scope: TaskScopeIdentity,
    memory: PacketDriverMetadataView,
    retained_failure_limit: AtomicUsize,
    rows: Mutex<rows::Rows>,
    changed: tokio::sync::Notify,
}
impl AcceptedTaskFailures {
    pub fn prepare(
        instance: ComponentInstanceId,
        tasks: &TaskRegistrar,
        memory: &PacketDriverMetadataView,
    ) -> Result<Self, ChannelError> {
        Self::prepare_scope(instance, tasks.scope_identity(), memory)
    }
    /// Only the actual weak registrar supplies this Source's Scope identity.
    /// This is pure paid failure custody, never spawning or ACK authority.
    pub fn prepare_weak(
        instance: ComponentInstanceId,
        tasks: &crate::contract::scope::WeakTaskRegistrar,
        memory: &PacketDriverMetadataView,
    ) -> Result<Self, ChannelError> {
        if tasks.retirement_observation().is_none() {
            return Err(ChannelError::new(
                Stage::Prepare,
                Reason::Revoked,
                Impact::Component,
            ));
        }
        Self::prepare_scope(instance, tasks.scope_identity(), memory)
    }
    fn prepare_scope(
        instance: ComponentInstanceId,
        scope: TaskScopeIdentity,
        memory: &PacketDriverMetadataView,
    ) -> Result<Self, ChannelError> {
        let _notifications = memory.notifications();
        let book_layout = PacketMetadataArc::<Original>::layout().map_err(capacity)?;
        let header_layout = liability::HeaderLiability::layout().map_err(capacity)?;
        let table_layout = PacketMetadataLayout::array::<rows::Cell>(1).map_err(capacity)?;
        let total = book_layout
            .checked_add(header_layout)
            .and_then(|layout| layout.checked_add(table_layout))
            .map_err(capacity)?;
        let mut credit = memory.reserve(total).map_err(capacity)?;
        let table_credit = credit.split(table_layout).map_err(capacity)?;
        let headers = liability::HeaderLiability::from_prepaid(
            credit.split(header_layout).map_err(capacity)?,
        )?;
        let mut rows = rows::Rows::default();
        rows.values
            .grow_prepaid(table_credit, usize::MAX)
            .map_err(|(error, _)| capacity(error))?;
        rows.values
            .push_reserved(rows::Cell::free(Some(headers)))
            .map_err(|_| capacity(PacketMemoryError::Capacity))?;
        let actual = PacketMetadataArc::from_prepaid(
            Original {
                instance,
                scope,
                memory: memory.clone(),
                retained_failure_limit: AtomicUsize::new(usize::MAX),
                rows: Mutex::new(rows),
                changed: tokio::sync::Notify::new(),
            },
            credit,
        )
        .map_err(|(error, _, _)| capacity(error))?;
        Ok(Self(actual))
    }
    pub fn matches(
        &self,
        instance: ComponentInstanceId,
        scope: &TaskScopeIdentity,
        memory: &PacketDriverMetadataView,
    ) -> bool {
        self.0.instance == instance
            && self.0.scope.same_scope(scope)
            && self.0.memory.same_root(memory)
    }
    /// The same installed Source's pure metadata counter; no policy/IO grant.
    pub fn metadata_view(&self) -> &PacketDriverMetadataView {
        &self.0.memory
    }
    pub fn scope_identity(&self) -> TaskScopeIdentity {
        self.0.scope.clone()
    }
    pub fn instance(&self) -> ComponentInstanceId {
        self.0.instance
    }
    pub fn same_receiver(&self, other: &Self) -> bool {
        PacketMetadataArc::ptr_eq(&self.0, &other.0)
    }
    pub fn iter(&self) -> AcceptedTaskFailureCursor {
        let end = self.0.rows.lock().unwrap().values.len();
        AcceptedTaskFailureCursor {
            receiver: self.clone(),
            next: 0,
            end,
        }
    }
    pub fn len(&self) -> usize {
        self.iter().count()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Configure a bounded retention window for explicitly handed-off failure
    /// records. Un-handed-off failures and externally referenced receipts are
    /// never reclaimed.
    pub fn set_retained_failure_limit(&self, limit: usize) {
        self.0
            .retained_failure_limit
            .store(limit, Ordering::Release);
        self.reap_settled_inner(false);
    }
    pub fn retained_failure_limit(&self) -> Option<usize> {
        let raw = self.0.retained_failure_limit.load(Ordering::Acquire);
        (raw != usize::MAX).then_some(raw)
    }
    /// Mark a settled failed task as handed off after native resource closure,
    /// task exit, failure acceptance, and Scope registration release. Never
    /// fabricates completion: rejects unless the witness matches a retained
    /// failure whose `failure_accepted()` and `registration_released()` are true.
    pub fn handoff_settled_failure(&self, witness: &TaskJoinWitness) -> Result<bool, ChannelError> {
        if !witness.scope_identity().same_scope(&self.0.scope) {
            return Err(foreign());
        }
        let changed = {
            let mut rows = self.0.rows.lock().unwrap();
            let Some(row) = rows.values.iter_mut().find(|row| {
                row.witness
                    .as_ref()
                    .is_some_and(|actual| actual.same_registration(witness))
            }) else {
                return Ok(false);
            };
            let Some(joined) = row.failure.as_ref() else {
                return Ok(false);
            };
            if !witness.matches_joined(joined) {
                return Err(foreign());
            }
            if joined.result().is_ok()
                || !joined.failure_accepted()
                || !joined.registration_released()
            {
                return Ok(false);
            }
            if row.handed_off {
                false
            } else {
                row.handed_off = true;
                rows.total_handed_off_failures = rows.total_handed_off_failures.saturating_add(1);
                true
            }
        };
        if changed {
            self.0.changed.notify_waiters();
        }
        Ok(changed)
    }
    /// Reclaim completed successes, handed-off historical failures beyond the
    /// configured retention window, and excess idle header liabilities.
    pub fn reap_settled(&self) {
        self.reap_settled_inner(false);
    }
    pub fn stats(&self) -> AcceptedTaskFailureStats {
        let rows = self.0.rows.lock().unwrap();
        let mut retained_failures = 0usize;
        let mut unhanded_off_failures = 0usize;
        let mut handed_off_failures = 0usize;
        let mut reserved_cells = 0usize;
        for row in rows.values.iter() {
            if row.reserved {
                reserved_cells += 1;
            }
            if row.failure.is_some() {
                retained_failures += 1;
                if row.handed_off {
                    handed_off_failures += 1;
                } else {
                    unhanded_off_failures += 1;
                }
            }
        }
        AcceptedTaskFailureStats {
            retained_failures,
            unhanded_off_failures,
            handed_off_failures,
            reserved_cells,
            total_cells: rows.values.len(),
            retained_failure_limit: self.retained_failure_limit(),
            total_received_failures: rows.total_received_failures,
            total_handed_off_failures: rows.total_handed_off_failures,
            total_reclaimed_failures: rows.total_reclaimed_failures,
        }
    }
}
impl std::fmt::Debug for AcceptedTaskFailures {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcceptedTaskFailures")
            .field("instance", &self.0.instance)
            .field("received", &self.len())
            .finish_non_exhaustive()
    }
}
fn capacity(source: PacketMemoryError) -> ChannelError {
    let reason = match source {
        PacketMemoryError::Stopped => Reason::Revoked,
        PacketMemoryError::Overflow => Reason::Internal,
        _ => Reason::Capacity,
    };
    let mut error = ChannelError::new(Stage::Prepare, reason, Impact::Session);
    error.delivery = DeliveryState::NotSubmitted;
    error
}
fn foreign() -> ChannelError {
    let mut error = ChannelError::new(Stage::Close, Reason::StalePlan, Impact::Component);
    error.delivery = DeliveryState::Unknown;
    error
}

#[cfg(test)]
mod tests;
