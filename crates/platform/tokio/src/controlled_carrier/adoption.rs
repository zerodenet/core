use super::{error, slot::Slot, view::CarrierDriver};
use crate::contract::{
    lifecycle::{ComponentError, TaskClass},
    scope::{TaskJoinWitness, TaskJoined, TaskRegistrar},
    ChannelError, DeliveryState, Reason, Stage,
};
use std::{future::Future, sync::Arc};
use tokio::time::Instant;
use zero_core::component::{ComponentInstanceId, TaskId};
/// Opaque same-slot adoption. Cloning preserves one claim, not a second driver.
#[derive(Clone)]
pub struct CarrierAdoption {
    pub(super) slot: Arc<Slot>,
}
/// Issued after this slot's concrete original native control confirmed closure,
/// or an unused reservation was closed before native acquisition. An unused
/// reservation makes no native-I/O closure claim. Every actually spawned driver
/// must also be truly joined. Cleanup
/// before a driver ever starts has `driver_exit() == None`, never a fabricated
/// task-exit claim. Join alone, cancellation, Drop and caller reports cannot mint it.
#[derive(Clone)]
pub struct CarrierClosed {
    slot: Arc<Slot>,
}
impl CarrierAdoption {
    /// Immutable provenance fixed when this original was reserved. A vanished
    /// Root never turns a hosted original into a standalone library original.
    /// This read grants no IO, handoff, closure or admission permission.
    pub fn has_original_root(&self) -> bool {
        self.slot.root_bound
    }

    /// True only after full local settlement. Native-only closure, cancellation
    /// and a task exit without its actual registration ACK are insufficient.
    pub fn is_retired(&self) -> bool {
        self.slot.removed.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Request stop only; this supplies no close/user/join receipt.
    pub fn request_retirement(&self) {
        let protocol = { self.slot.state().protocol.clone() };
        match protocol {
            Some(protocol) => protocol.request(),
            None => self.slot.cancel.cancel(),
        }
        self.slot.notify();
        // Wake only the already registered Root continuation. No retirement
        // work or user callback executes under original/owner state locks.
        let wake = self.slot.owner.upgrade().and_then(|owner| {
            owner
                .retirement_waker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
        });
        if let Some(wake) = wake {
            wake.wake();
        }
    }
    /// Same original reservation identity; observation grants no native I/O,
    /// driver registration, transferred-user completion or close permission.
    pub fn same_slot(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.slot, &other.slot)
    }

    /// Observe the exact weak original owner for finite cleanup bookkeeping.
    /// This registration grants no native acquisition or driver permission.
    pub fn cleanup_owner(&self) -> Option<super::CarrierOwnerRegistration> {
        self.slot
            .owner
            .upgrade()
            .map(|owner| super::CarrierOwnerRegistration::new(&owner))
    }
    /// Read-only registration provenance of this same original initializer.
    pub fn matches_auxiliary(&self, caller: &TaskJoinWitness) -> bool {
        self.slot
            .state()
            .auxiliary
            .as_ref()
            .is_some_and(|actual| actual.same_registration(caller))
    }
    pub fn instance(&self) -> ComponentInstanceId {
        self.slot.instance
    }
    pub fn endpoints(&self) -> Option<super::CarrierEndpoints> {
        self.slot.state().endpoints.clone()
    }
    pub fn closed(&self) -> Option<CarrierClosed> {
        (self.slot.state().closed && self.slot.completion.get().is_some()).then(|| CarrierClosed {
            slot: self.slot.clone(),
        })
    }
    /// Requests this carrier's retirement. This still waits for the actual
    /// registered driver join before explicitly closing its original native fd.
    /// Deadline/error retains the same slot, capacity and original control.
    pub async fn retire(
        &self,
        deadline: Instant,
    ) -> Result<crate::contract::lifecycle::CloseReport, ChannelError> {
        let protocol = { self.slot.state().protocol.clone() };
        match protocol {
            Some(protocol) => protocol.request(),
            None => self.slot.cancel.cancel(),
        }
        self.slot.notify();
        super::owner::close_slot(&self.slot, deadline).await
    }
    /// Settle only already returned native/users/join facts, without waiting.
    pub fn try_retire(&self) -> Result<crate::contract::lifecycle::CloseReport, ChannelError> {
        self.request_retirement();
        super::owner::try_close_slot(&self.slot)
    }
    /// Registers the protocol's existing one driver, not an extra worker. The
    /// original control already lives in the persistent slot. No await separates
    /// actual spawn_tracked from installing that exact returned id/witness.
    /// `io` may be the prepared protocol driver that already owns the carrier.
    pub fn spawn_driver<I, F, Fut>(
        &self,
        registrar: &TaskRegistrar,
        class: TaskClass,
        io: CarrierDriver<I>,
        build: F,
    ) -> Result<(TaskId, TaskJoinWitness), ChannelError>
    where
        I: Send + 'static,
        F: FnOnce(I) -> Fut,
        Fut: Future<Output = Result<(), ComponentError>> + Send + 'static,
    {
        self.spawn_driver_inner(registrar, class, io, build, true)
    }
    /// Register the one actual borrowed datagram queue worker in its existing
    /// slot/Scope. Its concrete owner stops admission, seals/drains the same
    /// finite accepted FIFO, returns the original views, then retires this slot.
    /// Host/business cancellation cannot drop that original cleanup future.
    /// This grants no new acquisition or permission to ignore donor revocation.
    pub fn spawn_draining_datagram_driver<F, Fut>(
        &self,
        registrar: &TaskRegistrar,
        class: TaskClass,
        io: CarrierDriver<(super::loan::BorrowedDatagram, super::CarrierUserView)>,
        build: F,
    ) -> Result<(TaskId, TaskJoinWitness), ChannelError>
    where
        F: FnOnce((super::loan::BorrowedDatagram, super::CarrierUserView)) -> Fut,
        Fut: Future<Output = Result<(), ComponentError>> + Send + 'static,
    {
        self.spawn_driver_inner(registrar, class, io, build, false)
    }
    /// The same installed protocol controller stops this original TCP driver.
    /// Keep its actual future alive through HTTP EOF/trailers; Host revocation
    /// still fences acquisition, and native/users/Scope joins remain separate.
    pub fn spawn_draining_protocol_driver<I, F, Fut>(
        &self,
        registrar: &TaskRegistrar,
        class: TaskClass,
        io: CarrierDriver<I>,
        build: F,
    ) -> Result<(TaskId, TaskJoinWitness), ChannelError>
    where
        I: Send + 'static,
        F: FnOnce(I) -> Fut,
        Fut: Future<Output = Result<(), ComponentError>> + Send + 'static,
    {
        if self.slot.state().protocol.is_none() {
            return Err(error(
                self.instance(),
                Stage::Prepare,
                Reason::StalePlan,
                DeliveryState::NotSubmitted,
            ));
        }
        self.spawn_driver_inner(registrar, class, io, build, false)
    }
    fn spawn_driver_inner<I, F, Fut>(
        &self,
        registrar: &TaskRegistrar,
        class: TaskClass,
        io: CarrierDriver<I>,
        build: F,
        cancel_business: bool,
    ) -> Result<(TaskId, TaskJoinWitness), ChannelError>
    where
        I: Send + 'static,
        F: FnOnce(I) -> Fut,
        Fut: Future<Output = Result<(), ComponentError>> + Send + 'static,
    {
        if !Arc::ptr_eq(&self.slot, &io.slot) {
            return Err(error(
                self.instance(),
                Stage::Prepare,
                Reason::StalePlan,
                DeliveryState::Unknown,
            ));
        }
        let bound = self.slot.owner.upgrade().and_then(|owner| {
            let state = owner.state();
            state.binding.clone()
        });
        if bound
            .as_ref()
            .is_some_and(|bound| !bound.permits_driver(registrar))
        {
            return Err(error(
                self.instance(),
                Stage::Prepare,
                Reason::StalePlan,
                DeliveryState::Unknown,
            ));
        }
        {
            let mut state = self.slot.state();
            if self.slot.acquisition_sealed() || state.closed {
                return Err(error(
                    self.instance(),
                    Stage::Prepare,
                    Reason::Revoked,
                    DeliveryState::Unknown,
                ));
            }
            if state.spawn_attempted || state.transferred_origin {
                return Err(error(
                    self.instance(),
                    Stage::Prepare,
                    Reason::InvalidConfig,
                    DeliveryState::Unknown,
                ));
            }
            state.spawn_attempted = true;
            state.spawning = true;
        }
        let _registration = Registering(self.slot.clone());
        let task = build(io.io);
        let host_cancel = bound.as_ref().map(|bound| bound.cancellation());
        let business_cancel = { self.slot.state().business_cancel.clone() };
        let task = async move {
            if !cancel_business {
                return task.await;
            }
            let revoked = async {
                match host_cancel {
                    Some(cancel) => cancel.cancelled().await,
                    None => std::future::pending::<()>().await,
                }
            };
            let cancelled = async {
                match business_cancel {
                    Some(cancel) => cancel.cancelled().await,
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! { biased;
                result = task => result,
                _ = revoked => Ok(()),
                _ = cancelled => Ok(()),
            }
        };
        match registrar.spawn_tracked(class, task) {
            Ok((id, witness)) => {
                self.slot.state().driver = Some((id, witness.clone()));
                Ok((id, witness))
            }
            Err(source) => {
                let reason = match source {
                    crate::contract::scope::SpawnError::Closing => Reason::Revoked,
                    crate::contract::scope::SpawnError::NotStarted => Reason::InvalidConfig,
                    crate::contract::scope::SpawnError::Capacity
                    | crate::contract::scope::SpawnError::IdentityExhausted => Reason::Capacity,
                };
                Err(error(
                    self.instance(),
                    Stage::Prepare,
                    reason,
                    DeliveryState::Unknown,
                )
                .with_source(source))
            }
        }
    }
}
impl CarrierClosed {
    pub fn borrowed_origin(&self) -> Option<super::CarrierOrigin> {
        self.slot.state().loan_origin.clone()
    }
    /// False for a private unused reservation receipt. Only the original native
    /// preparation installs this control; caller code cannot fabricate it.
    pub fn had_native_acquisition(&self) -> bool {
        let state = self.slot.state();
        state.control.is_some()
            || state.packet.is_some()
            || matches!(
                state.packet_disposition,
                Some(crate::controlled_datagram::AcquisitionOutcome::Closed(_))
            )
    }
    pub fn instance(&self) -> ComponentInstanceId {
        self.slot.instance
    }
    pub fn matches(&self, adoption: &CarrierAdoption) -> bool {
        Arc::ptr_eq(&self.slot, &adoption.slot)
    }
    pub fn driver_exit(&self) -> Option<TaskJoined> {
        self.slot
            .state()
            .driver
            .as_ref()
            .and_then(|(_, witness)| witness.try_joined())
    }
}
struct Registering(Arc<Slot>);
impl Drop for Registering {
    fn drop(&mut self) {
        self.0.state().spawning = false;
        self.0.notify();
    }
}
