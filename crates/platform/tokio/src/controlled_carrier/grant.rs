use super::{
    error,
    owner::Shared,
    slot::{Slot, State},
};
use crate::contract::{ChannelError, DeliveryState, Reason, Stage};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;
use zero_core::component::ComponentInstanceId;
mod pair;
/// Cloneable finite admission; it cannot declare native I/O closed.
#[derive(Clone)]
pub struct CarrierGrants(pub(super) Arc<Shared>);
pub struct CarrierGrant {
    pub(super) slot: Arc<Slot>,
    pub(super) transferred: bool,
}
impl CarrierGrants {
    /// Weak observation of this existing capability's same original owner.
    /// The observation cannot reconstruct admission or native permissions.
    pub fn registration(&self) -> super::CarrierOwnerRegistration {
        super::CarrierOwnerRegistration::new(&self.0)
    }
    pub fn instance(&self) -> ComponentInstanceId {
        self.0.instance
    }

    /// Relinquish any pending fair-handover queue position when an outer
    /// admission book (such as a local opening-burst cap) cannot currently
    /// accept another standard admission for this owner. Callers must invoke
    /// this outside any outer transfer book lock to preserve lock ordering.
    pub fn clear_fair_contender(&self) {
        if let Some(totals) = self.0.totals.get() {
            totals.clear_contender(Arc::as_ptr(&self.0) as usize);
        }
    }

    pub fn reserve(&self) -> Result<CarrierGrant, ChannelError> {
        self.reserve_observed(&crate::resource_metrics::Meter::default())
    }

    /// Report only local owner exhaustion here. A refusal from the shared
    /// Host root has already been counted by that root.
    pub fn reserve_observed(
        &self,
        local: &crate::resource_metrics::Meter,
    ) -> Result<CarrierGrant, ChannelError> {
        self.reserve_observed_with_class(local, self.0.policy.class)
    }

    /// Reserve one original with an explicit per-request admission class while
    /// preserving the owner's local hard cap and Host conservation.
    /// A `Critical` owner retains its critical class; a `Standard` owner uses
    /// `request_class` per request so trusted Runtime critical services can
    /// draw from the critical reserve without upgrading the whole owner.
    pub fn reserve_observed_with_class(
        &self,
        local: &crate::resource_metrics::Meter,
        request_class: super::CarrierAdmissionClass,
    ) -> Result<CarrierGrant, ChannelError> {
        let effective_class = if self.0.policy.class == super::CarrierAdmissionClass::Critical {
            super::CarrierAdmissionClass::Critical
        } else {
            request_class
        };
        self.reserve_with_protocol_and_class(None, local, effective_class)
            .map_err(|(error, returned)| {
                drop(returned);
                error
            })
    }
    #[expect(
        clippy::result_large_err,
        reason = "failed admission returns actual originals and retained cleanup custody without an unbudgeted allocation"
    )]
    pub(in crate::controlled_carrier) fn reserve_with_protocol(
        &self,
        protocol: Option<crate::contract::lifecycle::BoxChannelControl>,
        local: &crate::resource_metrics::Meter,
    ) -> Result<
        CarrierGrant,
        (
            ChannelError,
            Option<crate::contract::lifecycle::BoxChannelControl>,
        ),
    > {
        self.reserve_with_protocol_and_class(protocol, local, self.0.policy.class)
    }
    #[expect(
        clippy::result_large_err,
        reason = "failed admission returns actual originals and retained cleanup custody without an unbudgeted allocation"
    )]
    fn reserve_with_protocol_and_class(
        &self,
        mut protocol: Option<crate::contract::lifecycle::BoxChannelControl>,
        local: &crate::resource_metrics::Meter,
        request_class: super::CarrierAdmissionClass,
    ) -> Result<
        CarrierGrant,
        (
            ChannelError,
            Option<crate::contract::lifecycle::BoxChannelControl>,
        ),
    > {
        // Error return happens after every original/owner/Root guard is gone.
        // The caller receives the still-inert unique control outside locks.
        let reserved = (|| {
            // Stream returns reconcile their exact Root row at the receipt.
            // Other custody classes still have their own retirement mechanisms.
            if let Some(totals) = self.0.totals.get() {
                totals.reconcile_other_if_full();
            }
            let mut state = self.0.state();
            if !state.live
                || state.stopped
                || self.0.cancel.is_cancelled()
                || state
                    .binding
                    .as_ref()
                    .is_some_and(|bound| bound.host_cancelled())
            {
                return Err(error(
                    self.0.instance,
                    Stage::Prepare,
                    Reason::Revoked,
                    DeliveryState::NotSubmitted,
                ));
            }
            if state.slots.len() >= self.0.limit.get() {
                local.reject(
                    crate::resource_metrics::Rejection::LocalGrant,
                    Some(self.0.instance),
                );
                return Err(error(
                    self.0.instance,
                    Stage::Prepare,
                    Reason::Capacity,
                    DeliveryState::NotSubmitted,
                )
                .with_source(super::LocalCapacityDenial {
                    scope: super::CapacityDenialScope::LocalHardLimit,
                    limit: self.0.limit.get(),
                    in_use: state.slots.len(),
                    fair_share: None,
                    rebalance_rounds: None,
                    breakdown: None,
                }));
            }
            let next = state.next.checked_add(1).ok_or_else(|| {
                error(
                    self.0.instance,
                    Stage::Prepare,
                    Reason::Capacity,
                    DeliveryState::NotSubmitted,
                )
            })?;
            state.next = next;
            let slot = Arc::new(Slot {
                root_bound: self.0.totals.get().is_some(),
                preparation_usage: Arc::default(),
                completion: Default::default(),
                removed: Default::default(),
                instance: self.0.instance,
                ordinal: next,
                index: state.slots.len().into(),
                observer: Default::default(),
                owner: Arc::downgrade(&self.0),
                cancel: self.0.cancel.child_token(),
                protocol_stop: Default::default(),
                state: Mutex::new(State {
                    reservation_live: true,
                    ..Default::default()
                }),
                changed: Notify::new(),
                closing: tokio::sync::Mutex::new(()),
                retirement: Mutex::default(),
            });
            // Both finite books own the exact same original before any IO/await.
            if let Some(totals) = self.0.totals.get() {
                totals.reserve_with_class(&self.0, &slot, request_class)?;
            }
            // The same local declaration and Root original N are now paid. No
            // phase allocation occurs on a refused local or Root reservation.
            if let Some(control) = protocol.take() {
                let phase =
                    crate::original_protocol::Phase::new(control, slot.instance, slot.root_bound);
                assert!(slot.protocol_stop.set(phase.cancellation()).is_ok());
                slot.state().protocol = Some(phase);
            }
            state.slots.push(slot.clone());
            Ok(CarrierGrant {
                slot,
                transferred: false,
            })
        })();
        reserved.map_err(|error| {
            if error.reason == Reason::Capacity {
                let at_limit = self.0.state().slots.len() >= self.0.limit.get();
                if at_limit {
                    self.clear_fair_contender();
                }
            }
            (error, protocol)
        })
    }
}
/// A weak, non-authorizing hint from this exact original. Recheck actual
/// receipts: native closure can precede view return and registration ACK.
pub trait CarrierRetirementObserver: Send + Sync {
    fn retirement_changed(&self);
}
impl CarrierGrant {
    /// Install before the unique grant can leave the framing owner.
    pub fn observe_retirement(
        &mut self,
        observer: std::sync::Weak<dyn CarrierRetirementObserver>,
    ) -> Result<(), ChannelError> {
        self.slot.observer.set(observer).map_err(|_| {
            error(
                self.instance(),
                Stage::Prepare,
                Reason::StalePlan,
                DeliveryState::NotSubmitted,
            )
        })
    }

    /// Stop this exact reserved original and its driver, without cancelling the
    /// owning pool or granting any I/O, join or native-close acknowledgement.
    pub fn cancellation(&self) -> crate::contract::CancellationToken {
        self.slot.cancel.clone()
    }

    pub fn instance(&self) -> ComponentInstanceId {
        self.slot.instance
    }
    /// Associates a persistent caller record with this exact reservation before
    /// native preparation or its first await. This is neither readiness nor a
    /// close/join receipt; spawning still requires a same-slot `CarrierDriver`.
    pub fn adoption(&self) -> super::CarrierAdoption {
        super::CarrierAdoption {
            slot: self.slot.clone(),
        }
    }
    pub(super) fn check(&self) -> Result<(), ChannelError> {
        if self.slot.acquisition_sealed() {
            Err(error(
                self.slot.instance,
                Stage::Prepare,
                Reason::Revoked,
                DeliveryState::NotSubmitted,
            ))
        } else {
            Ok(())
        }
    }
}
impl Drop for CarrierGrant {
    fn drop(&mut self) {
        {
            let mut state = self.slot.state();
            state.reservation_live = false;
            if !self.transferred {
                state.opening = false;
            }
        }
        if !self.transferred {
            self.slot.unused();
        }
    }
}

impl CarrierGrants {
    /// Reclaim only original slots whose actual views/callers/tasks have already
    /// returned. This is an inline maintenance step, never a generation-close
    /// receipt, cancellation request for active users, or extra background task.
    pub async fn reap_returned(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<usize, ChannelError> {
        let slots = { self.0.state().slots.clone() };
        let mut retired = 0;
        #[cfg(feature = "test-support")]
        super::measurement::record(|s| s.grant_rows += slots.len());
        for slot in slots {
            let (idle, users, driver, auxiliary) = {
                let state = slot.state();
                (
                    !state.reservation_live
                        && !state.opening
                        && !state.spawning
                        && !state.view_live
                        && state.unknown.is_none(),
                    state.users.clone(),
                    state.driver.clone(),
                    state.auxiliary.clone(),
                )
            };
            // Witness getters and their last error/source drops are outside the
            // actual carrier state lock. The close transaction rechecks state.
            if !idle
                || users.is_some_and(|users| !users.ready())
                || driver.is_some_and(|(_, witness)| !witness.is_joined())
                || auxiliary.is_some_and(|witness| !witness.is_joined())
            {
                continue;
            }
            let report = super::owner::close_slot(&slot, deadline).await?;
            if report.is_complete() {
                self.0.state().confirmed.append(report);
                retired += 1;
            }
        }
        Ok(retired)
    }

    pub fn try_reap_returned(&self) -> Result<usize, ChannelError> {
        let slots = { self.0.state().slots.clone() };
        let mut retired = 0;
        #[cfg(feature = "test-support")]
        super::measurement::record(|s| s.grant_rows += slots.len());
        for slot in slots {
            let (idle, users, driver, auxiliary) = {
                let state = slot.state();
                (
                    !state.reservation_live
                        && !state.opening
                        && !state.spawning
                        && !state.view_live
                        && state.unknown.is_none(),
                    state.users.clone(),
                    state.driver.clone(),
                    state.auxiliary.clone(),
                )
            };
            if !idle
                || users.is_some_and(|users| !users.ready())
                || driver.is_some_and(|(_, witness)| !witness.is_joined())
                || auxiliary.is_some_and(|witness| !witness.is_joined())
            {
                continue;
            }
            let report = super::owner::try_close_slot(&slot)?;
            if report.is_complete() {
                self.0.state().confirmed.append(report);
                retired += 1;
            }
        }
        Ok(retired)
    }
}
