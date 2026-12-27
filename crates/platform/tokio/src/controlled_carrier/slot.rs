use super::owner::Shared;
use crate::contract::CancellationToken;
use crate::{
    contract::{scope::TaskJoinWitness, ChannelError},
    ControlledTcpControl,
};
use std::sync::{Arc, Mutex, Weak};
use tokio::sync::{Mutex as AsyncMutex, Notify};
use zero_core::component::{ComponentInstanceId, TaskId};
pub(crate) struct Slot {
    pub(super) root_bound: bool,
    pub(super) preparation_usage: Arc<super::totals::preparation::PreparationUsage>,
    pub(super) removed: std::sync::atomic::AtomicBool,
    pub(super) completion: Arc<std::sync::OnceLock<bool>>,
    pub(super) instance: ComponentInstanceId,
    pub(super) ordinal: u64,
    // Dense positions are reusable, not identities. Read/write only under
    // Shared::state; validating the Arc fences duplicate and late returns.
    pub(super) index: std::sync::atomic::AtomicUsize,
    pub(super) observer: std::sync::OnceLock<Weak<dyn super::CarrierRetirementObserver>>,
    pub(super) owner: Weak<Shared>,
    pub(super) cancel: CancellationToken,
    pub(super) protocol_stop: std::sync::OnceLock<CancellationToken>,
    pub(super) state: Mutex<State>,
    pub(super) changed: Notify,
    pub(super) closing: AsyncMutex<()>,
    pub(super) retirement: Mutex<super::retirement_progress::Retirement>,
}
#[derive(Default)]
pub(super) struct State {
    pub(super) protocol: Option<Arc<crate::original_protocol::Phase>>,
    #[cfg(any(unix, windows))]
    pub(super) process_endpoint: Option<crate::owned_process::ProcessEndpointFence>,
    pub(super) related_parent: Option<Weak<Slot>>,
    pub(super) related_child: Option<Arc<Slot>>,
    pub(super) transferred_origin: bool,
    pub(super) loan: Option<Arc<AsyncMutex<super::loan::LoanOwner>>>,
    pub(super) loan_origin: Option<super::CarrierOrigin>,
    pub(super) loan_related: Option<Weak<super::loan::RelatedControl>>,
    pub(super) loan_receiver: Option<super::loan_retained::InstalledLoanReceiver>,
    pub(super) binding: Option<crate::contract::network::UpstreamBinding>,
    pub(super) endpoint: Option<zero_core::request::Destination>,
    pub(super) endpoint_claim: Option<Arc<super::loan::datagram::endpoint::Identity>>,
    pub(super) endpoint_closed: Option<super::loan::CarrierEndpointUsersClosed>,
    pub(super) service_target_selected: bool,
    /// The actual finite reservation has not yet returned or transferred its
    /// capability. A concurrent inline reaper must not adopt this cold slot.
    pub(super) reservation_live: bool,
    pub(super) opening: bool,
    pub(super) view_live: bool,
    pub(super) endpoints: Option<super::CarrierEndpoints>,
    pub(super) business_cancel: Option<CancellationToken>,
    pub(super) service_identity: Option<Weak<super::service::ServiceDemand>>,
    pub(super) business_identity: Option<Weak<dyn super::CarrierBusinessDemand>>,
    pub(super) users: Option<super::users::Users>,
    pub(super) pending_close: Option<crate::contract::lifecycle::CloseReport>,
    pub(super) spawning: bool,
    pub(super) spawn_attempted: bool,
    pub(super) driver: Option<(TaskId, TaskJoinWitness)>,
    pub(super) auxiliary_attempted: bool,
    pub(super) auxiliary: Option<TaskJoinWitness>,
    pub(super) auxiliary_exit: Option<crate::contract::scope::TaskJoined>,
    pub(super) auxiliary_accepted: bool,
    pub(super) control: Option<Arc<AsyncMutex<ControlledTcpControl>>>,
    pub(super) close_observer: Option<crate::controlled_tcp::ControlledTcpCloseObserver>,
    pub(super) packet: Option<Arc<crate::controlled_datagram::ControlledDatagramControl>>,
    pub(super) packet_disposition: Option<crate::controlled_datagram::AcquisitionOutcome>,
    pub(super) packet_owner:
        Option<Arc<Mutex<crate::controlled_datagram::ControlledDatagramOwner>>>,
    /// Synchronous preparation acquired/consumed a handle without a control.
    pub(super) unknown: Option<Arc<ChannelError>>,
    pub(super) closed: bool,
}
impl Slot {
    /// Seal new acquisition/registration while the existing unique packet
    /// cleanup views retain their original donor/related cancellation fences.
    pub(super) fn acquisition_sealed(&self) -> bool {
        self.cancel.is_cancelled()
            || self
                .protocol_stop
                .get()
                .is_some_and(CancellationToken::is_cancelled)
    }

    pub(crate) fn check_process_endpoint(&self) -> std::io::Result<()> {
        #[cfg(any(unix, windows))]
        {
            let derived = { self.state().process_endpoint.clone() };
            if let Some(derived) = derived {
                derived.check()?;
            }
        }
        Ok(())
    }

    pub(super) fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }
    pub(super) fn label(&self) -> String {
        format!(
            "controlled TCP carrier {:?}/{}",
            self.instance, self.ordinal
        )
    }
    pub(super) fn retirement_changed(&self) {
        if let Some(observer) = self.observer.get().and_then(Weak::upgrade) {
            observer.retirement_changed();
        }
    }
    pub(super) fn notify(&self) {
        self.changed.notify_waiters();
    }
    pub(super) fn mark_closed(&self, state: &mut State) {
        state.closed = true;
        let native = state.control.is_some()
            || state.packet.is_some()
            || matches!(
                state.packet_disposition,
                Some(crate::controlled_datagram::AcquisitionOutcome::Closed(_))
            );
        let _ = self.completion.set(native);
    }
    pub(super) fn confirm_native_closed(&self) {
        let state = self.state();
        assert!(
            state.closed,
            "only actual native retirement publishes completion"
        );
        let native = state.control.is_some()
            || state.packet.is_some()
            || matches!(
                state.packet_disposition,
                Some(crate::controlled_datagram::AcquisitionOutcome::Closed(_))
            );
        let _ = self.completion.set(native);
    }
    pub(super) fn remove(self: &Arc<Self>) {
        self.confirm_native_closed();
        assert!(
            super::caller_credit::released(self),
            "actual caller registration still owns this native credit"
        );
        let state = self.state();
        assert!(
            state.closed,
            "only confirmed original retirement removes a slot"
        );
        drop(state);
        let removed = self.owner.upgrade().and_then(|owner| {
            let mut state = owner.state();
            if !state.contains(self) {
                return None;
            }
            let index = self.index.load(std::sync::atomic::Ordering::Relaxed);
            let removed = state.slots.swap_remove(index);
            if let Some(moved) = state.slots.get(index) {
                moved
                    .index
                    .store(index, std::sync::atomic::Ordering::Relaxed);
            }
            Some(removed)
        });
        let actually_removed = removed.is_some();
        drop(removed);
        self.removed
            .store(true, std::sync::atomic::Ordering::Release);
        if actually_removed {
            if let Some(owner) = self.owner.upgrade() {
                if let Some(root) = owner.totals.get() {
                    root.reconcile_return(self);
                }
                owner.capacity_changed.notify_waiters();
            }
            self.retirement_changed();
        }
        let protocol = self.state().protocol.clone();
        if actually_removed {
            if let Some(protocol) = protocol {
                if !self.root_bound {
                    protocol.settle();
                }
            }
        }
        // An explicit close may win while its inline continuation is waiting
        // for the original close gate. Positive settlement breaks that exact
        // continuation's custody cycle outside all metadata locks.
        let work = self
            .retirement
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take_closed_work();
        drop(work);
    }
    pub(super) fn unused(self: &Arc<Self>) {
        let unused = {
            let mut state = self.state();
            if state.protocol.is_none()
                && state.control.is_none()
                && state.loan.is_none()
                && state.packet.is_none()
                && state.unknown.is_none()
                && !state.opening
                && !state.view_live
                && !state.spawning
                && state.driver.is_none()
                && state.auxiliary.is_none()
                && state
                    .users
                    .as_ref()
                    .is_none_or(|users| !users.live() && !users.acquired())
            {
                self.mark_closed(&mut state);
                true
            } else {
                false
            }
        };
        if unused {
            self.remove();
        }
        self.notify();
    }
}
