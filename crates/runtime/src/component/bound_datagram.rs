//! Finite host-issued bindings for the actual persistent peer resource.
mod access;
mod activation;
mod binding;
pub(in crate::component) mod evidence;
mod report;
#[cfg(test)]
mod tests;
mod totals;
use super::instance::{retained, SharedError};
use binding::Binding;
use std::{
    collections::BTreeMap,
    num::NonZeroUsize,
    sync::{Arc, Mutex, MutexGuard},
};
use zero_core::component::{ComponentInstanceId, NetworkGeneration, TaskId};
use zero_platform_tokio::contract::scope::{TaskJoinWitness, TaskScopeIdentity};
use zero_platform_tokio::{
    contract::{
        component::{
            BoundDatagramRequest, DatagramBindingAuthorization, DatagramBindingId,
            DatagramBindingIssuer, ResourceDeclaration,
        },
        CancellationToken, ChannelError, DeliveryState, Impact, Reason, Stage,
    },
    controlled_datagram::{ControlledDatagramOwner, DatagramReservationId},
};
pub struct HostBoundDatagramResources {
    instance: ComponentInstanceId,
    task: Option<TaskId>,
    scope: Option<TaskScopeIdentity>,
    driver: Mutex<Option<TaskJoinWitness>>,
    issuer: DatagramBindingIssuer,
    cancel: CancellationToken,
    max_bindings: NonZeroUsize,
    max_sockets: NonZeroUsize,
    totals: Option<Arc<zero_platform_tokio::controlled_carrier::CarrierOriginalTotals>>,
    state: Mutex<State>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Cold,
    Live,
    Revoked,
}
struct State {
    phase: Phase,
    internal_driver_joined: Option<bool>,
    owner: ControlledDatagramOwner,
    next_binding: u64,
    source: Option<Arc<dyn DatagramBindingAuthorization>>,
    bindings: BTreeMap<u64, Arc<Binding>>,
    // At most the native bound; removed only after the actual owner reaps its
    // confirmed-close/no-native entry. Neither handle Drop nor timeout removes.
    originals: BTreeMap<DatagramReservationId, Original>,
    retired_originals: Vec<Original>,
    pending_closed: u64,
    fault: Option<SharedError>,
    // Bounded diagnostic retention, separate from Unknown/terminal faults.
    first_acquisition_source: Option<Arc<std::io::Error>>,
    unknown: bool,
    retained_live: usize,
}
struct Original {
    binding: u64,
    // Same original Entry controller, issued once before its view escapes.
    // Unknown failed acquisitions stay in the original owner without a view.
    control: Option<Arc<zero_platform_tokio::controlled_datagram::ControlledDatagramControl>>,
    view: Option<zero_platform_tokio::contract::component::BoundDatagramView>,
}
// Moving a confirmed original out never drops its controller under this
// enclosing owner gate: revoke/last native waker Drop can run external code.
struct StateGuard<'a>(Option<MutexGuard<'a, State>>);
impl std::ops::Deref for StateGuard<'_> {
    type Target = State;
    fn deref(&self) -> &State {
        self.0.as_deref().expect("live owner state guard")
    }
}
impl std::ops::DerefMut for StateGuard<'_> {
    fn deref_mut(&mut self) -> &mut State {
        self.0.as_deref_mut().expect("live owner state guard")
    }
}
impl Drop for StateGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.0.take().expect("one owner state guard release");
        let retired = std::mem::take(&mut state.retired_originals);
        drop(state);
        drop(retired);
    }
}
impl HostBoundDatagramResources {
    pub fn new(
        instance: ComponentInstanceId,
        task: TaskId,
        declaration: &ResourceDeclaration,
        cancel: CancellationToken,
    ) -> Result<Arc<Self>, ChannelError> {
        Self::construct(instance, Some(task), None, declaration, cancel, None)
    }
    fn construct(
        instance: ComponentInstanceId,
        task: Option<TaskId>,
        scope: Option<TaskScopeIdentity>,
        declaration: &ResourceDeclaration,
        cancel: CancellationToken,
        totals: Option<Arc<zero_platform_tokio::controlled_carrier::CarrierOriginalTotals>>,
    ) -> Result<Arc<Self>, ChannelError> {
        let ResourceDeclaration::BoundOutboundDatagram {
            max_sockets,
            max_bindings,
        } = declaration
        else {
            return Err(error(
                instance,
                Reason::InvalidConfig,
                "not a bound outbound UDP declaration",
            ));
        };
        Ok(Arc::new(Self {
            instance,
            task,
            scope,
            driver: Mutex::new(None),
            issuer: DatagramBindingIssuer::new(instance),
            cancel: cancel.child_token(),
            max_bindings: *max_bindings,
            max_sockets: *max_sockets,
            totals,
            state: Mutex::new(State {
                phase: Phase::Cold,
                internal_driver_joined: None,
                owner: ControlledDatagramOwner::new(*max_sockets),
                next_binding: 0,
                source: None,
                bindings: BTreeMap::new(),
                originals: BTreeMap::new(),
                retired_originals: Vec::new(),
                pending_closed: 0,
                fault: None,
                first_acquisition_source: None,
                unknown: false,
                retained_live: 0,
            }),
        }))
    }
    /// Same concrete native owner, cold-installed for the containing host slot.
    /// No peer ID, untracked spawn or background authority is synthesized.
    pub fn new_scoped(
        instance: ComponentInstanceId,
        scope: TaskScopeIdentity,
        declaration: &ResourceDeclaration,
        cancel: CancellationToken,
    ) -> Result<Arc<Self>, ChannelError> {
        Self::construct(instance, None, Some(scope), declaration, cancel, None)
    }
    pub fn activate(&self, task: TaskId) -> Result<(), ChannelError> {
        let mut state = self.state();
        if Some(task) != self.task {
            return Err(error(
                self.instance,
                Reason::StalePlan,
                "UDP grant belongs to another actual peer task",
            ));
        }
        if state.phase == Phase::Revoked || self.cancel.is_cancelled() {
            return Err(error(
                self.instance,
                Reason::Revoked,
                "UDP resource admission closed",
            ));
        }
        state.phase = Phase::Live;
        Ok(())
    }
    /// Host-only: the source is extracted from the real resolved Direct
    /// operation. Protocols receive ResourceAccess, never this mint operation.
    pub fn authorize(
        &self,
        source: Arc<dyn DatagramBindingAuthorization>,
        expected: NetworkGeneration,
    ) -> Result<DatagramBindingId, ChannelError> {
        source.check_current(expected)?;
        source.policy().validate().map_err(|cause| {
            error(
                self.instance,
                Reason::InvalidConfig,
                "invalid host UDP binding policy",
            )
            .with_source(cause)
        })?;
        let mut state = self.state();
        self.ensure_available(&state, false)?;
        self.collect(&mut state);
        if let Some(fault) = &state.fault {
            return Err(retained(fault.clone()));
        }
        if state.bindings.len() >= self.max_bindings.get() {
            return Err(error(
                self.instance,
                Reason::Capacity,
                "host UDP binding slots exhausted",
            ));
        }
        let sequence = state.next_binding;
        state.next_binding = sequence.checked_add(1).ok_or_else(|| {
            error(
                self.instance,
                Reason::Capacity,
                "host UDP binding identity exhausted",
            )
        })?;
        let token = self.issuer.issue(sequence);
        state.source.get_or_insert_with(|| source.clone());
        state.bindings.insert(
            sequence,
            Arc::new(Binding::new(source, expected, self.cancel.clone())),
        );
        Ok(token)
    }
    pub fn revoke_binding(&self, token: &DatagramBindingId) -> Result<(), ChannelError> {
        if !self.issuer.owns(token) {
            return Err(error(
                self.instance,
                Reason::InvalidConfig,
                "UDP binding belongs to another issuer",
            ));
        }
        let mut state = self.state();
        if let Some(binding) = state.bindings.get(&token.sequence()) {
            binding.revoke();
        }
        self.collect(&mut state);
        Ok(())
    }
    pub fn fault(&self) -> Option<SharedError> {
        self.state().fault.clone()
    }
    pub fn revoke(&self) {
        self.state().phase = Phase::Revoked;
        self.cancel.cancel();
    }
    fn ensure_available(&self, state: &State, require_live: bool) -> Result<(), ChannelError> {
        if state.phase == Phase::Revoked || self.cancel.is_cancelled() {
            return Err(error(
                self.instance,
                Reason::Revoked,
                "host UDP resource was revoked",
            ));
        }
        if require_live && state.phase != Phase::Live {
            return Err(error(
                self.instance,
                Reason::InvalidConfig,
                "host UDP resource not activated by its actual peer task",
            ));
        }
        if let Some(fault) = &state.fault {
            return Err(retained(fault.clone()));
        }
        Ok(())
    }
    fn binding(&self, request: &BoundDatagramRequest) -> Result<Arc<Binding>, ChannelError> {
        if let Some(scope) = &self.scope {
            let witness = self
                .driver
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if !scope.resource_open()
                || !witness.as_ref().is_some_and(|driver| {
                    !driver.is_joined() && scope.same_scope(&driver.scope_identity())
                })
            {
                return Err(error(
                    self.instance,
                    Reason::Revoked,
                    "original UDP driver Scope is no longer open",
                ));
            }
        }
        if !self.issuer.owns(&request.binding) {
            return Err(error(
                self.instance,
                Reason::InvalidConfig,
                "UDP binding namespace does not match this owner",
            ));
        }
        let mut state = self.state();
        self.collect(&mut state);
        self.ensure_available(&state, true)?;
        state
            .bindings
            .get(&request.binding.sequence())
            .cloned()
            .ok_or_else(|| error(self.instance, Reason::StalePlan, "host UDP binding retired"))
    }
}
fn error(instance: ComponentInstanceId, reason: Reason, message: &'static str) -> ChannelError {
    let mut failure = ChannelError::new(Stage::Prepare, reason, Impact::Component)
        .with_source(std::io::Error::other(message));
    failure.component = Some(instance.component);
    failure.delivery = DeliveryState::NotSubmitted;
    failure
}

#[cfg(feature = "test-support")]
impl HostBoundDatagramResources {
    /// Passive observations of this provider's exact originals, including each
    /// transferred view. This grants no acquisition, close or join authority.
    pub fn original_views_for_test(
        &self,
    ) -> Vec<(
        zero_platform_tokio::controlled_datagram::provider::NativeDatagramOrigin,
        zero_platform_tokio::contract::component::BoundDatagramView,
    )> {
        let originals = self
            .state()
            .originals
            .values()
            .filter_map(|original| Some((original.control.clone()?, original.view.clone()?)))
            .collect::<Vec<_>>();
        originals
            .into_iter()
            .filter_map(|(control, view)| Some((control.identity().provider()?.origin()?, view)))
            .collect()
    }
}
