//! Every Bound declaration holds its one actual provider before any factory IO.
use super::*;
use crate::component::bound_datagram::{
    evidence::BoundDatagramEvidence, HostBoundDatagramResources,
};
use zero_core::component::{ComponentInstanceId, NetworkGeneration};
use zero_platform_tokio::contract::{
    component::{DatagramBindingAuthorization, DatagramBindingId},
    scope::{TaskJoinWitness, TaskRegistrar, TaskScopeIdentity},
};
mod close;
struct Entry {
    provider: Arc<HostBoundDatagramResources>,
    scope: TaskScopeIdentity,
    binding: std::sync::Mutex<Option<DatagramBindingId>>,
}
pub(super) struct BoundDeclarations {
    component: ComponentId,
    entries: BTreeMap<usize, Entry>,
}
impl BoundDeclarations {
    pub(super) fn new(
        component: ComponentId,
        declarations: &[ResourceDeclaration],
        identity: Option<(ComponentInstanceId, TaskScopeIdentity)>,
        cancel: CancellationToken,
        totals: Arc<zero_platform_tokio::controlled_carrier::CarrierOriginalTotals>,
    ) -> Result<Self, ChannelError> {
        let mut entries = BTreeMap::new();
        for (ordinal, declaration) in declarations.iter().enumerate() {
            if !matches!(
                declaration,
                ResourceDeclaration::BoundOutboundDatagram { .. }
            ) {
                continue;
            }
            let (instance, scope) = identity.as_ref().ok_or_else(|| {
                error(
                    component,
                    Reason::InvalidConfig,
                    "Bound UDP requires its actual host instance and Scope",
                )
            })?;
            entries.insert(
                ordinal,
                Entry {
                    provider: HostBoundDatagramResources::new_scoped_with_totals(
                        *instance,
                        scope.clone(),
                        declaration,
                        cancel.clone(),
                        totals.clone(),
                    )?,
                    scope: scope.clone(),
                    binding: std::sync::Mutex::new(None),
                },
            );
        }
        Ok(Self { component, entries })
    }
    pub(super) fn origins(
        &self,
        ordinal: usize,
    ) -> Vec<zero_platform_tokio::controlled_datagram::provider::NativeDatagramOrigin> {
        self.entries
            .get(&ordinal)
            .map(|entry| entry.provider.actual_origins())
            .unwrap_or_default()
    }
    pub(super) fn activate(
        &self,
        ordinal: usize,
        witness: &TaskJoinWitness,
    ) -> Result<DatagramBindingId, ChannelError> {
        let entry = self.entries.get(&ordinal).ok_or_else(|| {
            error(
                self.component,
                Reason::InvalidConfig,
                "no such actual Bound UDP declaration",
            )
        })?;
        let binding = entry
            .binding
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or_else(|| {
                error(
                    self.component,
                    Reason::Revoked,
                    "host has not issued this Bound UDP source",
                )
            })?;
        entry.provider.activate_driver(witness)?;
        Ok(binding)
    }
    pub(super) fn rebind(
        &self,
        ordinal: usize,
        peer: std::net::SocketAddr,
        expected: NetworkGeneration,
    ) -> Result<zero_platform_tokio::contract::component::GrantedBoundDatagram, ChannelError> {
        let entry = self.entries.get(&ordinal).ok_or_else(|| {
            error(
                self.component,
                Reason::InvalidConfig,
                "no such actual Bound UDP declaration",
            )
        })?;
        let (token, granted) = entry.provider.rebind(peer, expected)?;
        *entry
            .binding
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(token);
        Ok(granted)
    }
    pub(super) fn owner_for(
        &self,
        binding: &DatagramBindingId,
    ) -> Result<&HostBoundDatagramResources, ChannelError> {
        self.entries
            .values()
            .find(|entry| {
                entry.provider.owns_binding(binding)
                    && entry
                        .binding
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .as_ref()
                        == Some(binding)
            })
            .map(|entry| entry.provider.as_ref())
            .ok_or_else(|| {
                error(
                    self.component,
                    Reason::StalePlan,
                    "Bound UDP binding differs from this actual host provider",
                )
            })
    }
    pub(super) fn retired(&self, ordinal: usize) -> bool {
        self.entries
            .get(&ordinal)
            .is_some_and(|entry| entry.provider.retired(ordinal))
    }
    pub(super) fn evidence(&self) -> Vec<BoundDatagramEvidence> {
        self.entries
            .iter()
            .map(|(ordinal, entry)| entry.provider.evidence(*ordinal))
            .collect()
    }
}
impl HostResources {
    pub(in crate::component) fn bound_datagram_origin_available(&self, ordinal: usize) -> bool {
        !self.bounds.origins(ordinal).is_empty()
    }
    pub(in crate::component) fn owns_bound_datagram_origin(
        &self,
        ordinal: usize,
        actual: &zero_platform_tokio::controlled_datagram::provider::NativeDatagramOrigin,
    ) -> bool {
        self.bounds
            .origins(ordinal)
            .iter()
            .any(|origin| origin.same_original(actual))
    }
    /// Host assembly only: ResourceAccess cannot mint source policy or binding.
    /// Called for the same cold provider before its lifecycle's start phase.
    pub fn issue_bound_datagram_binding(
        &self,
        ordinal: usize,
        source: Arc<dyn DatagramBindingAuthorization>,
        expected: NetworkGeneration,
        tasks: &TaskRegistrar,
    ) -> Result<DatagramBindingId, ChannelError> {
        let entry = self
            .bounds
            .entries
            .get(&ordinal)
            .ok_or_else(|| self.denied())?;
        if !entry.scope.matches(tasks)
            || entry
                .binding
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_some()
        {
            return Err(self.denied());
        }
        {
            let state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.closed || state.start_deadline.is_some() || self.cancel.is_cancelled() {
                return Err(self.denied());
            }
        }
        let binding = entry.provider.authorize(source, expected)?;
        let mut slot = entry
            .binding
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.is_some() {
            return Err(self.denied());
        }
        *slot = Some(binding.clone());
        Ok(binding)
    }
}

impl HostResources {
    pub(in crate::component) fn bound_packet_originals(
        &self,
        ordinal: usize,
    ) -> Vec<zero_platform_tokio::controlled_carrier::CarrierOrigin> {
        self.bounds
            .origins(ordinal)
            .into_iter()
            .map(zero_platform_tokio::controlled_carrier::CarrierOrigin::from_listener)
            .collect()
    }
}
