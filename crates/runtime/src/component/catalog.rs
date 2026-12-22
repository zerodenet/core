//! Cold preparation and bounded current-plan storage for migrated components.
#[cfg(test)]
#[path = "catalog/tests/accounting.rs"]
mod accounting_tests;
pub(in crate::component) mod cold;
mod devices;
mod discard;
mod maintenance;
mod node_dns;
mod original_budgets;
mod packet_driver;
mod plan;
#[cfg(all(test, unix))]
#[path = "catalog/tests/process_accounting.rs"]
mod process_accounting_tests;
mod quiescence;
pub use quiescence::ReplacementUsersPause;
mod failure_receiver;
pub(crate) mod replacement;
pub use replacement::packet_source::PacketSourceRetirement;
mod accepted_sources;
mod restoration;
mod retirement;
#[cfg(test)]
#[path = "tests/scoped_supervision.rs"]
mod scoped_supervision_tests;
pub mod supervision;
#[cfg(test)]
#[path = "tests/plan.rs"]
mod tests;
mod transaction;
use super::{
    instance::{invalid, ComponentSlot, SharedError},
    ComponentRegistry,
};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
};
pub use transaction::{PreparedComponentCommit, PreparedComponentStart};
use zero_config::{OutboundConfig, RuntimeConfig};
use zero_core::component::{ComponentId, ResourceGeneration};
use zero_platform_tokio::contract::{ChannelError, Reason};

pub struct ComponentPlan {
    dns_wire: OnceLock<zero_traits::packet_metadata::PacketMetadataCandidateIssuer>,
    builtin: Arc<ComponentSlot>,
    borrowing: Arc<super::admission::HostAdmission>,
    borrowing_revision: u64,
    outbounds: BTreeMap<String, Arc<ComponentSlot>>,
    order: Vec<Arc<ComponentSlot>>,
    started: AtomicBool,
    // Actual roleless virtual-device nodes from this very cold union. Ordinary
    // Service staging/start cannot grant their deferred replacement phase.
    deferred_devices: std::collections::BTreeSet<ComponentId>,
    device_pass: bool,
    // Actual failed exits survive consumption of a slot's one-shot close report.
    failures: Mutex<BTreeMap<plan::FailureKey, Arc<plan::PlanFailure>>>,
    // Canonical IDs from this exact assembly; no old recipes or runtime owners.
    shared_identities: super::SharedResourceIdentities,
    source_dependencies: super::preparation::SourceDependencyDeclarations,
    // Only actual complete slot reports establish declared owner closure.
    confirmed_declared_close:
        Mutex<std::collections::BTreeSet<zero_core::component::ComponentInstanceId>>,
    closing: tokio::sync::Mutex<()>,
    // Retain real partial I/O/task receipts even when native proof is missing.
    close_evidence: Mutex<
        BTreeMap<
            zero_core::component::ComponentInstanceId,
            zero_platform_tokio::contract::lifecycle::CloseReport,
        >,
    >,
}
struct Current {
    config: Arc<RuntimeConfig>,
    plan: Result<Arc<ComponentPlan>, SharedError>,
}
#[derive(Default)]
struct State {
    current: Option<Current>,
    cold: Option<Current>,
    staged: Option<Current>,
    retired: Option<Arc<ComponentPlan>>,
    retired_since: Option<std::time::Instant>,
    maintenance: bool,
    replacement: Option<Arc<replacement::Replacement>>,
    // One high-water generation per still-owned logical ID, not a history log.
    issued: BTreeMap<ComponentId, ResourceGeneration>,
    // Exact external Source generations already isolated by InboundOwnerRegistry.
    // Prevents shared CarrierOriginalTotals faults on an isolated Source from
    // re-firing as orphan Host-wide failures before Source shutdown retires them.
    isolated_sources: std::collections::BTreeSet<zero_core::component::ComponentInstanceId>,
}
impl State {
    fn prune_issued(&mut self) {
        let mut owned = std::collections::BTreeSet::new();
        for plan in self
            .current
            .iter()
            .chain(self.cold.iter())
            .chain(self.staged.iter())
            .filter_map(|entry| entry.plan.as_ref().ok())
            .chain(self.retired.iter())
        {
            owned.extend(plan.order.iter().map(|slot| slot.id));
        }
        if let Some(replacement) = &self.replacement {
            owned.extend(replacement.owned_ids());
        }
        self.issued.retain(|id, _| owned.contains(id));
    }
}
impl Current {
    fn matches(&self, config: &Arc<RuntimeConfig>) -> bool {
        Arc::ptr_eq(&self.config, config)
    }
    fn ready(&self) -> &Arc<ComponentPlan> {
        self.plan.as_ref().expect("installed plan was prepared")
    }
}
pub struct ComponentCatalog {
    configuration_owner: OnceLock<std::sync::Weak<crate::apply_owner::ApplyOwner>>,
    node_dns_source: Arc<OnceLock<Arc<dyn zero_platform_tokio::contract::dns::DnsService>>>,
    factories: OnceLock<ComponentRegistry<OutboundConfig>>,
    originals: OnceLock<Arc<crate::HostOriginalBudgets>>,
    probes: OnceLock<std::sync::Weak<crate::probe_owner::ProbeOwner>>,
    embedded_commands: OnceLock<std::sync::Weak<crate::EmbeddedCommandOwner>>,
    next_id: AtomicU64,
    #[cfg(feature = "managed-datagram-runtime")]
    next_association: AtomicU64,
    state: Mutex<State>,
    transition: tokio::sync::Mutex<()>,
    admission: Arc<super::admission::HostAdmission>,
    supervisor: supervision::InlineSupervisor,
}
impl Default for ComponentCatalog {
    fn default() -> Self {
        Self {
            configuration_owner: OnceLock::new(),
            node_dns_source: Arc::default(),
            factories: OnceLock::new(),
            originals: OnceLock::new(),
            probes: OnceLock::new(),
            embedded_commands: OnceLock::new(),
            next_id: AtomicU64::new(0),
            #[cfg(feature = "managed-datagram-runtime")]
            next_association: AtomicU64::new(0),
            state: Mutex::new(State::default()),
            transition: tokio::sync::Mutex::new(()),
            admission: Arc::default(),
            supervisor: Default::default(),
        }
    }
}
impl std::fmt::Debug for ComponentCatalog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ComponentCatalog").finish_non_exhaustive()
    }
}
impl ComponentCatalog {
    /// Read the already prepared exact snapshot, including a cold/staged plan.
    /// Presence is not activation, native cleanup or runtime Ready evidence.
    pub fn prepared_candidate(
        &self,
        config: &Arc<RuntimeConfig>,
    ) -> Option<Result<Arc<ComponentPlan>, SharedError>> {
        let state = self.state.lock().expect("component catalog poisoned");
        if let Some(candidate) = state.cold.as_ref().filter(|entry| entry.matches(config)) {
            if candidate
                .plan
                .as_ref()
                .map_or(true, |plan| plan.device_pass)
            {
                return Some(candidate.plan.clone());
            }
        }
        // A recovery stages fresh generations for the same published config
        // Arc. Its retired current entry still exists until commit, but is no
        // longer the prepared candidate used to bind restored Sources.
        state
            .staged
            .iter()
            .chain(state.current.iter())
            .chain(state.cold.iter())
            .find(|entry| entry.matches(config))
            .map(|entry| entry.plan.clone())
    }
    pub fn current(&self, config: &Arc<RuntimeConfig>) -> Option<Arc<ComponentPlan>> {
        self.state
            .lock()
            .expect("component catalog poisoned")
            .current
            .as_ref()
            .filter(|entry| entry.matches(config))
            .map(|entry| entry.ready().clone())
    }
    pub fn with_factories(factories: ComponentRegistry<OutboundConfig>) -> Self {
        Self {
            factories: OnceLock::from(factories),
            ..Self::default()
        }
    }
    // RuntimeHost injects the exact factory state assembled beside its adapters.
    // Standalone production catalogs contain no implicit protocol registrations.
    // Unit fixtures inject the same real Direct factory through a dev dependency.
    fn factories(&self) -> &ComponentRegistry<OutboundConfig> {
        self.factories.get_or_init(|| {
            #[cfg(test)]
            {
                super::tests::default_factories()
            }
            #[cfg(not(test))]
            {
                ComponentRegistry::default()
            }
        })
    }
    pub fn prepare(&self, config: Arc<RuntimeConfig>) -> Result<Arc<ComponentPlan>, SharedError> {
        let mut state = self.state.lock().expect("component catalog poisoned");
        // A same-config physical-network transition may explicitly extend the
        // cold union. Ordinary readers must see that exact retained candidate,
        // rather than silently reselecting the older current plan.
        if let Some(candidate) = state.cold.as_ref().filter(|entry| entry.matches(&config)) {
            match &candidate.plan {
                Err(source) => return Err(source.clone()),
                Ok(plan) if plan.device_pass => {
                    if plan.can_reuse() {
                        return Ok(plan.clone());
                    }
                    return Err(Arc::new(invalid(
                        Reason::StalePlan,
                        "device candidate requires explicit cold recovery",
                    )));
                }
                _ => {}
            }
        }
        for entry in state
            .current
            .iter()
            .chain(state.staged.iter())
            .chain(state.cold.iter())
        {
            if entry.matches(&config)
                && (state
                    .current
                    .as_ref()
                    .is_some_and(|current| std::ptr::eq(entry, current))
                    || state
                        .staged
                        .as_ref()
                        .is_some_and(|staged| std::ptr::eq(entry, staged))
                    || entry.plan.is_err()
                    || entry.plan.as_ref().is_ok_and(|plan| {
                        plan.borrowing_revision != u64::MAX
                            && plan.borrowing_revision == self.admission.loan_snapshot().0
                    }))
                && match &entry.plan {
                    Ok(plan) => plan.can_reuse(),
                    Err(_) => true,
                }
            {
                return entry.plan.clone();
            }
        }
        let previous = state
            .current
            .iter()
            .chain(state.staged.iter())
            .chain(state.cold.iter())
            .find_map(|entry| entry.plan.as_ref().ok().map(|plan| (&entry.config, plan)));
        // A request for the exact published input is restoration of its
        // retained recipe, not a fresh external-material preparation pass.
        // New candidate documents have their own Arc and still decode below.
        let published = state
            .current
            .as_ref()
            .filter(|entry| entry.matches(&config));
        let plan = match published.and_then(|entry| entry.plan.as_ref().ok()) {
            Some(original) => self.restore_published_plan(original, &state.issued),
            None => self.prepare_plan(&config, previous, &state.issued),
        }
        .map(Arc::new)
        .map_err(Arc::new);
        if let Ok(plan) = &plan {
            for slot in &plan.order {
                state
                    .issued
                    .entry(slot.id)
                    .and_modify(|floor| {
                        *floor = (*floor).max(slot.generation);
                    })
                    .or_insert(slot.generation);
            }
        }
        state.cold = Some(Current {
            config,
            plan: plan.clone(),
        });
        state.prune_issued();
        plan
    }
    #[cfg(feature = "managed-datagram-runtime")]
    pub fn allocate_association(
        &self,
    ) -> Result<zero_core::component::AssociationId, ChannelError> {
        let mut current = self.next_association.load(Ordering::Relaxed);
        loop {
            let next = current
                .checked_add(1)
                .ok_or_else(|| invalid(Reason::Internal, "association identity exhausted"))?;
            match self.next_association.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(zero_core::component::AssociationId(next)),
                Err(observed) => current = observed,
            }
        }
    }

    pub fn loan_consumers_of(
        &self,
        donors: &[zero_core::component::ComponentInstanceId],
    ) -> Vec<zero_core::component::ComponentInstanceId> {
        self.admission
            .loan_consumers_of(donors)
            .into_iter()
            .collect()
    }

    /// Release confirmed-retired background loans after the consumer paused
    /// admission and retired every active task/pool borrowing from `donors`.
    pub fn release_confirmed_loans(
        &self,
        consumers: &[zero_core::component::ComponentInstanceId],
        donors: &[zero_core::component::ComponentInstanceId],
    ) -> usize {
        self.admission.release_confirmed_loans(consumers, donors)
    }

    pub fn allocate_id(&self) -> Result<ComponentId, ChannelError> {
        let mut current = self.next_id.load(Ordering::Relaxed);
        loop {
            let next = current
                .checked_add(1)
                .ok_or_else(|| invalid(Reason::Internal, "component identity exhausted"))?;
            match self.next_id.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(ComponentId(next)),
                Err(observed) => current = observed,
            }
        }
    }
}
