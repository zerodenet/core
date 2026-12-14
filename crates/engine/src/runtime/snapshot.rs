use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use zero_config::RuntimeConfig;
use zero_router::RuleSet;
use zero_runtime::configuration::ConfigurationReconcileNotifications;

use crate::EnginePlan;

/// A lightweight publication fact. Retained ingress services keep no historical
/// snapshot or native resource alive merely to enforce the candidate gate.
#[derive(Debug, Clone)]
pub struct ConfigurationPublication(Arc<PublicationState>);

#[derive(Debug)]
struct PublicationState {
    committed: AtomicBool,
    changed: ConfigurationReconcileNotifications,
}

impl ConfigurationPublication {
    pub fn is_committed(&self) -> bool {
        self.0.committed.load(Ordering::Acquire)
    }

    /// Wait for this exact publication fact without retaining its snapshot.
    /// Cancellation drops only this caller's notification subscription.
    pub async fn wait_committed(&self) {
        // Subscribe before checking the monotonic fact so a publication between
        // the check and changed().await remains visible to this exact waiter.
        let mut changes = self.0.changed.subscribe();
        while !self.is_committed() {
            changes
                .changed()
                .await
                .expect("publication sender is retained by this credential");
        }
    }

    pub(super) fn pending() -> Self {
        Self::new(false)
    }

    pub(super) fn committed() -> Self {
        Self::new(true)
    }

    fn new(committed: bool) -> Self {
        Self(Arc::new(PublicationState {
            committed: AtomicBool::new(committed),
            changed: ConfigurationReconcileNotifications::default(),
        }))
    }

    pub(super) fn publish(&self) {
        self.0.committed.store(true, Ordering::Release);
        self.0.changed.publish();
    }
}

/// Opaque heap-allocated identity for one committed configuration state.
///
/// Comparing `Arc::ptr_eq` between a candidate snapshot's baseline and the
/// current live snapshot fences stale publications and restores without any
/// monotonic revision counter. Any live stale snapshot pins its own allocation,
/// preventing address reuse (ABA) for as long as that snapshot exists.
#[derive(Debug)]
pub(super) struct CommittedBaseline;

/// One immutable generation of the configuration-derived engine state.
///
/// Keeping these values in one `Arc` prevents consumers from combining a plan
/// from one reload generation with configuration or routing data from another.
/// Mutable group selections and probe results also belong to this generation;
/// their target IDs must never be interpreted by a different snapshot's plan.
#[derive(Debug)]
pub struct EngineRuntimeSnapshot {
    pub(super) baseline: RwLock<Arc<CommittedBaseline>>,
    pub(super) publication: ConfigurationPublication,
    pub(super) config: Arc<RuntimeConfig>,
    pub(super) resource_config: Option<Arc<RuntimeConfig>>,
    pub(super) endpoint_intents: Arc<super::endpoint::EndpointIntents>,
    pub(super) plan: Arc<EnginePlan>,
    pub(super) dns_dispatch: Option<zero_router::DomainDispatcher<String>>,
    pub(super) router: Arc<RuleSet>,
    pub(super) bypass: Arc<RuleSet>,
    pub(crate) outbound_group_state: Arc<crate::groups::OutboundGroupStateStore>,
}

impl EngineRuntimeSnapshot {
    pub fn configuration_publication(&self) -> ConfigurationPublication {
        self.publication.clone()
    }

    /// DNS dispatch shares the actual prepared matcher resources of this snapshot.
    pub fn dns_dispatch(&self) -> Option<zero_router::DomainDispatcher<String>> {
        self.dns_dispatch.clone()
    }

    pub(super) fn baseline(&self) -> Arc<CommittedBaseline> {
        self.baseline
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub(super) fn set_baseline(&self, baseline: Arc<CommittedBaseline>) {
        *self
            .baseline
            .write()
            .unwrap_or_else(|error| error.into_inner()) = baseline;
    }

    /// Returns true if both snapshots belong to the same committed baseline
    /// (no committed configuration or mode change occurred between them).
    pub fn same_committed_baseline(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.baseline(), &other.baseline())
    }

    pub fn config(&self) -> &Arc<RuntimeConfig> {
        &self.config
    }

    /// Exact configuration used by resource preparation, with canonical
    /// endpoint overrides applied. Mode-only changes retain this identity.
    /// Use `config()` for source defaults and persistence.
    pub fn resource_config(&self) -> &Arc<RuntimeConfig> {
        self.resource_config.as_ref().unwrap_or(&self.config)
    }

    pub fn plan(&self) -> &Arc<EnginePlan> {
        &self.plan
    }

    /// Returns true when any active route or bypass rule matches on L2 source MAC.
    pub fn requires_source_mac(&self) -> bool {
        self.router.requires_source_mac() || self.bypass.requires_source_mac()
    }

    /// Returns true when any active route or bypass rule matches on local process metadata.
    pub fn requires_process_info(&self) -> bool {
        self.router.requires_process_info() || self.bypass.requires_process_info()
    }

    /// Returns true when any active route or bypass rule depends on L4/session/endpoint
    /// context unavailable to destination-IP-only packet routing.
    pub fn requires_flow_context(&self) -> bool {
        self.router.requires_flow_context() || self.bypass.requires_flow_context()
    }

    /// Immutable Direct policy identity for a concrete outbound. `None`
    /// identifies the implicit route action, independent of a tag named direct.
    pub fn direct_dial_policy(&self, tag: Option<&str>) -> Option<(zero_traits::DialPolicy, u64)> {
        let Some(tag) = tag else {
            return Some((zero_traits::DialPolicy::default(), 0));
        };
        self.tagged_direct_dial_policy(tag)
            .map(|(policy, generation)| (policy.clone(), generation))
    }

    /// Compare a prepared identity against this live snapshot without cloning
    /// policy strings. Values alone cannot revive a retired policy generation.
    pub fn direct_dial_policy_matches(
        &self,
        tag: Option<&str>,
        policy: &zero_traits::DialPolicy,
        generation: u64,
    ) -> bool {
        match tag {
            None => generation == 0 && *policy == zero_traits::DialPolicy::default(),
            Some(tag) => self
                .tagged_direct_dial_policy(tag)
                .is_some_and(|(current, revision)| current == policy && revision == generation),
        }
    }

    fn tagged_direct_dial_policy(&self, tag: &str) -> Option<(&zero_traits::DialPolicy, u64)> {
        let outbound = self.plan.target(self.plan.target_id(tag)?)?.as_outbound()?;
        (outbound.runtime_kind() == zero_config::OutboundRuntimeKind::Direct)
            .then(|| (outbound.dial_policy(), outbound.dial_generation()))
    }
}

#[cfg(test)]
mod tests;

impl super::Engine {
    pub fn direct_dial_policy(&self, tag: Option<&str>) -> Option<(zero_traits::DialPolicy, u64)> {
        self.runtime_snapshot().direct_dial_policy(tag)
    }
}
