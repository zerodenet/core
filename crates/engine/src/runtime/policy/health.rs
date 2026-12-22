use std::sync::Arc;

use tracing::{info, warn};
use zero_config::OutboundRuntimeKind;
use zero_core::Address;

use super::{Engine, EngineError, EngineRuntimeSnapshot, TargetId};
use crate::{UrlTestSelection, UrlTestSelectionReason};

mod availability;
mod observation;
pub use observation::OutboundHealthObservation;

impl Engine {
    /// Candidate eligibility for URLTest, never a global dial prohibition.
    pub fn check_outbound_health(&self, tag: &str) -> Result<(), EngineError> {
        self.outbound_health.check(tag)
    }

    pub fn record_outbound_failure(&self, tag: &str) {
        let snapshot = self
            .runtime_snapshot
            .read()
            .expect("runtime snapshot lock poisoned");
        self.record_outbound_failure_for_generation(&snapshot, tag);
    }

    pub fn record_outbound_failure_in_snapshot(&self, snapshot: &EngineRuntimeSnapshot, tag: &str) {
        let current = self
            .runtime_snapshot
            .read()
            .expect("runtime snapshot lock poisoned");
        if Arc::ptr_eq(current.config(), snapshot.config()) {
            self.record_outbound_failure_for_generation(snapshot, tag);
        }
    }

    fn record_outbound_failure_for_generation(&self, snapshot: &EngineRuntimeSnapshot, tag: &str) {
        if self.outbound_health.record_failure(tag) {
            self.reconcile_urltest_groups(snapshot);
        }
    }

    /// Record an early EOF from a TCP business relay with one attributable node.
    pub fn record_outbound_relay_eof_in_snapshot(
        &self,
        snapshot: &EngineRuntimeSnapshot,
        tag: &str,
        target: &Address,
    ) {
        let current = self
            .runtime_snapshot
            .read()
            .expect("runtime snapshot lock poisoned");
        if !Arc::ptr_eq(current.config(), snapshot.config()) {
            return;
        }
        let plan = snapshot.plan();
        let is_proxy_node = plan
            .target_id(tag)
            .and_then(|id| plan.target(id))
            .and_then(crate::TargetNode::as_outbound)
            .is_some_and(|outbound| outbound.runtime_kind() == OutboundRuntimeKind::Proxy);
        if !is_proxy_node {
            return;
        }
        if let Some(cooldown) = self.outbound_health.record_relay_eof(tag, target) {
            warn!(
                event_type = "urltest_outbound_relay_eof_cooldown",
                outbound_tag = tag,
                cooldown_seconds = cooldown.as_secs(),
                "urltest temporarily avoided outbound after early relay EOF across targets"
            );
            self.reconcile_urltest_groups(snapshot);
        }
    }

    pub fn record_outbound_success(&self, tag: &str) {
        self.outbound_health.record_success(tag);
    }

    pub fn record_outbound_success_in_snapshot(&self, snapshot: &EngineRuntimeSnapshot, tag: &str) {
        let current = self
            .runtime_snapshot
            .read()
            .expect("runtime snapshot lock poisoned");
        if Arc::ptr_eq(current.config(), snapshot.config()) {
            self.outbound_health.record_success(tag);
        }
    }

    pub(in crate::runtime) fn reconcile_urltest_health(&self) {
        // Hold the generation while publishing its selection and event. A late
        // connection result cannot reinterpret old target IDs after reload.
        let snapshot = self
            .runtime_snapshot
            .read()
            .expect("runtime snapshot lock poisoned");
        self.reconcile_urltest_groups(&snapshot);
    }

    fn reconcile_urltest_groups(&self, snapshot: &EngineRuntimeSnapshot) {
        for &group_id in snapshot.plan().urltest_groups() {
            self.reconcile_urltest_group_health(snapshot, group_id);
        }
    }

    pub(in crate::runtime) fn reconcile_urltest_group_health(
        &self,
        snapshot: &EngineRuntimeSnapshot,
        group_id: TargetId,
    ) {
        reconcile_group_health(snapshot, group_id, &self.outbound_health, &self.event_log);
    }
}

fn reconcile_group_health(
    snapshot: &EngineRuntimeSnapshot,
    group_id: TargetId,
    health: &crate::health::OutboundHealth,
    events: &crate::observability::EngineEventLog,
) {
    let plan = snapshot.plan();
    let group = plan.target(group_id).expect("urltest group");
    let urltest = group.as_urltest().expect("urltest kind");
    // Retry a bounded number of times if a concurrent probe changed state.
    for _ in 0..3 {
        let Some(state) = snapshot.urltest_state(group_id) else {
            return;
        };
        if availability::member_available(snapshot, state.selected, health) {
            return;
        }
        let mut candidates = urltest
            .members()
            .iter()
            .copied()
            .enumerate()
            .collect::<Vec<_>>();
        candidates.sort_by_key(|(order, id)| {
            let member = state.members.iter().find(|member| member.member_id == *id);
            (
                !member.is_some_and(|member| member.healthy),
                member
                    .and_then(|member| member.latency_ms)
                    .unwrap_or(u64::MAX),
                *order,
            )
        });
        let Some((_, selected)) = candidates.into_iter().find(|(_, id)| {
            *id != state.selected && availability::member_available(snapshot, *id, health)
        }) else {
            return;
        };
        let latency_ms = state
            .members
            .iter()
            .find(|member| member.member_id == selected)
            .filter(|member| member.healthy)
            .and_then(|member| member.latency_ms);
        let selection = UrlTestSelection {
            previous: Some(state.selected),
            selected,
            best: Some(selected),
            current_latency_ms: state.latency_ms,
            best_latency_ms: latency_ms,
            tolerance_ms: urltest.tolerance_ms(),
            switched: true,
            reason: UrlTestSelectionReason::CurrentUnhealthy,
        };
        if !snapshot
            .outbound_group_state
            .switch_urltest(group_id, &state, selection)
        {
            continue;
        }
        let previous = plan.target(state.selected).expect("selected member").tag();
        let selected = plan.target(selected).expect("replacement member").tag();
        events.push_policy_selected(group.tag(), "url_test", selected, Some(previous));
        info!(
            group_tag = group.tag(),
            previous,
            selected,
            selection_reason = "current_unhealthy",
            "urltest outbound health changed selected target"
        );
        return;
    }
}
