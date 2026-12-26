use std::sync::Arc;

use zero_api::PassiveRelayHealthState;
use zero_core::Address;

use super::{Engine, EngineRuntimeSnapshot, RouteDecision};
use crate::health::{PassiveRelayHealthTransition, RelayAdmission};
use crate::plan::resolve_target_id_with_urltest_selector;
use crate::{
    EngineError, EnginePlan, PassiveRelayHealthKey, PassiveRelayOutcome, PassiveRelaySelection,
    ResolvedOutbound, TargetId,
};

type PassiveRelayResolution = (
    ResolvedOutbound<'static>,
    Option<Arc<EnginePlan>>,
    Vec<PassiveRelaySelection>,
);

enum FlowChoice {
    Eligible(RelayAdmission),
    Retained,
}

impl Engine {
    pub fn resolve_route_decision_for_flow(
        &self,
        action: RouteDecision,
        target: &Address,
        port: u16,
    ) -> Result<PassiveRelayResolution, EngineError> {
        let snapshot = self.runtime_snapshot();
        self.resolve_route_decision_for_flow_in_snapshot(&snapshot, action, target, port)
    }

    pub fn resolve_route_decision_for_flow_in_snapshot(
        &self,
        snapshot: &EngineRuntimeSnapshot,
        action: RouteDecision,
        target: &Address,
        port: u16,
    ) -> Result<PassiveRelayResolution, EngineError> {
        self.resolve_flow_with_retained_members(snapshot, action, target, port, |_, _| {})
    }

    /// Report each retained URLTest selection and its resolved carrier tag
    /// before dispatch. A failed dial can itself trigger cooldown. Only attach
    /// this context to an error from the corresponding carrier.
    pub fn resolve_flow_with_retained_members(
        &self,
        snapshot: &EngineRuntimeSnapshot,
        action: RouteDecision,
        target: &Address,
        port: u16,
        mut retained: impl FnMut(&PassiveRelaySelection, &str),
    ) -> Result<PassiveRelayResolution, EngineError> {
        let RouteDecision::Route(tag) = action else {
            let (resolved, plan) = self.resolve_route_decision_in_snapshot(snapshot, action)?;
            return Ok((resolved, plan, Vec::new()));
        };

        let plan = snapshot.plan().clone();
        let target_id = plan
            .target_id(&tag)
            .ok_or_else(|| EngineError::MissingRouteTarget { tag: tag.clone() })?;
        let mut selections = Vec::new();
        let mut carriers = Vec::new();
        let mut selector = |group_id: TargetId, selected: TargetId| {
            let (member_id, admission) =
                self.select_urltest_member_for_flow(snapshot, group_id, selected, target, port);
            if let (Some(group), Some(member)) = (plan.target(group_id), plan.target(member_id)) {
                let (admission, retained_index) = match admission {
                    FlowChoice::Eligible(admission) => (admission, None),
                    FlowChoice::Retained => (RelayAdmission::Regular, Some(selections.len())),
                };
                let selection = PassiveRelaySelection {
                    policy_tag: group.tag().to_owned(),
                    member_tag: member.tag().to_owned(),
                    half_open: matches!(admission, RelayAdmission::Trial(_)),
                    admission,
                };
                if selection.half_open {
                    self.event_log.push_passive_relay_health_changed(
                        group.tag(),
                        member.tag(),
                        target,
                        port,
                        PassiveRelayHealthState::HalfOpen,
                        None,
                    );
                }
                selections.push(selection);
                return (member_id, retained_index);
            }
            (member_id, None)
        };
        let resolved = resolve_target_id_with_urltest_selector(
            &plan,
            &snapshot.outbound_group_state,
            target_id,
            &mut selector,
            &mut carriers,
        )
        .ok_or(EngineError::MissingRouteTarget { tag })?;
        let resolved = snapshot.admit_endpoint_outbound(resolved)?;

        for (index, identity) in carriers {
            if let Some(outbound) = snapshot.config().outbounds.get(identity.config_index()) {
                retained(&selections[index], &outbound.tag);
            }
        }

        // SAFETY: `plan` is returned alongside the resolved value and owns all
        // borrowed target data for at least as long as the caller holds it.
        let resolved = unsafe {
            std::mem::transmute::<ResolvedOutbound<'_>, ResolvedOutbound<'static>>(resolved)
        };
        Ok((resolved, Some(plan), selections))
    }

    fn select_urltest_member_for_flow(
        &self,
        snapshot: &EngineRuntimeSnapshot,
        group_id: TargetId,
        selected: TargetId,
        target: &Address,
        port: u16,
    ) -> (TargetId, FlowChoice) {
        let plan = snapshot.plan();
        let Some(group) = plan.target(group_id) else {
            return (selected, FlowChoice::Eligible(RelayAdmission::Regular));
        };
        let Some(urltest) = group.as_urltest() else {
            return (selected, FlowChoice::Eligible(RelayAdmission::Regular));
        };
        let selected = if self.urltest_member_available(snapshot, selected) {
            selected
        } else {
            self.reconcile_urltest_health();
            snapshot
                .urltest_selected_target(group_id)
                .unwrap_or(selected)
        };
        let mut any_available = false;
        let mut member_allowed = |member_id: TargetId| {
            let member = plan.target(member_id)?;
            if !self.urltest_member_available(snapshot, member_id) {
                return None;
            }
            any_available = true;
            self.passive_relay_health
                .allow_flow(&PassiveRelayHealthKey {
                    policy_tag: group.tag().to_owned(),
                    member_tag: member.tag().to_owned(),
                    target: target.clone(),
                    port,
                })
        };

        if let Some(admission) = member_allowed(selected) {
            return (selected, FlowChoice::Eligible(admission));
        }

        if let Some(state) = snapshot.outbound_group_state.urltest_state(group_id) {
            let mut healthy = state
                .members
                .into_iter()
                .filter(|member| member.member_id != selected && member.healthy)
                .collect::<Vec<_>>();
            healthy.sort_by_key(|member| member.latency_ms.unwrap_or(u64::MAX));
            for member in healthy {
                if let Some(admission) = member_allowed(member.member_id) {
                    return (member.member_id, FlowChoice::Eligible(admission));
                }
            }
        }

        for member_id in urltest.members().iter().copied() {
            if member_id != selected {
                if let Some(admission) = member_allowed(member_id) {
                    return (member_id, FlowChoice::Eligible(admission));
                }
            }
        }
        // No admitted flow. Only carrier exhaustion warrants a group dial
        // diagnostic. A destination-specific passive guard alone does not.
        let choice = if any_available {
            FlowChoice::Eligible(RelayAdmission::Regular)
        } else {
            FlowChoice::Retained
        };
        (selected, choice)
    }

    pub fn record_passive_relay_outcome(
        &self,
        selection: &PassiveRelaySelection,
        target: &Address,
        port: u16,
        outcome: PassiveRelayOutcome,
    ) {
        let key = PassiveRelayHealthKey {
            policy_tag: selection.policy_tag.clone(),
            member_tag: selection.member_tag.clone(),
            target: target.clone(),
            port,
        };
        let transition =
            self.passive_relay_health
                .record(key.clone(), outcome, &selection.admission);
        if let Some(transition) = transition {
            let (state, duration_ms) = match transition {
                PassiveRelayHealthTransition::Quarantined(duration) => (
                    PassiveRelayHealthState::Quarantined,
                    Some(duration.as_millis() as u64),
                ),
                PassiveRelayHealthTransition::Healthy => (PassiveRelayHealthState::Healthy, None),
            };
            self.event_log.push_passive_relay_health_changed(
                &key.policy_tag,
                &key.member_tag,
                &key.target,
                key.port,
                state,
                duration_ms,
            );
        }
    }
}
