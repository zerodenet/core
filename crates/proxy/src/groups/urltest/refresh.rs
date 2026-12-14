use std::collections::HashMap;
use std::time::Instant;

use tracing::{debug, info, warn};
use zero_engine::{PolicyProbeCompletedPayload, PolicyProbeMember, TargetId, UrlTestMemberState};

use crate::runtime::outbound_probe::OutboundProbeRequest;

use super::{unix_timestamp_ms, UrlTestRuntime};
use crate::logging::log_urltest_group_target_changed;

impl UrlTestRuntime {
    pub(super) async fn refresh_urltest_group(
        &self,
        group_id: TargetId,
        probe: &OutboundProbeRequest,
        trigger: &'static str,
        operation_id: &str,
    ) {
        let egress = self.services.upstream().egress_control();
        let network_generation = egress.generation();
        let runtime_snapshot = self.services.snapshot();
        let plan = runtime_snapshot.plan();
        let Some(group) = plan.target(group_id) else {
            debug!(
                group_id = group_id.index(),
                trigger, "urltest group disappeared during config reload"
            );
            return;
        };
        let Some(urltest) = group.as_urltest() else {
            debug!(
                group_id = group_id.index(),
                trigger, "urltest group changed during config reload"
            );
            return;
        };
        let group_tag = group.tag();
        let started_at_unix_ms = unix_timestamp_ms();
        let started_at = Instant::now();
        let previous_members = self
            .urltest_state(group_id)
            .map(|state| {
                state
                    .members
                    .into_iter()
                    .map(|member| (member.member_id, member))
                    .collect::<HashMap<_, _>>()
            })
            .unwrap_or_default();

        let probe_results = self
            .measure_members(urltest.members(), probe, runtime_snapshot)
            .await;

        let mut member_states = Vec::with_capacity(probe_results.len());
        let mut probe_members = Vec::with_capacity(probe_results.len());
        let mut inconclusive_members = 0_usize;
        for (_, member_id, result) in probe_results {
            let member = self
                .target_tag(member_id)
                .unwrap_or_else(|| "<unknown>".to_owned());
            let effective_chains = self.resolve_target_chains(member_id);
            let previous = previous_members.get(&member_id);

            let (member_state, probe_member) = match result {
                Ok(latency_ms) => (
                    UrlTestMemberState {
                        member_id,
                        healthy: true,
                        latency_ms: Some(latency_ms),
                        last_checked_unix_ms: Some(started_at_unix_ms),
                        last_error: None,
                        effective_chains,
                    },
                    PolicyProbeMember {
                        target_tag: member,
                        healthy: true,
                        latency_ms: Some(latency_ms),
                        error_code: None,
                        error: None,
                    },
                ),
                Err(error) if error.is_environmental_failure() => {
                    inconclusive_members += 1;
                    let healthy = previous.is_some_and(|member| member.healthy);
                    let latency_ms = previous.and_then(|member| member.latency_ms);
                    debug!(
                        group_tag,
                        outbound_tag = member,
                        error = %error,
                        preserved_healthy = healthy,
                        "urltest probe was inconclusive because local network prerequisites were unavailable"
                    );
                    (
                        UrlTestMemberState {
                            member_id,
                            healthy,
                            latency_ms,
                            last_checked_unix_ms: previous
                                .and_then(|member| member.last_checked_unix_ms),
                            last_error: Some(format!("inconclusive: {}", error.message())),
                            effective_chains,
                        },
                        PolicyProbeMember {
                            target_tag: member,
                            healthy,
                            latency_ms,
                            error_code: Some("environment_unavailable".to_owned()),
                            error: Some(error.message().to_owned()),
                        },
                    )
                }
                Err(error) => {
                    debug!(
                        group_tag,
                        outbound_tag = member,
                        error = %error,
                        "urltest probe failed"
                    );
                    (
                        UrlTestMemberState {
                            member_id,
                            healthy: false,
                            latency_ms: None,
                            last_checked_unix_ms: Some(started_at_unix_ms),
                            last_error: Some(error.message().to_owned()),
                            effective_chains,
                        },
                        PolicyProbeMember {
                            target_tag: member,
                            healthy: false,
                            latency_ms: None,
                            error_code: Some(policy_probe_error_code(error.code()).to_owned()),
                            error: Some(error.message().to_owned()),
                        },
                    )
                }
            };
            member_states.push(member_state);
            probe_members.push(probe_member);
        }

        let healthy_members = member_states.iter().filter(|member| member.healthy).count();
        let total_members = member_states.len();
        // A round can retain a completed sample while another member crosses
        // a network change. Fence the entire result, not only pending probes.
        // Keep this observation through state and completion-event publication
        // so a topology writer cannot advance between the check and either write.
        let mut notifications = zero_engine::UrlTestNotifications::default();
        let network = egress.read_observation();
        if network.generation() != network_generation {
            return;
        }
        let Some(state) = self
            .services
            .engine()
            .apply_urltest_probe_result_with_notifications(
                runtime_snapshot,
                group_id,
                member_states,
                &mut notifications,
            )
        else {
            return;
        };
        let selection = state.selection.expect("probe selection");
        let selected = state.selected;
        let selected_tag = self
            .target_tag(selected)
            .unwrap_or_else(|| "<unknown>".to_owned());
        let previous_tag = selection
            .previous
            .and_then(|target| self.target_tag(target));
        let latency_ms = state.latency_ms;

        let completed_at_unix_ms = unix_timestamp_ms();
        let duration_ms = started_at.elapsed().as_millis() as u64;
        let terminal_status = match (healthy_members, inconclusive_members) {
            (_, inconclusive) if inconclusive == total_members => "inconclusive",
            (_, inconclusive) if inconclusive > 0 => "partial_failure",
            (healthy, _) if healthy == total_members => "succeeded",
            (0, _) => "failed",
            _ => "partial_failure",
        };
        let mut event_payload = PolicyProbeCompletedPayload {
            operation_id: operation_id.to_owned(),
            core_instance_id: self.services.engine().core_instance_id().to_owned(),
            policy_tag: group_tag.to_owned(),
            trigger: trigger.to_owned(),
            url: probe.url.clone(),
            started_at_unix_ms,
            completed_at_unix_ms,
            duration_ms,
            terminal_status: terminal_status.to_owned(),
            selected: Some(selected_tag.clone()),
            selection: Some(zero_api::UrlTestSelectionSnapshot {
                previous_selected: selection
                    .previous
                    .and_then(|target| self.target_tag(target)),
                selected: selected_tag.clone(),
                best_candidate: selection.best.and_then(|target| self.target_tag(target)),
                current_latency_ms: selection.current_latency_ms,
                best_latency_ms: selection.best_latency_ms,
                tolerance_ms: selection.tolerance_ms,
                switched: selection.switched,
                reason: selection.reason.as_str().to_owned(),
            }),
            members: probe_members,
        };

        self.services
            .engine()
            .push_policy_probe_completed_with_notifications(
                group_tag,
                &mut event_payload,
                &mut notifications,
            );
        drop(network);
        notifications.notify();

        info!(
            event_type = "policy.probe.completed",
            operation_kind = "policy_urltest",
            group_kind = "url_test",
            group_tag,
            trigger,
            url = probe.url.as_str(),
            started_at_unix_ms,
            completed_at_unix_ms,
            duration_ms,
            operation_id,
            terminal_status,
            selection_reason = selection.reason.as_str(),
            tolerance_ms = selection.tolerance_ms,
            switched = selection.switched,
            selected = %selected_tag,
            healthy_members,
            total_members,
            members = ?event_payload.members,
            "urltest probe completed"
        );

        log_urltest_group_target_changed(
            group_tag,
            previous_tag.as_deref(),
            &selected_tag,
            latency_ms,
        );

        if selection.best.is_none() {
            warn!(
                group_tag,
                selected = selected_tag,
                "urltest probe found no healthy outbound; keeping current selection"
            );
        }
    }

    fn resolve_target_chains(&self, target_id: TargetId) -> Vec<Vec<TargetId>> {
        self.services
            .engine()
            .resolve_target_chains_in_snapshot(self.services.snapshot(), target_id)
    }

    fn target_tag(&self, target_id: TargetId) -> Option<String> {
        self.services
            .engine()
            .target_tag_in_snapshot(self.services.snapshot(), target_id)
    }

    fn urltest_state(&self, group_id: TargetId) -> Option<zero_engine::UrlTestGroupState> {
        self.services.snapshot().urltest_state(group_id)
    }
}

fn policy_probe_error_code(code: &str) -> &'static str {
    match code {
        "probe_timeout" => "timeout",
        "target_resolution_failed" => "resolution_failed",
        "invalid_probe_url" | "unsupported_target" | "invalid_probe" => "invalid_probe",
        _ => "probe_failed",
    }
}
