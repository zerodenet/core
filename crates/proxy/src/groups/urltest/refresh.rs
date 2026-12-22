use std::collections::HashMap;
use std::time::Instant;

use tracing::{debug, info, warn};
use zero_engine::{PolicyProbeCompletedPayload, PolicyProbeMember, TargetId};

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

        use crate::runtime::tcp_dispatch::TcpDispatchIntent;
        use zero_engine::shared_probe::ProbeTask;
        let egress = self.services.upstream().egress_control();
        let network = egress.generation();
        let mut paths = Vec::new();
        let mut mapped = Vec::new();
        let mut unique = std::collections::HashSet::new();
        for &member in urltest.members() {
            let Some(path) = runtime_snapshot.probe_path(member) else {
                return;
            };
            mapped.push((member, path.target));
            if unique.insert(path.target) {
                paths.push(path);
            }
        }
        let mut cached = HashMap::new();
        let engine = self.services.engine();
        let Ok(mut batch) = engine.begin_probes(
            runtime_snapshot,
            network,
            &probe.url,
            ProbeTask {
                id: operation_id.to_owned(),
                source: trigger,
                total: paths.len(),
                cancel: None,
            },
        ) else {
            return;
        };
        if trigger == "scheduled" {
            paths.retain(|path| {
                if let Some(ms) = batch.cached(path.target, urltest.interval()) {
                    cached.insert(path.target, Ok(ms));
                    false
                } else {
                    true
                }
            });
        }
        batch.count_reused(cached.len());
        let intent = if trigger == "manual" {
            TcpDispatchIntent::ExplicitPolicyProbe
        } else {
            TcpDispatchIntent::PolicyProbe
        };
        let stop = zero_platform_tokio::contract::CancellationToken::new();
        let measured = self
            .measure_members(&paths, probe, intent, &stop, &mut batch)
            .await;
        if network != egress.generation() || paths.len() != measured.len() {
            batch.discard();
            return;
        }
        let mut probe_members = Vec::with_capacity(mapped.len());
        let mut inconclusive_members = 0;
        for (member_id, actual) in mapped {
            let Some(result) = measured
                .get(&actual)
                .map(|m| &m.result)
                .or_else(|| cached.get(&actual))
            else {
                return;
            };
            let previous = previous_members.get(&member_id);
            let (healthy, latency_ms, error_code, error) = match result {
                Ok(ms) => (true, Some(*ms), None, None),
                Err(e) if e.is_environmental_failure() => {
                    inconclusive_members += 1;
                    (
                        previous.is_some_and(|m| m.healthy),
                        previous.and_then(|m| m.latency_ms),
                        Some("environment_unavailable".to_owned()),
                        Some(e.message().to_owned()),
                    )
                }
                Err(e) => (
                    false,
                    None,
                    Some(policy_probe_error_code(e.code()).to_owned()),
                    Some(e.message().to_owned()),
                ),
            };
            probe_members.push(PolicyProbeMember {
                target_tag: self.target_tag(member_id).unwrap_or_default(),
                healthy,
                latency_ms,
                error_code,
                error,
            });
        }
        let healthy_members = probe_members.iter().filter(|m| m.healthy).count();
        let total_members = probe_members.len();
        if batch.finish("completed", Some(group_id)).is_none() {
            return;
        }
        let Some(state) = self.urltest_state(group_id) else {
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
        let event_payload = PolicyProbeCompletedPayload {
            operation_id: operation_id.to_owned(),
            core_instance_id: self.services.engine().core_instance_id().to_owned(),
            policy_tag: group_tag.to_owned(),
            trigger: trigger.to_owned(),
            url: probe
                .url
                .split(['?', '#'])
                .next()
                .unwrap_or_default()
                .to_owned(),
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

        info!(
            event_type = "policy.probe.completed",
            operation_kind = "policy_urltest",
            group_kind = "url_test",
            group_tag,
            trigger,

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

        self.services
            .engine()
            .push_policy_probe_completed(group_tag, event_payload);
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
