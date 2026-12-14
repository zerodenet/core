//! Intent validation precedes transitions; reconcile publishes final facts.

use zero_api::{EndpointGetQuery, EndpointRuntimeState};
use zero_engine::EngineRuntimeSnapshot;

use super::ProxyHandle;

impl ProxyHandle {
    pub(super) fn publish_endpoint_control_transitions(&self, candidate: &EngineRuntimeSnapshot) {
        for binding in candidate.config().endpoint_bindings() {
            let query = EndpointGetQuery {
                endpoint_id: binding.endpoint_id,
            };
            let Ok(mut next) = self.proxy.engine.endpoint_snapshot_in(candidate, &query) else {
                continue;
            };
            let Ok(old) = self.observed_endpoint(&query.endpoint_id) else {
                continue;
            };
            let state = match (next.enabled, old.state) {
                (
                    true,
                    EndpointRuntimeState::Stopped
                    | EndpointRuntimeState::Stopping
                    | EndpointRuntimeState::Failed,
                ) => EndpointRuntimeState::Starting,
                (false, EndpointRuntimeState::Running | EndpointRuntimeState::Starting) => {
                    EndpointRuntimeState::Stopping
                }
                _ => continue,
            };
            next.state = state;
            self.proxy.engine.record_endpoint_runtime_state(&next);
        }
    }
}

impl ProxyHandle {
    pub(super) fn endpoint_packet_roles_active(
        &self,
        binding: &zero_config::EndpointBindingConfig,
        directions: zero_api::EndpointDirections,
    ) -> bool {
        if !self
            .proxy
            .engine
            .active_endpoint_packet_routes(binding, directions)
            .is_empty()
        {
            return true;
        }
        let scopes = binding
            .inbound_tags
            .iter()
            .filter(|_| directions.inbound)
            .map(|tag| zero_api::TrafficScope::Inbound { tag: tag.clone() })
            .chain(
                binding
                    .outbound_tags
                    .iter()
                    .filter(|_| directions.outbound)
                    .map(|tag| zero_api::TrafficScope::Outbound { tag: tag.clone() }),
            );
        scopes.into_iter().any(|scope| {
            self.proxy
                .engine
                .traffic_snapshot(&zero_api::TrafficGetQuery { scope })
                .is_ok_and(|snapshot| {
                    snapshot
                        .activity
                        .active_packet_routes
                        .is_some_and(|count| count > 0)
                })
        })
    }

    /// Drive active flow and packet-route retirement for a revoked endpoint
    /// direction set and await real session/lease/response-handler release
    /// within the shared deadline.
    pub(in crate::runtime::handle) async fn retire_endpoint_business(
        &self,
        binding: &zero_config::EndpointBindingConfig,
        directions: zero_api::EndpointDirections,
        deadline: tokio::time::Instant,
    ) -> Result<(), String> {
        let now = tokio::time::Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        tokio::time::timeout(remaining, async {
            loop {
                let routes = self
                    .proxy
                    .engine
                    .begin_close_endpoint_packet_routes(binding, directions);
                for route in routes {
                    route.wait_released().await;
                }
                let _ = self.proxy.engine.cancel_endpoint_flows(binding, directions);
                if self
                    .proxy
                    .engine
                    .endpoint_flow_ids(binding, directions)
                    .is_empty()
                    && !self.endpoint_packet_roles_active(binding, directions)
                {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .map_err(|_| "endpoint business termination was not confirmed".to_owned())
    }

    /// Await real retirement of the exact flow IDs and packet routes captured
    /// when a configuration commit revoked endpoint directions, without ever
    /// waiting on unrelated or newly created flows.
    pub(in crate::runtime::handle) async fn wait_revoked_endpoint_cohort_retired(
        &self,
        revoked_directions: &[(
            zero_config::EndpointBindingConfig,
            zero_api::EndpointDirections,
        )],
        revoked_flows: &[u64],
        revoked_packet_routes: &[zero_engine::PacketRouteControl],
        deadline: tokio::time::Instant,
    ) -> Result<(), String> {
        if revoked_directions.is_empty()
            && revoked_flows.is_empty()
            && revoked_packet_routes.is_empty()
        {
            return Ok(());
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        tokio::time::timeout(remaining, async {
            for route in revoked_packet_routes {
                route.wait_released().await;
            }
            loop {
                for (binding, directions) in revoked_directions {
                    let routes = self
                        .proxy
                        .engine
                        .begin_close_endpoint_packet_routes(binding, *directions);
                    for route in routes {
                        route.wait_released().await;
                    }
                    let _ = self
                        .proxy
                        .engine
                        .cancel_endpoint_flows(binding, *directions);
                }
                let cohort_done = revoked_flows
                    .iter()
                    .all(|&id| !self.proxy.engine.has_active_session(id));
                let revoked_done = revoked_directions.iter().all(|(binding, directions)| {
                    self.proxy
                        .engine
                        .endpoint_flow_ids(binding, *directions)
                        .is_empty()
                        && !self.endpoint_packet_roles_active(binding, *directions)
                });
                if cohort_done && revoked_done {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .map_err(|_| "endpoint business termination was not confirmed".to_owned())
    }
}
