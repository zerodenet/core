use super::model::ProxyHandle;
use crate::runtime::TunInfo;
use std::sync::MutexGuard;
use zero_api::TunLifecyclePhase;

pub(super) mod capabilities;
mod endpoint;

pub(super) const UNCONFIRMED_TUN_CLEANUP: &str = "previous TUN cleanup remains unconfirmed";

pub(super) fn observe_tun(
    handle: &ProxyHandle,
) -> (
    MutexGuard<'_, Option<TunInfo>>,
    TunLifecyclePhase,
    Option<u64>,
) {
    let proxy = &handle.proxy;
    // Startup and the exit projection both lock the control before publishing
    // or clearing the associated metadata. Retain only the metadata guard.
    let control = proxy.tun_control.lock().unwrap();
    let info = proxy.tun_info.lock().unwrap();
    let phase = match control.as_ref() {
        None => TunLifecyclePhase::Stopped,
        Some(control) if *control.shutdown.borrow() => TunLifecyclePhase::Stopping,
        Some(control) if info.as_ref().is_some_and(|info| info.id == control.id) => {
            TunLifecyclePhase::Running
        }
        Some(_) => TunLifecyclePhase::Starting,
    };
    drop(control);
    #[cfg(feature = "raw-ip-runtime")]
    let reconciled = (*proxy.device_reconciliation_activity().borrow())
        .then(|| *proxy.reconciled_device_generations().borrow());
    #[cfg(not(feature = "raw-ip-runtime"))]
    let reconciled = None;
    (info, phase, reconciled)
}

impl zero_api::QueryService for ProxyHandle {
    fn query(
        &self,
        request: zero_api::QueryRequest,
    ) -> zero_api::ApiResult<zero_api::QueryResponse> {
        if let Some(response) = self.query_endpoint(&request) {
            return response;
        }
        if let zero_api::QueryRequest::MaintenanceStatus(_) = &request {
            return Err(zero_api::ApiError::new(
                zero_api::ApiErrorCode::PermissionDenied,
                "maintenance.status requires an authorized reverse WSS control session",
            ));
        }
        if let zero_api::QueryRequest::Health(_) = &request {
            let response = self.inner.query(request)?;
            let zero_api::QueryResponse::Health(mut health) = response else {
                return Ok(response);
            };
            let snapshot = self.proxy.engine().runtime_snapshot();
            let admission = zero_engine::EndpointAdmission::from_snapshot(&snapshot);
            let orchestration_ready = *self.proxy.orchestration_ready.borrow();
            let metadata_budget = super::control_query::metadata_budget_health(&self.proxy);
            let mut inbound_listeners = Vec::new();
            self.proxy.inbound_owners.fill_listener_health_for_config(
                snapshot.config(),
                &admission,
                orchestration_ready,
                &mut inbound_listeners,
            );
            let isolated_components = self.proxy.protocols.faulted_component_instances().len();
            let isolated_inbounds = self.proxy.inbound_owners.faulted_count();
            let missing_inbounds = inbound_listeners.iter().filter(|l| l.missing).count();
            let (last_config_apply, rollback_impairment) =
                self.proxy.engine().config_apply_runtime_state();
            let (cleanup_waits, pending_cleanup, config_retryable_now) = self.cleanup_status(
                self.cleanup_waits(),
                last_config_apply.as_ref(),
                rollback_impairment,
            );
            let evaluation = super::control_query::evaluate_runtime_health(
                &metadata_budget,
                &inbound_listeners,
                isolated_components,
                isolated_inbounds,
                pending_cleanup,
                rollback_impairment,
            );
            health.healthy = evaluation.healthy;
            health.process_alive = Some(true);
            health.forwarding_ready = Some(evaluation.forwarding_ready);
            health.degraded_reasons = evaluation.degraded_reasons;
            health.isolated_components = isolated_components;
            health.isolated_inbounds = isolated_inbounds;
            health.missing_inbounds = missing_inbounds;
            health.pending_cleanup = pending_cleanup;
            health.cleanup_waits = cleanup_waits;
            health.config_retryable_now = config_retryable_now;
            health.last_config_apply = last_config_apply;
            health.metadata_budget = Some(metadata_budget);
            health.inbound_listeners = inbound_listeners;
            #[cfg(feature = "raw-ip-runtime")]
            {
                health.outbound_devices = self
                    .proxy
                    .protocols
                    .outbound_device_health(snapshot.config());
            }
            return Ok(zero_api::QueryResponse::Health(health));
        }
        if let zero_api::QueryRequest::Diagnostics(_) = &request {
            let stats = self.proxy.engine().stats_snapshot();
            let snapshot = self.proxy.engine().runtime_snapshot();
            let admission = zero_engine::EndpointAdmission::from_snapshot(&snapshot);
            let orchestration_ready = *self.proxy.orchestration_ready.borrow();
            let metadata_budget = super::control_query::metadata_budget_health(&self.proxy);
            let mut inbound_listeners = Vec::new();
            self.proxy.inbound_owners.fill_listener_health_for_config(
                snapshot.config(),
                &admission,
                orchestration_ready,
                &mut inbound_listeners,
            );
            let isolated_components = self.proxy.protocols.faulted_component_instances().len();
            let isolated_inbounds = self.proxy.inbound_owners.faulted_count();
            let missing_inbounds = inbound_listeners.iter().filter(|l| l.missing).count();
            let (last_config_apply, rollback_impairment) =
                self.proxy.engine().config_apply_runtime_state();
            let (cleanup_waits, pending_cleanup, config_retryable_now) = self.cleanup_status(
                self.cleanup_waits(),
                last_config_apply.as_ref(),
                rollback_impairment,
            );
            let evaluation = super::control_query::evaluate_runtime_health(
                &metadata_budget,
                &inbound_listeners,
                isolated_components,
                isolated_inbounds,
                pending_cleanup,
                rollback_impairment,
            );
            let mut body = serde_json::Map::new();
            body.insert("healthy".into(), serde_json::json!(evaluation.healthy));
            body.insert("process_alive".into(), serde_json::json!(true));
            body.insert(
                "forwarding_ready".into(),
                serde_json::json!(evaluation.forwarding_ready),
            );
            if !evaluation.degraded_reasons.is_empty() {
                body.insert(
                    "degraded_reasons".into(),
                    serde_json::json!(evaluation.degraded_reasons),
                );
            }
            if isolated_components > 0 {
                body.insert(
                    "isolated_components".into(),
                    serde_json::json!(isolated_components),
                );
            }
            if isolated_inbounds > 0 {
                body.insert(
                    "isolated_inbounds".into(),
                    serde_json::json!(isolated_inbounds),
                );
            }
            if missing_inbounds > 0 {
                body.insert(
                    "missing_inbounds".into(),
                    serde_json::json!(missing_inbounds),
                );
            }
            if pending_cleanup {
                body.insert("pending_cleanup".into(), serde_json::json!(pending_cleanup));
            }
            if !cleanup_waits.is_empty() {
                body.insert("cleanup_waits".into(), serde_json::json!(cleanup_waits));
            }
            if let Some(retryable) = config_retryable_now {
                body.insert("config_retryable_now".into(), serde_json::json!(retryable));
            }
            if let Some(apply) = &last_config_apply {
                body.insert("last_config_apply".into(), serde_json::json!(apply));
            }
            body.insert(
                "active_sessions".into(),
                serde_json::json!(stats.active_sessions),
            );
            body.insert(
                "completed_sessions".into(),
                serde_json::json!(stats.completed_sessions),
            );
            body.insert(
                "failed_sessions".into(),
                serde_json::json!(stats.failed_sessions),
            );
            body.insert("udp_upstream".into(), serde_json::json!(stats.udp_upstream));
            let resources = super::resource_usage::snapshot(&self.proxy, None).map_err(|_| {
                zero_api::ApiError::new(
                    zero_api::ApiErrorCode::Internal,
                    "resource diagnostics unavailable",
                )
            })?;
            body.insert("resource_usage".into(), serde_json::json!(resources));
            body.insert("metadata_budget".into(), serde_json::json!(metadata_budget));
            if !inbound_listeners.is_empty() {
                body.insert(
                    "inbound_listeners".into(),
                    serde_json::json!(inbound_listeners),
                );
            }
            return Ok(zero_api::QueryResponse::Diagnostics(
                serde_json::Value::Object(body),
            ));
        }
        if let zero_api::QueryRequest::Capabilities(_) = &request {
            let response = self.inner.query(request)?;
            let zero_api::QueryResponse::Capabilities(mut capabilities) = response else {
                return Ok(response);
            };
            if let Some(stats) = &mut capabilities.traffic_statistics {
                stats.automatic_sampling = true;
            }
            capabilities.protocols = self.proxy.protocols.protocol_capabilities();
            capabilities::extend(
                &mut capabilities,
                self.proxy.protocols.endpoint_control_available(),
            );
            return Ok(zero_api::QueryResponse::Capabilities(capabilities));
        }
        if let zero_api::QueryRequest::TunStatus(_) = &request {
            let (info, phase, reconciled_network_generation) = {
                let (info, phase, reconciled) = observe_tun(self);
                (info.clone(), phase, reconciled)
            };
            let lifecycle_phase = Some(phase);
            tracing::debug!(running = info.is_some(), "querying TUN runtime state");
            let ipv4_egress = tun_family_egress_snapshot(&self.proxy.egress_interface, false);
            let ipv6_egress = tun_family_egress_snapshot(&self.proxy.egress_interface, true);
            let network_generation = self.proxy.egress_interface.generation();
            let address_family_policy = Some(
                self.proxy
                    .resolver
                    .address_family_policy()
                    .as_str()
                    .to_owned(),
            );
            let ipv6_to_ipv4_fallbacks = self.proxy.egress_interface.ipv6_to_ipv4_fallbacks();
            let snap =
                match info {
                    Some(tun) => zero_api::TunStatusSnapshot {
                        running: true,
                        lifecycle_phase,
                        name: Some(tun.name),
                        addr: Some(tun.addr),
                        addresses: tun.addresses,
                        mtu: Some(tun.mtu),
                        tag: Some(tun.tag),
                        healthy: tun.healthy,
                        auto_route: tun.auto_route,
                        include_cidrs: tun.include_cidrs.iter().map(ToString::to_string).collect(),
                        exclude_cidrs: tun.exclude_cidrs.iter().map(ToString::to_string).collect(),
                        dual_stack: tun.dual_stack,
                        strict_route: tun.strict_route,
                        dns_hijack: tun.dns_hijack,
                        fake_ip_enabled: self.proxy.resolver.fake_ip_enabled(),
                        dns_hijacked_queries: tun
                            .dns_hijacked_queries
                            .load(std::sync::atomic::Ordering::Relaxed),
                        egress_interface: tun.egress_interface,
                        egress_interface_v4: tun.egress_interface_v4,
                        egress_interface_v6: tun.egress_interface_v6,
                        ipv4_egress,
                        ipv6_egress,
                        network_generation,
                        reconciled_network_generation,
                        address_family_policy,
                        ipv6_to_ipv4_fallbacks,
                        last_error: tun.last_error,
                        managed_by_config: tun.managed_config.is_some(),
                    },
                    None => zero_api::TunStatusSnapshot {
                        lifecycle_phase,
                        last_error: self.proxy.tun_last_error.lock().unwrap().clone().or_else(
                            || {
                                (phase == TunLifecyclePhase::Stopping)
                                    .then(|| UNCONFIRMED_TUN_CLEANUP.to_owned())
                            },
                        ),
                        ipv4_egress,
                        ipv6_egress,
                        network_generation,
                        reconciled_network_generation,
                        address_family_policy,
                        ipv6_to_ipv4_fallbacks,
                        ..Default::default()
                    },
                };
            return Ok(zero_api::QueryResponse::TunStatus(snap));
        }
        self.inner.query(request)
    }
}

fn tun_family_egress_snapshot(
    control: &zero_platform_tokio::EgressInterfaceControl,
    ipv6: bool,
) -> zero_api::TunFamilyEgressSnapshot {
    let snapshot = control.snapshot_for(ipv6);
    let (availability, interface, reason) =
        match (snapshot.interface(), snapshot.unavailable_reason()) {
            (Some(interface), _) => (
                zero_api::TunFamilyEgressAvailability::Available,
                Some(interface.name().to_owned()),
                None,
            ),
            (None, Some(reason)) => (
                zero_api::TunFamilyEgressAvailability::Unavailable,
                None,
                Some(reason.to_owned()),
            ),
            (None, None) => (zero_api::TunFamilyEgressAvailability::Unknown, None, None),
        };
    zero_api::TunFamilyEgressSnapshot {
        availability,
        interface,
        reason,
    }
}

#[cfg(test)]
mod tests;
