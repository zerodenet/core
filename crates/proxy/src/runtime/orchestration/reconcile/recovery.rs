//! Recovery after actual resource retirement rebuilds closed DNS backends.
use super::*;
use zero_engine::EngineError;
#[cfg(feature = "raw-ip-runtime")]
mod tun;

impl OrchestrationState {
    // Every rejected branch borrows this one bounded heap future. Keeping the
    // complete recovery state machine inline in each branch overflows a real
    // 2 MiB worker before the branch is even selected in debug builds.
    pub(super) fn finish_rejection<'a>(
        &'a mut self,
        proxy: &'a Proxy,
        rejected: &'a std::sync::Arc<zero_engine::EngineRuntimeSnapshot>,
        message: String,
        recover_dns: bool,
    ) -> zero_platform_tokio::contract::BoxFuture<'a, ()> {
        Box::pin(async move {
            proxy.rollback_pending_dns_wire(rejected);
            // Only candidate instances registered by this phase are stopped.
            // Recovery uses the last-good factory without this admission fence.
            self.preparing_inbounds.begin_shutdown();
            self.preparing_inbounds = Default::default();
            // Failed/cancelled binds retain their original native owners. Drain
            // those candidates before rebuilding any last-good dependency or TUN.
            self.services.discard_prepared().await;
            let service_retired = self.services.suspend_for_replacement().await;
            let retired = retire_rejected_bindings(&self.inbound_runtime_factory).await;
            let mut can_restore =
                service_retired.is_ok() && retired.is_ok() && self.services.recovery_permitted();
            let mut rollback_failed = false;
            let mut rollback_unconfirmed = !can_restore;
            #[cfg(feature = "raw-ip-runtime")]
            let discarded = proxy
                .protocols
                .discard_pending_device_candidates(
                    tokio::time::Instant::now() + std::time::Duration::from_secs(5),
                )
                .await;
            #[cfg(feature = "raw-ip-runtime")]
            if discarded.is_err() {
                can_restore = false;
                rollback_unconfirmed = true;
            }
            self.pending_dns_reload = None;
            proxy.resolver.discard_prepared_reload();
            let previous = if !rejected.configuration_publication().is_committed() {
                proxy.engine.runtime_snapshot()
            } else {
                proxy
                    .pending_reload_snapshot(rejected)
                    .unwrap_or_else(|| self.applied_snapshot.clone())
            };
            #[cfg(feature = "raw-ip-runtime")]
            let tun_recovery = proxy.has_tun_packet_budget_recovery()
                || ((rejected.config().runtime.tun != previous.config().runtime.tun
                    || rejected.config().runtime.network.mtu
                        != previous.config().runtime.network.mtu)
                    && (proxy.tun_control.lock().unwrap().is_some()
                        || previous.config().runtime.tun.is_some()));
            #[cfg(not(feature = "raw-ip-runtime"))]
            let tun_recovery = false;
            let rollback = proxy
                .engine
                .restore_staged_snapshot(previous.clone(), false);
            let mut acknowledgement = message;
            if !self.services.recovery_permitted() {
                acknowledgement.push_str("; Service task transition failed or retirement is unconfirmed; resource recovery deferred");
            }
            if let Err(error) = service_retired {
                acknowledgement.push_str(&format!(
                    "; active Source cleanup remains unconfirmed: {error}"
                ));
            }
            if let Err(error) = retired {
                acknowledgement
                    .push_str(&format!("; candidate cleanup remains unconfirmed: {error}"));
            }
            #[cfg(feature = "raw-ip-runtime")]
            if let Err(error) = discarded {
                acknowledgement.push_str(&format!(
                    "; device candidate originals remain unconfirmed: {error}"
                ));
            }
            if let Err(rollback_error) = rollback {
                can_restore = false;
                rollback_failed = true;
                warn!(
                    core_instance_id = proxy.core_instance_id(),
                    reason = "reload_rollback_error",
                    %rollback_error,
                    "failed to restore last known-good config after reload failure"
                );
                acknowledgement.push_str(&format!(
                    "; last-known-good config restore failed: {rollback_error}"
                ));
            } else if can_restore && !tun_recovery {
                if let Err(error) = proxy
                    .reconcile_configured_tun_for_config(previous.resource_config().clone())
                    .await
                {
                    can_restore = false;
                    rollback_failed = true;
                    warn!(
                        core_instance_id = proxy.core_instance_id(),
                        reason = "tun_reload_rollback_error",
                        %error,
                        "failed to restore last-known-good TUN after reload failure"
                    );
                    acknowledgement.push_str(&format!("; TUN rollback failed: {error}"));
                }
            }
            self.applied_snapshot = previous;
            let previous_config = self.applied_snapshot.resource_config().clone();
            #[cfg(feature = "raw-ip-runtime")]
            let mut _tun_recovery_resources = None;
            #[cfg(feature = "raw-ip-runtime")]
            if can_restore && tun_recovery {
                let snapshot = self.applied_snapshot.clone();
                match self.restore_tun_resources(proxy, &snapshot).await {
                    Ok(resources) => {
                        _tun_recovery_resources = Some(resources);
                    }
                    Err(error) => {
                        can_restore = false;
                        rollback_unconfirmed = true;
                        acknowledgement.push_str(&format!(
                            "; System TUN original/Source/Root recovery remains owned: {error}"
                        ));
                    }
                }
            }
            let mut recovery_components = None;
            if can_restore && !tun_recovery {
                match proxy
                    .protocols
                    .prepare_recovered_device_components(previous_config.clone())
                {
                    Ok(plan) => recovery_components = Some(plan),
                    Err(error) => {
                        can_restore = false;
                        rollback_failed = true;
                        acknowledgement
                            .push_str(&format!("; cold component recovery failed: {error}"));
                    }
                }
            }
            let mut staged_dns = None;
            if recover_dns && can_restore && !tun_recovery {
                match prepare_recovery_dns(
                    proxy,
                    &self.applied_snapshot,
                    recovery_components.as_ref(),
                )
                .await
                {
                    Ok(prepared) => staged_dns = Some(prepared),
                    Err(error) => {
                        can_restore = false;
                        rollback_failed = true;
                        acknowledgement
                            .push_str(&format!("; DNS donor recovery preparation failed: {error}"));
                    }
                }
            }
            if can_restore && !tun_recovery {
                if let Err(error) = proxy
                    .protocols
                    .start_components(
                        previous_config.clone(),
                        tokio::time::Instant::now() + std::time::Duration::from_secs(5),
                    )
                    .await
                {
                    can_restore = false;
                    rollback_unconfirmed = true;
                    acknowledgement.push_str(&format!(
                        "; component rollback remains unconfirmed: {error}"
                    ));
                }
            }

            // Publish recovered DNS backends right after StopOld/BuildNew so
            // WireGuard domain-peer bootstrap and live queries never hit
            // closed DoH pools or an uncommitted journal allocator.
            if let Some((token, mut guard)) = staged_dns.take() {
                if can_restore {
                    if let Err(error) = restore_dns(proxy, &token, &mut guard).await {
                        can_restore = false;
                        rollback_unconfirmed = true;
                        acknowledgement
                            .push_str(&format!("; DNS recovery remains unconfirmed: {error}"));
                    }
                }
            }
            #[cfg(feature = "raw-ip-runtime")]
            let mut recovered_devices = None;
            #[cfg(feature = "raw-ip-runtime")]
            if can_restore && !tun_recovery {
                let services =
                    proxy.tcp_runtime_services_for_snapshot(self.applied_snapshot.clone());
                let state = &mut *self;
                let recovery_config = &previous_config;
                let result = async move {
                    let services = services.with_prepared_components()?;
                    proxy
                        .protocols
                        .start_device_resources(
                            recovery_config,
                            &services,
                            tokio::time::Instant::now() + std::time::Duration::from_secs(5),
                            state.preparing_inbounds.cancellation(),
                        )
                        .await?;
                    Self::bind_retained_packet_sources(
                        proxy,
                        recovery_config,
                        &services,
                        &state.active_inbounds,
                    )?;
                    proxy
                        .protocols
                        .prepare_devices(
                            recovery_config,
                            services,
                            state.preparing_inbounds.cancellation(),
                        )
                        .await
                }
                .await;
                match result {
                    Ok(devices) => recovered_devices = Some(devices),
                    Err(error) => {
                        can_restore = false;
                        rollback_unconfirmed = true;
                        acknowledgement.push_str(&format!(
                            "; outbound device rollback remains unconfirmed: {error}"
                        ));
                    }
                }
            }
            #[cfg(feature = "raw-ip-runtime")]
            if let Some(devices) = recovered_devices.take() {
                if let Err(error) = proxy
                    .protocols
                    .stage_device_publication(&previous_config, devices)
                {
                    can_restore = false;
                    rollback_failed = true;
                    acknowledgement.push_str(&format!("; device recovery staging failed: {error}"));
                }
            }
            // Dropping an unpublished candidate requests stop only. Its actual
            // controllers remain in the catalog/device owners for the next drain.
            #[cfg(feature = "raw-ip-runtime")]
            drop(recovered_devices);

            let mut restored_runtime = self.inbound_runtime_factory.clone();
            if can_restore && !tun_recovery {
                // Recovery rebuilt the dependency generations. The old
                // listener factory still carries its retired planning snapshot;
                // bind the actual restored plan before its Source authenticates
                // the original provider/dependency identities.
                match restored_runtime.with_prepared_components() {
                    Ok(runtime) => restored_runtime = runtime,
                    Err(error) => {
                        can_restore = false;
                        rollback_unconfirmed = true;
                        acknowledgement.push_str(&format!(
                            "; listener dependency recovery remains owned: {error}"
                        ));
                    }
                }
            }
            let previous_runtime = restored_runtime.clone().for_recovery();
            // Only pre-existing actual owners may grant one recovery re-entry.
            // This temporary finite set holds IDs, never old owners/configuration
            // history. A failed newly created generation stays fatal/retained.
            let mut pending_faults = proxy.inbound_owners.identities();
            if can_restore && !tun_recovery {
                loop {
                    let result = listeners::reconcile_inbounds(
                        &proxy.protocols,
                        self.source_dir.as_deref(),
                        &previous_runtime,
                        &previous_runtime,
                        &previous_config,
                        listeners::InboundReconcileState {
                            listener_stops: &mut self.listener_stops,
                            active_inbounds: &mut self.active_inbounds,
                            expected_listener_exits: &mut self.expected_listener_exits,
                            listeners: &mut self.listeners,
                        },
                    )
                    .await;
                    let Err(error) = result else {
                        break;
                    };
                    if crate::runtime::inbound_owners::released_fault_identity(&error)
                        .is_some_and(|identity| pending_faults.remove(&identity))
                    {
                        // Its original source was actually published; the old owner/tag
                        // is now physically absent. Continue to bind last-good afresh.
                        continue;
                    }
                    warn!(%error, sources = %crate::logging::sources::Sources(&error), reason = "listener_reload_rollback_error", "failed to restore last-known-good listeners after reload failure");
                    acknowledgement.push_str(&format!("; listener rollback failed: {error}"));
                    can_restore = false;
                    rollback_failed = true;
                    break;
                }
            }
            // Listener recovery must consume this same fresh PendingEndpoints
            // before confirmation clears it. The original recovery capsule's
            // linked binding may be retired and must never be revived instead.
            if can_restore {
                let result = async {
                    proxy
                        .protocols
                        .scan_components(
                            &previous_config,
                            tokio::time::Instant::now() + std::time::Duration::from_secs(5),
                        )
                        .await
                        .map_err(|error| error.to_string())?;
                    proxy
                        .protocols
                        .commit_components(&previous_config, || Ok(()))
                }
                .await;
                if let Err(error) = result {
                    can_restore = false;
                    rollback_unconfirmed = true;
                    acknowledgement.push_str(&format!(
                        "; component recovery publication remains unconfirmed: {error}"
                    ));
                } else {
                    #[cfg(feature = "raw-ip-runtime")]
                    if let Err(error) = proxy
                        .protocols
                        .finish_device_publication(&previous_config)
                        .await
                    {
                        can_restore = false;
                        rollback_failed = true;
                        acknowledgement
                            .push_str(&format!("; device recovery completion failed: {error}"));
                    }
                    #[cfg(feature = "raw-ip-runtime")]
                    if let Err(error) = proxy.confirm_tun_packet_budget(&previous_config) {
                        can_restore = false;
                        rollback_unconfirmed = true;
                        acknowledgement.push_str(&format!(
                            "; System TUN recovery completion remains owned: {error}"
                        ));
                    }
                }
            }
            if can_restore {
                if let Err(error) = proxy
                    .inbound_owners
                    .restore_system_tcp(
                        &proxy.protocols,
                        &previous_config,
                        proxy.tcp_runtime_services_for_snapshot(self.applied_snapshot.clone()),
                    )
                    .await
                {
                    can_restore = false;
                    rollback_unconfirmed = true;
                    acknowledgement
                        .push_str(&format!("; System TCP recovery remains owned: {error}"));
                }
            }
            if can_restore {
                if let Err(error) = self
                    .services
                    .restore(
                        proxy.tcp_runtime_services_for_snapshot(self.applied_snapshot.clone()),
                        self.shutdown_rx.clone(),
                    )
                    .await
                {
                    can_restore = false;
                    rollback_unconfirmed = true;
                    acknowledgement.push_str(&format!(
                        "; active Source recovery remains unconfirmed: {error}"
                    ));
                }
            }
            if can_restore {
                self.inbound_runtime_factory = restored_runtime.without_preparing();
                self.urltest_runtime = UrlTestRuntime::new(
                    proxy.tcp_runtime_services_for_snapshot(self.applied_snapshot.clone()),
                );
                listeners::reconcile_urltests(
                    &self.urltest_runtime,
                    &self.shutdown_rx,
                    &mut self.urltests,
                );
                self.inbound_recovery.reconcile_with_config(
                    proxy,
                    &previous_config,
                    &self.inbound_runtime_factory,
                );
            }
            self.publish_endpoint_facts(proxy);
            self.publish_rejected_endpoints(proxy, rejected, &acknowledgement);
            let pending_cleanup = proxy.protocols.has_pending_component_cleanup()
                || proxy.inbound_owners.has_pending_cleanup();
            let failure = if can_restore && !rollback_failed && !rollback_unconfirmed {
                if pending_cleanup {
                    crate::runtime::ProxyReloadFailure::restored_with_live_pending_cleanup(
                        acknowledgement,
                    )
                } else {
                    let original_stage = if !rejected.configuration_publication().is_committed() {
                        "prepare"
                    } else {
                        "reconcile"
                    };
                    crate::runtime::ProxyReloadFailure::new(
                        acknowledgement,
                        original_stage,
                        zero_api::ConfigRollbackStatus::Restored,
                    )
                }
            } else if rollback_failed {
                crate::runtime::ProxyReloadFailure::rollback_failed(acknowledgement)
            } else {
                crate::runtime::ProxyReloadFailure::rollback_unconfirmed(acknowledgement)
            };
            proxy.complete_reload(rejected, Err(failure));
        })
    }
}

pub(super) struct RecoveryDnsGuard<'a> {
    dns: &'a zero_dns::DnsSystem,
    armed: bool,
}

impl<'a> RecoveryDnsGuard<'a> {
    fn new(dns: &'a zero_dns::DnsSystem) -> Self {
        Self { dns, armed: true }
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for RecoveryDnsGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.dns.discard_prepared_reload();
        }
    }
}

pub(super) async fn prepare_recovery_dns<'a>(
    proxy: &'a Proxy,
    snapshot: &std::sync::Arc<zero_engine::EngineRuntimeSnapshot>,
    components: Option<&std::sync::Arc<crate::component::catalog::ComponentPlan>>,
) -> Result<(zero_dns::DnsReloadResources, RecoveryDnsGuard<'a>), String> {
    let config = snapshot.resource_config();
    let dispatch = snapshot.dns_dispatch();
    let token = proxy
        .resolver
        .prepare_reload_resources_with_host_scopes_and_hosts(
            config.runtime.dns.as_ref(),
            &config.effective_hosts(),
            dispatch,
            &std::collections::BTreeSet::new(),
            |instance, scope| {
                components
                    .and_then(|plan| plan.component(instance.component))
                    .is_some_and(|slot| {
                        slot.instance_id() == instance && slot.matches_live_scope(scope)
                    })
            },
        )
        .map_err(|error| error.to_string())?;
    let guard = RecoveryDnsGuard::new(&proxy.resolver);
    proxy
        .resolver
        .prepare_fake_ip_journal_limit(&token, config.runtime.effective_file_read_max_bytes())
        .map_err(|error| error.to_string())?;
    if let Some(plan) = components {
        let replaced = proxy
            .protocols
            .runtime_host()
            .components()
            .replacement_instances(plan)
            .map_err(|error| error.to_string())?;
        proxy
            .resolver
            .prepare_donor_pause(&token, &replaced)
            .map_err(|error| error.to_string())?;
        let end = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        proxy
            .protocols
            .drive_component_supervision(proxy.resolver.retire_paused_donors(&token, end))
            .await
            .map_err(|error| error.to_string())?;
    }
    Ok((token, guard))
}

pub(super) async fn restore_dns(
    proxy: &Proxy,
    token: &zero_dns::DnsReloadResources,
    guard: &mut RecoveryDnsGuard<'_>,
) -> Result<(), String> {
    proxy
        .resolver
        .retire_reload_resources(
            token,
            tokio::time::Instant::now() + std::time::Duration::from_secs(5),
        )
        .await
        .map_err(|error| error.to_string())?;
    proxy
        .resolver
        .commit_reload_resources(token)
        .map_err(|error| error.to_string())?;
    guard.disarm();
    Ok(())
}

/// Only physically closed, actually published pre-existing faults permit a
/// re-entry. An incomplete native owner (or a new failure) still blocks build.
async fn retire_rejected_bindings(
    runtime: &crate::runtime::route_runtime::InboundListenerRuntimeFactory,
) -> Result<(), EngineError> {
    let mut original_faults = runtime.owners().identities();
    loop {
        match runtime
            .owners()
            .retire_bind_reservations_reported(
                tokio::time::Instant::now() + std::time::Duration::from_secs(5),
                |tag, terminal| {
                    runtime.publish_inbound_terminal(tag, terminal);
                    Ok(())
                },
            )
            .await
        {
            Ok(()) => return Ok(()),
            Err(error)
                if crate::runtime::inbound_owners::released_fault_identity(&error)
                    .is_some_and(|identity| original_faults.remove(&identity)) => {}
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
#[path = "recovery/tests.rs"]
mod tests;
