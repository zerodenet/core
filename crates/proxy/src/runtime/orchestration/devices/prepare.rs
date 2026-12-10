//! Component, DNS backend, and dependent-Source preparation on network change.
use std::{collections::BTreeSet, time::Duration};

use tokio::time::Instant;
use zero_engine::EngineError;

use super::super::state::OrchestrationState;
use crate::runtime::{
    listeners,
    route_runtime::{InboundListenerRuntimeFactory, SharedIngressRuntimeServices},
    Proxy,
};

pub(super) struct PrepareNetworkFailure {
    pub(super) error: EngineError,
    pub(super) needs_discard: bool,
}

impl PrepareNetworkFailure {
    fn previous_cleanup_pending(error: EngineError) -> Self {
        Self {
            error,
            needs_discard: false,
        }
    }

    fn candidate_failed(error: EngineError) -> Self {
        Self {
            error,
            needs_discard: true,
        }
    }
}

struct PreparedDnsGuard<'a> {
    dns: &'a zero_dns::DnsSystem,
    armed: bool,
}

impl<'a> PreparedDnsGuard<'a> {
    fn new(dns: &'a zero_dns::DnsSystem) -> Self {
        Self { dns, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PreparedDnsGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.dns.discard_prepared_reload();
        }
    }
}

fn affected_dns_detours(
    config: &zero_config::RuntimeConfig,
    cluster_tags: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut affected = cluster_tags.clone();
    loop {
        let before = affected.len();
        for group in &config.outbound_groups {
            if group
                .group
                .members()
                .iter()
                .any(|member| affected.contains(member))
            {
                affected.insert(group.tag.clone());
            }
        }
        if affected.len() == before {
            break;
        }
    }
    affected
}

async fn start_network_components(
    proxy: &Proxy,
    config: &std::sync::Arc<zero_config::RuntimeConfig>,
    dns: &zero_dns::DnsReloadResources,
    dns_guard: &mut PreparedDnsGuard<'_>,
) -> Result<(), EngineError> {
    let start = proxy
        .protocols
        .prepare_resource_start(config.clone(), Instant::now() + Duration::from_secs(5))
        .await?;
    // The real StopOld receipts precede DNS retirement. Publish the new
    // backends before BuildNew can issue lookups against the retired Scope.
    proxy
        .resolver
        .retire_reload_resources(dns, Instant::now() + Duration::from_secs(5))
        .await?;
    proxy.resolver.commit_reload_resources(dns)?;
    dns_guard.disarm();
    start
        .start(Instant::now() + Duration::from_secs(5))
        .await
        .map_err(|source| std::io::Error::other(source).into())
}

impl OrchestrationState {
    pub(super) async fn prepare_network_devices(
        &mut self,
        proxy: &Proxy,
        snapshot: &std::sync::Arc<zero_engine::EngineRuntimeSnapshot>,
        cluster_tags: &BTreeSet<String>,
    ) -> Result<crate::adapters::devices::PreparedDevices, PrepareNetworkFailure> {
        let config = snapshot.resource_config();
        let deadline = Instant::now() + Duration::from_secs(5);
        proxy
            .protocols
            .discard_pending_device_candidates(deadline)
            .await
            .map_err(PrepareNetworkFailure::previous_cleanup_pending)?;
        proxy
            .protocols
            .discard_device_components(config, deadline)
            .await
            .map_err(PrepareNetworkFailure::previous_cleanup_pending)?;
        self.prepare_network_cluster(proxy, snapshot, cluster_tags, deadline)
            .await
            .map_err(PrepareNetworkFailure::candidate_failed)
    }

    async fn prepare_network_cluster(
        &mut self,
        proxy: &Proxy,
        snapshot: &std::sync::Arc<zero_engine::EngineRuntimeSnapshot>,
        cluster_tags: &BTreeSet<String>,
        deadline: Instant,
    ) -> Result<crate::adapters::devices::PreparedDevices, EngineError> {
        let config = snapshot.resource_config();
        let affected_detours = affected_dns_detours(config, cluster_tags);
        let host = proxy.protocols.runtime_host();
        let catalog = host.components();
        let current_plan = proxy.protocols.current_components(config);

        if self.pending_dns_reload.is_none() {
            proxy.resolver.discard_prepared_reload();
        }

        let (components, dns_token, mut dns_guard) = if let Some(current_plan) = current_plan {
            let cluster_instances = current_plan.deferred_cluster_instances(cluster_tags);
            let dns_providers = proxy.resolver.native_provider_instances();
            let dns_consumers: Vec<_> = catalog
                .loan_consumers_of(&cluster_instances)
                .into_iter()
                .filter(|id| dns_providers.contains(id))
                .collect();

            // Retire only DNS queries/DoH pools borrowing this cluster BEFORE
            // preparing the candidate plan, then release their confirmed-retired
            // donor loans while QueryPause is still held so unrelated DNS and
            // ordinary proxy outbounds are never torn down if this endpoint stalls.
            let dns_token = proxy
                .resolver
                .prepare_reload_resources_with_host_scopes_and_hosts(
                    config.runtime.dns.as_ref(),
                    &config.effective_hosts(),
                    snapshot.dns_dispatch(),
                    &affected_detours,
                    |instance, scope| {
                        !cluster_instances.contains(&instance)
                            && current_plan
                                .component(instance.component)
                                .is_some_and(|slot| {
                                    slot.instance_id() == instance && slot.matches_live_scope(scope)
                                })
                    },
                )?;
            let dns_guard = PreparedDnsGuard::new(&proxy.resolver);
            proxy.resolver.prepare_fake_ip_journal_limit(
                &dns_token,
                config.runtime.effective_file_read_max_bytes(),
            )?;
            proxy.resolver.prepare_donor_pause_for_donors(
                &dns_token,
                &cluster_instances,
                &dns_consumers,
            )?;
            proxy
                .protocols
                .drive_component_supervision(
                    proxy.resolver.retire_paused_donors(&dns_token, deadline),
                )
                .await?;
            let paused_providers = proxy.resolver.paused_provider_instances(&dns_token);
            if !paused_providers.is_empty() && !cluster_instances.is_empty() {
                catalog.release_confirmed_loans(&paused_providers, &cluster_instances);
            }

            let components = proxy
                .protocols
                .prepare_device_components_for_tags(config.clone(), Some(cluster_tags))
                .map_err(|error| EngineError::Io(std::io::Error::other(error)))?;
            let replaced = catalog
                .replacement_instances(&components)
                .map_err(std::io::Error::other)?;
            let needs_broader_dns_pause = proxy
                .resolver
                .native_donor_instances()?
                .iter()
                .any(|actual| !cluster_instances.contains(actual) && replaced.contains(actual));
            if needs_broader_dns_pause {
                drop(dns_guard);
                let broader_token = proxy
                    .resolver
                    .prepare_reload_resources_with_host_scopes_and_hosts(
                        config.runtime.dns.as_ref(),
                        &config.effective_hosts(),
                        snapshot.dns_dispatch(),
                        &affected_detours,
                        |instance, scope| {
                            components
                                .component(instance.component)
                                .is_some_and(|slot| {
                                    slot.instance_id() == instance && slot.matches_live_scope(scope)
                                })
                        },
                    )?;
                let broader_guard = PreparedDnsGuard::new(&proxy.resolver);
                proxy.resolver.prepare_fake_ip_journal_limit(
                    &broader_token,
                    config.runtime.effective_file_read_max_bytes(),
                )?;
                proxy
                    .resolver
                    .prepare_donor_pause(&broader_token, &replaced)?;
                proxy
                    .protocols
                    .drive_component_supervision(
                        proxy
                            .resolver
                            .retire_paused_donors(&broader_token, deadline),
                    )
                    .await?;
                (components, broader_token, broader_guard)
            } else {
                (components, dns_token, dns_guard)
            }
        } else {
            let components = proxy
                .protocols
                .prepare_device_components_for_tags(config.clone(), Some(cluster_tags))
                .map_err(|error| EngineError::Io(std::io::Error::other(error)))?;
            let dns_token = proxy
                .resolver
                .prepare_reload_resources_with_host_scopes_and_hosts(
                    config.runtime.dns.as_ref(),
                    &config.effective_hosts(),
                    snapshot.dns_dispatch(),
                    &affected_detours,
                    |instance, scope| {
                        components
                            .component(instance.component)
                            .is_some_and(|slot| {
                                slot.instance_id() == instance && slot.matches_live_scope(scope)
                            })
                    },
                )?;
            let dns_guard = PreparedDnsGuard::new(&proxy.resolver);
            proxy.resolver.prepare_fake_ip_journal_limit(
                &dns_token,
                config.runtime.effective_file_read_max_bytes(),
            )?;
            let replaced = catalog
                .replacement_instances(&components)
                .map_err(std::io::Error::other)?;
            proxy.resolver.prepare_donor_pause(&dns_token, &replaced)?;
            proxy
                .protocols
                .drive_component_supervision(
                    proxy.resolver.retire_paused_donors(&dns_token, deadline),
                )
                .await?;
            (components, dns_token, dns_guard)
        };

        let changed_sources = proxy
            .inbound_owners
            .changed_source_dependency_tags(config, &components)?;

        if changed_sources.is_empty() {
            start_network_components(proxy, config, &dns_token, &mut dns_guard).await?;

            // Network replacement keeps the configuration Arc, so ordinary
            // execution still selects the published plan until commit.
            let services = proxy
                .tcp_runtime_services_for_snapshot(snapshot.clone())
                .with_prepared_components()?;
            proxy
                .protocols
                .start_device_resources(
                    config,
                    &services,
                    Instant::now() + Duration::from_secs(5),
                    self.preparing_inbounds.cancellation(),
                )
                .await?;
            Self::bind_retained_packet_sources(proxy, config, &services, &self.active_inbounds)?;
            return proxy
                .protocols
                .prepare_devices(config, services, self.preparing_inbounds.cancellation())
                .await;
        }

        let mut source_retirement = None;
        let _source_pauses = super::super::reconcile::budget_barrier::pause_sources(
            proxy,
            config,
            config,
            &changed_sources,
            &components,
            &mut source_retirement,
            false,
        )
        .await?;
        let candidate_services = proxy.tcp_runtime_services_for_snapshot(snapshot.clone());
        let candidate_factory = InboundListenerRuntimeFactory::new(
            SharedIngressRuntimeServices::new(candidate_services.clone()),
            proxy.inbound_owners.clone(),
        )
        .with_preparing(self.preparing_inbounds.clone());
        let rollback_factory = self.inbound_runtime_factory.clone();
        let source_dir = self.source_dir.clone();
        let retained_for_binding = self.active_inbounds.clone();
        let preparing = self.preparing_inbounds.clone();
        let mut prepared_devices = None;
        let output_devices = &mut prepared_devices;
        let changed_ref = &changed_sources;
        let dns_token_ref = &dns_token;
        let dns_guard_ref = &mut dns_guard;
        listeners::reconcile_inbounds_with_before_bind(
            &proxy.protocols,
            source_dir.as_deref(),
            &candidate_factory,
            &rollback_factory,
            config,
            changed_ref,
            listeners::InboundReconcileState {
                listener_stops: &mut self.listener_stops,
                active_inbounds: &mut self.active_inbounds,
                expected_listener_exits: &mut self.expected_listener_exits,
                listeners: &mut self.listeners,
            },
            move |stopped| async move {
                for tag in changed_ref {
                    if stopped.terminal(tag).is_none() && !stopped.owner_was_absent(tag) {
                        return Err(EngineError::Io(std::io::Error::other(
                            "network dependent Source lacks its original StopOld receipt",
                        )));
                    }
                }
                drop(source_retirement);
                start_network_components(proxy, config, dns_token_ref, dns_guard_ref).await?;
                let services = candidate_services.with_prepared_components()?;
                proxy
                    .protocols
                    .start_device_resources(
                        config,
                        &services,
                        Instant::now() + Duration::from_secs(5),
                        preparing.cancellation(),
                    )
                    .await?;
                Self::bind_retained_packet_sources(
                    proxy,
                    config,
                    &services,
                    &retained_for_binding,
                )?;
                *output_devices = Some(
                    proxy
                        .protocols
                        .prepare_devices(config, services, preparing.cancellation())
                        .await?,
                );
                Ok(())
            },
        )
        .await?;
        prepared_devices.ok_or_else(|| {
            EngineError::Io(std::io::Error::other(
                "network reconciliation did not produce prepared outbound devices",
            ))
        })
    }
}
