//! Persistent outbound device recovery after a physical-egress change.

use std::{collections::BTreeSet, time::Duration};

use tokio::time::Instant;
use tracing::{info, warn};

use super::state::OrchestrationState;
use crate::runtime::Proxy;

mod prepare;

const INITIAL_DEVICE_RETRY_DELAY: Duration = Duration::from_millis(500);
const MAX_DEVICE_RETRY_DELAY: Duration = Duration::from_secs(10);

impl OrchestrationState {
    pub(super) fn bind_retained_packet_sources(
        proxy: &Proxy,
        config: &std::sync::Arc<zero_config::RuntimeConfig>,
        services: &crate::protocol_registry::TcpRuntimeServices,
        active_inbounds: &std::collections::HashMap<String, zero_config::InboundConfig>,
    ) -> Result<(), zero_engine::EngineError> {
        #[cfg(feature = "datagram-route-runtime")]
        {
            let execution = services.execution();
            let plan = execution.components.as_deref().map_err(|error| {
                std::io::Error::other(crate::component::instance::retained(error.clone()))
            })?;
            for input in &config.inbounds {
                if active_inbounds.get(&input.tag) != Some(input) {
                    continue;
                }
                if let Some(original) = proxy.inbound_owners.packet_source_origin(input)? {
                    let memory = proxy
                        .inbound_owners
                        .packet_source_memory(input)?
                        .ok_or_else(|| {
                            std::io::Error::other(
                            "retained actual Packet Source lost its original memory view/layout",
                        )
                        })?;
                    let source = proxy
                        .inbound_owners
                        .packet_carrier_source(input, plan, &original, &memory)?;
                    proxy.protocols.bind_actual_packet_carrier_source(
                        config, plan, &input.tag, source, memory,
                    )?;
                }
            }
        }
        #[cfg(not(feature = "datagram-route-runtime"))]
        let _ = (proxy, config, services, active_inbounds);
        Ok(())
    }

    fn publish_network_recovery(
        &self,
        proxy: &Proxy,
        generation: u64,
        phase: zero_api::EndpointRecoveryPhase,
        target_tags: Option<&BTreeSet<String>>,
        retry_after_ms: Option<u64>,
        error: Option<String>,
    ) {
        let config = self.applied_snapshot.resource_config();
        let observed_at_unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        for binding in self.applied_snapshot.config().endpoint_bindings() {
            if binding.outbound_tags.is_empty() {
                continue;
            }
            if let Some(targets) = target_tags {
                if !binding
                    .outbound_tags
                    .iter()
                    .any(|tag| targets.contains(tag))
                {
                    continue;
                }
            }
            let query = zero_api::EndpointGetQuery {
                endpoint_id: binding.endpoint_id.clone(),
            };
            if proxy
                .engine
                .endpoint_snapshot_in(&self.applied_snapshot, &query)
                .is_ok_and(|e| e.enabled && (e.allowed.inbound || e.allowed.outbound))
            {
                let reconciled = if phase == zero_api::EndpointRecoveryPhase::Recovered {
                    Some(generation)
                } else {
                    binding
                        .outbound_tags
                        .iter()
                        .find_map(|tag| proxy.protocols.active_network_generation(config, tag))
                        .or(Some(self.device_generation))
                };
                proxy.engine.record_endpoint_recovery(
                    &binding.endpoint_id,
                    zero_api::EndpointRecovery {
                        network_generation: generation,
                        reconciled_network_generation: reconciled,
                        phase,
                        reason: Some("egress_changed".to_owned()),
                        retry_after_ms,
                        error: error.clone(),
                        observed_at_unix_ms,
                    },
                );
            }
        }
    }

    fn schedule_device_retry(
        &mut self,
        proxy: &Proxy,
        generation: u64,
        target_tags: Option<&BTreeSet<String>>,
        error: &str,
        advance_backoff: bool,
    ) {
        let delay = self.device_retry_delay;
        self.device_retry_at = Some((generation, Instant::now() + delay));
        self.publish_network_recovery(
            proxy,
            generation,
            zero_api::EndpointRecoveryPhase::Retrying,
            target_tags,
            Some(delay.as_millis() as u64),
            Some(error.to_owned()),
        );
        if advance_backoff {
            self.device_retry_delay = (delay * 2).min(MAX_DEVICE_RETRY_DELAY);
        }
    }

    pub(super) async fn reconcile_outbound_network(&mut self, proxy: &Proxy) {
        let generation = *self.egress_updates.borrow_and_update();
        if generation == self.device_generation {
            // A topology may return to the prior generation after superseding
            // a drained candidate. Its accepted Sources still need restoration.
            if let Err(error) = self
                .services
                .restore(
                    proxy.tcp_runtime_services_for_snapshot(self.applied_snapshot.clone()),
                    self.shutdown_rx.clone(),
                )
                .await
            {
                self.schedule_device_retry(proxy, generation, None, &error.to_string(), false);
            } else {
                self.device_retry_at = None;
                proxy.publish_reconciled_device_generation(self.device_generation);
            }
            return;
        }
        if self
            .device_retry_at
            .is_some_and(|(queued_gen, _)| queued_gen != generation)
        {
            self.device_retry_delay = INITIAL_DEVICE_RETRY_DELAY;
        }
        let snapshot = self.applied_snapshot.clone();
        let config = snapshot.resource_config();
        let mut clusters = proxy
            .protocols
            .network_reconcile_clusters(config, generation);
        if clusters.is_empty() {
            if let Err(error) = self
                .services
                .restore(
                    proxy.tcp_runtime_services_for_snapshot(snapshot),
                    self.shutdown_rx.clone(),
                )
                .await
            {
                self.schedule_device_retry(proxy, generation, None, &error.to_string(), false);
            } else {
                self.device_generation = generation;
                proxy.publish_reconciled_device_generation(generation);
                self.device_retry_at = None;
                self.device_retry_delay = INITIAL_DEVICE_RETRY_DELAY;
            }
            return;
        }
        // Reconcile healthy independent clusters before any previously faulted
        // cluster so one slow/stalled endpoint cannot hold sibling endpoints hostage.
        let host = proxy.protocols.runtime_host();
        let catalog = host.components();
        let faulted: BTreeSet<_> = catalog.faulted_instances().into_iter().collect();
        if !faulted.is_empty() {
            if let Some(current_plan) = proxy.protocols.current_components(config) {
                clusters.sort_by_key(|cluster| {
                    let tags: BTreeSet<String> = cluster.iter().cloned().collect();
                    current_plan
                        .deferred_cluster_instances(&tags)
                        .iter()
                        .any(|instance| faulted.contains(instance))
                });
            }
        }
        // The same active Sources are transitive borrowers of this network's
        // native originals. Return their real loans/accepted graphs before any
        // donor candidate is discarded or started, including retry attempts.
        if let Err(error) = self
            .services
            .prepare_restoration(&proxy.tcp_runtime_services_for_snapshot(snapshot.clone()))
            .await
        {
            self.schedule_device_retry(proxy, generation, None, &error.to_string(), false);
            return;
        }
        if let Err(error) = self.services.suspend_for_replacement().await {
            self.schedule_device_retry(proxy, generation, None, &error.to_string(), false);
            return;
        }

        let mut any_failed = false;
        let mut superseded = false;
        let mut failed_tags: Option<BTreeSet<String>> = None;
        let mut last_error: Option<String> = None;

        for cluster in clusters {
            let cluster_tags: BTreeSet<String> = cluster.into_iter().collect();
            if proxy.egress_interface.generation() != generation {
                superseded = true;
                self.publish_network_recovery(
                    proxy,
                    generation,
                    zero_api::EndpointRecoveryPhase::Superseded,
                    Some(&cluster_tags),
                    None,
                    None,
                );
                break;
            }
            self.publish_network_recovery(
                proxy,
                generation,
                zero_api::EndpointRecoveryPhase::Preparing,
                Some(&cluster_tags),
                None,
                None,
            );
            let prepared = self
                .prepare_network_devices(proxy, &snapshot, &cluster_tags)
                .await;
            // A superseded candidate remains owned until this exact graph and
            // its real native originals have completed their separate cleanup.
            if proxy.egress_interface.generation() != generation {
                let needs_discard = match &prepared {
                    Ok(_) => true,
                    Err(failure) => failure.needs_discard,
                };
                drop(prepared);
                if needs_discard {
                    if let Err(error) = proxy
                        .protocols
                        .discard_device_components(config, Instant::now() + Duration::from_secs(5))
                        .await
                    {
                        any_failed = true;
                        failed_tags = Some(cluster_tags);
                        last_error = Some(error.to_string());
                        break;
                    }
                }
                superseded = true;
                self.publish_network_recovery(
                    proxy,
                    generation,
                    zero_api::EndpointRecoveryPhase::Superseded,
                    Some(&cluster_tags),
                    None,
                    None,
                );
                break;
            }
            match prepared {
                Ok(prepared) => {
                    let preparing = self.preparing_inbounds.clone();
                    let publication = async {
                        proxy.protocols.stage_device_publication(config, prepared)?;
                        proxy
                            .protocols
                            .scan_components(config, Instant::now() + Duration::from_secs(5))
                            .await?;
                        preparing.ensure_open()?;
                        if proxy.egress_interface.generation() != generation {
                            return Err(zero_engine::EngineError::Io(std::io::Error::new(
                                std::io::ErrorKind::Interrupted,
                                "network candidate was superseded before publication",
                            )));
                        }
                        proxy
                            .protocols
                            .commit_components(config, || Ok(()))
                            .map_err(|error| {
                                zero_engine::EngineError::Io(std::io::Error::other(error))
                            })
                    }
                    .await;
                    if let Err(error) = publication {
                        if let Err(cleanup) = proxy
                            .protocols
                            .discard_device_components(
                                config,
                                Instant::now() + Duration::from_secs(5),
                            )
                            .await
                        {
                            warn!(%cleanup, "network publication cleanup remains owned");
                        }
                        any_failed = true;
                        failed_tags = Some(cluster_tags);
                        last_error = Some(error.to_string());
                        break;
                    }
                    if let Err(error) = proxy.protocols.finish_device_publication(config).await {
                        any_failed = true;
                        failed_tags = Some(cluster_tags);
                        last_error = Some(error.to_string());
                        break;
                    }
                    let committed_services =
                        proxy.tcp_runtime_services_for_snapshot(snapshot.clone());
                    self.inbound_runtime_factory =
                        crate::runtime::route_runtime::InboundListenerRuntimeFactory::new(
                            crate::runtime::route_runtime::SharedIngressRuntimeServices::new(
                                committed_services.clone(),
                            ),
                            proxy.inbound_owners.clone(),
                        );
                    self.preparing_inbounds = Default::default();
                    self.urltest_runtime = crate::groups::UrlTestRuntime::new(committed_services);
                    self.publish_endpoint_facts(proxy);
                    self.publish_network_recovery(
                        proxy,
                        generation,
                        zero_api::EndpointRecoveryPhase::Recovered,
                        Some(&cluster_tags),
                        None,
                        None,
                    );
                }
                Err(failure) => {
                    if failure.needs_discard {
                        if let Err(cleanup) = proxy
                            .protocols
                            .discard_device_components(
                                config,
                                Instant::now() + Duration::from_secs(5),
                            )
                            .await
                        {
                            warn!(%cleanup, "network candidate original cleanup remains owned");
                        }
                    }
                    any_failed = true;
                    failed_tags = Some(cluster_tags);
                    last_error = Some(failure.error.to_string());
                    break;
                }
            }
        }

        // Always restore ingress services so unaffected listeners keep serving
        // even when one endpoint cluster is still retrying cleanup.
        let restore_result = self
            .services
            .restore(
                proxy.tcp_runtime_services_for_snapshot(snapshot),
                self.shutdown_rx.clone(),
            )
            .await;

        if !any_failed && !superseded {
            if let Err(error) = restore_result {
                self.schedule_device_retry(proxy, generation, None, &error.to_string(), false);
                return;
            }
            self.device_generation = generation;
            proxy.publish_reconciled_device_generation(generation);
            self.device_retry_at = None;
            self.device_retry_delay = INITIAL_DEVICE_RETRY_DELAY;
            info!(
                generation,
                reason = "egress_changed",
                "outbound devices reconciled after network change"
            );
            return;
        }

        if let Err(error) = restore_result {
            warn!(%error, "ingress service restoration deferred during network retry");
        }
        if any_failed {
            let error = last_error.unwrap_or_else(|| "network reconciliation failed".to_owned());
            let retry_ms = self.device_retry_delay.as_millis() as u64;
            warn!(
                generation,
                retry_ms,
                %error,
                "outbound device network reconciliation failed; retrying"
            );
            self.schedule_device_retry(proxy, generation, failed_tags.as_ref(), &error, true);
        }
    }
}
