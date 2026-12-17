use crate::component::{
    catalog::ComponentPlan,
    instance::{retained, SharedError},
};
use std::sync::Arc;
use zero_config::RuntimeConfig;
use zero_runtime::component::catalog::PreparedComponentCommit;
impl super::ProtocolInventory {
    pub(crate) fn retiring_accepted_sources(
        &self,
        candidate: &Arc<ComponentPlan>,
    ) -> Vec<zero_core::component::ComponentInstanceId> {
        self.host.components().retiring_accepted_sources(candidate)
    }
    pub(crate) async fn retire_accepted_source_originals(
        &self,
        source: zero_core::component::ComponentInstanceId,
        end: tokio::time::Instant,
    ) -> Result<(), zero_engine::EngineError> {
        self.host
            .components()
            .retire_accepted_source_originals(source, end)
            .await
            .map_err(|source| std::io::Error::other(source).into())
    }
    pub(crate) fn begin_packet_source_retirement<'a>(
        &'a self,
        candidate: &Arc<ComponentPlan>,
        pause: Arc<crate::component::catalog::ReplacementUsersPause>,
    ) -> Result<
        Option<crate::component::catalog::PacketSourceRetirement<'a>>,
        zero_platform_tokio::contract::ChannelError,
    > {
        self.host
            .components()
            .begin_packet_source_retirement(candidate, pause)
    }

    pub(crate) fn try_pause_replacement_users(
        &self,
        candidate: &Arc<ComponentPlan>,
        mains: &[&zero_platform_tokio::contract::packet::PacketSourceMainPaused],
    ) -> Result<
        crate::component::catalog::ReplacementUsersPause,
        zero_platform_tokio::contract::ChannelError,
    > {
        self.host
            .components()
            .try_pause_replacement_users_with_packet_sources(candidate, mains)
    }
    /// Inline across the whole runtime and passive nested operations. This
    /// elects a join consumer; it never spawns another owner/task registry.
    pub(crate) async fn drive_component_supervision<T>(
        &self,
        work: impl std::future::Future<Output = T>,
    ) -> T {
        self.host.components().drive_supervised(work).await
    }
    pub(crate) async fn component_failure(
        &self,
    ) -> zero_runtime::component::catalog::supervision::SupervisionFailure {
        self.host.components().next_supervision_failure().await
    }
    pub(crate) fn isolate_source_dependents(
        &self,
        instance: zero_core::component::ComponentInstanceId,
        source: SharedError,
    ) -> bool {
        self.host
            .components()
            .isolate_source_dependents(instance, source)
    }
    pub(crate) fn isolation_failure(
        &self,
        instance: zero_core::component::ComponentInstanceId,
    ) -> Option<SharedError> {
        self.host.components().get_isolation_failure(instance)
    }
    pub(crate) async fn scan_components(
        &self,
        config: &Arc<RuntimeConfig>,
        deadline: tokio::time::Instant,
    ) -> Result<(), zero_engine::EngineError> {
        self.host
            .components()
            .scan_candidate(config, deadline)
            .await
            .map_err(|error| zero_engine::EngineError::Io(std::io::Error::other(error)))
    }
    pub(crate) async fn maintain_service_components<T, F, Fut>(
        &self,
        config: Arc<RuntimeConfig>,
        deadline: tokio::time::Instant,
        work: F,
    ) -> Result<T, zero_platform_tokio::contract::ChannelError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = T>,
    {
        self.host
            .components()
            .maintain_service(config, deadline, work)
            .await
    }
    /// Read only: historical snapshots cannot prepare or publish a replacement.
    #[cfg(any(feature = "raw-ip-runtime", feature = "managed-stream-runtime"))]
    pub(crate) fn source_dependency_instances(
        &self,
        config: &Arc<RuntimeConfig>,
        input: &zero_config::InboundConfig,
    ) -> Result<Vec<zero_core::component::ComponentInstanceId>, zero_engine::EngineError> {
        // The same catalog cache supplies this exact cold union; no independent
        // registry, old-plan generation or second source material decode.
        let plan = match self.host.components().prepared_candidate(config) {
            Some(prepared) => prepared,
            None => self.prepare_device_components(config.clone()),
        }
        .map_err(|error| std::io::Error::other(retained(error)))?;
        plan.source_dependency_instances(
            &input.tag,
            &crate::runtime::inbound_owners::source_input_identity(input)?,
        )
        .map_err(|error| std::io::Error::other(error).into())
    }

    #[cfg(feature = "raw-ip-runtime")]
    pub(crate) fn source_requested_ring_dependencies(
        &self,
        config: &Arc<RuntimeConfig>,
        dependencies: &[zero_core::component::ComponentInstanceId],
    ) -> Result<bool, zero_engine::EngineError> {
        let plan = self
            .host
            .components()
            .prepared_candidate(config)
            .ok_or_else(|| {
                std::io::Error::other("actual source device class has no same cold plan")
            })?
            .map_err(|source| std::io::Error::other(retained(source)))?;
        plan.has_requested_ring_dependencies(dependencies)
            .map_err(|source| std::io::Error::other(source).into())
    }
    pub(crate) fn current_components(
        &self,
        config: &Arc<RuntimeConfig>,
    ) -> Option<Arc<ComponentPlan>> {
        self.host.components().current(config)
    }
    #[cfg(feature = "managed-datagram-runtime")]
    pub(crate) fn allocate_peer_association(
        &self,
    ) -> Result<zero_core::component::AssociationId, zero_platform_tokio::contract::ChannelError>
    {
        self.host.components().allocate_association()
    }
    pub(crate) fn allocate_resource_identity(
        &self,
    ) -> Result<zero_core::component::ComponentInstanceId, zero_engine::EngineError> {
        let component = self
            .host
            .components()
            .allocate_id()
            .map_err(|error| zero_engine::EngineError::Io(std::io::Error::other(error)))?;
        Ok(zero_core::component::ComponentInstanceId {
            component,
            generation: zero_core::component::ResourceGeneration(1),
        })
    }

    pub(crate) fn ingress_identity(
        &self,
        tag: String,
    ) -> Result<crate::component::request::IngressIdentity, SharedError> {
        use zero_core::component::{InboundId, ResourceGeneration, RoleId, RoleInstanceId};
        let component = self.host.components().allocate_id().map_err(Arc::new)?;
        Ok(crate::component::request::IngressIdentity {
            tag,
            role: RoleInstanceId {
                component,
                role: RoleId::Inbound(InboundId(component.0)),
                generation: ResourceGeneration(1),
            },
        })
    }
    pub(crate) fn stop_component_admission(&self) {
        self.host.components().stop_business();
    }
    /// Exact unstarted candidate cleanup, retaining the same current slot Arcs.
    /// Used only before this accepted phase has started or revoked resources.
    pub(crate) async fn discard_cold_components(
        &self,
        config: &Arc<RuntimeConfig>,
        deadline: tokio::time::Instant,
    ) -> Result<(), zero_engine::EngineError> {
        self.host
            .components()
            .discard_device_candidate(config, deadline)
            .await
            .map_err(std::io::Error::other)?;
        // A cold adapter candidate can exist without a publication guard.
        // Release its exact staging only after the Host has confirmed cleanup.
        #[cfg(feature = "raw-ip-runtime")]
        self.devices.release_component_resources(config)?;
        Ok(())
    }
    pub(crate) fn faulted_component_instances(
        &self,
    ) -> Vec<zero_core::component::ComponentInstanceId> {
        self.host.components().faulted_instances()
    }
    pub(crate) fn faulted_component_failures(
        &self,
    ) -> std::collections::BTreeMap<zero_core::component::ComponentInstanceId, SharedError> {
        self.host.components().faulted_instance_failures()
    }
    pub(crate) fn has_pending_component_cleanup(&self) -> bool {
        self.host.components().has_pending_cleanup()
    }
    pub(crate) fn consume_released_pre_isolated_replacement(
        &self,
        pre_isolated: &mut std::collections::BTreeMap<
            zero_core::component::ComponentInstanceId,
            SharedError,
        >,
    ) -> bool {
        self.host
            .components()
            .consume_released_pre_isolated_replacement(pre_isolated)
    }
    pub(crate) async fn start_components(
        &self,
        config: Arc<RuntimeConfig>,
        deadline: tokio::time::Instant,
    ) -> Result<(), zero_engine::EngineError> {
        #[cfg(feature = "raw-ip-runtime")]
        self.finish_previous_device_publication(deadline).await?;
        self.host
            .components()
            .start(config, deadline)
            .await
            .map_err(|error| zero_engine::EngineError::Io(std::io::Error::other(error)))
    }
    pub(crate) fn commit_components<T>(
        &self,
        config: &Arc<RuntimeConfig>,
        commit: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        self.publish_components(self.host.components().prepare_commit(config)?, commit)
    }
    pub(crate) fn publish_components<T>(
        &self,
        candidate: PreparedComponentCommit<'_>,
        commit: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        #[cfg(feature = "raw-ip-runtime")]
        {
            self.commit_device_publication(candidate, commit)
        }
        #[cfg(not(feature = "raw-ip-runtime"))]
        {
            candidate.commit(commit)
        }
    }
    pub(crate) async fn shutdown_components(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<(), zero_engine::EngineError> {
        self.host.cancel_probes();
        self.drive_component_supervision(self.host.drain_probes(deadline))
            .await
            .map_err(|source| zero_engine::EngineError::Io(std::io::Error::other(source)))?;
        #[cfg(feature = "raw-ip-runtime")]
        let publication = self.stop_device_publication(None, deadline).await?;
        let closed = self
            .host
            .components()
            .shutdown(deadline)
            .await
            .map_err(|error| zero_engine::EngineError::Io(std::io::Error::other(error)));
        closed?;
        #[cfg(feature = "raw-ip-runtime")]
        if let Some(publication) = publication {
            self.clear_device_publication(&publication);
        }
        Ok(())
    }
    pub(crate) fn prepare_components(
        &self,
        config: Arc<RuntimeConfig>,
    ) -> Result<Arc<ComponentPlan>, SharedError> {
        self.host.components().prepare(config)
    }
    pub(crate) fn prepared_components(
        &self,
        config: &Arc<RuntimeConfig>,
    ) -> Option<Result<Arc<ComponentPlan>, SharedError>> {
        self.host.components().prepared_candidate(config)
    }
    #[cfg(feature = "raw-ip-runtime")]
    pub(crate) fn network_reconcile_clusters(
        &self,
        config: &RuntimeConfig,
        target_generation: u64,
    ) -> Vec<Vec<String>> {
        self.devices
            .network_reconcile_clusters(config, target_generation)
    }
    #[cfg(feature = "raw-ip-runtime")]
    pub(crate) async fn rebind_direct_wireguard_endpoints(
        &self,
        config: &RuntimeConfig,
        upstream: &crate::protocol_registry::UpstreamConnectServices,
        target_generation: u64,
        deadline: tokio::time::Instant,
    ) -> Vec<(String, Result<(), zero_engine::EngineError>)> {
        self.devices
            .rebind_direct_wireguard_endpoints(config, upstream, target_generation, deadline)
            .await
    }
    #[cfg(feature = "raw-ip-runtime")]
    pub(crate) fn active_network_generation(
        &self,
        config: &RuntimeConfig,
        outbound_tag: &str,
    ) -> Option<u64> {
        self.devices.active_network_generation(config, outbound_tag)
    }
    /// Accepted transactions alone extend the cold union with device recipes.
    /// Ordinary TcpRuntimeServices readers continue to reuse prepare_components.
    pub(crate) fn prepare_device_components(
        &self,
        config: Arc<RuntimeConfig>,
    ) -> Result<Arc<ComponentPlan>, SharedError> {
        self.prepare_device_components_for_tags(config, None)
    }
    pub(crate) fn prepare_device_components_for_tags(
        &self,
        config: Arc<RuntimeConfig>,
        target_tags: Option<&std::collections::BTreeSet<String>>,
    ) -> Result<Arc<ComponentPlan>, SharedError> {
        #[cfg(feature = "raw-ip-runtime")]
        {
            if !self.may_prepare_device_publication() {
                return Err(Arc::new(
                    zero_platform_tokio::contract::ChannelError::new(
                        zero_platform_tokio::contract::Stage::Prepare,
                        zero_platform_tokio::contract::Reason::StalePlan,
                        zero_platform_tokio::contract::Impact::Component,
                    )
                    .with_source(std::io::Error::other(
                        "previous actual device publication remains owned",
                    )),
                ));
            }
            self.host
                .components()
                .prepare_with_device_resources(config.clone(), |resources| {
                    let deferred = self.devices.prepare_component_resources_for_tags(
                        &config,
                        resources,
                        &self.registry,
                        Default::default(),
                        target_tags,
                    )?;
                    let sources = self
                        .devices
                        .source_component_dependencies(&config, resources)?;
                    resources.set_source_dependencies(sources)?;
                    Ok(deferred)
                })
        }
        #[cfg(not(feature = "raw-ip-runtime"))]
        {
            let _ = target_tags;
            self.prepare_components(config)
        }
    }
    #[cfg(feature = "raw-ip-runtime")]
    pub(crate) fn prepare_restarting_device_components(
        &self,
        config: Arc<RuntimeConfig>,
        recovering: bool,
    ) -> Result<Arc<ComponentPlan>, SharedError> {
        self.host.components().prepare_restarting_device_resources(
            config.clone(),
            recovering,
            |resources| {
                let deferred =
                    self.devices
                        .prepare_component_resources(&config, resources, &self.registry)?;
                let sources = self
                    .devices
                    .source_component_dependencies(&config, resources)?;
                resources.set_source_dependencies(sources)?;
                if recovering {
                    let aliases = self.devices.device_alias_overrides(&config, resources)?;
                    resources.set_device_alias_overrides(aliases)?;
                }
                Ok(deferred)
            },
        )
    }
    #[cfg(feature = "raw-ip-runtime")]
    pub(crate) async fn prepare_resource_start<'a>(
        &'a self,
        config: Arc<RuntimeConfig>,
        deadline: tokio::time::Instant,
    ) -> Result<
        zero_runtime::component::catalog::PreparedComponentStart<'a>,
        zero_engine::EngineError,
    > {
        self.finish_previous_device_publication(deadline).await?;
        self.host
            .components()
            .prepare_resource_start(config, deadline)
            .await
            .map_err(|source| std::io::Error::other(source).into())
    }
    #[cfg(feature = "raw-ip-runtime")]
    pub(crate) async fn refresh_prepared_device_components(
        &self,
        prepared: &mut zero_runtime::component::catalog::PreparedComponentStart<'_>,
        deadline: tokio::time::Instant,
    ) -> Result<Arc<ComponentPlan>, zero_engine::EngineError> {
        let config = prepared.config().clone();
        // These are the first pass's actual never-built pending recipes, not
        // the committed device publication. Release only their real wrappers.
        let materials = self
            .devices
            .release_component_resources_for_refresh(&config)?;
        prepared
            .refresh_device_resources(deadline, |resources| {
                let deferred = self.devices.prepare_component_resources_with_materials(
                    &config,
                    resources,
                    &self.registry,
                    materials,
                )?;
                let sources = self
                    .devices
                    .source_component_dependencies(&config, resources)?;
                resources.set_source_dependencies(sources)?;
                // This confirmed, never-built candidate is refreshed through
                // its ordinary factories. Published alias rebinding belongs
                // only to the separate original recovery pass.
                Ok(deferred)
            })
            .await
            .map_err(|source| std::io::Error::other(source).into())
    }
    pub(crate) fn prepare_recovered_device_components(
        &self,
        config: Arc<RuntimeConfig>,
    ) -> Result<Arc<ComponentPlan>, SharedError> {
        #[cfg(feature = "raw-ip-runtime")]
        {
            self.host
                .components()
                .prepare_recovered_device_resources(config.clone(), |resources| {
                    let deferred = self.devices.prepare_component_resources(
                        &config,
                        resources,
                        &self.registry,
                    )?;
                    let sources = self
                        .devices
                        .source_component_dependencies(&config, resources)?;
                    resources.set_source_dependencies(sources)?;
                    let aliases = self.devices.device_alias_overrides(&config, resources)?;
                    resources.set_device_alias_overrides(aliases)?;
                    Ok(deferred)
                })
        }
        #[cfg(not(feature = "raw-ip-runtime"))]
        {
            self.prepare_components(config)
        }
    }
    #[cfg(feature = "raw-ip-runtime")]
    pub(crate) async fn start_device_resources(
        &self,
        config: &Arc<RuntimeConfig>,
        services: &crate::protocol_registry::TcpRuntimeServices,
        deadline: tokio::time::Instant,
        cancel: zero_platform_tokio::contract::CancellationToken,
    ) -> Result<(), zero_engine::EngineError> {
        if !Arc::ptr_eq(services.snapshot().resource_config(), config) {
            return Err(zero_engine::EngineError::InvalidPlan {
                message: "device resolution source differs from the actual candidate snapshot"
                    .into(),
            });
        }
        let plan = services
            .components
            .as_ref()
            .map_err(|error| std::io::Error::other(retained(error.clone())))?;
        let mut upstream = services.upstream();
        if let Some(issuer) = plan.dns_wire_candidate() {
            upstream = upstream.with_dns_wire_candidate(issuer);
        }
        // The actual slot installs its lifecycle before start can suspend.
        // Ending this wait leaves that same owner/candidate retained for the
        // host's confirmed cleanup; stop never waits for a remote handshake.
        let preparation = Box::pin(async {
            // Resolution and deferred component start share this phase fence;
            // subsequent outer installation uses it in prepare_devices too.
            self.devices
                .resolve_component_resources(
                    config,
                    &upstream,
                    services.engine(),
                    deadline,
                    cancel.clone(),
                )
                .await?;
            self.host
                .components()
                .start_device_components(config.clone(), deadline)
                .await
                .map_err(|error| zero_engine::EngineError::Io(std::io::Error::other(error)))
        });
        tokio::select! { biased;
            _ = cancel.cancelled() => Err(crate::runtime::inbound_owners::stopped_preparation()),
            result = preparation => result,
        }
    }
    pub(crate) async fn discard_device_components(
        &self,
        config: &Arc<RuntimeConfig>,
        deadline: tokio::time::Instant,
    ) -> Result<(), zero_engine::EngineError> {
        #[cfg(feature = "raw-ip-runtime")]
        let publication = self.stop_device_publication(Some(config), deadline).await?;
        self.host
            .components()
            .discard_device_candidate(config, deadline)
            .await
            .map_err(|error| zero_engine::EngineError::Io(std::io::Error::other(error)))?;
        #[cfg(feature = "raw-ip-runtime")]
        {
            self.devices.cleanup_discarded_resources(config).await?;
            if let Some(publication) = publication {
                self.clear_device_publication(&publication);
            }
        }
        Ok(())
    }
    pub(crate) fn validate_runtime_candidate(
        &self,
        config: &RuntimeConfig,
    ) -> Result<(), zero_engine::EngineError> {
        self.host
            .validate_probe_candidate(config)
            .map_err(|error| zero_engine::EngineError::Io(std::io::Error::other(error)))?;
        self.registry.validate_runtime_candidate(config)
    }
    pub(crate) fn validate_components(
        &self,
        config: Arc<RuntimeConfig>,
    ) -> Result<(), zero_engine::EngineError> {
        self.validate_runtime_candidate(&config)?;
        // Initial accepted assembly validates the same cold device union as
        // startup. Ordinary service readers never create a second pass.
        self.prepare_device_components(config)
            .map(|_| ())
            .map_err(|error| zero_engine::EngineError::Io(std::io::Error::other(retained(error))))
    }
}

#[cfg(all(test, feature = "raw-ip-runtime"))]
#[path = "component/tests.rs"]
mod tests;
