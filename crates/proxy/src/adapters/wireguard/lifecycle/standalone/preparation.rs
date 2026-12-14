//! The same cold namespace and candidate own exactly the root selected by Host.
use super::*;
#[derive(Clone)]
pub(in crate::adapters::wireguard::lifecycle) struct Candidate {
    pub(in crate::adapters::wireguard::lifecycle) root: Arc<StandaloneStackOptions>,
    owned: bool,
}
impl Candidate {
    pub(in crate::adapters::wireguard::lifecycle) fn owns_candidate_originals(&self) -> bool {
        self.owned
    }
    pub(in crate::adapters::wireguard::lifecycle) fn revoke(&self) {
        if self.owned {
            self.root.revoke();
        }
    }
    pub(in crate::adapters::wireguard::lifecycle) fn needs_cleanup(&self) -> bool {
        self.owned && self.root.needs_cleanup()
    }
}
impl WireguardAdapter {
    #[expect(
        clippy::too_many_arguments,
        reason = "original generation, caller, native and budget inputs remain explicitly bound"
    )]
    pub(in crate::adapters::wireguard::lifecycle) fn prepare_standalone_resources(
        &self,
        config: &Arc<zero_config::RuntimeConfig>,
        resources: &mut crate::component::ResourcePreparation<'_>,
        effective_generation: NetworkGeneration,
        current_generation: NetworkGeneration,
        network: &Arc<crate::component::background::BackgroundNetwork>,
        options: &RawIpStackOptions,
        registry: &crate::protocol_registry::ProtocolRegistry,
        materials: &mut super::super::recipe::outer::OuterMaterials,
        only: Option<&str>,
    ) -> Result<
        (
            HashMap<String, Candidate>,
            std::collections::BTreeSet<ComponentId>,
        ),
        EngineError,
    > {
        let mut roots = HashMap::new();
        let mut deferred = std::collections::BTreeSet::new();
        let admission = zero_engine::EndpointAdmission::from_config(config);
        for outbound in config
            .outbounds
            .iter()
            .filter(|outbound| only.is_none_or(|tag| outbound.tag() == tag))
        {
            if !matches!(
                outbound.protocol,
                OutboundProtocolConfig::Wireguard {
                    inbound_tag: None,
                    ..
                }
            ) {
                continue;
            }
            if resources.named_component(&outbound.tag).is_none() {
                continue;
            }
            if !super::super::source_selection::outer_members_selected(outbound, config, |member| {
                resources.named_component(&member.tag).is_some()
            }) {
                continue;
            }
            let outer = super::super::recipe::outer::OuterPathRecipe::prepare(
                outbound,
                resources,
                registry,
                config,
                Some(network),
                materials,
            )?;
            if matches!(
                &outbound.protocol,
                OutboundProtocolConfig::Wireguard {
                    outer_udp_proxy: Some(_),
                    ..
                }
            ) && outer.is_none()
            {
                return Err(invalid(
                    "selected WireGuard Source lost its declared outer path",
                ));
            }
            let plan = Arc::new(WireguardRawIpPlan::from_protocol(&outbound.protocol)?);
            let protocol = super::super::super::protocol_identity(&outbound.protocol)
                .ok_or_else(|| invalid("standalone protocol identity is unavailable"))?;
            let device_identity = options.identity(match &outer {
                Some(outer) => outer.device_identity(config, protocol)?,
                None => protocol,
            });
            let mut dependencies = if (0..plan.peer_count()).any(|peer| {
                plan.peer_endpoint(peer)
                    .is_some_and(|(host, _)| host.parse::<IpAddr>().is_err())
            }) {
                vec![
                    crate::component::native_dns::prepare_node(resources, network.clone())
                        .map_err(std::io::Error::other)?,
                ]
            } else {
                Vec::new()
            };
            if let Some(outer) = &outer {
                for (id, _) in outer.dependencies(resources) {
                    if !dependencies.contains(&id) {
                        dependencies.push(id);
                    }
                }
            }
            let actual = dependencies
                .iter()
                .map(|id| resources.reusable_resource_instance(*id))
                .collect::<Option<Vec<_>>>();
            let fresh = Arc::new(StandaloneStackOptions::new(
                outbound,
                plan.clone(),
                options.clone(),
                effective_generation,
                dependencies.clone(),
                plan.peer_count(),
                outer.clone(),
                device_identity,
            )?);
            let staged = pending_map::PendingEndpoints::staged(&self.pending_endpoints, config)
                .and_then(|candidate| {
                    candidate
                        .standalone
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .get(&outbound.tag)
                        .cloned()
                });
            let current = self
                .active
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .profiles
                .get(&outbound.tag)
                .and_then(|profile| profile.graph.as_ref())
                .and_then(WeakStandaloneGraph::upgrade)
                .map(|root| Candidate { root, owned: false });
            let reused = staged.or(current).filter(|candidate| {
                candidate.root.spec == fresh.spec
                    && (!candidate.owned
                        || candidate.root.binding.network_generation == current_generation)
                    && actual
                        .as_ref()
                        .is_some_and(|actual| candidate.root.reusable_in(resources, actual))
            });
            let (candidate, fresh, applied_generation) = match reused {
                Some(current) => (current, false, effective_generation),
                None if !admission.device_enabled(&outbound.tag) => (
                    Candidate {
                        root: Arc::new(StandaloneStackOptions::new(
                            outbound,
                            plan,
                            options.clone(),
                            current_generation,
                            dependencies,
                            0,
                            outer.clone(),
                            device_identity,
                        )?),
                        owned: true,
                    },
                    true,
                    current_generation,
                ),
                None => {
                    let root = if effective_generation == current_generation {
                        fresh
                    } else {
                        let peer_count = plan.peer_count();
                        Arc::new(StandaloneStackOptions::new(
                            outbound,
                            plan,
                            options.clone(),
                            current_generation,
                            dependencies,
                            peer_count,
                            outer.clone(),
                            device_identity,
                        )?)
                    };
                    (Candidate { root, owned: true }, true, current_generation)
                }
            };
            let mut recipe = crate::component::ComponentRecipe::from_validated(
                Arc::new(component::Factory),
                candidate.root.clone(),
            );
            for index in 0..candidate.root.peers.len() {
                if candidate.root.outer.is_some() {
                    break;
                }
                recipe = recipe
                    .with_native_datagram_binding(
                        index * 2,
                        network.egress.clone(),
                        outbound.dial.to_policy(),
                        applied_generation,
                    )
                    .map_err(std::io::Error::other)?;
            }
            let id = resources
                .prepare_component_recipe(NAMESPACE, recipe)
                .map_err(std::io::Error::other)?;
            if candidate.root.resource.get_or_init(|| id) != &id {
                return Err(invalid(
                    "same standalone root was assigned a different actual resource",
                ));
            }
            if fresh {
                resources
                    .require_fresh_resource(id)
                    .map_err(std::io::Error::other)?;
            }
            deferred.insert(id);
            roots.insert(outbound.tag.clone(), candidate);
        }
        Ok((roots, deferred))
    }
    pub(in crate::adapters::wireguard::lifecycle) fn standalone_outbound_options(
        &self,
        outbound: &OutboundConfig,
        resources: &mut crate::component::ResourcePreparation<'_>,
    ) -> Result<super::super::recipe::alias::LinkedOutboundOptions, ChannelError> {
        let candidate = pending_map::PendingEndpoints::staged(
            &self.pending_endpoints,
            resources
                .candidate()
                .ok_or_else(|| error(Stage::Prepare, Reason::StalePlan))?,
        )
        .ok_or_else(|| error(Stage::Prepare, Reason::StalePlan))?;
        let root = candidate
            .standalone
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&outbound.tag)
            .map(|candidate| candidate.root.clone())
            .ok_or_else(|| error(Stage::Prepare, Reason::StalePlan))?;
        let dependency = *root
            .resource
            .get()
            .ok_or_else(|| error(Stage::Prepare, Reason::StalePlan))?;
        if !resources
            .resources()
            .any(|entry| entry.component() == dependency && entry.recipe().spec() == &root.spec)
        {
            return Err(error(Stage::Prepare, Reason::StalePlan));
        }
        super::super::recipe::alias::LinkedOutboundOptions::standalone(root)
    }
}
