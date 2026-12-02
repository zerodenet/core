//! A primary outbound aliases its already prepared canonical peer graph.
use super::*;
use zero_platform_tokio::contract::{
    component::{
        BuildContext, ComponentFactory, ComponentInstance, ComponentRoles, ComponentSpec,
        ResourceOwner, RoleKind,
    },
    lifecycle::{erase_lifecycle, BuildError, CloseReport, ResourceLifecycle},
    ChannelError, Impact, Reason, Stage,
};
pub(crate) struct LinkedOutboundFactory;
pub(crate) struct LinkedOutboundOptions {
    graph: super::carrier::Graph,
    spec: ComponentSpec,
    dependency: ComponentId,
}
impl LinkedOutboundOptions {
    pub(in crate::adapters::wireguard::lifecycle) fn standalone(
        graph: Arc<super::super::standalone::StandaloneStackOptions>,
    ) -> Result<Self, ChannelError> {
        let dependency = *graph
            .resource
            .get()
            .ok_or_else(|| error(Reason::StalePlan))?;
        Ok(Self {
            spec: ComponentSpec {
                owner: ResourceOwner::Component,
                roles: vec![RoleKind::Packet, RoleKind::Stream, RoleKind::Datagram],
                dependencies: vec![dependency],
                static_identity: graph.spec.static_identity.clone(),
                resources: vec![],
                task_limit: None,
            },
            graph: super::carrier::Graph::Standalone(graph),
            dependency,
        })
    }
}
impl WireguardAdapter {
    pub(crate) fn linked_outbound_options(
        &self,
        outbound: &OutboundConfig,
        resources: &mut crate::component::ResourcePreparation<'_>,
    ) -> Result<LinkedOutboundOptions, ChannelError> {
        if let Some(graph) = self.cold_graph(outbound.tag(), resources) {
            return self.cold_outbound_options(outbound, resources, graph);
        }
        if matches!(
            outbound.protocol,
            OutboundProtocolConfig::Wireguard {
                inbound_tag: None,
                ..
            }
        ) {
            return self.standalone_outbound_options(outbound, resources);
        }
        let OutboundProtocolConfig::Wireguard {
            inbound_tag: Some(tag),
            ..
        } = &outbound.protocol
        else {
            return Err(error(Reason::InvalidConfig));
        };
        let candidate = self
            .pending_endpoints
            .lock()
            .unwrap()
            .as_ref()
            .cloned()
            .ok_or_else(|| error(Reason::StalePlan))?;
        if !resources
            .candidate()
            .is_some_and(|config| candidate.candidate_matches(config))
        {
            return Err(error(Reason::StalePlan));
        }
        let graph = candidate
            .get(tag)
            .and_then(|pending| pending.actual_graph())
            .ok_or_else(|| error(Reason::StalePlan))?;
        let dependency = *graph
            .resource
            .get()
            .ok_or_else(|| error(Reason::StalePlan))?;
        if !resources.resources().any(|entry| {
            entry.component() == dependency
                && entry.recipe().spec().static_identity == graph.spec.static_identity
        }) {
            return Err(error(Reason::StalePlan));
        }
        LinkedOutboundOptions::linked(graph, outbound, dependency)
    }
}
impl ComponentFactory for LinkedOutboundFactory {
    type Options = LinkedOutboundOptions;
    fn describe(&self, options: &Self::Options) -> ComponentSpec {
        options.spec.clone()
    }
    fn build(
        &self,
        options: Arc<Self::Options>,
        context: BuildContext,
    ) -> Result<ComponentInstance, BuildError> {
        if context.dependencies.len() != 1 || context.dependency(options.dependency).is_none() {
            return Err(error(Reason::StalePlan));
        }
        let carrier = match &options.graph {
            super::carrier::Graph::Linked(graph) => &graph.carrier,
            super::carrier::Graph::Standalone(graph) => &graph.carrier,
        }
        .get()
        .and_then(super::carrier::WeakCarrier::upgrade)
        .ok_or_else(|| error(Reason::Revoked))?;
        Ok(ComponentInstance {
            roles: ComponentRoles {
                stream: Some(carrier.clone()),
                datagram: Some(carrier.clone()),
                packet: Some(carrier),
                ..Default::default()
            },
            lifecycle: erase_lifecycle(Alias),
        })
    }
}
struct Alias;
impl ResourceLifecycle for Alias {
    async fn start(&mut self, _: tokio::time::Instant) -> Result<(), BuildError> {
        Ok(())
    }
    fn revoke(&self, _: zero_platform_tokio::contract::CloseReason) {}
    async fn shutdown(&mut self, _: tokio::time::Instant) -> Result<CloseReport, BuildError> {
        Ok(CloseReport::default())
    }
}
fn error(reason: Reason) -> ChannelError {
    ChannelError::new(Stage::Prepare, reason, Impact::Component)
}

impl WireguardAdapter {
    /// Exact staged graph IDs for host Source-origin projection. The source
    /// remains the original inbound owner; this only exposes its declared
    /// canonical consumer resource in the same cold preparation pass.
    pub(crate) fn packet_source_resources(
        &self,
        config: &zero_config::RuntimeConfig,
    ) -> Result<Vec<(String, ComponentId)>, EngineError> {
        let current = self.pending_endpoints.lock().unwrap().clone();
        let Some(candidate) = current else {
            return Ok(Vec::new());
        };
        if !candidate.candidate_matches(config) {
            return Err(invalid(
                "packet source mapping belongs to another candidate",
            ));
        }
        candidate
            .iter()
            .filter(|(tag, _)| config.outbounds.iter().any(|outbound| matches!(
                &outbound.protocol,
                OutboundProtocolConfig::Wireguard { inbound_tag:Some(inbound),.. } if inbound.as_str()==tag.as_str()
            )))
            .filter(|(_, pending)| pending.actual_graph().is_some())
            .map(|(tag, pending)| {
                let graph = pending
                    .actual_graph()
                    .ok_or_else(|| invalid("packet source graph actual owner was released"))?;
                let resource =
                    graph.resource.get().copied().ok_or_else(|| {
                        invalid("packet source graph is not in this host cold pass")
                    })?;
                Ok((tag.clone(), resource))
            })
            .collect()
    }
}

#[cfg(test)]
impl WireguardAdapter {
    pub(crate) fn test_standard_source_origins(
        &self,
        config: &zero_config::RuntimeConfig,
    ) -> Vec<zero_platform_tokio::controlled_carrier::CarrierOrigin> {
        let (links, roots) = {
            let active = self.active.lock().unwrap();
            let links = active.linked_endpoints.clone();
            let roots = active
                .profiles
                .iter()
                .filter_map(|(tag, profile)| {
                    profile
                        .graph
                        .as_ref()
                        .and_then(|graph| graph.upgrade())
                        .map(|root| (tag.clone(), root))
                })
                .collect::<std::collections::HashMap<_, _>>();
            (links, roots)
        };
        let mut originals = Vec::new();
        for outbound in &config.outbounds {
            match &outbound.protocol {
                OutboundProtocolConfig::Wireguard {
                    inbound_tag: Some(tag),
                    ..
                } => {
                    if let Some(origin) = links
                        .get(tag)
                        .and_then(|link| link.owned_resources())
                        .and_then(|resources| resources.test_actual_graph())
                        .and_then(|root| root.test_actual_origin())
                    {
                        originals.push(origin);
                    }
                }
                OutboundProtocolConfig::Wireguard {
                    inbound_tag: None, ..
                } => {
                    if let Some(root) = roots.get(&outbound.tag) {
                        for peer in 0..root.peers.len() {
                            if let Ok(origin) = root.carrier_origin(peer) {
                                if !originals.iter().any(|actual| origin.same_original(actual)) {
                                    originals.push(origin);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        originals
    }
}

impl WireguardAdapter {
    /// Decode only this built-in typed alias after the actual recovery root
    /// was prepared. Never mutate a retired Options or revive its taken stacks.
    pub(crate) fn device_alias_recipe(
        &self,
        input: &OutboundConfig,
        resources: &mut crate::component::ResourcePreparation<'_>,
    ) -> Result<crate::component::ComponentRecipe, ChannelError> {
        let options = self.linked_outbound_options(input, resources)?;
        Ok(crate::component::ComponentRecipe::from_validated(
            Arc::new(LinkedOutboundFactory),
            Arc::new(options),
        ))
    }
}

impl LinkedOutboundOptions {
    fn linked(
        graph: Arc<super::component::LinkedStackOptions>,
        outbound: &OutboundConfig,
        dependency: ComponentId,
    ) -> Result<Self, ChannelError> {
        use sha2::{Digest, Sha256};
        let mut identity = Sha256::new();
        identity.update(b"zero.wireguard.linked.alias.v1");
        identity.update(graph.spec.static_identity.as_ref());
        for encoded in [
            serde_json::to_vec(&outbound.tag),
            serde_json::to_vec(&outbound.protocol),
            serde_json::to_vec(&outbound.dial),
            serde_json::to_vec(&outbound.udp),
        ] {
            let encoded =
                encoded.map_err(|source| error(Reason::InvalidConfig).with_source(source))?;
            identity.update((encoded.len() as u64).to_le_bytes());
            identity.update(encoded);
        }
        Ok(Self {
            graph: super::carrier::Graph::Linked(graph),
            dependency,
            spec: ComponentSpec {
                owner: ResourceOwner::Component,
                roles: vec![RoleKind::Packet, RoleKind::Stream, RoleKind::Datagram],
                dependencies: vec![dependency],
                static_identity: identity.finalize().to_vec().into(),
                resources: vec![],
                task_limit: None,
            },
        })
    }
}
impl WireguardAdapter {
    fn cold_outbound_options(
        &self,
        outbound: &OutboundConfig,
        resources: &crate::component::ResourcePreparation<'_>,
        graph: super::carrier::Graph,
    ) -> Result<LinkedOutboundOptions, ChannelError> {
        let (id, spec) = match &graph {
            super::carrier::Graph::Linked(root) => (root.resource_id(), root.spec.clone()),
            super::carrier::Graph::Standalone(root) => {
                (root.resource.get().copied(), root.spec.clone())
            }
        };
        let id = id.ok_or_else(|| error(Reason::StalePlan))?;
        if !resources
            .resources()
            .any(|entry| entry.component() == id && entry.recipe().spec() == &spec)
        {
            return Err(error(Reason::StalePlan));
        }
        match graph {
            super::carrier::Graph::Linked(root) => {
                LinkedOutboundOptions::linked(root, outbound, id)
            }
            super::carrier::Graph::Standalone(root) => LinkedOutboundOptions::standalone(root),
        }
    }
}
