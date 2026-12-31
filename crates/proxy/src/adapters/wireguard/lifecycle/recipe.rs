//! Cold linked-client recipe. Only BuildNew may resolve or register originals.
pub(crate) mod alias;
mod assembly;
pub(super) mod carrier;
pub(super) mod component;
mod invocation;
pub(super) mod outer;
pub(super) mod retained;
use super::{inbound, invalid, PendingLinkedEndpoint, WireguardAdapter, WireguardRawIpPlan};
use crate::{
    protocol_registry::UpstreamConnectServices,
    runtime::raw_ip::{EndpointStackRecipe, RawIpStackOptions},
};
use component::{LinkedStackFactory, LinkedStackOptions};
pub(super) use invocation::{LinkedBuildContext, LinkedInvocation};
use std::sync::Arc;
use zero_config::{InboundConfig, OutboundConfig, OutboundProtocolConfig};
use zero_core::component::{ComponentId, ComponentInstanceId, NetworkGeneration};
use zero_engine::EngineError;
use zero_platform_tokio::contract::network::UpstreamBinding;
#[cfg(test)]
use zero_platform_tokio::contract::scope::TaskRegistrar;

pub(super) const SHARED_NAMESPACE: &str = "actual.assembly.wireguard.linked.peers";
mod pending_owner;
use pending_owner::PendingOwnerLookup;

pub(super) struct LinkedRecipeSettings {
    pub(super) identity: [u8; 32],
    pub(super) network_generation: NetworkGeneration,
    pub(super) stacks: Vec<RawIpStackOptions>,
    pub(super) outer: Option<outer::OuterPathRecipe>,
    /// Actual host cold-pass evidence; None requires a new immutable graph.
    pub(super) dependencies: Vec<(ComponentId, Option<ComponentInstanceId>)>,
}
pub(super) struct LinkedEndpointRecipe {
    tag: String,
    map: std::sync::Weak<dyn PendingOwnerLookup>,
    pending: Arc<PendingLinkedEndpoint>,
    identity: [u8; 32],
    binding: UpstreamBinding,
    plan: Arc<WireguardRawIpPlan>,
    stacks: Vec<EndpointStackRecipe>,
    outer: Option<outer::OuterPathRecipe>,
    io: inbound::EndpointIoRecipe,
    static_identity: Arc<[u8]>,
    source_total_limit: Option<(usize, usize, usize)>,
    source_worker_limit: Option<usize>,
    source_work_limits: Option<[usize; 4]>,
    reuse: Option<std::sync::Weak<LinkedStackOptions>>,
    dependencies: Vec<ComponentId>,
}
impl LinkedEndpointRecipe {
    /// No DNS, native handle, task registration or old receiver take occurs.
    /// Outer proxy carriers are retained by the actual Source's registered
    /// wire and complete per-attempt cleanup book, including reconnects.
    #[cfg(test)]
    pub(super) fn prepare(
        adapter: &WireguardAdapter,
        outbound: &OutboundConfig,
        inbound: &InboundConfig,
        plan: Arc<WireguardRawIpPlan>,
        settings: LinkedRecipeSettings,
    ) -> Result<Self, EngineError> {
        Self::prepare_inner(adapter, outbound, inbound, plan, settings, None)
    }
    pub(super) fn prepare_with_resources(
        adapter: &WireguardAdapter,
        outbound: &OutboundConfig,
        inbound: &InboundConfig,
        plan: Arc<WireguardRawIpPlan>,
        settings: LinkedRecipeSettings,
        resources: &crate::component::ResourcePreparation<'_>,
    ) -> Result<Self, EngineError> {
        Self::prepare_inner(adapter, outbound, inbound, plan, settings, Some(resources))
    }
    fn prepare_inner(
        adapter: &WireguardAdapter,
        outbound: &OutboundConfig,
        inbound: &InboundConfig,
        plan: Arc<WireguardRawIpPlan>,
        settings: LinkedRecipeSettings,
        resources: Option<&crate::component::ResourcePreparation<'_>>,
    ) -> Result<Self, EngineError> {
        match &outbound.protocol {
            OutboundProtocolConfig::Wireguard {
                inbound_tag: Some(tag),
                outer_udp_proxy,
                ..
            } if tag == &inbound.tag
                && outer_udp_proxy.as_deref()
                    == settings.outer.as_ref().map(|outer| outer.tag.as_str()) => {}
            _ => {
                return Err(invalid(
                    "cold linked recipe requires its actual declared linked WireGuard outbound",
                ));
            }
        }
        if !settings.stacks.is_empty() && settings.stacks.len() != plan.peer_count() {
            return Err(invalid(
                "linked client stack declaration differs from its configured peers",
            ));
        }
        // Only the digest leaves this cold conversion, never the configuration
        // document, private keys, or a historical Engine/config owner.
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        hash.update(b"zero.wireguard.linked.graph.v1");
        for bytes in [
            serde_json::to_vec(&outbound.tag),
            serde_json::to_vec(&outbound.protocol),
            serde_json::to_vec(&outbound.dial),
            serde_json::to_vec(&outbound.udp),
            serde_json::to_vec(&inbound.tag),
            serde_json::to_vec(&inbound.protocol),
            serde_json::to_vec(&inbound.listen),
        ] {
            let bytes = bytes.map_err(|source| EngineError::Io(std::io::Error::other(source)))?;
            hash.update((bytes.len() as u64).to_le_bytes());
            hash.update(bytes);
        }
        if let Some(outer) = &settings.outer {
            outer.hash(&mut hash);
        }
        let source_work_limits = resources
            .and_then(|actual| actual.candidate())
            .map(|candidate| {
                crate::runtime::inbound_operation::raw_ip::RawIpSourceLimits::from_runtime(
                    &candidate.runtime,
                )
            })
            .transpose()
            .map_err(std::io::Error::other)?
            .map(|limits| limits.wire_values());
        if let Some(limits) = source_work_limits {
            for value in limits {
                hash.update((value as u64).to_le_bytes());
            }
        }
        hash.update(settings.identity);
        // Direct linked WireGuard selects egress per datagram at syscall time
        // and refreshes peer endpoints/handshakes in-place without rebuilding
        // virtual stacks. Outer-proxied WG still tracks network generation so
        // its proxy carrier graph rebuilds.
        if settings.outer.is_some() {
            hash.update(settings.network_generation.0.to_le_bytes());
        }
        hash.update((settings.stacks.len() as u64).to_le_bytes());
        for options in &settings.stacks {
            hash.update(options.identity(settings.identity));
        }
        for (dependency, _) in &settings.dependencies {
            hash.update(dependency.0.to_le_bytes());
        }
        let reusable_dependencies = settings
            .dependencies
            .iter()
            .map(|(_, actual)| *actual)
            .collect::<Option<Vec<_>>>();
        let static_identity: Arc<[u8]> = Arc::from(hash.finalize().to_vec());
        let staged = adapter
            .pending_endpoints
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|entries| entries.get(&inbound.tag))
            .cloned();
        let reused = staged
            .and_then(|pending| pending.graph_for(&static_identity))
            .or_else(|| {
                adapter
                    .active
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .linked_endpoints
                    .get(&inbound.tag)
                    .and_then(|link| PendingLinkedEndpoint::from_ready(link.clone()).ok())
                    .and_then(|pending| pending.graph_for(&static_identity))
            })
            .filter(|graph| {
                reusable_dependencies
                    .as_ref()
                    .is_some_and(|dependencies| graph.matches_dependencies(dependencies))
                    && resources.is_none_or(|resources| graph.reusable_in(resources))
            });
        let pending = match &reused {
            Some(graph) => match graph.pending.ready() {
                Some(link) => Arc::new(PendingLinkedEndpoint::from_ready(link)?),
                None => graph.pending.clone(),
            },
            None => Arc::new(PendingLinkedEndpoint::with_peer_layout(
                inbound.listen.clone(),
                adapter.passive_inbound_live(inbound)?,
                // Own only the actual declared client stacks. An inbound-only
                // endpoint still has native crypto peers in its Source, while
                // this canonical outbound graph legitimately has zero stacks.
                settings.stacks.len(),
                // The actual Source declares configured crypto peers even
                // when no virtual client stack is enabled. This is a layout
                // bound, never a parallel native-carrier owner.
                plan.peer_count(),
            )?),
        };
        let reuse = reused.as_ref().map(Arc::downgrade);
        let io = adapter
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .linked_endpoints
            .get(&inbound.tag)
            .filter(|link| {
                // An outer-backed Source names this graph generation in its
                // dependencies. Its replacement must start with its own peer
                // view, while the old view remains available for rollback.
                (settings.outer.is_none() || reuse.is_some())
                    && link.listen == inbound.listen
                    && Arc::ptr_eq(&link.live, &pending.live())
            })
            .map(|link| inbound::EndpointIoRecipe::retained(link))
            .unwrap_or_else(inbound::EndpointIoRecipe::new);
        let endpoint = io.sender.subscribe();
        let stacks = settings
            .stacks
            .into_iter()
            .enumerate()
            .map(|(peer, options)| {
                EndpointStackRecipe::prepare_checked(
                    plan.local_addresses(),
                    plan.mtu(),
                    peer,
                    endpoint.clone(),
                    options,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            tag: inbound.tag.clone(),
            map: {
                let original: Arc<dyn PendingOwnerLookup> = adapter.pending_endpoints.clone();
                Arc::downgrade(&original)
            },
            pending,
            identity: settings.identity,
            binding: UpstreamBinding {
                prefix: Vec::new(),
                dial: outbound.dial.to_policy(),
                network_generation: settings.network_generation,
            },
            plan,
            stacks,
            outer: settings.outer,
            io,
            static_identity,
            source_total_limit: resources.and_then(|resources| resources.candidate()).map(
                |candidate| {
                    (
                        candidate.runtime.effective_carrier_max_total_originals(),
                        candidate
                            .runtime
                            .effective_carrier_reserved_critical_originals(),
                        candidate.runtime.effective_carrier_fair_rebalance_rounds(),
                    )
                },
            ),
            source_work_limits,
            source_worker_limit: resources
                .and_then(|resources| resources.candidate())
                .map(|candidate| candidate.runtime.effective_component_total_max_tasks()),
            reuse,
            dependencies: settings
                .dependencies
                .into_iter()
                .map(|(id, _)| id)
                .collect(),
        })
    }
    /// The host grants the actual declared stack workers, never an invented
    /// aggregate wrapper or a second runtime. None declares no stack tasks.
    pub(super) fn task_limit(&self) -> Result<Option<std::num::NonZeroUsize>, EngineError> {
        self.stacks
            .len()
            .checked_mul(crate::runtime::raw_ip::EndpointStackOwner::TASK_LIMIT)
            .map(std::num::NonZeroUsize::new)
            .ok_or_else(|| invalid("linked worker declaration overflow"))
    }
    pub(super) fn pending(&self) -> Arc<PendingLinkedEndpoint> {
        self.pending.clone()
    }
    pub(super) fn binding(&self) -> UpstreamBinding {
        self.binding.clone()
    }
    fn check_staged(&self) -> Result<(), EngineError> {
        let map = self
            .map
            .upgrade()
            .ok_or_else(|| invalid("linked candidate actual owner was released"))?;
        map.check_owner(&self.tag, &self.pending)
    }
    fn check_owner(
        owner: &super::super::PendingEndpointMapState,
        tag: &str,
        pending: &Arc<PendingLinkedEndpoint>,
    ) -> Result<(), EngineError> {
        let map = owner.lock().unwrap_or_else(|error| error.into_inner());
        if !map
            .as_ref()
            .and_then(|map| map.get(tag))
            .is_some_and(|candidate| {
                Arc::ptr_eq(candidate, pending) || candidate.same_resources(pending)
            })
        {
            return Err(invalid(
                "linked resource owner was not installed in this actual candidate",
            ));
        }
        if !pending.is_usable() {
            return Err(invalid("linked candidate resource owner is retired"));
        }
        Ok(())
    }
    /// Fixtures use the same actual graph; production can enter only through
    /// its canonical ComponentFactory and the same slot's BuildContext.tasks.
    #[cfg(test)]
    pub(super) async fn start(
        self,
        upstream: &UpstreamConnectServices,
        registrar: &TaskRegistrar,
        demand: LinkedBuildContext,
        source_memory: zero_tun::packet_memory::PacketMemoryView,
    ) -> Result<Arc<inbound::LinkedEndpoint>, EngineError> {
        let (graph, invocation) = self.into_parts()?;
        graph.bind(registrar.downgrade())?;
        graph.install_source_memory(source_memory)?;
        let resolved = invocation.resolve(upstream, demand).await?;
        graph.start_graph()?;
        resolved.install(None)
    }
}
#[cfg(test)]
mod tests;
