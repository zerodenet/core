//! Production linked graph recipes and invocations in the actual candidate map.
use super::*;
mod cold;
mod install;
mod linked;
mod materials;
mod memory;
mod resolve;
use super::{
    pending_map::PendingEntries,
    recipe::{LinkedEndpointRecipe, LinkedRecipeSettings},
};
pub(in crate::adapters::wireguard) use cold::ColdGraphs;
use std::collections::BTreeSet;
use zero_core::component::{ComponentId, NetworkGeneration};

impl WireguardAdapter {
    pub(crate) fn active_network_generation(&self, outbound: &OutboundConfig) -> Option<u64> {
        let active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        match &outbound.protocol {
            OutboundProtocolConfig::Wireguard {
                inbound_tag: Some(inbound_tag),
                ..
            } => active.linked_endpoints.get(inbound_tag).map(|link| {
                link.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .generation
            }),
            OutboundProtocolConfig::Wireguard {
                inbound_tag: None, ..
            } => active
                .profiles
                .get(&outbound.tag)
                .and_then(|profile| profile.graph.as_ref())
                .and_then(super::WeakStandaloneGraph::upgrade)
                .map(|root| root.active_network_generation()),
            _ => None,
        }
    }

    /// Rebind direct WireGuard endpoints (`outer_udp_proxy: None`) in-place for
    /// `target_generation` without tearing down virtual TCP/UDP stacks or
    /// running `ComponentCatalog` replacement.
    pub(crate) async fn rebind_direct_endpoints(
        &self,
        config: &zero_config::RuntimeConfig,
        upstream: &crate::protocol_registry::UpstreamConnectServices,
        target_generation: u64,
        deadline: tokio::time::Instant,
    ) -> Vec<(String, Result<(), EngineError>)> {
        let admission = zero_engine::EndpointAdmission::from_config(config);
        let mut results = Vec::new();
        for outbound in &config.outbounds {
            if !admission.device_enabled(&outbound.tag) {
                continue;
            }
            match &outbound.protocol {
                OutboundProtocolConfig::Wireguard {
                    inbound_tag: None,
                    outer_udp_proxy: None,
                    ..
                } => {
                    let root = {
                        let active = self.active.lock().unwrap_or_else(|e| e.into_inner());
                        active
                            .profiles
                            .get(&outbound.tag)
                            .and_then(|profile| profile.graph.as_ref())
                            .and_then(super::WeakStandaloneGraph::upgrade)
                    };
                    let Some(root) = root else {
                        continue;
                    };
                    if root.active_network_generation() == target_generation {
                        continue;
                    }
                    let outcome = root
                        .rebind_network(upstream, target_generation, deadline)
                        .await;
                    if outcome.is_ok() {
                        self.pool
                            .update_egress_generation(&outbound.tag, target_generation);
                    }
                    results.push((outbound.tag.clone(), outcome));
                }
                OutboundProtocolConfig::Wireguard {
                    inbound_tag: Some(inbound_tag),
                    outer_udp_proxy: None,
                    ..
                } => {
                    let link = {
                        let active = self.active.lock().unwrap_or_else(|e| e.into_inner());
                        active.linked_endpoints.get(inbound_tag).cloned()
                    };
                    let Some(link) = link else {
                        continue;
                    };
                    let (current_gen, usable) = {
                        let state = link.state.lock().unwrap_or_else(|e| e.into_inner());
                        (
                            state.generation,
                            state.devices.iter().all(|device| device.is_usable()),
                        )
                    };
                    if !usable {
                        // Retired/faulted linked graph must recover via the
                        // component catalog rather than in-place refresh.
                        continue;
                    }
                    if current_gen == target_generation {
                        continue;
                    }
                    let outcome = async {
                        let plan = WireguardRawIpPlan::from_protocol(&outbound.protocol)?;
                        let mut resolved = Vec::with_capacity(plan.peer_count());
                        for peer in 0..plan.peer_count() {
                            let Some((host, port)) = plan.peer_endpoint(peer) else {
                                resolved.push(None);
                                continue;
                            };
                            let address = match host.parse::<std::net::IpAddr>() {
                                Ok(std::net::IpAddr::V4(ip)) => {
                                    zero_core::Address::Ipv4(ip.octets())
                                }
                                Ok(std::net::IpAddr::V6(ip)) => {
                                    zero_core::Address::Ipv6(ip.octets())
                                }
                                Err(_) => zero_core::Address::Domain(host.to_owned()),
                            };
                            let addr = tokio::time::timeout_at(
                                deadline,
                                upstream.resolve_node_address(
                                    &address,
                                    port,
                                    "WireGuard peer endpoint",
                                ),
                            )
                            .await
                            .map_err(std::io::Error::other)??;
                            resolved.push(Some(addr));
                        }
                        link.refresh_network_endpoints(target_generation, resolved);
                        self.pool
                            .update_egress_generation(&outbound.tag, target_generation);
                        Ok(())
                    }
                    .await;
                    results.push((outbound.tag.clone(), outcome));
                }
                _ => {}
            }
        }
        results
    }

    /// Partition enabled outer-proxied WireGuard outbounds into independent
    /// connected clusters under `outer_udp_proxy` links, returning only clusters
    /// that require component rebuild for `target_generation`. Direct WireGuard
    /// endpoints rebind in-place via `rebind_direct_endpoints`.
    pub(crate) fn network_reconcile_clusters(
        &self,
        config: &zero_config::RuntimeConfig,
        target_generation: u64,
    ) -> Vec<Vec<String>> {
        let admission = zero_engine::EndpointAdmission::from_config(config);
        let wg_outbounds: Vec<&OutboundConfig> = config
            .outbounds
            .iter()
            .filter(|outbound| {
                matches!(
                    outbound.protocol,
                    OutboundProtocolConfig::Wireguard {
                        outer_udp_proxy: Some(_),
                        ..
                    }
                ) && admission.device_enabled(&outbound.tag)
            })
            .collect();
        if wg_outbounds.is_empty() {
            return Vec::new();
        }
        let tags: BTreeSet<&str> = wg_outbounds.iter().map(|o| o.tag()).collect();
        let mut neighbors: HashMap<&str, BTreeSet<&str>> =
            tags.iter().map(|&tag| (tag, BTreeSet::new())).collect();
        for outbound in &wg_outbounds {
            if let OutboundProtocolConfig::Wireguard {
                outer_udp_proxy: Some(outer),
                ..
            } = &outbound.protocol
            {
                let mut linked = Vec::new();
                if tags.contains(outer.as_str()) {
                    linked.push(outer.as_str());
                } else if let Some(group) = config
                    .outbound_groups
                    .iter()
                    .find(|group| group.tag == *outer)
                    .filter(|group| {
                        matches!(group.group, zero_config::OutboundGroupKind::Relay { .. })
                    })
                {
                    for member in group.group.members() {
                        if tags.contains(member.as_str()) {
                            linked.push(member.as_str());
                        }
                    }
                }
                for dep in linked {
                    if dep != outbound.tag() {
                        neighbors.entry(outbound.tag()).or_default().insert(dep);
                        neighbors.entry(dep).or_default().insert(outbound.tag());
                    }
                }
            }
        }
        let by_tag: HashMap<&str, &OutboundConfig> =
            wg_outbounds.iter().map(|o| (o.tag(), *o)).collect();
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        let mut clusters = Vec::new();
        for outbound in &wg_outbounds {
            let start = outbound.tag();
            if !visited.insert(start) {
                continue;
            }
            let mut stack = vec![start];
            let mut cluster = Vec::new();
            while let Some(node) = stack.pop() {
                cluster.push(node.to_owned());
                if let Some(adj) = neighbors.get(node) {
                    for &next in adj {
                        if visited.insert(next) {
                            stack.push(next);
                        }
                    }
                }
            }
            cluster.sort();
            let needs_reconcile = cluster.iter().any(|tag| {
                by_tag
                    .get(tag.as_str())
                    .and_then(|o| self.active_network_generation(o))
                    != Some(target_generation)
            });
            if needs_reconcile {
                clusters.push(cluster);
            }
        }
        clusters
    }

    pub(crate) async fn close_discarded_devices(&self) -> Result<(), EngineError> {
        self.pool.close_discarded().await
    }
    /// After the host drove exact discarded slots through their actual joins.
    /// Cold or borrowed wrappers can be released without revoking current work.
    pub(crate) fn release_component_resources(
        &self,
        config: &zero_config::RuntimeConfig,
    ) -> Result<(), EngineError> {
        let current = self
            .pending_endpoints
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        match current {
            Some(candidate) if candidate.candidate_matches(config) => {
                PendingEndpoints::release_closed(&self.pending_endpoints, &candidate)
            }
            Some(_) => Err(invalid(
                "device cleanup belongs to another actual candidate",
            )),
            None => Ok(()),
        }
    }
    #[cfg(test)]
    pub(crate) fn prepare_component_resources(
        &self,
        config: &Arc<zero_config::RuntimeConfig>,
        resources: &mut crate::component::ResourcePreparation<'_>,
        registry: &crate::protocol_registry::ProtocolRegistry,
        generation: Option<u64>,
        network: Option<Arc<crate::component::background::BackgroundNetwork>>,
    ) -> Result<BTreeSet<ComponentId>, EngineError> {
        self.prepare_component_resources_for_tags(
            config,
            resources,
            registry,
            generation,
            network,
            Default::default(),
            None,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "original generation, caller, native, material and cluster inputs remain explicit"
    )]
    pub(crate) fn prepare_component_resources_for_tags(
        &self,
        config: &Arc<zero_config::RuntimeConfig>,
        resources: &mut crate::component::ResourcePreparation<'_>,
        registry: &crate::protocol_registry::ProtocolRegistry,
        generation: Option<u64>,
        network: Option<Arc<crate::component::background::BackgroundNetwork>>,
        inherited: super::recipe::outer::OuterMaterials,
        target_tags: Option<&BTreeSet<String>>,
    ) -> Result<BTreeSet<ComponentId>, EngineError> {
        let admission = zero_engine::EndpointAdmission::from_config(config);
        let outbounds = config
            .outbounds
            .iter()
            .filter(|outbound| admission.device_enabled(&outbound.tag))
            .filter(|outbound| {
                matches!(
                    outbound.protocol,
                    OutboundProtocolConfig::Wireguard {
                        inbound_tag: Some(_),
                        ..
                    }
                )
            })
            .filter(|outbound| resources.named_component(&outbound.tag).is_some())
            .filter(|outbound| {
                super::source_selection::outer_members_selected(outbound, config, |member| {
                    resources.named_component(&member.tag).is_some()
                })
            })
            .collect::<Vec<_>>();
        let previous = self
            .pending_endpoints
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(previous) = previous {
            if !previous.candidate_matches(config) {
                PendingEndpoints::release_closed(&self.pending_endpoints, &previous)?;
            }
        }
        let has_standalone = config.outbounds.iter().any(|outbound| {
            matches!(
                outbound.protocol,
                OutboundProtocolConfig::Wireguard {
                    inbound_tag: None,
                    ..
                }
            ) && resources.named_component(&outbound.tag).is_some()
        });
        if outbounds.is_empty() && !has_standalone {
            return Ok(BTreeSet::new());
        }
        let generation = generation
            .ok_or_else(|| invalid("plain linked device graph requires its actual host network"))?;
        let options = crate::runtime::raw_ip::RawIpStackOptions::from_config_with_packet_root(
            &config.runtime.network.udp_receive_queue,
            self.packet_return_totals
                .get()
                .ok_or_else(|| invalid("WireGuard assembly has no original Kernel packet Root"))?
                .clone(),
        )
        .with_packet_wire_memory(
            zero_stack::packet_output::memory::PacketWireMemory::PaddedEnvelope {
                multiple: 16,
                overhead: 32,
            },
        )
        .with_packet_native_read_limits(
            config
                .runtime
                .effective_packet_native_read_total_max_frames(),
            config
                .runtime
                .effective_packet_native_read_total_max_bytes(),
        )
        .with_packet_transmit_limits(
            config.runtime.effective_packet_transmit_total_max_frames(),
            config.runtime.effective_packet_transmit_total_max_bytes(),
        )
        .with_packet_driver_metadata_limits(
            config
                .runtime
                .effective_packet_driver_metadata_total_max_allocations(),
            config
                .runtime
                .effective_packet_driver_metadata_total_max_bytes(),
        )
        .with_packet_return_rows(&config.runtime)
        .with_packet_return_limits(
            config.runtime.effective_packet_return_max_frames(),
            config.runtime.effective_packet_return_max_bytes(),
        )
        .with_packet_return_totals(
            self.packet_return_totals
                .get()
                .ok_or_else(|| invalid("WireGuard assembly has no original Kernel packet Root"))?
                .clone(),
            config.runtime.effective_packet_return_total_max_frames(),
            config.runtime.effective_packet_return_total_max_bytes(),
        );
        let mut outer_materials = self.retained_outer_materials(config)?;
        outer_materials.extend(inherited);
        // Dependency order applies to cold decoding too: an outer consumer
        // may decode only the actual already prepared WG donor graph. This
        // scoped table holds those same owners, and is cleared on every exit.
        let _cold = self.begin_cold_graphs(config)?;
        let ordered = super::source_selection::ordered_devices(config, resources)?;
        let mut standalone = HashMap::new();
        let mut deferred = BTreeSet::new();
        let mut entries = HashMap::new();
        let mut invocations = Vec::new();
        let mut prepared_generations = HashMap::new();
        let mut declared_peers = 0usize;
        for outbound in ordered {
            let effective_generation = match target_tags {
                Some(targets) if !targets.contains(outbound.tag()) => self
                    .active_network_generation(outbound)
                    .unwrap_or(generation),
                _ => generation,
            };
            if matches!(
                outbound.protocol,
                OutboundProtocolConfig::Wireguard {
                    inbound_tag: None,
                    ..
                }
            ) {
                let (roots, ids) = self.prepare_standalone_resources(
                    config,
                    resources,
                    NetworkGeneration(effective_generation),
                    NetworkGeneration(generation),
                    network.as_ref().ok_or_else(|| {
                        invalid("plain WireGuard requires its actual host network")
                    })?,
                    &options,
                    registry,
                    &mut outer_materials,
                    Some(outbound.tag()),
                )?;
                for (tag, candidate) in roots {
                    prepared_generations
                        .insert(tag.clone(), candidate.root.active_network_generation());
                    declared_peers = declared_peers
                        .checked_add(candidate.root.peers.len())
                        .ok_or_else(|| invalid("WireGuard peer bound overflow"))?;
                    self.remember_cold_graph(
                        &tag,
                        super::recipe::carrier::Graph::Standalone(candidate.root.clone()),
                    )?;
                    standalone.insert(tag, candidate);
                }
                deferred.extend(ids);
            } else {
                let recipe = self.prepare_linked_recipe(
                    outbound,
                    config,
                    resources,
                    registry,
                    effective_generation,
                    generation,
                    &network,
                    &options,
                    &mut outer_materials,
                )?;
                prepared_generations
                    .insert(outbound.tag.clone(), recipe.binding().network_generation.0);
                let tag = match &outbound.protocol {
                    OutboundProtocolConfig::Wireguard {
                        inbound_tag: Some(tag),
                        ..
                    } => tag.clone(),
                    _ => unreachable!(),
                };
                let pending = recipe.pending();
                declared_peers = declared_peers
                    .checked_add(pending.client_peer_count())
                    .ok_or_else(|| invalid("WireGuard peer bound overflow"))?;
                let ready = pending.ready().is_some();
                let (id, invocation) = recipe.into_component(resources)?;
                let graph = pending
                    .actual_graph()
                    .ok_or_else(|| invalid("prepared WG graph disappeared"))?;
                self.remember_cold_graph(
                    outbound.tag(),
                    super::recipe::carrier::Graph::Linked(graph),
                )?;
                let retained = if ready {
                    super::recipe::retained::RetainedInvocation::Installed {
                        binding: invocation.binding(),
                    }
                } else {
                    super::recipe::retained::RetainedInvocation::Prepared(Box::new(invocation))
                };
                if entries.insert(tag.clone(), pending).is_some() {
                    return Err(invalid("linked inbound has duplicate actual graph owners"));
                }
                invocations.push((tag, retained));
                deferred.insert(id);
            }
            if declared_peers > crate::runtime::raw_ip::MAX_RAW_IP_DEVICES {
                return Err(invalid(
                    "actual cold WireGuard peer union exceeds the device bound",
                ));
            }
        }
        let candidate = match PendingEndpoints::staged(&self.pending_endpoints, config) {
            Some(candidate) => candidate,
            None => PendingEndpoints::stage(
                &self.pending_endpoints,
                PendingEntries::cold(config, entries),
            )?,
        };
        let previous = {
            let actual = candidate
                .standalone
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            actual
                .iter()
                .filter(|(tag, old)| {
                    standalone
                        .get(*tag)
                        .is_none_or(|new| !Arc::ptr_eq(&old.root, &new.root))
                })
                .map(|(_, candidate)| candidate.clone())
                .collect::<Vec<_>>()
        };
        for previous in &previous {
            previous.revoke();
            if previous.needs_cleanup() {
                return Err(invalid(
                    "previous standalone candidate retains its actual originals",
                ));
            }
        }
        // The actual host's cold pass is serial. No original/waker callback
        // runs while the candidate metadata lock is held.
        let retired = {
            let mut actual = candidate
                .standalone
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            std::mem::replace(&mut *actual, standalone)
        };
        drop(retired);
        for (tag, invocation) in invocations {
            candidate
                .invocations
                .try_lock()
                .map_err(std::io::Error::other)?
                .entry(tag)
                .or_insert(invocation);
        }
        for (tag, outbound_generation) in prepared_generations {
            candidate.record_generation(tag, outbound_generation);
        }
        Ok(deferred)
    }
}

#[cfg(test)]
mod tests;
