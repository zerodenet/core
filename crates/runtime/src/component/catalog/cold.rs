//! One cold union pass; activation requires original provider close evidence.
pub(in crate::component) mod lifecycle;
use super::*;
use crate::component::{ResourcePreparation, SharedResourceIdentities};
use std::collections::BTreeSet;
use zero_config::OutboundProtocolConfig;
use zero_core::component::ResourceGeneration;
use zero_platform_tokio::contract::component::RoleKind;

/// A routing or DNS H2 capacity edit keeps material from the same source.
/// A fresh apply with identical settings can still refresh files at the same path.
fn retains_file_material(previous: &RuntimeConfig, candidate: &RuntimeConfig) -> bool {
    let RuntimeConfig {
        schema_version,
        hosts,
        endpoints,
        inbounds,
        outbounds,
        outbound_groups,
        runtime,
        mode,
        route,
        api,
        source_dir,
    } = candidate;
    let same_file_inputs = previous.schema_version == *schema_version
        && previous.endpoints == *endpoints
        && previous.inbounds == *inbounds
        && previous.outbounds == *outbounds
        && previous.mode == *mode
        && previous.api == *api
        && previous.source_dir == *source_dir;
    if !same_file_inputs {
        return false;
    }
    let routing_or_hosts_changed = previous.route != *route
        || previous.outbound_groups != *outbound_groups
        || previous.hosts != *hosts;
    if previous.runtime == *runtime {
        return routing_or_hosts_changed;
    }
    if routing_or_hosts_changed
        || previous.runtime.effective_native_dns_max_h2_drivers()
            == runtime.effective_native_dns_max_h2_drivers()
    {
        return false;
    }
    let mut prior_runtime = previous.runtime.clone();
    prior_runtime.native_dns_max_h2_drivers = runtime.native_dns_max_h2_drivers;
    prior_runtime == *runtime
}

impl ComponentCatalog {
    pub(super) fn prepare_plan(
        &self,
        config: &RuntimeConfig,
        previous: Option<(&Arc<RuntimeConfig>, &Arc<ComponentPlan>)>,
        issued: &BTreeMap<ComponentId, ResourceGeneration>,
    ) -> Result<ComponentPlan, ChannelError> {
        self.prepare_plan_inner(config, previous, issued, false, false, |_| {
            Ok(Default::default())
        })
    }
    pub(super) fn prepare_plan_with_devices(
        &self,
        config: &RuntimeConfig,
        previous: Option<(&Arc<RuntimeConfig>, &Arc<ComponentPlan>)>,
        issued: &BTreeMap<ComponentId, ResourceGeneration>,
        prepare: impl FnOnce(
            &mut ResourcePreparation<'_>,
        ) -> Result<std::collections::BTreeSet<ComponentId>, ChannelError>,
    ) -> Result<ComponentPlan, ChannelError> {
        self.prepare_plan_inner(config, previous, issued, true, false, prepare)
    }
    pub(super) fn prepare_restart_plan_with_devices(
        &self,
        config: &RuntimeConfig,
        previous: Option<(&Arc<RuntimeConfig>, &Arc<ComponentPlan>)>,
        issued: &BTreeMap<ComponentId, ResourceGeneration>,
        prepare: impl FnOnce(
            &mut ResourcePreparation<'_>,
        ) -> Result<std::collections::BTreeSet<ComponentId>, ChannelError>,
    ) -> Result<ComponentPlan, ChannelError> {
        self.prepare_plan_inner(config, previous, issued, true, true, prepare)
    }
    fn prepare_plan_inner(
        &self,
        config: &RuntimeConfig,
        previous: Option<(&Arc<RuntimeConfig>, &Arc<ComponentPlan>)>,
        issued: &BTreeMap<ComponentId, ResourceGeneration>,
        device_pass: bool,
        restarting: bool,
        prepare: impl FnOnce(
            &mut ResourcePreparation<'_>,
        ) -> Result<std::collections::BTreeSet<ComponentId>, ChannelError>,
    ) -> Result<ComponentPlan, ChannelError> {
        if let Some(probes) = self.probes.get().and_then(std::sync::Weak::upgrade) {
            probes.validate_limit(config.runtime.effective_diagnostic_max_operations())?;
        }
        let plan =
            self.compile_with_policy(config, previous, issued, device_pass, restarting, prepare)?;
        // Keep this before returning a plan or binding any admission. A cold
        // shared graph is not stop-old confirmation, a native grant or Ready.
        for slot in &plan.order {
            let spec = slot.recipe.spec();
            validate_executors(spec, plan.deferred_devices.contains(&slot.id))?;
        }
        self.bind_plan_ownership(&plan);
        Ok(plan)
    }

    /// Bind recovered recipes through the same actual host admission and
    /// transitive transferred-user roots as ordinary cold preparation.
    pub(super) fn bind_plan_ownership(&self, plan: &ComponentPlan) {
        let mut lifecycle_groups: BTreeMap<
            ComponentId,
            Vec<zero_core::component::ComponentInstanceId>,
        > = BTreeMap::new();
        for slot in &plan.order {
            if let Some(owner) = slot.recipe.lifecycle_owner() {
                lifecycle_groups
                    .entry(owner)
                    .or_default()
                    .push(slot.instance_id());
            }
        }
        for members in lifecycle_groups.values_mut() {
            members.sort();
        }
        let lifecycle_groups: BTreeMap<_, Arc<[_]>> = lifecycle_groups
            .into_iter()
            .map(|(id, members)| (id, members.into()))
            .collect();
        for slot in &plan.order {
            if let Some(owner) = slot.recipe.lifecycle_owner() {
                slot.bind_lifecycle_group(lifecycle_groups[&owner].clone());
            }
        }
        let mut shared: BTreeMap<
            ComponentId,
            Arc<[Arc<crate::component::instance::users::Users>]>,
        > = BTreeMap::new();
        for slot in &plan.order {
            slot.bind_original_budgets(self.original_budgets());
            slot.bind_node_dns_source(self.node_dns_source.clone());
            let actual_dependencies: Arc<[_]> = slot
                .dependency_instances()
                .iter()
                .map(|id| {
                    Arc::downgrade(
                        plan.order
                            .iter()
                            .find(|actual| actual.instance_id() == *id)
                            .expect("direct dependency has an actual topological slot"),
                    )
                })
                .collect::<Vec<_>>()
                .into();
            slot.bind_dependency_slots(actual_dependencies);
            let spec = slot.recipe.spec();
            let own =
                spec.roles.is_empty() || !spec.resources.is_empty() || spec.task_limit.is_some();
            let mut roots = Vec::new();
            if own {
                roots.push(slot.own_user_root());
            }
            for dependency in slot.dependency_instances() {
                for root in shared
                    .get(&dependency.component)
                    .expect("dependency census is topological")
                    .iter()
                {
                    if !roots.iter().any(|known| Arc::ptr_eq(known, root)) {
                        roots.push(root.clone());
                    }
                }
            }
            let roots: Arc<[_]> = roots.into();
            slot.bind_user_retirement(own, roots.clone());
            shared.insert(slot.id, roots);
            slot.bind_admission(self.admission.clone());
        }
    }

    /// Uses this catalog's real factories, state and monotonic allocator. This
    /// private cold result cannot enter current/staged or bypass prepare's gate.
    #[cfg(test)]
    fn compile_with_floor(
        &self,
        config: &RuntimeConfig,
        previous: Option<(&Arc<RuntimeConfig>, &Arc<ComponentPlan>)>,
        issued: &BTreeMap<ComponentId, ResourceGeneration>,
        device_pass: bool,
        prepare: impl FnOnce(
            &mut ResourcePreparation<'_>,
        ) -> Result<std::collections::BTreeSet<ComponentId>, ChannelError>,
    ) -> Result<ComponentPlan, ChannelError> {
        self.compile_with_policy(config, previous, issued, device_pass, false, prepare)
    }
    fn compile_with_policy(
        &self,
        config: &RuntimeConfig,
        previous: Option<(&Arc<RuntimeConfig>, &Arc<ComponentPlan>)>,
        issued: &BTreeMap<ComponentId, ResourceGeneration>,
        device_pass: bool,
        restarting: bool,
        prepare: impl FnOnce(
            &mut ResourcePreparation<'_>,
        ) -> Result<std::collections::BTreeSet<ComponentId>, ChannelError>,
    ) -> Result<ComponentPlan, ChannelError> {
        let mut allocate = || self.allocate_id();
        let identities = previous
            .map(|(_, plan)| plan.shared_identities.clone())
            .unwrap_or_default();
        let mut resources = ResourcePreparation::with_identities(&mut allocate, &identities)
            .with_restart_resources(restarting)
            .with_candidate(config)
            .with_primary_factories(self.factories())
            .with_previous_named(previous.map(|(_, plan)| &plan.outbounds))
            .with_same_source_as_previous(previous.is_some_and(|(source, _)| {
                std::ptr::eq(config, source.as_ref()) || retains_file_material(source, config)
            }))
            .with_previous_slots(
                previous
                    .map(|(_, plan)| plan.order.as_slice())
                    .unwrap_or_default(),
                self.admission.loan_snapshot().1,
            );
        let supported: Vec<_> = config
            .outbounds
            .iter()
            .filter(|input| {
                self.factories().has_factory_for_candidate(
                    input.protocol.protocol_name(),
                    input,
                    Some(config),
                )
            })
            .collect();
        resources.reserve_primary_components(
            previous.map(|(_, plan)| plan.builtin.id),
            supported.iter().map(|input| {
                (
                    input.tag.clone(),
                    previous
                        .and_then(|(_, plan)| plan.outbounds.get(&input.tag))
                        .map(|slot| slot.id),
                )
            }),
        )?;
        let mut deferred_devices = prepare(&mut resources)?;
        if deferred_devices
            .iter()
            .any(|id| !resources.resources().any(|node| node.component() == *id))
        {
            return Err(invalid(
                Reason::InvalidConfig,
                "deferred device identity was not issued by the actual resource pass",
            ));
        }
        let builtin_input = OutboundConfig {
            tag: "direct".into(),
            protocol: OutboundProtocolConfig::Direct,
            udp: Default::default(),
            dial: Default::default(),
        };
        let builtin = self.primary_slot(
            &builtin_input,
            resources
                .builtin_component()
                .ok_or_else(|| invalid(Reason::Internal, "actual builtin identity missing"))?,
            previous.map(|(_, plan)| (true, plan.builtin.as_ref())),
            &mut resources,
        )?;
        let mut outbounds = BTreeMap::new();
        for input in supported {
            // The actual device cold pass may decline a still-unused alias
            // after obtaining its same-pass semantic projection. Never start a
            // native placeholder or run another decoder for that old executor.
            if resources.named_component(&input.tag).is_none() {
                continue;
            }
            let old = previous.and_then(|(old, plan)| {
                old.outbounds
                    .iter()
                    .find(|entry| entry.tag == input.tag)
                    .zip(plan.outbounds.get(&input.tag))
                    .map(|(old, slot)| {
                        (
                            old.protocol == input.protocol && old.dial == input.dial,
                            slot.as_ref(),
                        )
                    })
            });
            // Even unchanged consumers must declare their resource requests in
            // this pass. Reusing them before decode would omit shared nodes.
            let id = resources
                .named_component(&input.tag)
                .ok_or_else(|| invalid(Reason::Internal, "actual named identity missing"))?;
            let slot = self.primary_slot(input, id, old, &mut resources)?;
            outbounds.insert(input.tag.clone(), slot);
        }
        let mut nodes: Vec<_> = std::iter::once(builtin.clone())
            .chain(outbounds.values().cloned())
            .collect();
        resources.validate(nodes.iter().map(|slot| (slot.id, slot.recipe.spec())))?;
        let shared_identities: SharedResourceIdentities = resources.identities()?;
        let source_dependencies = resources.take_source_dependencies();
        for resource in resources.into_resources()? {
            let id = resource.component();
            let old = previous.and_then(|(_, plan)| plan.order.iter().find(|slot| slot.id == id));
            let generation = match old {
                Some(old) if resource.requires_fresh_instance() => old
                    .generation
                    .checked_next()
                    .ok_or_else(|| invalid(Reason::Internal, "component generation exhausted"))?,
                Some(old) => old.generation,
                None => ResourceGeneration(1),
            };
            nodes.push(Arc::new(ComponentSlot::from_recipe(
                id,
                generation,
                resource.recipe().clone(),
                Default::default(),
                "resource_start",
            )));
        }
        let old = previous
            .map(|(_, plan)| plan.order.as_slice())
            .unwrap_or_default();
        let nodes = lifecycle::assemble(nodes, &outbounds, config)?;
        let nodes = if restarting {
            freshened_slots(nodes, old)?
        } else {
            nodes
        };
        let (borrowing_revision, loans) = self.admission.loan_snapshot();
        let order = if loans.is_empty() {
            super::super::generations::order_with_floor(nodes, old, issued)?
        } else {
            super::super::generations::order_with_loans(nodes, old, issued, &loans)?
        };
        extend_deferred(&order, &mut deferred_devices);
        let nodes: BTreeMap<_, _> = order.iter().map(|slot| (slot.id, slot.clone())).collect();
        let builtin = nodes[&builtin.id].clone();
        for slot in outbounds.values_mut() {
            *slot = nodes[&slot.id].clone();
        }
        Ok(ComponentPlan {
            dns_wire: Default::default(),
            builtin,
            borrowing: self.admission.clone(),
            borrowing_revision,
            outbounds,
            order,
            started: AtomicBool::new(false),
            deferred_devices,
            device_pass,
            failures: Mutex::new(BTreeMap::new()),
            confirmed_declared_close: Default::default(),
            closing: Default::default(),
            close_evidence: Default::default(),
            shared_identities,
            source_dependencies,
        })
    }

    #[cfg(test)]
    fn compile_plan(
        &self,
        config: &RuntimeConfig,
        previous: Option<(&Arc<RuntimeConfig>, &Arc<ComponentPlan>)>,
    ) -> Result<ComponentPlan, ChannelError> {
        self.compile_with_floor(config, previous, &BTreeMap::new(), false, |_| {
            Ok(Default::default())
        })
    }

    fn primary_slot(
        &self,
        input: &OutboundConfig,
        id: ComponentId,
        previous: Option<(bool, &ComponentSlot)>,
        resources: &mut ResourcePreparation<'_>,
    ) -> Result<Arc<ComponentSlot>, ChannelError> {
        let recipe = if resources.named_component(&input.tag) == Some(id) {
            resources.prepared_named_recipe(&input.tag)?
        } else {
            self.factories()
                .prepare_with_resources(input.protocol.protocol_name(), input, resources)
                .map_err(|source| {
                    invalid(Reason::Internal, "component option validation failed")
                        .with_source(source)
                })?
        };
        let generation = match previous {
            Some((unchanged, previous)) => {
                if id != previous.id {
                    return Err(invalid(
                        Reason::Internal,
                        "primary identity differs from its actual old component",
                    ));
                }
                if unchanged {
                    previous.generation
                } else {
                    previous.generation.checked_next().ok_or_else(|| {
                        invalid(Reason::Internal, "component generation exhausted")
                    })?
                }
            }
            None => ResourceGeneration(1),
        };
        Ok(Arc::new(ComponentSlot::new(
            id,
            generation,
            recipe,
            input.dial.to_policy(),
        )))
    }
}

#[cfg(test)]
#[path = "../tests/cold_union.rs"]
mod tests;

/// Every concrete native declaration below has its actual HostResources owner.
/// Packet executors remain tied to a real device or the deferred source phase.
pub(super) fn validate_executors(
    spec: &zero_platform_tokio::contract::component::ComponentSpec,
    deferred: bool,
) -> Result<(), ChannelError> {
    use zero_platform_tokio::contract::component::ResourceDeclaration as R;
    crate::component::instance::packet_datagram_read_spec(&spec.resources, usize::MAX)?;
    let process_provider = cfg!(any(unix, windows))
        && crate::component::instance::demand_process_endpoint_ordinal(spec).is_some();
    let unsupported = spec.resources.iter().any(|resource| {
        if matches!(resource, R::Process { .. } | R::ProcessEndpoint { .. }) {
            return !process_provider;
        }
        matches!(
            resource,
            R::Device { .. } | R::BackgroundCarrier | R::OutboundDatagram { .. }
        )
    });
    let native_packet = spec.resources.iter().any(|resource| {
        matches!(
            resource,
            R::ControlledPacketDevice { .. } | R::BoundOutboundDatagram { .. }
        )
    });
    if unsupported
        || spec.roles.iter().any(|role| {
            !matches!(role, RoleKind::Stream | RoleKind::Datagram)
                && !(matches!(role, RoleKind::Packet) && (deferred || native_packet))
        })
    {
        return Err(invalid(
            Reason::Unsupported,
            "component resource lacks an integrated original-close provider or role executor",
        ));
    }
    Ok(())
}
/// Dependency order is already validated. All aliases of an actual deferred
/// source join its same StopOld/BuildNew phase, including transitive aliases.
pub(super) fn extend_deferred(order: &[Arc<ComponentSlot>], deferred: &mut BTreeSet<ComponentId>) {
    for slot in order {
        if slot
            .dependency_instances()
            .iter()
            .any(|dependency| deferred.contains(&dependency.component))
        {
            deferred.insert(slot.id);
        }
    }
}

/// Fresh cold Slot metadata only. Stateful one-use factories were already told
/// not to reuse their old Options in this same pass. No owner/Scope starts here.
pub(super) fn freshened_slots(
    nodes: Vec<Arc<ComponentSlot>>,
    old: &[Arc<ComponentSlot>],
) -> Result<Vec<Arc<ComponentSlot>>, ChannelError> {
    nodes
        .into_iter()
        .map(|slot| {
            let generation = match old.iter().find(|previous| previous.id == slot.id) {
                Some(previous) => slot.generation.max(
                    previous
                        .generation
                        .checked_next()
                        .ok_or_else(|| invalid(Reason::Capacity, "restart generation exhausted"))?,
                ),
                None => slot.generation,
            };
            Ok(Arc::new(ComponentSlot::from_recipe(
                slot.id,
                generation,
                slot.recipe.clone(),
                slot.dial.clone(),
                slot.legacy_connect_stage(),
            )))
        })
        .collect()
}
