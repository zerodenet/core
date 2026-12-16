//! Dependency-ordered start and confirmed retirement of the actual owners.
mod carrier;
mod packet_device_class;
mod packet_driver;
mod packet_source;
#[cfg(any(unix, windows))]
mod process_endpoint;
use super::*;

mod failure;
pub(super) use failure::{FailureKey, PlanFailure};

impl std::fmt::Debug for ComponentPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ComponentPlan")
            .field("outbound_count", &self.outbounds.len())
            .finish()
    }
}
impl ComponentPlan {
    /// Exact original-resource observation, including roleless dependencies.
    /// No role identity is fabricated and no owner is started by this lookup.
    pub fn original_carrier_owner(
        &self,
        instance: zero_core::component::ComponentInstanceId,
        ordinal: usize,
    ) -> Option<zero_platform_tokio::controlled_carrier::CarrierOwnerRegistration> {
        self.order
            .iter()
            .find(|slot| slot.instance_id() == instance)?
            .original_carrier_owner(ordinal)
    }
    /// Register only actual current/preparing generations before a background
    /// acquisition. This grants no socket/task and is not a close receipt.
    pub fn authorize_carrier_prefix(
        &self,
        consumer: zero_core::component::ComponentInstanceId,
        prefix: &[zero_core::component::RoleInstanceId],
    ) -> Result<(), ChannelError> {
        let owner = self
            .order
            .iter()
            .find(|slot| slot.instance_id() == consumer)
            .ok_or_else(|| {
                invalid(
                    Reason::StalePlan,
                    "background owner is not in this actual plan",
                )
            })?;
        if !owner.recipe.spec().resources.iter().any(|resource| matches!(resource,
            zero_platform_tokio::contract::component::ResourceDeclaration::ControlledServiceStream { .. } | zero_platform_tokio::contract::component::ResourceDeclaration::ControlledCarrierPool { .. } | zero_platform_tokio::contract::component::ResourceDeclaration::ControlledAssociationPool { .. } | zero_platform_tokio::contract::component::ResourceDeclaration::ControlledMetadataCarrier { .. } | zero_platform_tokio::contract::component::ResourceDeclaration::ControlledNodeCarrier { .. } | zero_platform_tokio::contract::component::ResourceDeclaration::ControlledNodeStream { .. })) {
            // Callable MUX/gRPC/Mieru roles can be resource-free projections of
            // one directly declared actual pool. Charge that real owner, never
            // invent a finite resource on the role or retain a second registry.
            let spec = owner.recipe.spec();
            if !spec.resources.is_empty() || spec.task_limit.is_some() {
                return Err(invalid(Reason::Unsupported, "background owner has no finite controlled declaration"));
            }
            let pools = owner.dependency_instances().iter().filter_map(|dependency| {
                self.order.iter().find(|slot| slot.instance_id() == *dependency)
            }).filter(|slot| {
                let spec = slot.recipe.spec();
                spec.roles.is_empty() && spec.resources.iter().any(|resource| matches!(resource,
                    zero_platform_tokio::contract::component::ResourceDeclaration::ControlledCarrierPool { .. }
                    | zero_platform_tokio::contract::component::ResourceDeclaration::ControlledAssociationPool { .. }
                    | zero_platform_tokio::contract::component::ResourceDeclaration::ControlledMetadataCarrier { .. }))
            }).collect::<Vec<_>>();
            if pools.is_empty() {
                return Err(invalid(Reason::Unsupported, "resource-free role has no direct actual carrier pool"));
            }
            for pool in pools {
                self.authorize_carrier_prefix(pool.instance_id(), prefix)?;
            }
            return Ok(());
        }
        let mut donors = Vec::new();
        let mut coupled = Vec::new();
        for role in prefix {
            let slot = self
                .role_slot(*role)
                .ok_or_else(|| invalid(Reason::StalePlan, "background donor role changed"))?;
            if self.deferred_devices.contains(&slot.id) && !self.has_device_carrier_provider(*role)
            {
                return Err(invalid(
                    Reason::Unsupported,
                    "background borrowing cannot depend on deferred native device start",
                ));
            }
            // Separate logical uses of this same concrete owner are already
            // charged to its real original/resource ledger. They create no
            // cross-component retirement edge or self-dependency.
            if slot.instance_id() == consumer {
                continue;
            }
            if owner.same_lifecycle_group(&slot) {
                // This exact cold-bound assembly owns both controllers/scopes.
                // Its members retire together and all their original receipts
                // remain mandatory; there is no independent inverse edge.
                coupled.push(slot.admission_grant());
                continue;
            }
            let spec = slot.recipe.spec();
            // A resource/task-free role directly backed by this same pool
            // already charges that pool's actual user root. Native owners or
            // merely transitive dependencies cannot claim this exception.
            if spec.resources.is_empty()
                && spec.task_limit.is_none()
                && slot.dependency_instances().contains(&consumer)
            {
                continue;
            }
            donors.push(slot.admission_grant());
        }
        let declared = self
            .order
            .iter()
            .flat_map(|slot| {
                slot.dependency_instances()
                    .iter()
                    .map(move |dep| (slot.instance_id(), *dep))
            })
            .collect();
        self.borrowing
            .borrow_from(owner.admission_grant(), donors, &coupled, &declared)
    }
    pub(super) fn retirement_dependencies(
        &self,
        slot: &ComponentSlot,
    ) -> std::collections::BTreeSet<zero_core::component::ComponentInstanceId> {
        slot.dependency_instances()
            .iter()
            .copied()
            .chain(
                self.borrowing
                    .loan_snapshot()
                    .1
                    .into_iter()
                    .filter(|(from, _)| *from == slot.instance_id())
                    .map(|(_, to)| to),
            )
            .collect()
    }
    /// Exact actual role-generation lookup; no protocol projection or factory
    /// construction is performed for a retained background path.
    pub fn role_slot(
        &self,
        role: zero_core::component::RoleInstanceId,
    ) -> Option<Arc<ComponentSlot>> {
        self.outbounds
            .values()
            .chain(std::iter::once(&self.builtin))
            .find(|slot| slot.role_id() == role)
            .cloned()
    }
    /// The configured name of an exact currently assembled role generation.
    pub fn role_tag(&self, role: zero_core::component::RoleInstanceId) -> Option<&str> {
        self.outbounds
            .iter()
            .find(|(_, slot)| slot.role_id() == role)
            .map(|(tag, _)| tag.as_str())
    }
    pub(super) fn can_reuse(&self) -> bool {
        self.order.iter().all(|slot| slot.can_reuse())
    }
    pub fn has_retired_components(&self) -> bool {
        !self.can_reuse()
    }
    pub fn has_retired_non_deferred_components(&self) -> bool {
        self.order
            .iter()
            .any(|slot| !self.deferred_devices.contains(&slot.id) && !slot.can_reuse())
    }
    pub fn slot_retired(&self, instance: zero_core::component::ComponentInstanceId) -> bool {
        self.component(instance.component)
            .is_some_and(|slot| slot.instance_id() == instance && !slot.can_reuse())
    }

    pub async fn start(&self, deadline: tokio::time::Instant) -> Result<(), ChannelError> {
        for slot in self.startable_for_initial_activation() {
            slot.start_for_plan(deadline).await?;
        }
        self.scan_tasks(deadline).await?;
        if self
            .order
            .iter()
            .filter(|slot| self.deferred_devices.contains(&slot.id))
            .all(|slot| slot.has_started())
        {
            self.started.store(true, Ordering::Release);
        }
        Ok(())
    }
    pub(super) async fn scan_tasks(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<(), ChannelError> {
        let mut pending = Vec::new();
        for slot in &self.order {
            if let Some(source) = slot.owned_start_failure() {
                return Err(crate::component::instance::retained(source));
            }
            // Unselected Process endpoints intentionally have no actor or
            // native job. Once built, supervise their actual Scope normally.
            if slot.is_unbuilt_demand_process() {
                continue;
            }
            if self.deferred_devices.contains(&slot.id)
                && !slot.has_started()
                && slot.task_fault().is_none()
            {
                continue;
            }
            if let Some(epoch) = slot.begin_task_scan()? {
                pending.push((Arc::clone(slot), epoch));
            }
        }
        // All epochs are visible before the first waiter wakes the single
        // inline supervisor, so one census pass satisfies every slot.
        for (slot, epoch) in pending {
            slot.wait_task_scan(epoch, deadline).await?;
        }
        Ok(())
    }
    /// Real install/stage still includes the complete graph. Only this initial
    /// activation traversal leaves outbound Process endpoints cold on demand.
    pub(super) fn startable_for_initial_activation(
        &self,
    ) -> impl Iterator<Item = &Arc<ComponentSlot>> {
        self.startable_before_devices()
            .filter(|slot| slot.demand_process_endpoint_ordinal().is_none())
    }
    pub(super) fn startable_before_devices(&self) -> impl Iterator<Item = &Arc<ComponentSlot>> {
        self.order
            .iter()
            .filter(|slot| !self.deferred_devices.contains(&slot.id))
    }
    pub fn device_component(&self, id: ComponentId) -> Result<Arc<ComponentSlot>, ChannelError> {
        self.order
            .iter()
            .find(|slot| slot.id == id && self.deferred_devices.contains(&id))
            .cloned()
            .ok_or_else(|| {
                invalid(
                    Reason::StalePlan,
                    "no actual deferred device component in this union",
                )
            })
    }
    /// Lookup only the actual component already in this exact accepted union.
    pub fn component(&self, id: ComponentId) -> Option<Arc<ComponentSlot>> {
        self.order.iter().find(|slot| slot.id == id).cloned()
    }
    pub fn configured(&self, tag: &str) -> Option<Arc<ComponentSlot>> {
        self.outbounds.get(tag).cloned()
    }
    /// Collect the exact active component instances belonging to a set of
    /// configured outbound tags, including their lifecycle groups and direct
    /// deferred-device resource owners, without pulling in shared DNS owners.
    pub fn deferred_cluster_instances(
        &self,
        tags: &std::collections::BTreeSet<String>,
    ) -> Vec<zero_core::component::ComponentInstanceId> {
        let mut instances = std::collections::BTreeSet::new();
        let mut pending = Vec::new();
        for tag in tags {
            if let Some(slot) = self.outbounds.get(tag) {
                if instances.insert(slot.instance_id()) {
                    pending.push(slot.clone());
                }
            }
        }
        while let Some(slot) = pending.pop() {
            if let Some(group) = slot.lifecycle_group() {
                for &member in group {
                    if instances.insert(member) {
                        if let Some(member_slot) = self.component(member.component) {
                            if member_slot.instance_id() == member {
                                pending.push(member_slot);
                            }
                        }
                    }
                }
            }
            for &dep in slot.dependency_instances() {
                if self.deferred_devices.contains(&dep.component) && instances.insert(dep) {
                    if let Some(dep_slot) = self.component(dep.component) {
                        if dep_slot.instance_id() == dep {
                            pending.push(dep_slot);
                        }
                    }
                }
            }
        }
        instances.into_iter().collect()
    }
    pub fn direct(&self, tag: Option<&str>) -> Result<Arc<ComponentSlot>, ChannelError> {
        match tag {
            None => Ok(self.builtin.clone()),
            Some(tag) => self.outbounds.get(tag).cloned().ok_or_else(|| {
                invalid(
                    Reason::StalePlan,
                    format!("no prepared component for outbound `{tag}`"),
                )
            }),
        }
    }
    pub async fn shutdown(&self, deadline: tokio::time::Instant) -> Result<(), ChannelError> {
        self.shutdown_except(deadline, None).await
    }
    pub(super) async fn shutdown_except(
        &self,
        deadline: tokio::time::Instant,
        keep: Option<&ComponentPlan>,
    ) -> Result<(), ChannelError> {
        let retiring = self
            .order
            .iter()
            .filter(|slot| {
                !keep.is_some_and(|plan| plan.order.iter().any(|active| Arc::ptr_eq(slot, active)))
            })
            .map(|slot| slot.instance_id())
            .collect();
        let declared = self.confirm_instances(&retiring, deadline).await;
        if let Some(failed) = self
            .failures
            .lock()
            .expect("component failures poisoned")
            .values()
            .next()
        {
            return Err(failed.retained());
        }
        declared
    }
}
