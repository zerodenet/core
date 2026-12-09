//! Build/start/cleanup of these same original peers in one standard Host slot.
use super::super::recipe::carrier::{Carrier, Graph};
use super::*;
use zero_platform_tokio::contract::{
    component::{
        BoundDatagramRequest, BuildContext, ComponentFactory, ComponentInstance, ComponentRoles,
    },
    lifecycle::{erase_lifecycle, CloseReport, ResourceLifecycle, Unfinished},
    ChannelError, CloseReason,
};
pub(super) struct Factory;
impl ComponentFactory for Factory {
    type Options = StandaloneStackOptions;
    fn describe(&self, options: &Self::Options) -> ComponentSpec {
        options.spec.clone()
    }
    fn build(
        &self,
        options: Arc<Self::Options>,
        context: BuildContext,
    ) -> Result<ComponentInstance, ChannelError> {
        if context.dependencies.len() != options.spec.dependencies.len()
            || options
                .spec
                .dependencies
                .iter()
                .any(|declared| context.dependency(*declared).is_none())
        {
            return Err(error(Stage::Prepare, Reason::StalePlan));
        }
        let completion = if options.outer.is_some() {
            let memory = context.resources.packet_driver_metadata()?;
            Some(
                context
                    .tasks
                    .downgrade()
                    .retirement_completion(&memory)
                    .map_err(|source| {
                        error(Stage::Prepare, Reason::Capacity).with_source(source)
                    })?,
            )
        } else {
            None
        };
        {
            let mut state = options
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if state.stopped || state.attempted || state.scope.is_some() {
                return Err(error(Stage::Prepare, Reason::Revoked));
            }
            state.scope = Some(context.tasks.scope_identity());
            state.tasks = Some(context.tasks.downgrade());
            state.completion = completion;
            state.cancel = Some(context.cancel.clone());
            state.dependencies = Some(context.dependencies.clone());
            state.resources = Some(context.resources.clone());
        }
        for peer in &options.peers {
            peer.owner
                .bind_scope(context.tasks.downgrade())
                .map_err(|source| failure(Stage::Prepare, source))?;
        }
        let carrier = Arc::new(Carrier {
            options: Graph::Standalone(options.clone()),
            resources: context.resources,
            scope: context.tasks.scope_identity(),
            stop: context.cancel,
        });
        options
            .carrier
            .set(super::super::recipe::carrier::WeakCarrier::new(&carrier))
            .map_err(|_| error(Stage::Prepare, Reason::StalePlan))?;
        Ok(ComponentInstance {
            roles: ComponentRoles {
                stream: Some(carrier.clone()),
                datagram: Some(carrier.clone()),
                packet: Some(carrier),
                ..Default::default()
            },
            lifecycle: erase_lifecycle(Owner { options }),
        })
    }
}
struct Owner {
    options: Arc<StandaloneStackOptions>,
}
impl ResourceLifecycle for Owner {
    async fn start(&mut self, deadline: tokio::time::Instant) -> Result<(), ChannelError> {
        let (resources, scope, endpoints, stacks) = {
            let mut state = self
                .options
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if state.stopped || state.attempted {
                return Err(error(Stage::Prepare, Reason::Revoked));
            }
            let resources = state
                .resources
                .clone()
                .ok_or_else(|| error(Stage::Prepare, Reason::Revoked))?;
            let scope = state
                .scope
                .clone()
                .ok_or_else(|| error(Stage::Prepare, Reason::Revoked))?;
            let endpoints = state
                .endpoints
                .clone()
                .ok_or_else(|| error(Stage::Prepare, Reason::StalePlan))?;
            state.attempted = true;
            (
                resources,
                scope,
                endpoints,
                std::mem::take(&mut state.stacks),
            )
        };
        for (index, (endpoint, options)) in endpoints.into_iter().zip(stacks).enumerate() {
            let peer = &self.options.peers[index];
            let (pause, checkpoint) = ReadPause::new(scope.clone());
            peer.pause
                .set(pause.clone())
                .map_err(|_| error(Stage::Prepare, Reason::StalePlan))?;
            let tunnel = self
                .options
                .plan
                .build_tunnel(index)
                .map_err(|source| failure(Stage::Prepare, source))?;
            if self.options.outer.is_some() {
                self.options
                    .start_logical_peer(
                        index,
                        endpoint,
                        options,
                        tunnel,
                        checkpoint,
                        resources.as_ref(),
                        deadline,
                    )
                    .await?;
                continue;
            }
            let (recipe, mut pending, carrier) =
                crate::runtime::raw_ip::WireStackRecipe::prepare_hosted(
                    self.options.plan.local_addresses(),
                    self.options.plan.mtu(),
                    endpoint,
                    tunnel,
                    options.with_packet_memory_cell(peer.memory.clone()),
                )
                .map_err(|source| failure(Stage::Prepare, source))?;
            peer.original
                .set(carrier)
                .map_err(|_| error(Stage::Prepare, Reason::StalePlan))?;
            let device = peer
                .owner
                .start_wire(recipe)
                .map_err(|source| failure(Stage::Prepare, source))?;
            let driver = peer
                .owner
                .driver_witness()
                .ok_or_else(|| error(Stage::Prepare, Reason::Revoked))?;
            pause.bind(&driver)?;
            pending
                .wait_input_pending(deadline)
                .await
                .map_err(|source| failure(Stage::Prepare, source))?;
            // The original TCP-control/wire registrations really exist before
            // first native acquisition. No pending marker substitutes for a
            // Scope witness: this receiver was polled by that exact driver.
            let ordinal = index * 2;
            let binding = resources.activate_bound_datagram(ordinal, &driver)?;
            let reads = resources.take_packet_datagram_reads(ordinal)?;
            let control = resources
                .take_packet_datagram_control(ordinal)?
                .ok_or_else(|| error(Stage::Prepare, Reason::InvalidConfig))?;
            let memory = reads[0]
                .memory_view()
                .map_err(|source| error(Stage::Prepare, Reason::Revoked).with_source(source))?;
            peer.memory
                .set(memory)
                .map_err(|_| error(Stage::Prepare, Reason::StalePlan))?;
            let granted = resources
                .open_bound_datagram_attempt(BoundDatagramRequest {
                    binding,
                    peer: endpoint,
                    expected_network_generation: self.options.binding.network_generation,
                })
                .map_err(|failure| failure.into_parts().0)?;
            let (rebind_tx, rebind_rx) = tokio::sync::mpsc::channel(4);
            peer.rebind
                .set(rebind_tx)
                .map_err(|_| error(Stage::Prepare, Reason::StalePlan))?;
            pending
                .install(
                    granted,
                    reads,
                    control,
                    driver,
                    checkpoint,
                    resources.clone(),
                    ordinal,
                    rebind_rx,
                )
                .map_err(|source| failure(Stage::Prepare, source))?;
            tokio::time::timeout_at(deadline, device.wait_ready())
                .await
                .map_err(|source| error(Stage::Prepare, Reason::Timeout).with_source(source))?
                .map_err(|source| failure(Stage::Prepare, source))?;
        }
        if self.options.outer.is_some() {
            self.options.register_logical_source(resources.as_ref())?;
        }
        Ok(())
    }
    fn revoke(&self, _: CloseReason) {
        self.options.revoke();
    }
    async fn shutdown(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Result<CloseReport, ChannelError> {
        self.options.revoke();
        let mut report = CloseReport::default();
        let mut first = None;
        for peer in &self.options.peers {
            match peer.owner.stop_users(deadline).await {
                Ok(users) => report.append(users),
                Err(source) => {
                    #[cfg(test)]
                    original_failure_chain("users", &source);
                    first.get_or_insert_with(|| failure(Stage::Close, source));
                }
            }
            match peer.owner.stop(deadline).await {
                Ok(joined) => report.append(joined),
                Err(source) => {
                    #[cfg(test)]
                    original_failure_chain("workers", &source);
                    first.get_or_insert_with(|| failure(Stage::Close, source));
                }
            }
            // A retained task fault is independent of the actual matching
            // Scope joins. Even on that fault, return this original view once
            // its real driver has joined; preserve the error for the Host.
            if peer.owner.is_drained()
                && peer
                    .owner
                    .driver_witness()
                    .is_none_or(|actual| actual.is_joined())
            {
                if let Some(carrier) = peer.original.get() {
                    carrier.return_view().await;
                }
                if self.options.outer.is_some() {
                    // An interrupted initial build may never hand its views to
                    // the device. Its preinstalled original still needs cleanup.
                    if let Some(original) = peer.logical.get() {
                        if let Err(source) = original.close_carrier(deadline).await {
                            first.get_or_insert_with(|| failure(Stage::Close, source));
                        }
                    }
                    if let Some(device) = peer.owner.device() {
                        if let Err(source) = device.close_logical_carrier(deadline).await {
                            first.get_or_insert_with(|| failure(Stage::Close, source));
                        }
                    }
                }
            } else {
                report.unfinished.push(Unfinished::Resource(
                    "same standalone wire Scope/view".into(),
                ));
            }
        }
        // Native close belongs to the very same HostResources Bound original.
        // It runs with Scope cleanup; waiting for it here would deadlock the
        // original view return. No NativeClosed receipt is minted by this owner.
        first.map_or(Ok(report), Err)
    }
}

#[cfg(test)]
fn original_failure_chain(phase: &str, source: &EngineError) {
    use std::error::Error;
    let mut current: &(dyn Error + 'static) = source;
    for depth in 0..32 {
        eprintln!("actual standalone {phase} source[{depth}]: {current}");
        let next = if let Some(EngineError::Io(source)) = current.downcast_ref::<EngineError>() {
            Some(source as &(dyn Error + 'static))
        } else if let Some(source) = current.downcast_ref::<std::io::Error>() {
            source
                .get_ref()
                .map(|source| source as &(dyn Error + 'static))
                .or_else(|| source.source())
        } else if let Some(source) = current.downcast_ref::<Arc<ChannelError>>() {
            Some(source.as_ref() as &(dyn Error + 'static))
        } else {
            current.source()
        };
        let Some(next) = next else { break };
        current = next;
    }
}
