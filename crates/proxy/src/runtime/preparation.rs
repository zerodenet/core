//! The one cold production Host, retained across pre-Engine URL rule loading.
use super::*;

/// Initial URL downloads and the eventual Proxy consume the same inventory,
/// catalog identities and original custody root. Construction performs no IO.
/// This value is moved into `Proxy::from_preparation` after bootstrap cleanup.
pub struct ProxyPreparation {
    pub(super) egress_interface: zero_platform_tokio::EgressInterfaceControl,
    pub(super) node_network: Arc<crate::component::background::BackgroundNetwork>,
    pub(super) background: Option<Arc<crate::component::background::BackgroundNetwork>>,
    pub(super) protocols: ProtocolInventory,
}
impl std::fmt::Debug for ProxyPreparation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyPreparation").finish_non_exhaustive()
    }
}
impl Default for ProxyPreparation {
    fn default() -> Self {
        Self::new()
    }
}
impl ProxyPreparation {
    pub fn new() -> Self {
        Self::with_background(false)
    }
    pub(super) fn with_background(native_background: bool) -> Self {
        let egress_interface = zero_platform_tokio::EgressInterfaceControl::default();
        let node_network = Arc::new(crate::component::background::BackgroundNetwork::new(
            egress_interface.clone(),
        ));
        let background = native_background.then(|| node_network.clone());
        let protocols = match &background {
            Some(network) => ProtocolInventory::with_background(network.clone()),
            None => ProtocolInventory::with_node_network(node_network.clone()),
        };
        Self {
            egress_interface,
            node_network,
            background,
            protocols,
        }
    }
    pub fn egress_interface_control(&self) -> zero_platform_tokio::EgressInterfaceControl {
        self.egress_interface.clone()
    }
    /// Install, replace, or clear the platform outbound socket protector hook
    /// before building `Proxy` or performing bootstrap network fetches.
    pub fn set_socket_protector(
        &self,
        protector: Option<Arc<dyn zero_platform_tokio::SocketProtector>>,
    ) -> Result<(), EngineError> {
        self.egress_interface
            .set_socket_protector(protector)
            .map_err(EngineError::Io)
    }
    /// Apply the loaded document before the first bootstrap native acquisition.
    /// A changed limit still refuses any retained original from an older attempt.
    pub fn configure_original_limit(
        &self,
        runtime: &zero_config::RuntimeOptionsConfig,
    ) -> Result<(), EngineError> {
        install_original_limit(&self.protocols, runtime)?;
        install_control_limit(&self.protocols, runtime)?;
        install_dns_wire(&self.protocols, &self.node_network, runtime)
    }
    /// The actual Host-wide registration budget, shared with component scopes.
    pub fn application_task_budget(
        &self,
    ) -> Arc<zero_platform_tokio::contract::scope::TaskRegistrationBudget> {
        self.protocols
            .runtime_host()
            .original_budgets()
            .component_tasks
            .clone()
    }
    pub fn application_network_originals(
        &self,
    ) -> Result<
        (
            zero_core::component::ComponentInstanceId,
            Arc<zero_platform_tokio::controlled_carrier::CarrierOriginalTotals>,
        ),
        EngineError,
    > {
        Ok((
            self.protocols.allocate_resource_identity()?,
            self.protocols
                .runtime_host()
                .original_budgets()
                .carrier
                .clone(),
        ))
    }
}
pub(super) fn install_original_limit(
    protocols: &ProtocolInventory,
    runtime: &zero_config::RuntimeOptionsConfig,
) -> Result<(), EngineError> {
    let limit = std::num::NonZeroUsize::new(runtime.effective_carrier_max_total_originals())
        .filter(|limit| limit.get() <= 65536)
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid carrier original limit",
            )
        })?;
    let originals = protocols.runtime_host().original_budgets();
    originals
        .component_tasks
        .check_limit(runtime.effective_component_total_max_tasks())?;
    originals.carrier.install_after_retirement(limit)?;
    originals
        .component_tasks
        .install_limit(runtime.effective_component_total_max_tasks())?;
    Ok(())
}

#[cfg(test)]
mod tests;

pub(super) fn install_control_limit(
    protocols: &ProtocolInventory,
    runtime: &zero_config::RuntimeOptionsConfig,
) -> Result<(), EngineError> {
    let host = protocols.runtime_host();
    let limits = zero_runtime::configuration::ControlBudgetLimits::from_runtime(runtime);
    host.embedded_commands()
        .validate_limit(limits.messages.pending_commands)?;
    let budget = host.control_budget();
    if budget.limits() != limits {
        budget.prepare(limits)?.commit()?;
    }
    Ok(())
}

/// Initial cold assembly only: the same configured lane precedes bootstrap IO.
pub(super) fn install_dns_wire(
    protocols: &ProtocolInventory,
    network: &crate::component::background::BackgroundNetwork,
    runtime: &zero_config::RuntimeOptionsConfig,
) -> Result<(), EngineError> {
    let originals = protocols.runtime_host().original_budgets();
    let limits = zero_runtime::HostOriginalBudgets::dns_wire_limits(runtime)?;
    originals
        .dns_wire
        .install_limit(limits)
        .map_err(std::io::Error::other)?;
    let memory = zero_dns::DnsWireMemory::from_host(
        zero_traits::packet_metadata::PacketMetadataBudget::from_counter(
            originals.dns_wire.clone(),
        ),
        originals.packet.driver_metadata_view(),
    );
    network.native_dns.bind_wire_memory(memory.clone())?;
    network.query_dns.bind_wire_memory(memory)?;
    Ok(())
}
