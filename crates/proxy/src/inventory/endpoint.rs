use super::ProtocolInventory;
use zero_api::{
    EndpointDirections, EndpointHealthState, EndpointOperationCapability, EndpointPersistence,
    EndpointRecoveryPhase, EndpointRuntimeState, EndpointSnapshot,
};
use zero_config::RuntimeConfig;

impl ProtocolInventory {
    pub(crate) fn endpoint_control_available(&self) -> bool {
        self.registry.endpoint_control_available()
    }
    pub(crate) fn endpoint_control_supported(
        &self,
        binding: &zero_config::EndpointBindingConfig,
    ) -> bool {
        self.registry.endpoint_control_supported(binding)
    }

    pub(crate) fn endpoint_live_direction_contraction(
        &self,
        binding: &zero_config::EndpointBindingConfig,
    ) -> EndpointDirections {
        self.registry.endpoint_live_direction_contraction(binding)
    }

    pub(crate) fn observe_endpoint(
        &self,
        config: &RuntimeConfig,
        endpoint: &mut EndpointSnapshot,
    ) -> Option<crate::protocol_registry::EndpointObservation> {
        let binding = config
            .endpoint_bindings()
            .into_iter()
            .find(|binding| binding.endpoint_id == endpoint.endpoint_id)?;
        let observed = self.registry.observe_endpoint(&binding, config)?;
        endpoint.supported = observed.supported.clone();
        if self.endpoint_control_supported(&binding) {
            endpoint.supported.operations.extend(
                ["set_state", "set_directions", "restart", "clear_overrides"].map(str::to_owned),
            );
            for operation in ["set_state", "set_directions", "restart", "clear_overrides"] {
                let mut persistence = vec![EndpointPersistence::RuntimeOnly];
                if matches!(operation, "set_state" | "set_directions")
                    && endpoint.configuration.source_file.available
                {
                    persistence.push(EndpointPersistence::SourceFile);
                }
                endpoint.supported.operation_capabilities.insert(
                    operation.into(),
                    EndpointOperationCapability {
                        persistence,
                        preconditions: vec!["expected_core_instance_id".into()],
                        live_direction_contraction: matches!(
                            operation,
                            "set_directions" | "clear_overrides"
                        )
                        .then_some(self.endpoint_live_direction_contraction(&binding)),
                    },
                );
            }
        }
        if !matches!(
            endpoint.state,
            EndpointRuntimeState::Starting
                | EndpointRuntimeState::Stopping
                | EndpointRuntimeState::Failed
        ) {
            endpoint.state = observed.state;
        }
        endpoint.health = observed.health;
        if endpoint.enabled
            && endpoint.state != EndpointRuntimeState::Failed
            && endpoint.recovery.as_ref().is_some_and(|recovery| {
                matches!(
                    recovery.phase,
                    EndpointRecoveryPhase::Preparing | EndpointRecoveryPhase::Retrying
                )
            })
        {
            endpoint.health = EndpointHealthState::Degraded;
        }
        endpoint.generation = observed.generation.or(endpoint.generation);
        endpoint.effective = if endpoint.enabled && endpoint.state == EndpointRuntimeState::Running
        {
            EndpointDirections {
                inbound: endpoint.allowed.inbound && endpoint.supported.directions.inbound,
                outbound: endpoint.allowed.outbound && endpoint.supported.directions.outbound,
            }
        } else {
            EndpointDirections::default()
        };
        Some(observed)
    }
}

impl ProtocolInventory {
    pub(crate) fn endpoint_observer_present(
        &self,
        binding: &zero_config::EndpointBindingConfig,
    ) -> bool {
        self.devices.endpoint_observer_present(binding)
    }
    pub(crate) fn control_endpoint_rows(
        &self,
        binding: &zero_config::EndpointBindingConfig,
        config: &RuntimeConfig,
        workspace: &mut zero_runtime::configuration::ControlBudgetPermit,
    ) -> std::io::Result<Option<crate::adapters::devices::EndpointDeviceRows>> {
        self.devices
            .control_endpoint_rows(binding, config, workspace)
    }
    pub(crate) async fn diagnose_endpoint_async(
        &self,
        binding: &zero_config::EndpointBindingConfig,
        config: &RuntimeConfig,
        action: &str,
        peer: Option<&str>,
    ) -> zero_api::ApiResult<serde_json::Value> {
        self.devices
            .diagnose_endpoint_async(binding, config, action, peer)
            .await
    }
    pub(crate) fn diagnose_endpoint(
        &self,
        binding: &zero_config::EndpointBindingConfig,
        config: &RuntimeConfig,
        action: &str,
        peer: Option<&str>,
    ) -> zero_api::ApiResult<serde_json::Value> {
        self.devices
            .diagnose_endpoint(binding, config, action, peer)
    }
}
