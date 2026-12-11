//! Concrete compiled endpoint observation; no provider/executor/query SPI.
use super::Devices;
use zero_config::{EndpointBindingConfig, RuntimeConfig};
use zero_runtime::configuration::ControlBudgetPermit;

enum EndpointProtocolRows {
    #[cfg(feature = "wireguard")]
    Wireguard(super::super::wireguard::EndpointObservationRows),
    #[cfg(feature = "tailscale")]
    Tailscale(Box<super::super::tailscale::TailscaleObservationRows>),
    #[cfg(not(any(feature = "wireguard", feature = "tailscale")))]
    #[allow(dead_code)]
    None,
}

pub(crate) struct EndpointDeviceRows {
    pub(crate) state: zero_api::EndpointRuntimeState,
    pub(crate) health: zero_api::EndpointHealthState,
    protocol: EndpointProtocolRows,
}

impl Devices {
    pub(crate) fn endpoint_observer_present(&self, binding: &EndpointBindingConfig) -> bool {
        #[cfg(feature = "wireguard")]
        if binding.protocol == "wireguard" {
            return self.wireguard.is_some();
        }
        #[cfg(feature = "tailscale")]
        if binding.protocol == "tailscale" {
            return self.tailscale.is_some();
        }
        let _ = binding;
        false
    }

    pub(crate) fn control_endpoint_rows(
        &self,
        binding: &EndpointBindingConfig,
        config: &RuntimeConfig,
        workspace: &mut ControlBudgetPermit,
    ) -> std::io::Result<Option<EndpointDeviceRows>> {
        #[cfg(feature = "wireguard")]
        if binding.protocol == "wireguard" {
            if let Some(owner) = &self.wireguard {
                let facts = owner.control_endpoint_rows(binding, config, workspace)?;
                return Ok(Some(EndpointDeviceRows {
                    state: facts.state,
                    health: facts.health,
                    protocol: EndpointProtocolRows::Wireguard(facts),
                }));
            }
        }
        #[cfg(feature = "tailscale")]
        if binding.protocol == "tailscale" {
            if let Some(owner) = &self.tailscale {
                let facts = owner.control_endpoint_rows(binding, config, workspace)?;
                return Ok(Some(EndpointDeviceRows {
                    state: facts.state,
                    health: facts.health,
                    protocol: EndpointProtocolRows::Tailscale(Box::new(facts)),
                }));
            }
        }
        let _ = (binding, config, workspace);
        Ok(None)
    }

    pub(crate) async fn diagnose_endpoint_async(
        &self,
        binding: &EndpointBindingConfig,
        config: &RuntimeConfig,
        action: &str,
        peer: Option<&str>,
    ) -> zero_api::ApiResult<serde_json::Value> {
        #[cfg(feature = "tailscale")]
        if binding.protocol == "tailscale" {
            if let Some(owner) = &self.tailscale {
                return owner.diagnose_endpoint_async(binding, action, peer).await;
            }
        }
        self.diagnose_endpoint(binding, config, action, peer)
    }

    pub(crate) fn diagnose_endpoint(
        &self,
        binding: &EndpointBindingConfig,
        config: &RuntimeConfig,
        action: &str,
        peer: Option<&str>,
    ) -> zero_api::ApiResult<serde_json::Value> {
        #[cfg(feature = "tailscale")]
        if binding.protocol == "tailscale" {
            if let Some(owner) = &self.tailscale {
                return owner.diagnose_endpoint(binding, action, peer);
            }
        }
        #[cfg(feature = "wireguard")]
        if binding.protocol == "wireguard" {
            if let Some(owner) = &self.wireguard {
                return owner.diagnose_endpoint(binding, config, action, peer);
            }
        }
        let _ = (binding, config, action, peer);
        Err(zero_api::ApiError::new(
            zero_api::ApiErrorCode::Unsupported,
            format!(
                "endpoint `{}` (protocol `{}`) does not support active diagnostics",
                binding.endpoint_id, binding.protocol
            ),
        ))
    }
}

impl EndpointDeviceRows {
    #[cfg(all(test, feature = "wireguard"))]
    pub(crate) fn wireguard(&self) -> &super::super::wireguard::EndpointObservationRows {
        match &self.protocol {
            EndpointProtocolRows::Wireguard(facts) => facts,
            #[allow(unreachable_patterns)]
            _ => panic!("expected WireGuard endpoint observation rows"),
        }
    }

    pub(crate) fn detail_schema(&self) -> Option<(&'static str, u32)> {
        match &self.protocol {
            #[cfg(feature = "wireguard")]
            EndpointProtocolRows::Wireguard(_) => Some((
                super::super::wireguard::endpoint_details::SCHEMA_ID,
                super::super::wireguard::endpoint_details::SCHEMA_VERSION,
            )),
            #[cfg(feature = "tailscale")]
            EndpointProtocolRows::Tailscale(_) => Some((
                super::super::tailscale::endpoint_details::SCHEMA_ID,
                super::super::tailscale::endpoint_details::SCHEMA_VERSION,
            )),
            #[cfg(not(any(feature = "wireguard", feature = "tailscale")))]
            EndpointProtocolRows::None => None,
        }
    }

    pub(crate) fn serialize_details<S: serde::Serializer>(
        &self,
        config: &RuntimeConfig,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let _ = config;
        match &self.protocol {
            #[cfg(feature = "wireguard")]
            EndpointProtocolRows::Wireguard(facts) => serde::Serialize::serialize(
                &super::super::wireguard::endpoint_details::Details { facts, config },
                serializer,
            ),
            #[cfg(feature = "tailscale")]
            EndpointProtocolRows::Tailscale(facts) => serde::Serialize::serialize(
                &super::super::tailscale::endpoint_details::Details { facts },
                serializer,
            ),
            #[cfg(not(any(feature = "wireguard", feature = "tailscale")))]
            EndpointProtocolRows::None => {
                let _ = (config, serializer);
                Err(serde::ser::Error::custom(
                    "endpoint protocol has no registered detail observer",
                ))
            }
        }
    }
}
