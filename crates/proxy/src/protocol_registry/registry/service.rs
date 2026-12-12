use super::ProtocolRegistry;
#[cfg(feature = "inbound-service-registration-runtime")]
use crate::protocol_registry::InboundServiceCapability;
use crate::runtime::inbound_service::NativeServiceOperation;
#[cfg(feature = "inbound-service-registration-runtime")]
use std::sync::Arc;
use zero_config::RuntimeConfig;
use zero_engine::EngineError;

impl ProtocolRegistry {
    #[cfg(feature = "inbound-service-registration-runtime")]
    pub(crate) fn register_inbound_service(
        &mut self,
        capability: Arc<dyn InboundServiceCapability>,
    ) {
        self.services.push(capability);
    }
    pub(crate) fn prepare_inbound_services(
        &self,
        config: &RuntimeConfig,
    ) -> Result<Vec<NativeServiceOperation>, EngineError> {
        let mut prepared = Vec::new();
        for capability in &self.services {
            for outbound in &config.outbounds {
                prepared.extend(capability.prepare_inbound_service(outbound)?);
            }
        }
        Ok(prepared)
    }
}
