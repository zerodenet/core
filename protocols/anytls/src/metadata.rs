use zero_core::ProtocolType;
use zero_traits::{
    ProtocolCapabilityDescriptor, ProtocolCapabilityLevel, ProtocolCapabilityState,
    ProtocolMetadata, ProtocolNetworkCapability,
};

pub const PROTOCOL_NAME: &str = "anytls";

pub const fn protocol_type() -> ProtocolType {
    ProtocolType::new(PROTOCOL_NAME)
}

#[derive(Debug, Default, Clone, Copy)]
pub struct AnytlsProtocol;

impl ProtocolMetadata for AnytlsProtocol {
    fn descriptor(&self) -> ProtocolCapabilityDescriptor {
        let supported = ProtocolCapabilityState::supported();

        ProtocolCapabilityDescriptor {
            protocol: PROTOCOL_NAME,
            feature: PROTOCOL_NAME,
            status: ProtocolCapabilityLevel::Supported,
            compatibility_baseline: "anytls_go_v0.0.13",
            inbound: ProtocolNetworkCapability::new(supported, supported),
            outbound: ProtocolNetworkCapability::new(supported, supported),
            transports: &["tls"],
            mux: supported,
            limitations: &[],
        }
    }
}
