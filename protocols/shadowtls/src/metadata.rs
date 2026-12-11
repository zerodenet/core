use zero_core::ProtocolType;
use zero_traits::{
    ProtocolCapabilityDescriptor, ProtocolCapabilityLevel, ProtocolCapabilityState,
    ProtocolMetadata, ProtocolNetworkCapability,
};

pub const PROTOCOL_NAME: &str = "shadowtls";

pub const fn protocol_type() -> ProtocolType {
    ProtocolType::new(PROTOCOL_NAME)
}

#[derive(Debug, Default, Clone, Copy)]
pub struct ShadowTlsProtocol;

impl ProtocolMetadata for ShadowTlsProtocol {
    fn descriptor(&self) -> ProtocolCapabilityDescriptor {
        let supported = ProtocolCapabilityState::supported();
        let not_applicable = ProtocolCapabilityState::not_applicable();

        ProtocolCapabilityDescriptor {
            protocol: PROTOCOL_NAME,
            feature: PROTOCOL_NAME,
            status: ProtocolCapabilityLevel::Supported,
            compatibility_baseline: "shadow_tls_v3_0.2.25",
            inbound: ProtocolNetworkCapability::new(supported, not_applicable),
            outbound: ProtocolNetworkCapability::new(supported, not_applicable),
            transports: &["tls"],
            mux: not_applicable,
            limitations: &[],
        }
    }
}
