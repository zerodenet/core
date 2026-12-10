//! TUIC v5 protocol capability metadata.

use zero_core::ProtocolType;
use zero_traits::{
    ProtocolCapabilityDescriptor, ProtocolCapabilityLevel, ProtocolCapabilityState,
    ProtocolMetadata, ProtocolNetworkCapability,
};

/// Canonical protocol identifier for TUIC v5.
pub const PROTOCOL_NAME: &str = "tuic";

/// Returns the canonical [`ProtocolType`] owned by this protocol crate.
pub const fn protocol_type() -> ProtocolType {
    ProtocolType::new(PROTOCOL_NAME)
}

#[derive(Debug, Default, Clone, Copy)]
pub struct TuicProtocol;

impl ProtocolMetadata for TuicProtocol {
    fn descriptor(&self) -> ProtocolCapabilityDescriptor {
        let supported = ProtocolCapabilityState::supported();

        ProtocolCapabilityDescriptor {
            protocol: PROTOCOL_NAME,
            feature: PROTOCOL_NAME,
            status: ProtocolCapabilityLevel::Supported,
            compatibility_baseline: "tuic_v5_1.0.0",
            inbound: ProtocolNetworkCapability::new(supported, supported),
            outbound: ProtocolNetworkCapability::new(supported, supported),
            transports: &["quic"],
            mux: supported,
            limitations: &[],
        }
    }
}
