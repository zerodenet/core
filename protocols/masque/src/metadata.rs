//! MASQUE (RFC 9298 CONNECT-UDP & RFC 9484 CONNECT-IP over HTTP/3) capability metadata.

use zero_core::ProtocolType;
use zero_traits::{
    ProtocolCapabilityDescriptor, ProtocolCapabilityLevel, ProtocolCapabilityState,
    ProtocolMetadata, ProtocolNetworkCapability,
};

/// Canonical protocol identifier for MASQUE.
pub const PROTOCOL_NAME: &str = "masque";

/// Returns the canonical [`ProtocolType`] owned by this protocol crate.
pub const fn protocol_type() -> ProtocolType {
    ProtocolType::new(PROTOCOL_NAME)
}

#[derive(Debug, Default, Clone, Copy)]
pub struct MasqueProtocol;

impl ProtocolMetadata for MasqueProtocol {
    fn descriptor(&self) -> ProtocolCapabilityDescriptor {
        let supported = ProtocolCapabilityState::supported();

        ProtocolCapabilityDescriptor {
            protocol: PROTOCOL_NAME,
            feature: PROTOCOL_NAME,
            status: ProtocolCapabilityLevel::Supported,
            compatibility_baseline: "rfc_9298_9484_h3",
            inbound: ProtocolNetworkCapability::new(supported, supported),
            outbound: ProtocolNetworkCapability::new(supported, supported),
            transports: &["quic"],
            mux: supported,
            limitations: &[],
        }
    }
}
