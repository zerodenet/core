//! WireGuard adapter: config projection and explicit outbound capabilities.

mod control_state;
mod controlled_bind;
pub(crate) mod endpoint_details;
mod endpoint_query;
mod health_query;
pub(crate) use endpoint_query::{EndpointObservationRows, EndpointPeerRow};
pub(crate) mod inbound;
mod inbound_state;
pub(crate) mod lifecycle;
mod observation;
mod source_dependencies;
mod udp;

use std::{
    collections::HashMap,
    io::Write,
    sync::{Arc, Mutex, Weak},
};

use sha2::{Digest, Sha256};

use zero_config::{InboundProtocolConfig, OutboundProtocolConfig};
use zero_engine::EngineError;
use zero_traits::{
    ProtocolCapabilityDescriptor, ProtocolCapabilityLevel, ProtocolCapabilityState,
    ProtocolMetadata, ProtocolNetworkCapability,
};

use crate::adapters::identity::NamedProtocolAdapter;
use crate::runtime::raw_ip::RawIpDevicePool;

type InboundDeviceKey = (String, [u8; 32]);
type InboundDeviceMap = HashMap<InboundDeviceKey, Weak<inbound::LiveInboundDevice>>;

type LinkedEndpointMap = HashMap<String, Arc<inbound::LinkedEndpoint>>;
type PendingEndpointMapState = Mutex<Option<Arc<lifecycle::pending_map::PendingEntries>>>;
type PendingEndpointMap = Arc<PendingEndpointMapState>;

#[derive(Default)]
pub(crate) struct WireguardAdapter {
    packet_return_totals: std::sync::OnceLock<Arc<crate::runtime::raw_ip::PacketReturnTotals>>,
    pool: Arc<RawIpDevicePool>,
    active: Arc<Mutex<ActiveGeneration>>,
    inbound_devices: Mutex<InboundDeviceMap>,
    pending_endpoints: PendingEndpointMap,
    cold_graphs: Mutex<Option<lifecycle::ColdGraphs>>,
}

/// Published active WireGuard outbound profiles and linked inbound endpoints.
/// Always swapped and cleared atomically under one lock to prevent torn generations.
#[derive(Default)]
struct ActiveGeneration {
    profiles: HashMap<String, CachedProfile>,
    linked_endpoints: LinkedEndpointMap,
}

struct CachedProfile {
    graph: Option<lifecycle::WeakStandaloneGraph>,
    identity: [u8; 32],
    device_identity: [u8; 32],
    plan: Arc<udp::WireguardRawIpPlan>,
}

impl NamedProtocolAdapter for WireguardAdapter {
    const PROTOCOL_NAME: &'static str = "wireguard";
    const FEATURE_NAME: &'static str = "wireguard";

    fn on_config_reloaded(&self, _: &zero_config::RuntimeConfig) {
        self.prune_inbound_devices();
    }
}

impl WireguardAdapter {
    pub(crate) fn set_packet_return_totals(
        &self,
        totals: Arc<crate::runtime::raw_ip::PacketReturnTotals>,
    ) {
        let actual = self.packet_return_totals.get_or_init(|| totals.clone());
        assert!(
            Arc::ptr_eq(actual, &totals),
            "device assembly cannot replace its original Packet return totals"
        );
    }

    #[cfg(test)]
    pub(crate) fn test_current_devices(
        &self,
        config: &zero_config::RuntimeConfig,
    ) -> Vec<Arc<crate::runtime::raw_ip::SharedRawIpDevice>> {
        self.pool.test_current_devices(
            &config
                .outbounds
                .iter()
                .map(|outbound| outbound.tag.clone())
                .collect::<Vec<_>>(),
        )
    }
}

struct HashWriter(Sha256);

impl Write for HashWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn protocol_identity(protocol: &OutboundProtocolConfig) -> Option<[u8; 32]> {
    let mut writer = HashWriter(Sha256::new());
    serde_json::to_writer(&mut writer, protocol).ok()?;
    Some(writer.0.finalize().into())
}

fn inbound_protocol_identity(protocol: &InboundProtocolConfig) -> Option<[u8; 32]> {
    let mut writer = HashWriter(Sha256::new());
    serde_json::to_writer(&mut writer, protocol).ok()?;
    Some(writer.0.finalize().into())
}

fn invalid(message: &'static str) -> EngineError {
    EngineError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        message,
    ))
}

impl ProtocolMetadata for WireguardAdapter {
    fn descriptor(&self) -> ProtocolCapabilityDescriptor {
        ProtocolCapabilityDescriptor {
            protocol: "wireguard",
            feature: "wireguard",
            status: ProtocolCapabilityLevel::Experimental,
            compatibility_baseline: "gotatun_v0.9.2",
            inbound: ProtocolNetworkCapability::new(
                ProtocolCapabilityState::experimental(&["authenticated_raw_ip_tcp"]),
                ProtocolCapabilityState::experimental(&["authenticated_raw_ip_udp"]),
            ),
            outbound: ProtocolNetworkCapability::new(
                ProtocolCapabilityState::experimental(&["shared_peer_tcp_tunnel"]),
                ProtocolCapabilityState::experimental(&["shared_peer_udp_tunnel"]),
            ),
            transports: &["udp"],
            mux: ProtocolCapabilityState::not_applicable(),
            limitations: &[
                "inbound_peer_identity_has_no_principal_mapping",
                "outer_udp_proxy_requires_bidirectional_packet_path_or_concrete_relay_group",
                "opaque_outer_carrier_has_no_observed_source_for_roaming",
            ],
        }
    }
}

#[cfg(test)]
mod tests;
