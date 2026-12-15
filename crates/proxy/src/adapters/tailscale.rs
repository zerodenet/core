//! Tailscale L3 endpoint adapter: config projection, lifecycle, and observation.

mod carrier;
pub(crate) mod component;
pub(crate) mod endpoint_details;
mod inbound;
mod observation;
mod transport;

pub(crate) use observation::TailscaleObservationRows;

use std::{
    collections::HashMap,
    io::Write,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock, Weak},
};

use sha2::{Digest, Sha256};
use zero_config::{OutboundConfig, OutboundProtocolConfig};
use zero_engine::EngineError;
use zero_traits::{
    ProtocolCapabilityDescriptor, ProtocolCapabilityLevel, ProtocolCapabilityState,
    ProtocolMetadata, ProtocolNetworkCapability,
};

use crate::{
    adapters::identity::NamedProtocolAdapter,
    component::{background::BackgroundNetwork, RegistrationError, ResourcePreparation},
    protocol_registry::EndpointControlCapability,
    runtime::raw_ip::{PacketReturnTotals, RawIpStackOptions},
};

#[derive(Default)]
pub(crate) struct TailscaleAdapter {
    packet_return_totals: OnceLock<Arc<PacketReturnTotals>>,
    network: Mutex<Option<Weak<BackgroundNetwork>>>,
    active_nodes: Arc<Mutex<HashMap<String, Weak<component::LiveTailscaleNode>>>>,
}

impl NamedProtocolAdapter for TailscaleAdapter {
    const PROTOCOL_NAME: &'static str = "tailscale";
    const FEATURE_NAME: &'static str = "tailscale";
    const HAS_INBOUND: bool = false;
    const HAS_OUTBOUND: bool = true;
}

impl ProtocolMetadata for TailscaleAdapter {
    fn descriptor(&self) -> ProtocolCapabilityDescriptor {
        ProtocolCapabilityDescriptor {
            protocol: "tailscale",
            feature: "tailscale",
            status: ProtocolCapabilityLevel::Experimental,
            compatibility_baseline: "tailscale_v1.106.4",
            inbound: ProtocolNetworkCapability::new(
                ProtocolCapabilityState::experimental(&["tailnet_raw_ip_tcp"]),
                ProtocolCapabilityState::experimental(&["tailnet_raw_ip_udp"]),
            ),
            outbound: ProtocolNetworkCapability::new(
                ProtocolCapabilityState::experimental(&["tailnet_tcp_tunnel"]),
                ProtocolCapabilityState::experimental(&["tailnet_udp_tunnel"]),
            ),
            transports: &["udp", "tls"],
            mux: ProtocolCapabilityState::not_applicable(),
            limitations: &[
                "tailnet_lock_auth_keys_not_supported",
                "inbound_tailnet_connections_require_endpoint_directions_inbound",
            ],
        }
    }
}

impl EndpointControlCapability for TailscaleAdapter {
    fn supports_endpoint_control(&self, binding: &zero_config::EndpointBindingConfig) -> bool {
        binding.protocol == "tailscale"
    }

    fn live_direction_contraction(
        &self,
        binding: &zero_config::EndpointBindingConfig,
    ) -> zero_api::EndpointDirections {
        binding.supported_directions
    }
}

impl TailscaleAdapter {
    pub(crate) fn set_packet_return_totals(&self, totals: Arc<PacketReturnTotals>) {
        let actual = self.packet_return_totals.get_or_init(|| totals.clone());
        assert!(
            Arc::ptr_eq(actual, &totals),
            "device assembly cannot replace its original Packet return totals"
        );
    }

    pub(crate) fn set_node_network(&self, network: Option<&Arc<BackgroundNetwork>>) {
        *self
            .network
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = network.map(Arc::downgrade);
    }

    fn active_node(&self, tag: &str) -> Option<Arc<component::LiveTailscaleNode>> {
        self.active_nodes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(tag)
            .and_then(Weak::upgrade)
    }

    fn register_node(&self, tag: String, node: Weak<component::LiveTailscaleNode>) {
        self.active_nodes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(tag, node);
    }

    fn unregister_node(&self, tag: &str, node: &Arc<component::LiveTailscaleNode>) {
        let mut active = self
            .active_nodes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if active
            .get(tag)
            .and_then(Weak::upgrade)
            .is_none_or(|current| Arc::ptr_eq(&current, node))
        {
            active.remove(tag);
        }
    }

    pub(crate) fn request_device_shutdown(&self) {
        let nodes: Vec<_> = self
            .active_nodes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .filter_map(Weak::upgrade)
            .collect();
        for node in nodes {
            node.cancel.cancel();
        }
    }

    pub(crate) fn close_devices(&self) -> Result<(), EngineError> {
        self.request_device_shutdown();
        Ok(())
    }

    pub(crate) fn outbound_options(
        self: &Arc<Self>,
        input: &OutboundConfig,
        resources: &ResourcePreparation<'_>,
    ) -> Result<component::Options, RegistrationError> {
        let OutboundProtocolConfig::Tailscale {
            control_url,
            auth_key,
            hostname,
            state_path,
            ephemeral,
            exit_node,
            exit_node_allow_lan_access,
            accept_routes,
            advertise_routes,
            advertise_exit_node,
            accept_dns,
            enable_portmap,
            mtu,
            udp_port,
        } = &input.protocol
        else {
            return Err(RegistrationError::Options(
                zero_config::ConfigError::InvalidRuntime(
                    "outbound is not a tailscale endpoint".into(),
                ),
            ));
        };

        let advertise_refs: Vec<&str> = advertise_routes.iter().map(String::as_str).collect();
        let validated =
            ::tailscale::validation::validate_endpoint(&::tailscale::validation::EndpointInput {
                control_url,
                auth_key: auth_key.as_ref().map(|secret| secret.as_str()),
                hostname: hostname.as_deref(),
                state_path: state_path.as_deref(),
                ephemeral: *ephemeral,
                exit_node: exit_node.as_deref(),
                exit_node_allow_lan_access: *exit_node_allow_lan_access,
                accept_routes: *accept_routes,
                advertise_routes: &advertise_refs,
                advertise_exit_node: *advertise_exit_node,
                accept_dns: *accept_dns,
                enable_portmap: *enable_portmap,
                mtu: *mtu,
                udp_port: *udp_port,
            })
            .map_err(|err| {
                RegistrationError::Options(zero_config::ConfigError::InvalidRuntime(
                    err.to_string(),
                ))
            })?;

        let endpoint_cfg = resources
            .candidate()
            .and_then(|cfg| cfg.endpoints.iter().find(|ep| ep.tag == input.tag));
        let enabled = endpoint_cfg
            .is_none_or(|ep| ep.enabled && (ep.directions.inbound || ep.directions.outbound));
        let inbound_enabled = endpoint_cfg.is_some_and(|ep| ep.directions.inbound);
        let candidate = Mutex::new(resources.candidate().cloned());

        let resolved_state_path = validated.state_path.map(|raw| {
            let path = PathBuf::from(&raw);
            if path.is_relative() {
                if let Some(dir) = resources.source_dir() {
                    return dir.join(path);
                }
            }
            path
        });

        let config = ::tailscale::runtime::NodeConfig {
            control_url: validated.control_url,
            auth_key: validated.auth_key,
            hostname: validated.hostname.unwrap_or_else(|| input.tag.clone()),
            state_path: resolved_state_path,
            ephemeral: validated.ephemeral,
            exit_node: validated.exit_node,
            exit_node_allow_lan_access: validated.exit_node_allow_lan_access,
            accept_routes: validated.accept_routes,
            advertise_routes: validated.advertise_routes,
            advertise_exit_node: validated.advertise_exit_node,
            accept_dns: validated.accept_dns,
            enable_portmap: validated.enable_portmap,
            mtu: validated.mtu,
            udp_port: validated.udp_port,
        };

        let stack_options = self.build_stack_options(resources);
        let protocol_hash = compute_static_identity(input, enabled, inbound_enabled);
        let static_identity: Arc<[u8]> = stack_options.identity(protocol_hash).to_vec().into();
        let network = self
            .network
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(Weak::upgrade);

        Ok(component::Options {
            config,
            tag: input.tag.clone(),
            static_identity,
            enabled,
            inbound_enabled,
            adapter: Arc::downgrade(self),
            stack_options,
            mtu: validated.mtu,
            network,
            candidate,
        })
    }

    fn build_stack_options(&self, resources: &ResourcePreparation<'_>) -> RawIpStackOptions {
        let defaults = zero_config::RuntimeOptionsConfig::default();
        let runtime = resources
            .candidate()
            .map(|cfg| &cfg.runtime)
            .unwrap_or(&defaults);
        let totals = self.packet_return_totals.get().cloned().unwrap_or_default();
        RawIpStackOptions::from_config_with_packet_root(
            &runtime.network.udp_receive_queue,
            totals.clone(),
        )
        .with_packet_wire_memory(zero_stack::packet_output::memory::PacketWireMemory::Native)
        .with_packet_native_read_limits(
            runtime.effective_packet_native_read_total_max_frames(),
            runtime.effective_packet_native_read_total_max_bytes(),
        )
        .with_packet_transmit_limits(
            runtime.effective_packet_transmit_total_max_frames(),
            runtime.effective_packet_transmit_total_max_bytes(),
        )
        .with_packet_driver_metadata_limits(
            runtime.effective_packet_driver_metadata_total_max_allocations(),
            runtime.effective_packet_driver_metadata_total_max_bytes(),
        )
        .with_packet_return_rows(runtime)
        .with_packet_return_limits(
            runtime.effective_packet_return_max_frames(),
            runtime.effective_packet_return_max_bytes(),
        )
        .with_packet_return_totals(
            totals,
            runtime.effective_packet_return_total_max_frames(),
            runtime.effective_packet_return_total_max_bytes(),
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

fn compute_static_identity(
    input: &OutboundConfig,
    enabled: bool,
    inbound_enabled: bool,
) -> [u8; 32] {
    let mut writer = HashWriter(Sha256::new());
    let _ = writer.write_all(b"zero.tailscale.endpoint.v1");
    let _ = writer.write_all(input.tag.as_bytes());
    let _ = writer.write_all(&[u8::from(enabled), u8::from(inbound_enabled)]);
    let _ = serde_json::to_writer(&mut writer, &input.protocol);
    writer.0.finalize().into()
}
