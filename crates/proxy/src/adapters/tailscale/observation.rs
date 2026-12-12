//! Tailscale endpoint observation (`zero.endpoint.tailscale.v1`) and health rows.

use std::{collections::BTreeMap, io, net::IpAddr};

use ::tailscale::{
    magicsock::PeerStatus,
    runtime::{NodePhase, NodeSnapshot},
};
use serde_json::json;
use zero_api::{
    EndpointCapabilities, EndpointHealthState, EndpointRuntimeState, OutboundDeviceHealthSnapshot,
    OutboundDeviceHealthState,
};
use zero_config::{EndpointBindingConfig, OutboundConfig, OutboundProtocolConfig, RuntimeConfig};
use zero_runtime::configuration::ControlBudgetPermit;

use super::TailscaleAdapter;
use crate::{
    adapters::devices::HealthRow,
    protocol_registry::{
        EndpointObservation, EndpointObservationCapability, ProtocolSupportCapability,
    },
};

pub(crate) const SCHEMA_ID: &str = "zero.endpoint.tailscale.v1";
pub(crate) const SCHEMA_VERSION: u32 = 1;

pub(crate) struct TailscalePeerRow {
    pub(crate) public_key: String,
    pub(crate) home_derp: u16,
    pub(crate) effective_derp: Option<u16>,
    pub(crate) active_path: &'static str,
    pub(crate) best_addr: Option<String>,
    pub(crate) best_addr_latency_ms: Option<u64>,
    pub(crate) trusted_direct: bool,
    pub(crate) last_handshake_age_ms: Option<u64>,
}

pub(crate) struct TailscaleObservationRows {
    pub(crate) state: EndpointRuntimeState,
    pub(crate) health: EndpointHealthState,
    pub(crate) phase: &'static str,
    pub(crate) self_node_key: Option<String>,
    pub(crate) self_addresses: Vec<IpAddr>,
    pub(crate) home_derp: u16,
    pub(crate) selected_exit_node: Option<String>,
    pub(crate) magic_dns_suffix: Option<String>,
    pub(crate) connected_derp_regions: Vec<u16>,
    pub(crate) derp_latencies_ms: BTreeMap<u16, u64>,
    pub(crate) mapping_varies_by_dest_ip: Option<bool>,
    pub(crate) working_ipv6: Option<bool>,
    pub(crate) portmap_protocol: Option<&'static str>,
    pub(crate) portmap_external_addr: Option<String>,
    pub(crate) advertised_endpoints: Vec<String>,
    pub(crate) last_error: Option<String>,
    pub(crate) peers: Vec<TailscalePeerRow>,
}

pub(super) fn phase_str(phase: NodePhase) -> &'static str {
    match phase {
        NodePhase::Starting => "starting",
        NodePhase::ConnectingControl => "connecting_control",
        NodePhase::Registering => "registering",
        NodePhase::Running => "running",
        NodePhase::Degraded => "degraded",
        NodePhase::Stopped => "stopped",
    }
}

pub(super) fn classify_snapshot(
    snapshot: Option<&NodeSnapshot>,
) -> (EndpointRuntimeState, EndpointHealthState) {
    let Some(snap) = snapshot else {
        return (EndpointRuntimeState::Stopped, EndpointHealthState::Unknown);
    };
    match snap.phase {
        NodePhase::Starting | NodePhase::ConnectingControl | NodePhase::Registering => {
            (EndpointRuntimeState::Running, EndpointHealthState::Unknown)
        }
        NodePhase::Running => {
            let health = if !snap.self_addresses.is_empty() {
                EndpointHealthState::Healthy
            } else {
                EndpointHealthState::Unknown
            };
            (EndpointRuntimeState::Running, health)
        }
        NodePhase::Degraded => (EndpointRuntimeState::Running, EndpointHealthState::Degraded),
        NodePhase::Stopped => (EndpointRuntimeState::Stopped, EndpointHealthState::Unknown),
    }
}

fn peer_active_path(peer: &PeerStatus) -> &'static str {
    if peer.trusted_direct && peer.best_addr.is_some() {
        "direct"
    } else if peer.effective_derp.is_some() {
        "derp"
    } else {
        "none"
    }
}

fn peer_row(peer: &PeerStatus) -> TailscalePeerRow {
    TailscalePeerRow {
        public_key: peer.node_key.to_string(),
        home_derp: peer.home_derp,
        effective_derp: peer.effective_derp,
        active_path: peer_active_path(peer),
        best_addr: peer.best_addr.map(|addr| addr.to_string()),
        best_addr_latency_ms: peer.best_addr_latency.map(|lat| lat.as_millis() as u64),
        trusted_direct: peer.trusted_direct,
        last_handshake_age_ms: peer.last_handshake_age.map(|age| age.as_millis() as u64),
    }
}

fn snapshot_to_device_health(
    tag: String,
    snapshot: Option<&NodeSnapshot>,
) -> OutboundDeviceHealthSnapshot {
    let Some(snap) = snapshot else {
        return OutboundDeviceHealthSnapshot {
            tag,
            peer_index: 0,
            state: OutboundDeviceHealthState::Stopped,
            ..Default::default()
        };
    };
    let state = match snap.phase {
        NodePhase::Starting | NodePhase::ConnectingControl | NodePhase::Registering => {
            OutboundDeviceHealthState::AwaitingHandshake
        }
        NodePhase::Running => {
            if snap.self_addresses.is_empty() {
                OutboundDeviceHealthState::AwaitingHandshake
            } else {
                OutboundDeviceHealthState::Reachable
            }
        }
        NodePhase::Degraded => OutboundDeviceHealthState::Degraded,
        NodePhase::Stopped => OutboundDeviceHealthState::Stopped,
    };
    let last_handshake_age_ms = snap
        .peers
        .iter()
        .filter_map(|peer| peer.last_handshake_age)
        .min()
        .map(|age| age.as_millis() as u64);
    OutboundDeviceHealthSnapshot {
        tag,
        peer_index: 0,
        state,
        last_handshake_age_ms,
        last_authenticated_packet_age_ms: None,
        endpoint_resolution_failed: false,
        diagnostics: None,
    }
}

impl EndpointObservationCapability for TailscaleAdapter {
    fn observe_endpoint(
        &self,
        binding: &EndpointBindingConfig,
        _config: &RuntimeConfig,
    ) -> Option<EndpointObservation> {
        if binding.protocol != self.name() {
            return None;
        }
        let live = self.active_node(&binding.tag);
        let snapshot = live
            .as_ref()
            .and_then(|node| node.node.get())
            .map(|handle| handle.snapshot());
        let (state, health) = classify_snapshot(snapshot.as_ref());
        let incarnations = live
            .as_ref()
            .map(|node| vec![node.incarnation])
            .unwrap_or_default();

        let details_value = match &snapshot {
            Some(snap) => {
                let peers: Vec<_> = snap
                    .peers
                    .iter()
                    .map(|peer| {
                        json!({
                            "public_key": peer.node_key.to_string(),
                            "home_derp": peer.home_derp,
                            "effective_derp": peer.effective_derp,
                            "active_path": peer_active_path(peer),
                            "best_addr": peer.best_addr.map(|addr| addr.to_string()),
                            "best_addr_latency_ms": peer.best_addr_latency.map(|lat| lat.as_millis() as u64),
                            "trusted_direct": peer.trusted_direct,
                            "last_handshake_age_ms": peer.last_handshake_age.map(|age| age.as_millis() as u64),
                        })
                    })
                    .collect();
                json!({
                    "phase": phase_str(snap.phase),
                    "self_node_key": snap.self_node_key.to_string(),
                    "self_addresses": snap.self_addresses.iter().map(ToString::to_string).collect::<Vec<_>>(),
                    "home_derp": snap.home_derp,
                    "selected_exit_node": snap.selected_exit_node,
                    "magic_dns_suffix": snap.magic_dns_suffix,
                    "connected_derp_regions": snap.connected_derp_regions,
                    "derp_latencies_ms": snap.derp_latencies_ms,
                    "mapping_varies_by_dest_ip": snap.mapping_varies_by_dest_ip,
                    "working_ipv6": snap.working_ipv6,
                    "portmap_protocol": snap.portmap_protocol,
                    "portmap_external_addr": snap.portmap_external_addr.map(|addr| addr.to_string()),
                    "advertised_endpoints": snap.advertised_endpoints,
                    "last_error": snap.last_error,
                    "peers": peers,
                })
            }
            None => json!({
                "phase": "stopped",
                "self_node_key": null,
                "self_addresses": [],
                "home_derp": 0,
                "selected_exit_node": null,
                "magic_dns_suffix": null,
                "connected_derp_regions": [],
                "derp_latencies_ms": {},
                "mapping_varies_by_dest_ip": null,
                "working_ipv6": null,
                "portmap_protocol": null,
                "portmap_external_addr": null,
                "advertised_endpoints": [],
                "last_error": null,
                "peers": [],
            }),
        };

        Some(EndpointObservation {
            supported: EndpointCapabilities {
                directions: binding.supported_directions,
                packet: true,
                stream: !binding.outbound_tags.is_empty(),
                datagram: !binding.outbound_tags.is_empty(),
                derived_stream: !binding.outbound_tags.is_empty(),
                derived_datagram: !binding.outbound_tags.is_empty(),
                peer_address_learning: true,
                operations: vec![
                    "list".into(),
                    "get".into(),
                    "details".into(),
                    "diagnose".into(),
                ],
                operation_capabilities: Default::default(),
            },
            state,
            health,
            generation: None,
            incarnations,
            details: Some((SCHEMA_ID.into(), SCHEMA_VERSION, details_value)),
        })
    }
}

impl TailscaleAdapter {
    pub(crate) fn control_endpoint_rows(
        &self,
        binding: &EndpointBindingConfig,
        _config: &RuntimeConfig,
        workspace: &mut ControlBudgetPermit,
    ) -> io::Result<TailscaleObservationRows> {
        let snapshot = self
            .active_node(&binding.tag)
            .and_then(|node| node.node.get().cloned())
            .map(|handle| handle.snapshot());
        let (state, health) = classify_snapshot(snapshot.as_ref());

        let Some(snap) = snapshot else {
            return Ok(TailscaleObservationRows {
                state,
                health,
                phase: "stopped",
                self_node_key: None,
                self_addresses: Vec::new(),
                home_derp: 0,
                selected_exit_node: None,
                magic_dns_suffix: None,
                connected_derp_regions: Vec::new(),
                derp_latencies_ms: BTreeMap::new(),
                mapping_varies_by_dest_ip: None,
                working_ipv6: None,
                portmap_protocol: None,
                portmap_external_addr: None,
                advertised_endpoints: Vec::new(),
                last_error: None,
                peers: Vec::new(),
            });
        };

        let bytes = snap
            .peers
            .len()
            .checked_mul(std::mem::size_of::<TailscalePeerRow>())
            .ok_or_else(|| io::Error::other("tailscale peer workspace overflow"))?;
        workspace.grow(bytes)?;

        let mut peers = Vec::new();
        peers
            .try_reserve_exact(snap.peers.len())
            .map_err(io::Error::other)?;
        for peer in &snap.peers {
            peers.push(peer_row(peer));
        }

        Ok(TailscaleObservationRows {
            state,
            health,
            phase: phase_str(snap.phase),
            self_node_key: Some(snap.self_node_key.to_string()),
            self_addresses: snap.self_addresses,
            home_derp: snap.home_derp,
            selected_exit_node: snap.selected_exit_node,
            magic_dns_suffix: snap.magic_dns_suffix,
            connected_derp_regions: snap.connected_derp_regions,
            derp_latencies_ms: snap.derp_latencies_ms,
            mapping_varies_by_dest_ip: snap.mapping_varies_by_dest_ip,
            working_ipv6: snap.working_ipv6,
            portmap_protocol: snap.portmap_protocol,
            portmap_external_addr: snap.portmap_external_addr.map(|addr| addr.to_string()),
            advertised_endpoints: snap.advertised_endpoints,
            last_error: snap.last_error,
            peers,
        })
    }

    pub(crate) fn health_row_count(&self, config: &RuntimeConfig) -> io::Result<usize> {
        Ok(config
            .outbounds
            .iter()
            .filter(|outbound| {
                matches!(outbound.protocol, OutboundProtocolConfig::Tailscale { .. })
            })
            .count())
    }

    pub(crate) fn fill_health_rows(&self, config: &RuntimeConfig, rows: &mut Vec<HealthRow>) {
        for (outbound_index, outbound) in config.outbounds.iter().enumerate() {
            if !matches!(outbound.protocol, OutboundProtocolConfig::Tailscale { .. }) {
                continue;
            }
            let snapshot = self
                .active_node(&outbound.tag)
                .and_then(|node| node.node.get().cloned())
                .map(|handle| handle.snapshot());
            rows.push(HealthRow {
                outbound: outbound_index,
                facts: snapshot_to_device_health(String::new(), snapshot.as_ref()),
            });
        }
    }

    pub(crate) fn outbound_device_health(
        &self,
        outbounds: &[&OutboundConfig],
    ) -> Vec<OutboundDeviceHealthSnapshot> {
        let mut results = Vec::new();
        for outbound in outbounds {
            if !matches!(outbound.protocol, OutboundProtocolConfig::Tailscale { .. }) {
                continue;
            }
            let snapshot = self
                .active_node(&outbound.tag)
                .and_then(|node| node.node.get().cloned())
                .map(|handle| handle.snapshot());
            results.push(snapshot_to_device_health(
                outbound.tag.clone(),
                snapshot.as_ref(),
            ));
        }
        results
    }

    pub(crate) async fn diagnose_endpoint_async(
        &self,
        binding: &EndpointBindingConfig,
        action: &str,
        peer: Option<&str>,
    ) -> zero_api::ApiResult<serde_json::Value> {
        let normalized = if action.trim().is_empty() {
            "refresh"
        } else {
            action.trim()
        };
        if normalized != "ping" {
            return self.diagnose_endpoint(binding, normalized, peer);
        }
        let Some(handle) = self
            .active_node(&binding.tag)
            .and_then(|node| node.node.get().cloned())
        else {
            return Err(zero_api::ApiError::new(
                zero_api::ApiErrorCode::Conflict,
                format!(
                    "tailscale endpoint `{}` is not running",
                    binding.endpoint_id
                ),
            ));
        };
        let target = peer
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                zero_api::ApiError::new(
                    zero_api::ApiErrorCode::InvalidArgument,
                    "tailscale `ping` diagnostic requires a non-empty `peer` public key",
                )
            })?;
        let snap = handle.snapshot();
        let matched = snap
            .peers
            .iter()
            .find(|p| {
                let key = p.node_key.to_string();
                key.eq_ignore_ascii_case(target)
                    || key
                        .to_ascii_lowercase()
                        .starts_with(&target.to_ascii_lowercase())
            })
            .cloned()
            .ok_or_else(|| {
                zero_api::ApiError::new(
                    zero_api::ApiErrorCode::NotFound,
                    format!("tailscale peer `{target}` not found"),
                )
            })?;
        let (latest, fresh_pong, elapsed) = handle
            .probe_peer_and_wait(matched.node_key, std::time::Duration::from_millis(1500))
            .await
            .map_err(|err| {
                zero_api::ApiError::new(
                    zero_api::ApiErrorCode::Internal,
                    format!("failed to probe tailscale peer: {err}"),
                )
            })?;
        let peer_status = latest.unwrap_or(matched);
        Ok(json!({
            "endpoint_id": binding.endpoint_id,
            "protocol": "tailscale",
            "action": "ping",
            "triggered": true,
            "fresh_pong": fresh_pong,
            "probe_elapsed_ms": elapsed.as_millis() as u64,
            "peer": {
                "public_key": peer_status.node_key.to_string(),
                "home_derp": peer_status.home_derp,
                "effective_derp": peer_status.effective_derp,
                "active_path": peer_active_path(&peer_status),
                "best_addr": peer_status.best_addr.map(|addr| addr.to_string()),
                "best_addr_latency_ms": peer_status.best_addr_latency.map(|lat| lat.as_millis() as u64),
                "trusted_direct": peer_status.trusted_direct,
                "last_handshake_age_ms": peer_status.last_handshake_age.map(|age| age.as_millis() as u64),
            },
        }))
    }

    pub(crate) fn diagnose_endpoint(
        &self,
        binding: &EndpointBindingConfig,
        action: &str,
        peer: Option<&str>,
    ) -> zero_api::ApiResult<serde_json::Value> {
        let Some(handle) = self
            .active_node(&binding.tag)
            .and_then(|node| node.node.get().cloned())
        else {
            return Err(zero_api::ApiError::new(
                zero_api::ApiErrorCode::Conflict,
                format!(
                    "tailscale endpoint `{}` is not running",
                    binding.endpoint_id
                ),
            ));
        };

        let normalized = if action.trim().is_empty() {
            "refresh"
        } else {
            action.trim()
        };

        match normalized {
            "refresh" | "netcheck" => {
                handle.trigger_diagnostic_refresh().map_err(|err| {
                    zero_api::ApiError::new(
                        zero_api::ApiErrorCode::Internal,
                        format!("failed to trigger tailscale diagnostic refresh: {err}"),
                    )
                })?;
                let snap = handle.snapshot();
                Ok(json!({
                    "endpoint_id": binding.endpoint_id,
                    "protocol": "tailscale",
                    "action": normalized,
                    "triggered": true,
                    "phase": phase_str(snap.phase),
                    "home_derp": snap.home_derp,
                    "connected_derp_regions": snap.connected_derp_regions,
                    "derp_latencies_ms": snap.derp_latencies_ms,
                    "mapping_varies_by_dest_ip": snap.mapping_varies_by_dest_ip,
                    "working_ipv6": snap.working_ipv6,
                    "portmap_protocol": snap.portmap_protocol,
                    "portmap_external_addr": snap.portmap_external_addr.map(|addr| addr.to_string()),
                    "advertised_endpoints": snap.advertised_endpoints,
                }))
            }
            "ping" => {
                let target = peer
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        zero_api::ApiError::new(
                            zero_api::ApiErrorCode::InvalidArgument,
                            "tailscale `ping` diagnostic requires a non-empty `peer` public key",
                        )
                    })?;
                let snap = handle.snapshot();
                let matched = snap
                    .peers
                    .iter()
                    .find(|p| {
                        let key = p.node_key.to_string();
                        key.eq_ignore_ascii_case(target)
                            || key
                                .to_ascii_lowercase()
                                .starts_with(&target.to_ascii_lowercase())
                    })
                    .cloned()
                    .ok_or_else(|| {
                        zero_api::ApiError::new(
                            zero_api::ApiErrorCode::NotFound,
                            format!("tailscale peer `{target}` not found"),
                        )
                    })?;
                handle.trigger_peer_probe(matched.node_key).map_err(|err| {
                    zero_api::ApiError::new(
                        zero_api::ApiErrorCode::Internal,
                        format!("failed to trigger tailscale peer probe: {err}"),
                    )
                })?;
                Ok(json!({
                    "endpoint_id": binding.endpoint_id,
                    "protocol": "tailscale",
                    "action": "ping",
                    "triggered": true,
                    "peer": {
                        "public_key": matched.node_key.to_string(),
                        "home_derp": matched.home_derp,
                        "effective_derp": matched.effective_derp,
                        "active_path": peer_active_path(&matched),
                        "best_addr": matched.best_addr.map(|addr| addr.to_string()),
                        "best_addr_latency_ms": matched.best_addr_latency.map(|lat| lat.as_millis() as u64),
                        "trusted_direct": matched.trusted_direct,
                        "last_handshake_age_ms": matched.last_handshake_age.map(|age| age.as_millis() as u64),
                    },
                }))
            }
            other => Err(zero_api::ApiError::new(
                zero_api::ApiErrorCode::InvalidArgument,
                format!(
                    "unsupported tailscale diagnostic action `{other}`; expected `refresh`, `netcheck`, or `ping`"
                ),
            )),
        }
    }
}
