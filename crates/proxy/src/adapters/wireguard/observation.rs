//! Project existing protocol/device facts into a neutral resource observer.

use serde_json::json;
use zero_api::{
    EndpointCapabilities, EndpointHealthState, EndpointRuntimeState, OutboundDeviceHealthState,
};
use zero_config::{
    EndpointBindingConfig, InboundProtocolConfig, OutboundProtocolConfig, RuntimeConfig,
};

use super::WireguardAdapter;
use crate::protocol_registry::{EndpointObservation, EndpointObservationCapability};

impl EndpointObservationCapability for WireguardAdapter {
    fn observe_endpoint(
        &self,
        binding: &EndpointBindingConfig,
        config: &RuntimeConfig,
    ) -> Option<EndpointObservation> {
        if binding.protocol != self.name() {
            return None;
        }
        let outbounds: Vec<_> = config
            .outbounds
            .iter()
            .filter(|outbound| binding.outbound_tags.contains(&outbound.tag))
            .collect();
        let health = self.outbound_device_health(&outbounds);
        let inbound_device = binding
            .inbound_tags
            .iter()
            .find_map(|tag| self.active_inbound_live(tag));
        let inbound_live = inbound_device.is_some();
        let outbound_live = !health.is_empty()
            && health.iter().any(|peer| {
                !matches!(
                    peer.state,
                    OutboundDeviceHealthState::NotStarted
                        | OutboundDeviceHealthState::EndpointUnresolved
                        | OutboundDeviceHealthState::Stopped
                )
            });
        let state = if inbound_live || outbound_live {
            EndpointRuntimeState::Running
        } else {
            EndpointRuntimeState::Stopped
        };
        let health_state = if health.iter().any(|peer| {
            matches!(
                peer.state,
                OutboundDeviceHealthState::Degraded | OutboundDeviceHealthState::EndpointUnresolved
            )
        }) {
            EndpointHealthState::Degraded
        } else if health
            .iter()
            .any(|peer| peer.state == OutboundDeviceHealthState::Reachable)
        {
            EndpointHealthState::Healthy
        } else {
            EndpointHealthState::Unknown
        };
        let mut peers = Vec::new();
        if let Some(outbound) = outbounds.first() {
            if let OutboundProtocolConfig::Wireguard {
                peers: configured, ..
            } = &outbound.protocol
            {
                for (index, peer) in configured.iter().enumerate() {
                    let source = inbound_device
                        .as_ref()
                        .and_then(|device| device.peer_source(index));
                    peers.push(json!({
                        "peer_id": wireguard::validation::public_peer_id(&peer.public_key).ok(),
                        "peer_index": index, "public_key": peer.public_key,
                        "allowed_ips": peer.allowed_ips, "configured_endpoint": (!peer.endpoint.is_empty()).then_some(&peer.endpoint),
                        "authenticated_endpoint": source.and_then(|fact| fact.authenticated_endpoint).map(|address| address.to_string()),
                        "source_known": source.and_then(|fact| fact.source_known),
                        "last_authenticated_packet_age_ms": source.and_then(|fact| fact.last_authenticated_packet_age).map(|age| age.as_millis() as u64),
                        "health": health.iter().find(|fact| fact.peer_index == index),
                    }));
                }
            }
        } else if let Some(inbound) = config
            .inbounds
            .iter()
            .find(|inbound| binding.inbound_tags.contains(&inbound.tag))
        {
            if let InboundProtocolConfig::Wireguard {
                peers: configured, ..
            } = &inbound.protocol
            {
                for (index, peer) in configured.iter().enumerate() {
                    let source = inbound_device
                        .as_ref()
                        .and_then(|device| device.peer_source(index));
                    peers.push(json!({
                        "peer_id": wireguard::validation::public_peer_id(&peer.public_key).ok(),
                        "peer_index": index, "public_key": peer.public_key,
                        "allowed_ips": peer.allowed_ips, "configured_endpoint": null,
                        "authenticated_endpoint": source.and_then(|fact| fact.authenticated_endpoint).map(|address| address.to_string()),
                        "source_known": source.and_then(|fact| fact.source_known),
                        "last_authenticated_packet_age_ms": source.and_then(|fact| fact.last_authenticated_packet_age).map(|age| age.as_millis() as u64),
                        "health": null,
                    }));
                }
            }
        }
        // A linked endpoint owns one protocol/I/O incarnation. Derived client
        // stacks are direction-scoped users, not a replacement of that endpoint.
        let mut incarnations = if inbound_live {
            Vec::new()
        } else {
            self.pool.incarnations(&binding.outbound_tags)
        };
        if let Some(device) = &inbound_device {
            incarnations.push(device.incarnation());
        }
        if inbound_live {
            let active = self.active.lock().unwrap_or_else(|e| e.into_inner());
            for tag in &binding.inbound_tags {
                if let Some(link) = active.linked_endpoints.get(tag) {
                    incarnations.push(
                        link.io_incarnation
                            .load(std::sync::atomic::Ordering::Acquire),
                    );
                }
            }
        }
        incarnations.sort_unstable();
        Some(EndpointObservation {
            incarnations,
            supported: EndpointCapabilities {
                directions: binding.supported_directions,
                packet: true,
                stream: !binding.outbound_tags.is_empty(),
                datagram: !binding.outbound_tags.is_empty(),
                derived_stream: !binding.outbound_tags.is_empty(),
                derived_datagram: !binding.outbound_tags.is_empty(),
                peer_address_learning: binding.supported_directions.inbound,
                operations: vec![
                    "list".into(),
                    "get".into(),
                    "details".into(),
                    "diagnose".into(),
                ],
                operation_capabilities: Default::default(),
            },
            state,
            health: health_state,
            generation: None,
            details: Some((
                super::endpoint_details::SCHEMA_ID.into(),
                super::endpoint_details::SCHEMA_VERSION,
                json!({ "peers": peers }),
            )),
        })
    }
}

impl WireguardAdapter {
    pub(crate) fn diagnose_endpoint(
        &self,
        binding: &EndpointBindingConfig,
        config: &RuntimeConfig,
        action: &str,
        peer: Option<&str>,
    ) -> zero_api::ApiResult<serde_json::Value> {
        let normalized = if action.trim().is_empty() {
            "refresh"
        } else {
            action.trim()
        };
        if !matches!(normalized, "refresh" | "rehandshake") {
            return Err(zero_api::ApiError::new(
                zero_api::ApiErrorCode::InvalidArgument,
                format!(
                    "unsupported wireguard diagnostic action `{normalized}`; expected `refresh` or `rehandshake`"
                ),
            ));
        }

        let outbounds: Vec<_> = config
            .outbounds
            .iter()
            .filter(|outbound| binding.outbound_tags.contains(&outbound.tag))
            .collect();
        let health = self.outbound_device_health(&outbounds);
        let inbound_device = binding
            .inbound_tags
            .iter()
            .find_map(|tag| self.active_inbound_live(tag));

        if health.is_empty() && inbound_device.is_none() {
            return Err(zero_api::ApiError::new(
                zero_api::ApiErrorCode::Conflict,
                format!(
                    "wireguard endpoint `{}` is not running",
                    binding.endpoint_id
                ),
            ));
        }

        let mut rehandshake_dispatched = 0usize;
        let mut peers = Vec::new();
        if let Some(outbound) = outbounds.first() {
            if let OutboundProtocolConfig::Wireguard {
                peers: configured, ..
            } = &outbound.protocol
            {
                let mut matched_indices = Vec::new();
                for (index, cfg_peer) in configured.iter().enumerate() {
                    if let Some(filter) = peer.map(str::trim).filter(|s| !s.is_empty()) {
                        let peer_id = wireguard::validation::public_peer_id(&cfg_peer.public_key)
                            .ok()
                            .unwrap_or_default();
                        if !cfg_peer.public_key.starts_with(filter)
                            && !peer_id.starts_with(filter)
                            && filter != index.to_string()
                        {
                            continue;
                        }
                    }
                    matched_indices.push(index);
                    let source = inbound_device
                        .as_ref()
                        .and_then(|device| device.peer_source(index));
                    peers.push(json!({
                        "peer_index": index,
                        "peer_id": wireguard::validation::public_peer_id(&cfg_peer.public_key).ok(),
                        "public_key": cfg_peer.public_key,
                        "configured_endpoint": (!cfg_peer.endpoint.is_empty()).then_some(&cfg_peer.endpoint),
                        "authenticated_endpoint": source.and_then(|f| f.authenticated_endpoint).map(|a| a.to_string()),
                        "last_authenticated_packet_age_ms": source.and_then(|f| f.last_authenticated_packet_age).map(|a| a.as_millis() as u64),
                        "health": health.iter().find(|f| f.peer_index == index),
                    }));
                }

                if normalized == "rehandshake" {
                    if peer.map(str::trim).is_some_and(|s| !s.is_empty()) {
                        for idx in &matched_indices {
                            rehandshake_dispatched +=
                                self.pool.trigger_rehandshake(&outbound.tag, Some(*idx));
                        }
                    } else {
                        rehandshake_dispatched +=
                            self.pool.trigger_rehandshake(&outbound.tag, None);
                    }
                }
            }
        }

        if normalized == "rehandshake" {
            let linked_targets: Vec<_> = {
                let active = self
                    .active
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                binding
                    .inbound_tags
                    .iter()
                    .filter_map(|tag| active.linked_endpoints.get(tag).cloned())
                    .collect()
            };
            for linked in linked_targets {
                rehandshake_dispatched += linked.trigger_rehandshake();
            }
        }

        Ok(json!({
            "endpoint_id": binding.endpoint_id,
            "protocol": "wireguard",
            "action": normalized,
            "triggered": true,
            "rehandshake_dispatched": rehandshake_dispatched,
            "peers": peers,
        }))
    }
}

use crate::protocol_registry::ProtocolSupportCapability;
