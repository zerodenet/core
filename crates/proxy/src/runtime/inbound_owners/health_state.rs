//! Per-inbound health, isolation, and automatic recovery observability state.
//!
//! Combines live `InboundOwner` runtime facts with configured enabled inbounds
//! so missing listeners remain visible and attributable to exact ports and
//! transports even after an isolated owner has been physically retired.

use std::collections::{BTreeMap, HashMap};

use zero_api::{
    InboundListenerFailureSnapshot, InboundListenerHealthSnapshot, InboundListenerRecoveryPhase,
    InboundListenerRecoverySnapshot, InboundListenerState,
};
use zero_config::{InboundConfig, InboundProtocolConfig, RuntimeConfig, TransparentNetwork};
use zero_core::component::ComponentInstanceId;
use zero_engine::EndpointAdmission;

use super::{InboundOwner, InboundOwnerRegistry};

#[derive(Debug, Clone, Default)]
pub(super) struct InboundHealthRecord {
    pub(super) last_failure: Option<InboundListenerFailureSnapshot>,
    pub(super) recovery: Option<InboundListenerRecoverySnapshot>,
}

pub(crate) fn inbound_transport_label(inbound: &InboundConfig) -> &'static str {
    match &inbound.protocol {
        InboundProtocolConfig::Hysteria2 { .. }
        | InboundProtocolConfig::Wireguard { .. }
        | InboundProtocolConfig::Tuic { .. }
        | InboundProtocolConfig::Masque { .. } => "udp",
        InboundProtocolConfig::Mieru { transport, .. } => match transport {
            zero_config::MieruTransport::Tcp => "tcp",
            zero_config::MieruTransport::Udp => "udp",
        },
        InboundProtocolConfig::Vless {
            quic,
            hysteria,
            mkcp,
            ..
        } if quic.is_some() || hysteria.is_some() || mkcp.is_some() => "udp",
        InboundProtocolConfig::Tproxy { network } => match network {
            TransparentNetwork::Both => "tcp+udp",
            TransparentNetwork::Tcp => "tcp",
            TransparentNetwork::Udp => "udp",
        },
        InboundProtocolConfig::Direct { .. }
        | InboundProtocolConfig::Shadowsocks { .. }
        | InboundProtocolConfig::Socks5 { .. }
        | InboundProtocolConfig::Mixed { .. } => {
            if inbound.udp.enabled {
                "tcp+udp"
            } else {
                "tcp"
            }
        }
        InboundProtocolConfig::HttpConnect
        | InboundProtocolConfig::Vless { .. }
        | InboundProtocolConfig::Trojan { .. }
        | InboundProtocolConfig::Vmess { .. }
        | InboundProtocolConfig::Redirect
        | InboundProtocolConfig::Anytls { .. }
        | InboundProtocolConfig::Shadowtls { .. } => "tcp",
    }
}

impl InboundOwnerRegistry {
    /// Resolve the exact inbound tag currently owning `instance`, without
    /// guessing across generations.
    pub(crate) fn tag_for_instance(&self, instance: ComponentInstanceId) -> Option<String> {
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((tag, _)) = entries
            .iter()
            .find(|(_, owner)| owner.identity() == instance)
        {
            return Some(tag.clone());
        }
        drop(entries);
        let reservations = self
            .reservations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reservations
            .entries
            .iter()
            .find(|(_, owner)| owner.identity() == instance)
            .map(|(tag, _)| tag.clone())
    }

    pub(crate) fn record_listener_failure(
        &self,
        tag: &str,
        failure: InboundListenerFailureSnapshot,
    ) {
        let mut states = self
            .health_states
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        states.entry(tag.to_owned()).or_default().last_failure = Some(failure);
    }

    pub(crate) fn record_listener_recovery(
        &self,
        tag: &str,
        recovery: Option<InboundListenerRecoverySnapshot>,
    ) {
        let mut states = self
            .health_states
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = states.entry(tag.to_owned()).or_default();
        entry.recovery = recovery;
    }

    pub(crate) fn recovery_count(&self, tag: &str) -> u64 {
        self.health_states
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(tag)
            .and_then(|record| record.recovery.as_ref())
            .map_or(0, |recovery| recovery.recovery_count)
    }

    pub(crate) fn clear_listener_health_state(&self, tag: &str) {
        self.health_states
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(tag);
    }

    pub(crate) fn prune_listener_health_states(&self, config: &RuntimeConfig) {
        let mut states = self
            .health_states
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        states.retain(|tag, _| config.inbounds.iter().any(|inbound| inbound.tag == *tag));
    }

    pub(crate) fn listener_health_count_for_config(
        &self,
        config: &RuntimeConfig,
        admission: &EndpointAdmission<'_>,
    ) -> usize {
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut count = entries.len();
        for inbound in &config.inbounds {
            if admission.listener_enabled(&inbound.tag) && !entries.contains_key(&inbound.tag) {
                count = count.saturating_add(1);
            }
        }
        count
    }

    pub(crate) fn fill_listener_health_for_config(
        &self,
        config: &RuntimeConfig,
        admission: &EndpointAdmission<'_>,
        orchestration_ready: bool,
        out: &mut Vec<InboundListenerHealthSnapshot>,
    ) {
        let live_entries: HashMap<String, std::sync::Arc<InboundOwner>> = {
            let guard = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .iter()
                .map(|(tag, owner)| (tag.clone(), owner.clone()))
                .collect()
        };
        let records: HashMap<String, InboundHealthRecord> = {
            let guard = self
                .health_states
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.clone()
        };

        let mut configured: BTreeMap<&str, &InboundConfig> = BTreeMap::new();
        for inbound in &config.inbounds {
            if admission.listener_enabled(&inbound.tag) {
                configured.insert(inbound.tag.as_str(), inbound);
            }
        }

        let mut all_tags: BTreeMap<String, ()> = BTreeMap::new();
        for tag in configured.keys() {
            all_tags.insert((*tag).to_owned(), ());
        }
        for tag in live_entries.keys() {
            all_tags.insert(tag.clone(), ());
        }

        for tag in all_tags.into_keys() {
            let cfg = configured.get(tag.as_str()).copied();
            let owner = live_entries.get(&tag);
            let record = records.get(&tag);

            let mut snap = match owner {
                Some(owner) => owner.listener_health(&tag),
                None => InboundListenerHealthSnapshot {
                    tag: tag.clone(),
                    ..Default::default()
                },
            };

            if let Some(cfg) = cfg {
                snap.protocol = Some(cfg.protocol.protocol_name().to_owned());
                snap.transport = Some(inbound_transport_label(cfg).to_owned());
                snap.listen_address = Some(cfg.listen.address.clone());
                snap.listen_port = Some(cfg.listen.port);
            }

            if let Some(record) = record {
                snap.last_failure = record.last_failure.clone();
                snap.recovery = record.recovery.clone();
            }

            match owner {
                Some(owner) => {
                    if let Some(bound) = owner.bound_address() {
                        snap.listen_address = Some(bound.ip().to_string());
                        snap.listen_port = Some(bound.port());
                    }
                    let id = owner.identity();
                    snap.instance_component = Some(id.component.0);
                    snap.instance_generation = Some(id.generation.0);
                    let isolated = owner.is_faulted();
                    let ready = !isolated && owner.is_running() && owner.is_ready();
                    snap.isolated = isolated;
                    snap.missing = false;
                    snap.ready = Some(ready);
                    snap.state =
                        Some(if isolated {
                            if snap.recovery.as_ref().is_some_and(|r| {
                                matches!(
                                    r.phase,
                                    InboundListenerRecoveryPhase::ClosingOld
                                        | InboundListenerRecoveryPhase::Rebuilding
                                )
                            }) {
                                InboundListenerState::Recovering
                            } else if snap.recovery.as_ref().is_some_and(|r| {
                                r.phase == InboundListenerRecoveryPhase::CircuitOpen
                            }) {
                                InboundListenerState::CircuitOpen
                            } else {
                                InboundListenerState::Isolated
                            }
                        } else if ready {
                            InboundListenerState::Ready
                        } else {
                            InboundListenerState::Starting
                        });
                }
                None => {
                    let has_active_recovery = snap.recovery.as_ref().is_some_and(|r| {
                        matches!(
                            r.phase,
                            InboundListenerRecoveryPhase::Scheduled
                                | InboundListenerRecoveryPhase::ClosingOld
                                | InboundListenerRecoveryPhase::Rebuilding
                        )
                    });
                    let circuit_open = snap
                        .recovery
                        .as_ref()
                        .is_some_and(|r| r.phase == InboundListenerRecoveryPhase::CircuitOpen);
                    let is_missing = orchestration_ready || has_active_recovery || circuit_open;
                    snap.isolated = false;
                    snap.missing = is_missing;
                    snap.ready = Some(false);
                    snap.state = Some(if circuit_open {
                        InboundListenerState::CircuitOpen
                    } else if has_active_recovery {
                        InboundListenerState::Recovering
                    } else if is_missing {
                        InboundListenerState::Missing
                    } else {
                        InboundListenerState::Starting
                    });
                }
            }

            out.push(snap);
        }
    }
}
