//! Direct TCP/UDP network observation and dial failure formatting.
use std::net::SocketAddr;

use zero_core::Error;
use zero_engine::{
    FlowAddressFamilyFallbackObservation, FlowConnectionAttemptObservation, FlowEgressObservation,
    FlowNetworkInterfaceObservation, FlowNetworkObservation, FlowRemoteEndpoint,
    FlowRouteLookupObservation, FlowSocketBindingObservation,
};
use zero_platform_tokio::EgressSelection;

use super::super::direct_dial::{TcpDialAttempt, TcpDialFailure};
use super::{DirectAddressFamilyFallback, DirectTargetResolution};

pub(super) struct DirectNetworkDialObservation<'a> {
    pub(super) local: Option<SocketAddr>,
    pub(super) remote: SocketAddr,
    pub(super) resolved_candidates: &'a [SocketAddr],
    pub(super) attempts: &'a [TcpDialAttempt],
    pub(super) connect_stage: &'a str,
    pub(super) interface_bound: bool,
}

pub(super) fn log_dial_failure(kind: &str, failure: &TcpDialFailure) {
    tracing::debug!(
        connect_kind = kind,
        target = %failure.remote,
        candidates = ?failure.resolved_candidates,
        egress_generation = failure.selection.generation(),
        tun_active = failure.selection.tun_active(),
        route_source = ?failure.selection.route_source(),
        route_lookup = failure.selection.route_lookup_status().as_str(),
        binding_reason = failure.selection.binding_reason().as_str(),
        egress_name = failure.selection.interface().map(|value| value.name()),
        egress_index = failure.selection.interface().map(|value| value.index()),
        configured_egress_name = failure
            .selection
            .configured_interface()
            .map(|value| value.name()),
        configured_egress_index = failure
            .selection
            .configured_interface()
            .map(|value| value.index()),
        egress_unavailable_reason = failure.selection.unavailable_reason(),
        connect_stage = failure.stage,
        error = %failure.error,
        "TCP candidate dial failed"
    );
}

pub(super) fn dial_failure_error(failure: &TcpDialFailure, connect_error: &'static str) -> Error {
    if failure.stage == "select_egress" {
        if failure.remote.is_ipv6() {
            Error::Io("tun_ipv6_egress_unavailable")
        } else {
            Error::Io("tun_ipv4_egress_unavailable")
        }
    } else {
        Error::Io(connect_error)
    }
}

pub(super) fn direct_network_observation(
    selection: &EgressSelection,
    dial: DirectNetworkDialObservation<'_>,
    resolution: &DirectTargetResolution,
) -> FlowNetworkObservation {
    FlowNetworkObservation {
        local_address: dial.local.map(|address| FlowRemoteEndpoint {
            host: address.ip().to_string(),
            port: address.port(),
        }),
        remote_address: Some(socket_endpoint(dial.remote)),
        resolved_candidates: dial
            .resolved_candidates
            .iter()
            .copied()
            .map(socket_endpoint)
            .collect(),
        connection_attempts: dial
            .attempts
            .iter()
            .map(FlowConnectionAttemptObservation::from)
            .collect(),
        address_family_policy: Some(resolution.address_family_policy.to_owned()),
        address_family_fallback: resolution
            .fallback
            .as_ref()
            .filter(|fallback| !fallback.preserve_original_ipv6 || dial.remote.is_ipv4())
            .map(fallback_observation),
        selected_interface: selection.interface().map(|interface| {
            FlowNetworkInterfaceObservation {
                name: interface.name().to_owned(),
                index: interface.index(),
            }
        }),
        egress: Some(FlowEgressObservation {
            generation: selection.generation(),
            address_family: if dial.remote.is_ipv6() {
                "ipv6"
            } else {
                "ipv4"
            }
            .to_owned(),
            tun_active: selection.tun_active(),
            configured_interface: selection.configured_interface().map(|interface| {
                FlowNetworkInterfaceObservation {
                    name: interface.name().to_owned(),
                    index: interface.index(),
                }
            }),
            unavailable_reason: selection.unavailable_reason().map(ToOwned::to_owned),
        }),
        route_lookup: Some(FlowRouteLookupObservation {
            status: selection.route_lookup_status().as_str().to_owned(),
            source_address: selection.route_source().map(|source| source.to_string()),
            error: selection.route_lookup_error().map(ToOwned::to_owned),
        }),
        socket_binding: Some(FlowSocketBindingObservation {
            mode: match (
                selection.interface().is_some(),
                resolution.dial_policy.source_ip.is_some(),
            ) {
                (true, true) => "interface_and_source",
                (true, false) => "interface",
                (false, true) => "source",
                (false, false) => "system",
            }
            .to_owned(),
            reason: selection.binding_reason().as_str().to_owned(),
            interface_bound: dial.interface_bound,
        }),
        connect_stage: Some(dial.connect_stage.to_owned()),
    }
}

pub(super) fn log_address_family_fallback_result(
    event_type: &'static str,
    fallback: &DirectAddressFamilyFallback,
    stage: &'static str,
    selected_target: Option<SocketAddr>,
    error: Option<&dyn std::fmt::Display>,
) {
    tracing::info!(
        event_type,
        original_target = %fallback.original_target,
        domain = %fallback.domain,
        host_source = fallback.host_source,
        from_address_family = "ipv6",
        to_address_family = "ipv4",
        reason = fallback.reason,
        egress_generation = fallback.trigger_egress_generation,
        egress_unavailable_reason = fallback.unavailable_reason.as_deref(),
        stage,
        selected_target = selected_target.map(|target| target.to_string()),
        error = error.map(ToString::to_string),
        "address-family fallback completed"
    );
}

pub(super) fn fallback_observation(
    fallback: &DirectAddressFamilyFallback,
) -> FlowAddressFamilyFallbackObservation {
    FlowAddressFamilyFallbackObservation {
        from: "ipv6".to_owned(),
        to: "ipv4".to_owned(),
        reason: fallback.reason.to_owned(),
        trigger_egress_generation: fallback.trigger_egress_generation,
        unavailable_reason: fallback.unavailable_reason.clone(),
    }
}

fn socket_endpoint(address: SocketAddr) -> FlowRemoteEndpoint {
    FlowRemoteEndpoint {
        host: address.ip().to_string(),
        port: address.port(),
    }
}
