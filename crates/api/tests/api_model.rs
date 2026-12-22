use std::collections::BTreeMap;

use serde_json::json;
use zero_api::{
    event_type, ApiErrorCode, ApiEvent, AuthContext, AuthInfo, CommandRequest, ConfigApplyCommand,
    ConfigValidateCommand, EndpointRef, FakeIpClearCommand, FlowEventPayload, FlowOutcome,
    FlowTiming, Network, Permission, PolicySelectCommand, PrincipalRevokeCommand,
    PrincipalRevokedPayload, RouteDecision, TargetAddress, TrafficStats, EVENT_SCHEMA_ID,
};

#[test]
fn tun_start_defaults_to_transactional_automatic_routes() {
    let command: zero_api::TunStartCommand = serde_json::from_value(serde_json::json!({
        "addr": "10.0.0.1",
        "tag": "tun"
    }))
    .expect("deserialize TUN command");

    assert!(command.auto_route);
    assert!(command.include_cidrs.is_empty());
    assert!(command.exclude_cidrs.is_empty());
    assert!(command.dual_stack);
    assert!(command.strict_route);
    assert!(command.dns_hijack);
    assert_eq!(command.secondary_addr, None);
}

#[test]
fn tun_start_accepts_an_explicit_secondary_address() {
    let command: zero_api::TunStartCommand = serde_json::from_value(serde_json::json!({
        "addr": "10.0.0.1/24",
        "secondary_addr": "fd77::1/64",
        "tag": "tun"
    }))
    .expect("deserialize dual-stack TUN command");

    assert_eq!(command.secondary_addr.as_deref(), Some("fd77::1/64"));
}

#[test]
fn tun_status_defaults_to_command_managed_for_forward_compatibility() {
    let status: zero_api::TunStatusSnapshot = serde_json::from_value(serde_json::json!({
        "running": true,
        "name": "tun0"
    }))
    .expect("deserialize legacy TUN status");

    assert!(!status.managed_by_config);
    assert_eq!(
        status.ipv4_egress.availability,
        zero_api::TunFamilyEgressAvailability::Unknown
    );
    assert_eq!(status.network_generation, 0);
    assert_eq!(status.ipv6_to_ipv4_fallbacks, 0);
}

#[test]
fn flow_path_network_context_is_additive_and_optional() {
    let legacy: zero_api::FlowPath = serde_json::from_value(json!({
        "relay_chain": []
    }))
    .expect("deserialize legacy flow path");
    assert!(legacy.network.is_none());
    let empty_network = serde_json::to_value(zero_api::FlowNetworkContext::default())
        .expect("serialize empty network context");
    assert!(empty_network.get("connection_attempts").is_none());

    let path: zero_api::FlowPath = serde_json::from_value(json!({
        "relay_chain": [],
        "network": {
            "local_address": { "host": "192.0.2.10", "port": 49152 },
            "remote_address": { "host": "198.51.100.8", "port": 443 },
            "resolved_candidates": [
                { "host": "198.51.100.8", "port": 443 },
                { "host": "2001:db8::8", "port": 443 }
            ],
            "connection_attempts": [
                {
                    "remote_address": { "host": "2001:db8::8", "port": 443 },
                    "stage": "connect_socket",
                    "outcome": "failed",
                    "interface_bound": true,
                    "error_kind": "network_unreachable",
                    "os_error": 101,
                    "error": "network is unreachable"
                },
                {
                    "remote_address": { "host": "198.51.100.8", "port": 443 },
                    "local_address": { "host": "192.0.2.10", "port": 49152 },
                    "stage": "connected",
                    "outcome": "connected",
                    "interface_bound": true
                }
            ],
            "address_family_policy": "prefer_ipv4",
            "address_family_fallback": {
                "from": "ipv6",
                "to": "ipv4",
                "reason": "tun_ipv6_egress_unavailable",
                "trigger_egress_generation": 11,
                "unavailable_reason": "no physical IPv6 default route"
            },
            "selected_interface": { "name": "Ethernet", "index": 7 },
            "egress": {
                "generation": 12,
                "address_family": "ipv4",
                "tun_active": true,
                "configured_interface": { "name": "Ethernet", "index": 7 },
                "unavailable_reason": "default route reconciliation failed"
            },
            "route_lookup": {
                "status": "resolved",
                "source_address": "10.0.0.2"
            },
            "socket_binding": {
                "mode": "interface",
                "reason": "tun_route",
                "interface_bound": true
            },
            "connect_stage": "connected"
        }
    }))
    .expect("deserialize enhanced flow path");
    let network = path.network.expect("network context");
    assert_eq!(network.local_address.unwrap().port, 49152);
    assert_eq!(network.remote_address.unwrap().host, "198.51.100.8");
    assert_eq!(network.resolved_candidates.len(), 2);
    assert_eq!(network.connection_attempts.len(), 2);
    assert_eq!(
        network.connection_attempts[0].error_kind.as_deref(),
        Some("network_unreachable")
    );
    assert_eq!(network.connection_attempts[0].os_error, Some(101));
    assert_eq!(network.connection_attempts[1].outcome, "connected");
    assert_eq!(
        network.connection_attempts[1]
            .local_address
            .as_ref()
            .map(|address| address.port),
        Some(49152)
    );
    assert_eq!(
        network.address_family_policy.as_deref(),
        Some("prefer_ipv4")
    );
    let fallback = network
        .address_family_fallback
        .expect("address-family fallback context");
    assert_eq!(fallback.from, "ipv6");
    assert_eq!(fallback.to, "ipv4");
    assert_eq!(fallback.trigger_egress_generation, 11);
    assert_eq!(network.selected_interface.unwrap().index, 7);
    let egress = network.egress.unwrap();
    assert_eq!(egress.generation, 12);
    assert!(egress.tun_active);
    assert_eq!(egress.address_family, "ipv4");
    assert_eq!(
        egress.unavailable_reason.as_deref(),
        Some("default route reconciliation failed")
    );
    assert_eq!(network.route_lookup.unwrap().status, "resolved");
    assert!(network.socket_binding.unwrap().interface_bound);
    assert_eq!(network.connect_stage.as_deref(), Some("connected"));
}

#[test]
fn command_permissions_follow_cqrs_boundaries() {
    let config = CommandRequest::ConfigValidate(ConfigValidateCommand {
        config: json!({ "inbounds": [] }),
    });
    let select = CommandRequest::PolicySelect(PolicySelectCommand {
        policy_tag: "proxy".to_owned(),
        target_tag: "direct".to_owned(),
    });

    assert_eq!(config.required_permission(), Permission::Config);
    assert_eq!(select.required_permission(), Permission::Control);
}

#[test]
fn runtime_config_apply_is_an_explicit_non_persistent_command() {
    let command = CommandRequest::ConfigApplyRuntime(ConfigApplyCommand {
        config: json!({ "inbounds": [] }),
    });

    assert_eq!(command.required_permission(), Permission::Config);
    let value = serde_json::to_value(command).expect("serialize runtime config apply");
    assert_eq!(value["method"], "config.apply_runtime");
}

#[test]
fn command_request_serializes_with_stable_method_name() {
    let command = CommandRequest::PolicySelect(PolicySelectCommand {
        policy_tag: "proxy".to_owned(),
        target_tag: "direct".to_owned(),
    });

    let value = serde_json::to_value(command).expect("serialize command");

    assert_eq!(value["method"], "policies.select");
    assert_eq!(value["params"]["policy_tag"], "proxy");
    assert_eq!(value["params"]["target_tag"], "direct");
}

#[test]
fn fake_ip_clear_is_an_admin_command_with_optional_selectors() {
    let command = CommandRequest::FakeIpClear(FakeIpClearCommand::default());

    assert_eq!(command.required_permission(), Permission::Admin);
    let value = serde_json::to_value(command).expect("serialize fake-IP clear command");
    assert_eq!(value["method"], "fakeip.clear");
    assert_eq!(value["params"], json!({ "domain": null, "ip": null }));
}

#[test]
fn api_error_codes_serialize_as_snake_case() {
    let value = serde_json::to_value(ApiErrorCode::PermissionDenied).expect("serialize");
    let privilege = serde_json::to_value(ApiErrorCode::InsufficientOsPrivilege).expect("serialize");

    assert_eq!(value, "permission_denied");
    assert_eq!(privilege, "insufficient_os_privilege");
    assert_eq!(
        ApiErrorCode::InsufficientOsPrivilege.as_code_str(),
        "insufficient_os_privilege"
    );
    assert_eq!(
        ApiErrorCode::FeatureDisabled.as_code_str(),
        "feature_disabled"
    );
}

#[test]
fn admin_auth_context_implies_all_permissions() {
    let context = AuthContext {
        subject: Some("admin".to_owned()),
        permissions: vec![Permission::Admin],
    };

    assert!(context.allows(Permission::Read));
    assert!(context.allows(Permission::Control));
    assert!(context.allows(Permission::Config));
}

#[test]
fn flow_completed_event_serializes_as_normalized_envelope() {
    let mut auth = AuthInfo::new("vless");
    auth.principal_key = Some("user:10003".to_owned());
    auth.attributes
        .insert("uuid_hash".to_owned(), "sha256:31cd...e920".to_owned());

    let payload = FlowEventPayload {
        flow_id: "flow-010011".to_owned(),
        network: Network::Udp,
        inbound: EndpointRef {
            tag: "vless-in".to_owned(),
            protocol: "vless".to_owned(),
        },
        auth: Some(auth),
        target: TargetAddress {
            host: "8.8.8.8".to_owned(),
            port: 53,
        },
        route: RouteDecision {
            mode: "rule".to_owned(),
            target: Some("proxy".to_owned()),
        },
        policy: None,
        outbound: Some(EndpointRef {
            tag: "node-b".to_owned(),
            protocol: "socks5".to_owned(),
        }),
        traffic: TrafficStats {
            bytes_up: 3200,
            bytes_down: 8800,
            packets_up: Some(12),
            packets_down: Some(12),
            ..TrafficStats::default()
        },
        timing: FlowTiming {
            started_at_unix_ms: 1_760_000_020_000,
            ended_at_unix_ms: Some(1_760_000_025_120),
            duration_ms: Some(5120),
        },
        outcome: FlowOutcome::ChainedRelayed,
        principal_active_flows: Some(4),
        session_registry_revision: Some(22),
        observed_at_unix_ms: Some(1_760_000_025_120),
        close_reason: None,
        record: None,
    };

    let mut event = ApiEvent::new(
        "01JZVLESS0000000000000001",
        event_type::FLOW_COMPLETED,
        1_760_000_025_123,
        payload,
    );
    event.source_id = Some("edge-us-01".to_owned());
    event.sequence = Some(41002);
    event.principal_key = Some("user:10003".to_owned());
    event.labels = BTreeMap::from([("tenant".to_owned(), "main".to_owned())]);

    let value = serde_json::to_value(event).expect("serialize event");

    assert_eq!(value["schema_id"], EVENT_SCHEMA_ID);
    assert_eq!(value["event_type"], "flow.completed");
    assert_eq!(value["principal_key"], "user:10003");
    assert_eq!(value["payload"]["network"], "udp");
    assert_eq!(value["payload"]["traffic"]["bytes_down"], 8800);
    assert_eq!(value["payload"]["outcome"], "chained_relayed");
    assert_eq!(value["payload"]["principal_active_flows"], 4);
    assert_eq!(value["payload"]["session_registry_revision"], 22);
}

#[test]
fn event_type_catalog_lists_current_api_events() {
    assert_eq!(
        event_type::ALL,
        [
            event_type::FLOW_STARTED,
            event_type::FLOW_ROUTED,
            event_type::FLOW_UPDATED,
            event_type::FLOW_COMPLETED,
            event_type::FLOW_SNAPSHOT,
            event_type::PRINCIPAL_REVOKED,
            event_type::PROBE_CHANGED,
            event_type::PROBE_PROGRESS,
            event_type::POLICY_EVALUATED,
            event_type::POLICY_SELECTED,
            event_type::POLICY_PROBE_COMPLETED,
            event_type::POLICY_PASSIVE_RELAY_HEALTH_CHANGED,
            event_type::STATS_SAMPLED,
            event_type::STATS_RESET,
            event_type::STATS_SCOPES_SAMPLED,
            event_type::STATS_HOST_INTERFACES_SAMPLED,
            event_type::DEVICE_LOAD_SAMPLED,
            event_type::DNS_QUERY_COMPLETED,
            event_type::PACKET_ROUTE_CLOSED,
            event_type::ENDPOINT_STATE_CHANGED,
            event_type::ENDPOINT_STATS_SAMPLED,
            event_type::CONFIG_CHANGED,
            event_type::ENGINE_STARTED,
            event_type::ENGINE_STOPPED,
            event_type::ENGINE_WARNING,
            event_type::IPC_CONNECTED,
            event_type::IPC_DISCONNECTED,
        ]
    );
    assert!(event_type::is_known("flow.completed"));
    assert!(event_type::is_known("principal.revoked"));
    assert!(!event_type::is_known("panel.user.changed"));
}

#[test]
fn principal_revoke_command_roundtrips_and_requires_control_permission() {
    let command = CommandRequest::PrincipalRevoke(PrincipalRevokeCommand {
        principal_key: "spiffe://example.org/ns/default/sa/web".to_owned(),
        reason: Some("compromised_cert".to_owned()),
        block_reconnect: true,
    });
    assert_eq!(command.required_permission(), Permission::Control);

    let value = serde_json::to_value(&command).expect("serialize principals.revoke");
    assert_eq!(value["method"], "principals.revoke");
    assert_eq!(
        value["params"]["principal_key"],
        "spiffe://example.org/ns/default/sa/web"
    );
    assert_eq!(value["params"]["reason"], "compromised_cert");
    assert_eq!(value["params"]["block_reconnect"], true);

    let decoded: CommandRequest =
        serde_json::from_value(value).expect("deserialize principals.revoke");
    assert_eq!(decoded, command);

    let minimal: CommandRequest = serde_json::from_value(json!({
        "method": "principals.revoke",
        "params": { "principal_key": "user:1" }
    }))
    .expect("deserialize minimal principals.revoke");
    assert_eq!(
        minimal,
        CommandRequest::PrincipalRevoke(PrincipalRevokeCommand {
            principal_key: "user:1".to_owned(),
            reason: None,
            block_reconnect: false,
        })
    );
}

#[test]
fn principal_revoked_payload_roundtrips() {
    let payload = PrincipalRevokedPayload {
        principal_key: "user:42".to_owned(),
        reason: "manual_kick".to_owned(),
        revoked_session_count: 2,
        revoked_session_ids: vec![10, 11],
        revoked_carrier_count: 1,
        block_reconnect: true,
    };
    let value = serde_json::to_value(&payload).expect("serialize principal revoked payload");
    let decoded: PrincipalRevokedPayload =
        serde_json::from_value(value).expect("deserialize principal revoked payload");
    assert_eq!(decoded, payload);
}

#[test]
fn passive_relay_health_event_payload_has_stable_state_names() {
    let payload = zero_api::PassiveRelayHealthChangedPayload {
        policy_tag: "auto".to_owned(),
        member_tag: "primary".to_owned(),
        target: "landing.test".to_owned(),
        port: 14788,
        state: zero_api::PassiveRelayHealthState::HalfOpen,
        quarantine_duration_ms: None,
    };
    let value = serde_json::to_value(payload).expect("serialize passive health payload");
    assert_eq!(value["state"], "half_open");
    let decoded: zero_api::PassiveRelayHealthChangedPayload =
        serde_json::from_value(value).expect("deserialize passive health payload");
    assert_eq!(decoded.state, zero_api::PassiveRelayHealthState::HalfOpen);
}
