/// Forward-compatibility tests: verify that adding new fields to snapshot
/// types does NOT break deserialization for old consumers.
///
/// These tests simulate what happens when a newer server sends responses
/// with extra fields to an older client that deserializes with the same
/// type definition — `#[serde(default)]` ensures silent default-filling.
use serde_json::json;
use zero_api::{
    ConfigSnapshot, FlowSnapshot, HealthSnapshot, QueryResponse, RuntimeSnapshot, StatsSnapshot,
};

/// New server adds a field; old client's snapshot struct should still parse.
#[test]
fn config_snapshot_tolerates_unknown_fields() {
    let json = json!({
        "mode": {"kind": "rule"},
        "rule_count": 5,
        "listeners": [],
        "outbounds": [],
        "outbound_groups": [],
        "future_field_added_in_v2": "should be ignored"
    });
    let result: ConfigSnapshot = serde_json::from_value(json).expect("should parse");
    assert_eq!(result.rule_count, 5);
}

#[test]
fn runtime_snapshot_tolerates_unknown_fields() {
    let json = json!({
        "stats": {
            "active_sessions": 0,
            "future_stats_counter_added_later": 42
        },
        "log_level": "debug",
        "log_files": [],
        "active_sessions": [],
        "recent_completed_sessions": [],
        "future_top_level_field": null
    });
    let result: RuntimeSnapshot = serde_json::from_value(json).expect("should parse");
    assert_eq!(result.log_level, "debug");
}

#[test]
fn flow_snapshot_tolerates_missing_optional_fields() {
    // Minimal JSON — only present fields, simulating an old server before
    // process_id / process_name were added.
    let json = json!({
        "id": 42,
        "target": {"family": "ipv4", "value": "1.2.3.4"},
        "port": 443,
        "protocol": "socks5",
        "network": "tcp",
        "mode": "rule",
        "started_at_unix_ms": 1000,
        "last_activity_at_unix_ms": 2000,
        "bytes_up": 100,
        "bytes_down": 200,
        "inbound_rx_bytes": 100,
        "inbound_tx_bytes": 200,
        "outbound_rx_bytes": 200,
        "outbound_tx_bytes": 100,
        "throughput_up_bps": 0,
        "throughput_down_bps": 0
    });
    let result: FlowSnapshot = serde_json::from_value(json).expect("should parse");
    assert_eq!(result.id, 42);
    assert_eq!(result.process_id, None); // Not in JSON → default
    assert_eq!(result.process_name, None);
    assert_eq!(result.inbound_tag, None); // Optional fields default to None
}

#[test]
fn health_snapshot_defaults_missing_fields() {
    let json = json!({
        "engine_build_id": "0.0.10",
        "healthy": true
    });
    let result: HealthSnapshot = serde_json::from_value(json).expect("should parse");
    assert_eq!(result.engine_build_id, "0.0.10");
    assert!(result.healthy);
    assert_eq!(result.started_at_unix_ms, None); // Missing → default
    assert!(result.outbound_devices.is_empty());
}

#[test]
fn config_apply_health_rollback_status_roundtrips_and_defaults_missing_to_none() {
    use zero_api::{ConfigApplyHealthSnapshot, ConfigRollbackStatus};

    // Legacy payload missing rollback_status must deserialize as None (unknown),
    // never inferred as Restored.
    let legacy: ConfigApplyHealthSnapshot = serde_json::from_value(json!({
        "succeeded": false,
        "stage": "reconcile",
        "retryable": true,
        "error": "bind failed"
    }))
    .expect("parse legacy config apply snapshot");
    assert_eq!(legacy.rollback_status, None);

    for (wire, expected) in [
        ("not_needed", ConfigRollbackStatus::NotNeeded),
        ("restored", ConfigRollbackStatus::Restored),
        ("failed", ConfigRollbackStatus::Failed),
        ("unconfirmed", ConfigRollbackStatus::Unconfirmed),
        ("future_state", ConfigRollbackStatus::Unknown),
    ] {
        let parsed: ConfigApplyHealthSnapshot = serde_json::from_value(json!({
            "succeeded": false,
            "stage": "rollback",
            "retryable": false,
            "rollback_status": wire
        }))
        .expect("parse rollback_status");
        assert_eq!(parsed.rollback_status, Some(expected));
    }
}

#[test]
fn sanitize_diagnostic_summary_redacts_credentials_urls_keys_and_configs_while_keeping_reason() {
    let url_leak = "fetch failed for https://alice:s3cr3tPass@panel.example.com/api/v1/subscribe?token=tok_live_999&key=k123#my-node: connection refused";
    let clean_url = zero_api::sanitize_diagnostic_summary(url_leak);
    assert!(
        clean_url.contains("https://panel.example.com/[REDACTED]"),
        "{clean_url}"
    );
    assert!(clean_url.contains("connection refused"), "{clean_url}");
    for secret in [
        "alice",
        "s3cr3tPass",
        "tok_live_999",
        "k123",
        "my-node",
        "subscribe",
    ] {
        assert!(
            !clean_url.contains(secret),
            "leaked {secret} in {clean_url}"
        );
    }

    let proxy_uri = "invalid outbound vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?pbk=secretPubKey&sid=abcd";
    let clean_uri = zero_api::sanitize_diagnostic_summary(proxy_uri);
    assert!(clean_uri.contains("vless://[REDACTED]"), "{clean_uri}");
    assert!(!clean_uri.contains("11111111"), "{clean_uri}");
    assert!(!clean_uri.contains("secretPubKey"), "{clean_uri}");

    let auth_and_kv = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig; Basic dXNlcjpwYXNz; password=topSecret123; \"private_key\": \"WG_PRIV_KEY_BASE64==\"; auth_key: tskey-auth-secret-99";
    let clean_kv = zero_api::sanitize_diagnostic_summary(auth_and_kv);
    for secret in [
        "eyJhbGci",
        "dXNlcjpwYXNz",
        "topSecret123",
        "WG_PRIV_KEY_BASE64",
        "tskey-auth-secret-99",
    ] {
        assert!(!clean_kv.contains(secret), "leaked {secret} in {clean_kv}");
    }
    assert!(clean_kv.contains("Bearer [REDACTED]"), "{clean_kv}");
    assert!(clean_kv.contains("Basic [REDACTED]"), "{clean_kv}");

    let pem = "invalid tls key:\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj\n-----END PRIVATE KEY-----\nparse error";
    let clean_pem = zero_api::sanitize_diagnostic_summary(pem);
    assert!(clean_pem.contains("[REDACTED_KEY]"), "{clean_pem}");
    assert!(clean_pem.contains("parse error"), "{clean_pem}");
    assert!(!clean_pem.contains("MIIEvQIB"), "{clean_pem}");

    let raw_cfg =
        r#"invalid config: {"inbounds":[{"tag":"socks"}],"outbounds":[{"password":"secret"}]}"#;
    let clean_cfg = zero_api::sanitize_diagnostic_summary(raw_cfg);
    assert!(clean_cfg.contains("[REDACTED_CONFIG]"), "{clean_cfg}");
    assert!(!clean_cfg.contains("secret"), "{clean_cfg}");

    let actionable = "bind 127.0.0.1:1080 failed: address already in use (os error 98)";
    assert_eq!(
        zero_api::sanitize_diagnostic_summary(actionable),
        actionable
    );
}

#[test]
fn health_snapshot_accepts_endpoint_resolution_state() {
    let result: HealthSnapshot = serde_json::from_value(json!({
        "outbound_devices": [{
            "tag": "wg",
            "peer_index": 0,
            "state": "endpoint_unresolved",
            "endpoint_resolution_failed": true
        }]
    }))
    .expect("parse endpoint resolution state");
    assert_eq!(
        result.outbound_devices[0].state,
        zero_api::OutboundDeviceHealthState::EndpointUnresolved
    );
    assert!(result.outbound_devices[0].endpoint_resolution_failed);
    assert_eq!(result.outbound_devices[0].diagnostics, None);
    let serialized = serde_json::to_value(&result.outbound_devices[0]).expect("serialize");
    assert!(
        serialized.get("diagnostics").is_none(),
        "absent diagnostics must stay omitted on wire"
    );
}

#[test]
fn health_snapshot_accepts_outbound_device_diagnostics_and_unknown_enum_variants() {
    let parsed: HealthSnapshot = serde_json::from_value(json!({
        "outbound_devices": [
            {
                "tag": "wg-known",
                "peer_index": 0,
                "state": "reachable",
                "diagnostics": {
                    "incarnation": 7,
                    "retired": false,
                    "closed": false,
                    "carrier_kind": "direct_native",
                    "forwarded_queue_used": 3,
                    "forwarded_queue_capacity": 128,
                    "return_frames_used": 2,
                    "return_frames_limit": 256,
                    "return_bytes_used": 2840,
                    "return_bytes_limit": 16777216,
                    "logical_users_quiescent": true,
                    "packet_returns_quiescent": false,
                    "udp_quiescent": true,
                    "tcp_active_connections": 1,
                    "tcp_control_packets_pending": 0,
                    "quiescence_blocker": "packet_returns",
                    "future_diagnostic_metric": 999
                }
            },
            {
                "tag": "wg-future",
                "peer_index": 1,
                "state": "reachable",
                "diagnostics": {
                    "carrier_kind": "future_kernel_carrier_v2",
                    "quiescence_blocker": "future_custom_blocker"
                }
            }
        ]
    }))
    .expect("parse diagnostics");

    let known = parsed.outbound_devices[0]
        .diagnostics
        .expect("known diagnostics present");
    assert_eq!(known.incarnation, 7);
    assert_eq!(
        known.carrier_kind,
        zero_api::OutboundDeviceCarrierKind::DirectNative
    );
    assert_eq!(known.forwarded_queue_used, 3);
    assert_eq!(known.forwarded_queue_capacity, 128);
    assert_eq!(known.return_frames_used, 2);
    assert_eq!(known.return_bytes_used, 2840);
    assert_eq!(known.tcp_active_connections, Some(1));
    assert_eq!(
        known.quiescence_blocker,
        Some(zero_api::OutboundDeviceQuiescenceBlocker::PacketReturns)
    );

    let future = parsed.outbound_devices[1]
        .diagnostics
        .expect("future diagnostics present");
    assert_eq!(
        future.carrier_kind,
        zero_api::OutboundDeviceCarrierKind::Unknown
    );
    assert_eq!(
        future.quiescence_blocker,
        Some(zero_api::OutboundDeviceQuiescenceBlocker::Other)
    );
}

#[test]
fn stats_snapshot_tolerates_new_per_outbound_flags() {
    let json = json!({
        "active_sessions": 5,
        "completed_sessions": 10,
        "per_outbound": [
            ["direct", {"flows": 3, "bytes_up": 100, "bytes_down": 200}],
            ["proxy", {"flows": 2, "bytes_up": 50, "bytes_down": 75, "future_flag_added_v3": true}]
        ],
        "udp_upstream": {
            "active_associations": 1,
            "packets_sent": 10,
            "packets_received": 8,
            "future_udp_metric": 99
        }
    });
    let result: StatsSnapshot = serde_json::from_value(json).expect("should parse");
    assert_eq!(result.active_sessions, 5);
    assert_eq!(result.per_outbound.len(), 2);
    assert_eq!(result.udp_upstream.packets_sent, 10);
}

/// QueryResponse enum maintains backwards compatibility: valid variant or
/// deserialization error is surfaced (NOT silently ignored).
#[test]
fn query_response_parses_known_variants() {
    let value = serde_json::to_value(QueryResponse::Runtime(RuntimeSnapshot::default()))
        .expect("serialize");
    let back: QueryResponse = serde_json::from_value(value).expect("deserialize");
    match back {
        QueryResponse::Runtime(_) => {} // OK
        _ => panic!("expected Runtime variant"),
    }
}

#[test]
fn flow_source_tolerates_missing_mac_and_uid_and_roundtrips_when_present() {
    let legacy: zero_api::FlowSource = serde_json::from_value(json!({
        "ip": "192.168.1.10",
        "port": 51234,
        "process_id": 42,
        "process_name": "curl"
    }))
    .expect("legacy FlowSource without mac/process_uid should parse");
    assert_eq!(legacy.mac, None);
    assert_eq!(legacy.process_uid, None);
    let legacy_wire = serde_json::to_value(&legacy).expect("serialize legacy FlowSource");
    assert!(legacy_wire.get("mac").is_none());
    assert!(legacy_wire.get("process_uid").is_none());

    let rich: zero_api::FlowSource = serde_json::from_value(json!({
        "ip": "192.168.1.10",
        "port": 51234,
        "mac": "aa:bb:cc:dd:ee:01",
        "process_id": 42,
        "process_uid": 1000,
        "process_name": "curl",
        "process_path": "/usr/bin/curl"
    }))
    .expect("rich FlowSource with mac/process_uid should parse");
    assert_eq!(rich.mac.as_deref(), Some("aa:bb:cc:dd:ee:01"));
    assert_eq!(rich.process_uid, Some(1000));
}

#[test]
fn diagnostics_trace_route_command_accepts_legacy_and_rich_context_payloads() {
    let legacy: zero_api::CommandRequest = serde_json::from_value(json!({
        "method": "diagnostics.trace_route",
        "params": {
            "target": "example.com",
            "port": 443
        }
    }))
    .expect("legacy trace_route payload");
    let zero_api::CommandRequest::DiagnosticsTraceRoute(cmd) = legacy else {
        panic!("expected DiagnosticsTraceRoute");
    };
    assert_eq!(cmd.target, "example.com");
    assert_eq!(cmd.port, 443);
    assert_eq!(cmd.source_mac, None);
    assert_eq!(cmd.process_uid, None);
    assert!(cmd.resolved_ips.is_empty());

    let rich: zero_api::CommandRequest = serde_json::from_value(json!({
        "method": "diagnostics.trace_route",
        "params": {
            "target": "api.example.com",
            "port": 443,
            "protocol": "tcp",
            "inbound_tag": "lan-in",
            "sni": "api.example.com",
            "source_ip": "192.168.1.50",
            "source_port": 54321,
            "source_mac": "AA:BB:CC:DD:EE:01",
            "app_protocol": "tls",
            "process_name": "curl",
            "process_path": "/usr/bin/curl",
            "process_uid": 1000,
            "principal": "spiffe://prod.internal/ns/app/sa/web",
            "resolved_ips": ["1.1.1.1"]
        }
    }))
    .expect("rich trace_route payload");
    let zero_api::CommandRequest::DiagnosticsTraceRoute(rich_cmd) = rich else {
        panic!("expected DiagnosticsTraceRoute");
    };
    assert_eq!(rich_cmd.source_mac.as_deref(), Some("AA:BB:CC:DD:EE:01"));
    assert_eq!(rich_cmd.process_uid, Some(1000));
    assert_eq!(rich_cmd.resolved_ips, vec!["1.1.1.1"]);
}
