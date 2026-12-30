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
fn sanitize_diagnostic_summary_handles_camelcase_cookies_ipv6_urls_and_nested_configs() {
    // CamelCase, PascalCase, kebab-case, dot-prefixed, and escaped JSON keys.
    let camel = r#"config error: privateKey="WG_CAMEL_PRIV_123", authKey=tskey-camel-999, preSharedKey='PSK_VAL_77', X-API-Key: api_secret_42, subscriptionUrl=https://sub.example.com/p?t=1, \"clientSecret\":\"esc_sec_88\", wireguard.privateKey: Some("wrapped_wg_key"), shortId=abcd1234"#;
    let clean_camel = zero_api::sanitize_diagnostic_summary(camel);
    for secret in [
        "WG_CAMEL_PRIV_123",
        "tskey-camel-999",
        "PSK_VAL_77",
        "api_secret_42",
        "esc_sec_88",
        "wrapped_wg_key",
        "abcd1234",
        "?t=1",
    ] {
        assert!(
            !clean_camel.contains(secret),
            "leaked {secret} in {clean_camel}"
        );
    }

    // Multi-field Cookie and Set-Cookie (both single-line with trailing error and multi-line).
    let cookie_line = "upstream failed: Cookie: session=sec_a1; csrf=sec_b2; cf_clearance=sec_c3; upstream error: 502 bad gateway";
    let clean_cookie = zero_api::sanitize_diagnostic_summary(cookie_line);
    for secret in ["sec_a1", "sec_b2", "sec_c3", "cf_clearance"] {
        assert!(
            !clean_cookie.contains(secret),
            "leaked {secret} in {clean_cookie}"
        );
    }
    assert!(
        clean_cookie.contains("Cookie: [REDACTED]"),
        "{clean_cookie}"
    );
    assert!(
        clean_cookie.contains("upstream error: 502 bad gateway"),
        "{clean_cookie}"
    );

    let multiline_cookie =
        "rejected request\nSet-Cookie: sid=top_cookie_secret; Path=/; HttpOnly; Secure\nHost: api.example.com";
    let clean_multi_cookie = zero_api::sanitize_diagnostic_summary(multiline_cookie);
    assert!(
        !clean_multi_cookie.contains("top_cookie_secret"),
        "{clean_multi_cookie}"
    );
    assert!(
        clean_multi_cookie.contains("Host: api.example.com"),
        "{clean_multi_cookie}"
    );

    // IPv6 URLs (general + userinfo + query/fragment + zone ID + proxy URI).
    let ipv6_urls = "sync failed https://user:pw6@[2001:db8::1]:8443/sub/secret?token=v6tok#frag and wss://[::1]:9443/ws?authKey=k6 and https://[fe80::1%25eth0]:8080/private and vless://uuid-v6-secret@[2001:db8::1]:443?pbk=v6pbk&sid=v6sid";
    let clean_v6 = zero_api::sanitize_diagnostic_summary(ipv6_urls);
    for secret in [
        "user",
        "pw6",
        "secret",
        "v6tok",
        "frag",
        "k6",
        "private",
        "uuid-v6-secret",
        "v6pbk",
        "v6sid",
    ] {
        assert!(!clean_v6.contains(secret), "leaked {secret} in {clean_v6}");
    }
    assert!(
        clean_v6.contains("https://[2001:db8::1]:8443/[REDACTED]"),
        "{clean_v6}"
    );
    assert!(
        clean_v6.contains("wss://[::1]:9443/[REDACTED]"),
        "{clean_v6}"
    );
    assert!(clean_v6.contains("vless://[REDACTED]"), "{clean_v6}");

    // Nested JSON, escaped JSON, Rust Debug structs, and truncated config blobs.
    let nested = r#"apply failed -> parse: {"node":{"wireguard":{"privateKey":"nested_wg_sec","peers":[{"presharedKey":"nested_psk"}]}}}"#;
    let clean_nested = zero_api::sanitize_diagnostic_summary(nested);
    assert!(clean_nested.contains("[REDACTED_CONFIG]"), "{clean_nested}");
    assert!(!clean_nested.contains("nested_wg_sec"), "{clean_nested}");
    assert!(!clean_nested.contains("nested_psk"), "{clean_nested}");

    let escaped_nested =
        r#"invalid body: {\"tailscale\":{\"authKey\":\"tskey-esc-999\"},\"tag\":\"ts0\"}"#;
    let clean_esc = zero_api::sanitize_diagnostic_summary(escaped_nested);
    assert!(clean_esc.contains("[REDACTED_CONFIG]"), "{clean_esc}");
    assert!(!clean_esc.contains("tskey-esc-999"), "{clean_esc}");

    let truncated_blob =
        r#"parse error near {"endpoints":[{"type":"tailscale","authKey":"tskey-trunc-777"#;
    let clean_trunc = zero_api::sanitize_diagnostic_summary(truncated_blob);
    assert!(clean_trunc.contains("[REDACTED_CONFIG]"), "{clean_trunc}");
    assert!(!clean_trunc.contains("tskey-trunc-777"), "{clean_trunc}");

    let debug_struct =
        r#"WireGuardConfig { private_key: Some("dbg_wg_priv"), auth_key: Some("dbg_auth") }"#;
    let clean_dbg = zero_api::sanitize_diagnostic_summary(debug_struct);
    assert!(!clean_dbg.contains("dbg_wg_priv"), "{clean_dbg}");
    assert!(!clean_dbg.contains("dbg_auth"), "{clean_dbg}");

    // Preserve non-sensitive diagnostic context (IPv6 listen, publicKey, session_id, auth: failed).
    let safe =
        "bind [::1]:8080 failed (session_id=42, publicKey=pub123, auth: failed): permission denied";
    assert_eq!(zero_api::sanitize_diagnostic_summary(safe), safe);

    // Oversized pathological input stays bounded and redacted.
    let huge = format!(
        "prefix privateKey=giant_secret_123 {} tail",
        "x".repeat(100_000)
    );
    let clean_huge = zero_api::sanitize_diagnostic_summary(&huge);
    assert!(!clean_huge.contains("giant_secret_123"), "{clean_huge}");
    assert!(clean_huge.chars().count() <= 259, "{clean_huge}");
}

#[test]
fn sanitize_diagnostic_summary_redacts_auth_schemes_with_extra_whitespace() {
    let input = "upstream rejected: Authorization: Bearer  tok_multi_space_99; Proxy-Authorization: Basic\t dXNlcjpwYXNz; Digest   username=\"alice\", response=\"digest_resp_88\"; reason: 407 proxy auth required";
    let clean = zero_api::sanitize_diagnostic_summary(input);
    for secret in ["tok_multi_space_99", "dXNlcjpwYXNz", "digest_resp_88"] {
        assert!(!clean.contains(secret), "leaked {secret} in {clean}");
    }
    assert!(
        clean.contains("407 proxy auth required"),
        "context lost in {clean}"
    );
    assert!(clean.contains("Bearer [REDACTED]"), "{clean}");
    assert!(clean.contains("Basic [REDACTED]"), "{clean}");
    assert!(clean.contains("Digest [REDACTED]"), "{clean}");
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
                    "timer_phase": "keepalive_probing",
                    "consecutive_failed_rounds": 3,
                    "backoff_active": true,
                    "next_probe_in_ms": 18500,
                    "last_outer_tx_age_ms": 420,
                    "last_outer_tx_error_age_ms": 910,
                    "last_authenticated_rx_age_ms": 120000,
                    "outer_tx_packets": 19,
                    "outer_tx_errors": 2,
                    "authenticated_rx_packets": 7,
                    "future_diagnostic_metric": 999
                }
            },
            {
                "tag": "wg-future",
                "peer_index": 1,
                "state": "reachable",
                "diagnostics": {
                    "carrier_kind": "future_kernel_carrier_v2",
                    "quiescence_blocker": "future_custom_blocker",
                    "timer_phase": "future_timer_phase_v2"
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
    assert_eq!(
        known.timer_phase,
        Some(zero_api::OutboundDeviceTimerPhase::KeepaliveProbing)
    );
    assert_eq!(known.consecutive_failed_rounds, Some(3));
    assert_eq!(known.backoff_active, Some(true));
    assert_eq!(known.next_probe_in_ms, Some(18500));
    assert_eq!(known.last_outer_tx_age_ms, Some(420));
    assert_eq!(known.last_outer_tx_error_age_ms, Some(910));
    assert_eq!(known.last_authenticated_rx_age_ms, Some(120000));
    assert_eq!(known.outer_tx_packets, Some(19));
    assert_eq!(known.outer_tx_errors, Some(2));
    assert_eq!(known.authenticated_rx_packets, Some(7));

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
    assert_eq!(
        future.timer_phase,
        Some(zero_api::OutboundDeviceTimerPhase::Unknown)
    );
    assert_eq!(future.consecutive_failed_rounds, None);
    assert_eq!(future.outer_tx_packets, None);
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
