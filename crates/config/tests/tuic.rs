use serde_json::json;
use zero_config::{
    AuthRequirement, ConfigError, InboundProtocolConfig, OutboundProtocolConfig, RuntimeConfig,
};

const VALID_UUID: &str = "00000000-0000-0000-0000-000000000001";
const VALID_UUID_NO_HYPHEN_UPPER: &str = "00000000000000000000000000000001";
const VALID_UUID_2: &str = "00000000-0000-0000-0000-000000000002";

fn parse_inbound(protocol: serde_json::Value) -> Result<RuntimeConfig, ConfigError> {
    RuntimeConfig::parse(
        &json!({
            "inbounds": [{
                "tag": "tuic-in",
                "listen": {"address": "127.0.0.1", "port": 8443},
                "protocol": protocol
            }],
            "outbounds": [],
            "route": {"rules": [], "final": {"type": "direct"}}
        })
        .to_string(),
    )
}

fn parse_outbound(protocol: serde_json::Value) -> Result<RuntimeConfig, ConfigError> {
    RuntimeConfig::parse(
        &json!({
            "inbounds": [],
            "outbounds": [{"tag": "tuic-out", "protocol": protocol}],
            "route": {"rules": [], "final": {"type": "route", "outbound": "tuic-out"}}
        })
        .to_string(),
    )
}

#[test]
fn tuic_inbound_parses_users_and_legacy_uuid() {
    let with_users = parse_inbound(json!({
        "type": "tuic",
        "users": [
            {
                "uuid": VALID_UUID,
                "password": "change-me",
                "principal_key": "tuic-user-1",
                "up_bps": 1000,
                "down_bps": 2000,
                "device_limit": 4,
                "quota_remaining_bytes": 8192,
                "policy_revision": 11
            },
            {
                "uuid": VALID_UUID_2
            }
        ],
        "cert_path": "server.crt",
        "key_path": "server.key",
        "congestion_control": "bbr",
        "auth_timeout_secs": 5,
        "task_negotiation_timeout_secs": 5,
        "max_idle_time_secs": 15,
        "gc_interval_secs": 3,
        "gc_lifetime_secs": 15,
        "max_udp_relay_packet_size": 1500,
        "alpn": ["h3"],
        "up_bps": 5000,
        "down_bps": 10000
    }))
    .unwrap();

    let proto = &with_users.inbounds[0].protocol;
    assert_eq!(proto.protocol_name(), "tuic");
    assert!(proto.tls_config().is_none());
    assert_eq!(proto.rate_limits(), (Some(5000), Some(10000)));
    assert_eq!(
        proto.principal_policy_revisions(),
        vec![("tuic-user-1", 11)]
    );
    assert_eq!(proto.auth_requirement(), AuthRequirement::Other);
    assert!(proto.socks5_users().is_empty());
    assert_eq!(
        RuntimeConfig::parse(&serde_json::to_string(&with_users).unwrap()).unwrap(),
        with_users
    );

    // TUIC v5 permits legacy uuid with empty default password (cert_path/key_path are required)
    let legacy = parse_inbound(json!({
        "type": "tuic",
        "uuid": VALID_UUID,
        "cert_path": "server.crt",
        "key_path": "server.key"
    }))
    .unwrap();
    let InboundProtocolConfig::Tuic {
        uuid,
        password,
        users,
        ..
    } = &legacy.inbounds[0].protocol
    else {
        panic!("expected tuic inbound");
    };
    assert_eq!(uuid.as_deref(), Some(VALID_UUID));
    assert_eq!(password, "");
    assert!(users.is_empty());
}

#[test]
fn tuic_inbound_rejects_invalid_credentials_tls_and_parameters() {
    for invalid in [
        // Missing both uuid and users
        json!({"type": "tuic"}),
        // Both legacy uuid and users
        json!({"type": "tuic", "uuid": VALID_UUID, "users": [{"uuid": VALID_UUID_2}]}),
        // Both legacy password and users
        json!({"type": "tuic", "password": "secret", "users": [{"uuid": VALID_UUID}]}),
        // Invalid UUID
        json!({"type": "tuic", "uuid": "not-a-uuid"}),
        json!({"type": "tuic", "users": [{"uuid": "not-a-uuid"}]}),
        // Duplicate UUID (canonical vs unhyphenated)
        json!({
            "type": "tuic",
            "users": [
                {"uuid": VALID_UUID, "password": "a"},
                {"uuid": VALID_UUID_NO_HYPHEN_UPPER, "password": "b"}
            ]
        }),
        // Empty / duplicate principal_key
        json!({"type": "tuic", "users": [{"uuid": VALID_UUID, "principal_key": " "}]}),
        json!({
            "type": "tuic",
            "users": [
                {"uuid": VALID_UUID, "principal_key": "same"},
                {"uuid": VALID_UUID_2, "principal_key": "same"}
            ]
        }),
        // Missing, unpaired, or empty cert_path / key_path
        json!({"type": "tuic", "uuid": VALID_UUID}),
        json!({"type": "tuic", "uuid": VALID_UUID, "cert_path": "server.crt"}),
        json!({"type": "tuic", "uuid": VALID_UUID, "key_path": "server.key"}),
        json!({"type": "tuic", "uuid": VALID_UUID, "cert_path": "", "key_path": "server.key"}),
        json!({"type": "tuic", "uuid": VALID_UUID, "cert_path": "server.crt", "key_path": "  "}),
        // Invalid congestion_control and numeric bounds
        json!({"type": "tuic", "uuid": VALID_UUID, "congestion_control": "brutal"}),
        json!({"type": "tuic", "uuid": VALID_UUID, "auth_timeout_secs": 0}),
        json!({"type": "tuic", "uuid": VALID_UUID, "auth_timeout_secs": 301}),
        json!({"type": "tuic", "uuid": VALID_UUID, "task_negotiation_timeout_secs": 0}),
        json!({"type": "tuic", "uuid": VALID_UUID, "max_idle_time_secs": 0}),
        json!({"type": "tuic", "uuid": VALID_UUID, "gc_interval_secs": 0}),
        json!({"type": "tuic", "uuid": VALID_UUID, "gc_lifetime_secs": 0}),
        json!({"type": "tuic", "uuid": VALID_UUID, "max_udp_relay_packet_size": 0}),
        json!({"type": "tuic", "uuid": VALID_UUID, "max_udp_relay_packet_size": 65536}),
        json!({"type": "tuic", "uuid": VALID_UUID, "alpn": [""]}),
        // Unknown fields
        json!({"type": "tuic", "uuid": VALID_UUID, "extra": true}),
        json!({"type": "tuic", "users": [{"uuid": VALID_UUID, "extra": true}]}),
    ] {
        assert!(
            parse_inbound(invalid.clone()).is_err(),
            "expected failure for {invalid}"
        );
    }
}

#[test]
fn tuic_outbound_parses_and_validates_fields() {
    let minimal = parse_outbound(json!({
        "type": "tuic",
        "server": "example.com",
        "port": 8443,
        "uuid": VALID_UUID
    }))
    .unwrap();
    let proto = &minimal.outbounds[0].protocol;
    assert_eq!(proto.protocol_name(), "tuic");
    assert_eq!(proto.endpoint(), Some(("example.com", 8443)));
    assert_eq!(proto.auth_requirement(), AuthRequirement::Other);

    let full = parse_outbound(json!({
        "type": "tuic",
        "server": "192.0.2.1",
        "port": 8443,
        "uuid": VALID_UUID,
        "password": "change-me",
        "congestion_control": "bbr",
        "udp_relay_mode": "quic",
        "zero_rtt_handshake": true,
        "heartbeat_secs": 3,
        "gc_interval_secs": 3,
        "gc_lifetime_secs": 15,
        "max_idle_time_secs": 10,
        "max_udp_relay_packet_size": 1500,
        "alpn": ["h3"],
        "server_name": "example.com",
        "disable_sni": false,
        "insecure": false,
        "client_fingerprint": "chrome",
        "ca_cert_path": "ca.pem",
        "tls_options": {
            "ech_config_list": "udp://1.1.1.1"
        }
    }))
    .unwrap();
    let OutboundProtocolConfig::Tuic {
        congestion_control,
        udp_relay_mode,
        zero_rtt_handshake,
        server_name,
        ..
    } = &full.outbounds[0].protocol
    else {
        panic!("expected tuic outbound");
    };
    assert_eq!(congestion_control.as_deref(), Some("bbr"));
    assert_eq!(udp_relay_mode.as_deref(), Some("quic"));
    assert!(*zero_rtt_handshake);
    assert_eq!(server_name.as_deref(), Some("example.com"));
    assert_eq!(
        RuntimeConfig::parse(&serde_json::to_string(&full).unwrap()).unwrap(),
        full
    );

    for invalid in [
        json!({"type": "tuic", "server": "", "port": 8443, "uuid": VALID_UUID}),
        json!({"type": "tuic", "server": "example.com", "port": 0, "uuid": VALID_UUID}),
        json!({"type": "tuic", "server": "example.com", "port": 8443, "uuid": "bad-uuid"}),
        json!({"type": "tuic", "server": "example.com", "port": 8443, "uuid": VALID_UUID, "congestion_control": "reno"}),
        json!({"type": "tuic", "server": "example.com", "port": 8443, "uuid": VALID_UUID, "udp_relay_mode": "udp"}),
        json!({"type": "tuic", "server": "example.com", "port": 8443, "uuid": VALID_UUID, "heartbeat_secs": 0}),
        json!({"type": "tuic", "server": "example.com", "port": 8443, "uuid": VALID_UUID, "gc_interval_secs": 0}),
        json!({"type": "tuic", "server": "example.com", "port": 8443, "uuid": VALID_UUID, "gc_lifetime_secs": 0}),
        json!({"type": "tuic", "server": "example.com", "port": 8443, "uuid": VALID_UUID, "max_idle_time_secs": 0}),
        json!({"type": "tuic", "server": "example.com", "port": 8443, "uuid": VALID_UUID, "max_udp_relay_packet_size": 0}),
        json!({"type": "tuic", "server": "example.com", "port": 8443, "uuid": VALID_UUID, "alpn": [""]}),
        json!({"type": "tuic", "server": "example.com", "port": 8443, "uuid": VALID_UUID, "server_name": ""}),
        json!({"type": "tuic", "server": "example.com", "port": 8443, "uuid": VALID_UUID, "ca_cert_path": "  "}),
        json!({"type": "tuic", "server": "example.com", "port": 8443, "uuid": VALID_UUID, "client_fingerprint": "invalid-fp"}),
        // QUIC requires TLS 1.3 (max_version 1.2 is rejected)
        json!({
            "type": "tuic",
            "server": "example.com",
            "port": 8443,
            "uuid": VALID_UUID,
            "tls_options": {"parameters": {"max_version": "1.2"}}
        }),
        // ECH cannot be combined with disable_sni
        json!({
            "type": "tuic",
            "server": "example.com",
            "port": 8443,
            "uuid": VALID_UUID,
            "disable_sni": true,
            "tls_options": {"ech_config_list": "udp://1.1.1.1"}
        }),
        // DNS-backed ECH requires a DNS server_name when server is an IP
        json!({
            "type": "tuic",
            "server": "192.0.2.1",
            "port": 8443,
            "uuid": VALID_UUID,
            "tls_options": {"ech_config_list": "udp://1.1.1.1"}
        }),
        // Unknown field
        json!({"type": "tuic", "server": "example.com", "port": 8443, "uuid": VALID_UUID, "unknown": true}),
    ] {
        assert!(
            parse_outbound(invalid.clone()).is_err(),
            "expected failure for {invalid}"
        );
    }
}

#[test]
fn tuic_quic_inbound_allows_auxiliary_tcp_listener_on_same_port() {
    let config = RuntimeConfig::parse(
        &json!({
            "inbounds": [
                {
                    "tag": "tuic-in",
                    "listen": {"address": "127.0.0.1", "port": 8443},
                    "protocol": {
                        "type": "tuic",
                        "uuid": VALID_UUID,
                        "cert_path": "server.crt",
                        "key_path": "server.key"
                    }
                },
                {
                    "tag": "hy-in",
                    "listen": {"address": "127.0.0.1", "port": 9443},
                    "protocol": {
                        "type": "hysteria2",
                        "password": "secret",
                        "masquerade": {
                            "type": "not_found",
                            "https": {"address": "127.0.0.1", "port": 8443}
                        }
                    }
                }
            ],
            "outbounds": [],
            "route": {"rules": [], "final": {"type": "direct"}}
        })
        .to_string(),
    );
    assert!(
        config.is_ok(),
        "QUIC (UDP) TUIC inbound should coexist with auxiliary TCP listener on same port: {config:?}"
    );
}
