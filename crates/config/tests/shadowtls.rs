use serde_json::json;
use zero_config::{
    AuthRequirement, ConfigError, InboundProtocolConfig, OutboundProtocolConfig, RuntimeConfig,
};

fn parse_inbound(protocol: serde_json::Value) -> Result<RuntimeConfig, ConfigError> {
    RuntimeConfig::parse(
        &json!({
            "inbounds": [{
                "tag": "shadowtls-in",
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
            "outbounds": [{"tag": "shadowtls-out", "protocol": protocol}],
            "route": {"rules": [], "final": {"type": "route", "outbound": "shadowtls-out"}}
        })
        .to_string(),
    )
}

#[test]
fn shadowtls_inbound_parses_users_and_legacy_password() {
    let with_users = parse_inbound(json!({
        "type": "shadowtls",
        "version": 3,
        "users": [
            {
                "password": "secret-1",
                "principal_key": "stls-user-1",
                "up_bps": 1000,
                "down_bps": 2000,
                "device_limit": 2,
                "quota_remaining_bytes": 4096,
                "policy_revision": 5
            },
            {
                "password": "secret-2"
            }
        ],
        "handshake": {
            "server": "example.com",
            "port": 443
        },
        "handshake_for_server_name": {
            "alt.example.com": {
                "server": "192.0.2.10",
                "port": 443
            }
        },
        "detour_server": "127.0.0.1",
        "detour_port": 8388,
        "up_bps": 5000,
        "down_bps": 10000
    }))
    .unwrap();

    let proto = &with_users.inbounds[0].protocol;
    assert_eq!(proto.protocol_name(), "shadowtls");
    assert!(proto.tls_config().is_none());
    assert_eq!(proto.rate_limits(), (Some(5000), Some(10000)));
    assert_eq!(proto.principal_policy_revisions(), vec![("stls-user-1", 5)]);
    assert_eq!(proto.auth_requirement(), AuthRequirement::PasswordOnly);
    assert!(proto.socks5_users().is_empty());
    assert_eq!(
        RuntimeConfig::parse(&serde_json::to_string(&with_users).unwrap()).unwrap(),
        with_users
    );

    let legacy = parse_inbound(json!({
        "type": "shadowtls",
        "password": "legacy-password",
        "handshake": {"server": "example.com", "port": 443},
        "detour_server": "127.0.0.1",
        "detour_port": 8388
    }))
    .unwrap();
    let InboundProtocolConfig::Shadowtls {
        version,
        password,
        users,
        ..
    } = &legacy.inbounds[0].protocol
    else {
        panic!("expected shadowtls inbound");
    };
    assert_eq!(*version, 3);
    assert_eq!(password, "legacy-password");
    assert!(users.is_empty());
}

#[test]
fn shadowtls_inbound_rejects_invalid_version_users_and_targets() {
    let valid_hs = json!({"server": "example.com", "port": 443});
    for invalid in [
        // Unsupported versions
        json!({"type": "shadowtls", "version": 2, "password": "pw", "handshake": valid_hs, "detour_server": "127.0.0.1", "detour_port": 8388}),
        json!({"type": "shadowtls", "version": 4, "password": "pw", "handshake": valid_hs, "detour_server": "127.0.0.1", "detour_port": 8388}),
        // Missing password & users
        json!({"type": "shadowtls", "handshake": valid_hs, "detour_server": "127.0.0.1", "detour_port": 8388}),
        // Both legacy password and users
        json!({"type": "shadowtls", "password": "pw", "users": [{"password": "pw2"}], "handshake": valid_hs, "detour_server": "127.0.0.1", "detour_port": 8388}),
        // Empty / duplicate user passwords
        json!({"type": "shadowtls", "users": [{"password": ""}], "handshake": valid_hs, "detour_server": "127.0.0.1", "detour_port": 8388}),
        json!({"type": "shadowtls", "users": [{"password": "dup"}, {"password": "dup"}], "handshake": valid_hs, "detour_server": "127.0.0.1", "detour_port": 8388}),
        // Empty / duplicate principal_key
        json!({"type": "shadowtls", "users": [{"password": "p1", "principal_key": " "}], "handshake": valid_hs, "detour_server": "127.0.0.1", "detour_port": 8388}),
        json!({
            "type": "shadowtls",
            "users": [
                {"password": "p1", "principal_key": "same"},
                {"password": "p2", "principal_key": "same"}
            ],
            "handshake": valid_hs,
            "detour_server": "127.0.0.1",
            "detour_port": 8388
        }),
        // Invalid handshake / sni map / detour
        json!({"type": "shadowtls", "password": "pw", "handshake": {"server": "", "port": 443}, "detour_server": "127.0.0.1", "detour_port": 8388}),
        json!({"type": "shadowtls", "password": "pw", "handshake": {"server": "example.com", "port": 0}, "detour_server": "127.0.0.1", "detour_port": 8388}),
        json!({"type": "shadowtls", "password": "pw", "handshake": valid_hs, "handshake_for_server_name": {"": valid_hs}, "detour_server": "127.0.0.1", "detour_port": 8388}),
        json!({"type": "shadowtls", "password": "pw", "handshake": valid_hs, "handshake_for_server_name": {"ok.com": {"server": "bad host", "port": 443}}, "detour_server": "127.0.0.1", "detour_port": 8388}),
        json!({"type": "shadowtls", "password": "pw", "handshake": valid_hs, "detour_server": "", "detour_port": 8388}),
        json!({"type": "shadowtls", "password": "pw", "handshake": valid_hs, "detour_server": "127.0.0.1", "detour_port": 0}),
        // Unknown fields
        json!({"type": "shadowtls", "password": "pw", "handshake": valid_hs, "detour_server": "127.0.0.1", "detour_port": 8388, "extra": 1}),
        json!({"type": "shadowtls", "users": [{"password": "pw", "extra": 1}], "handshake": valid_hs, "detour_server": "127.0.0.1", "detour_port": 8388}),
    ] {
        assert!(
            parse_inbound(invalid.clone()).is_err(),
            "expected failure for {invalid}"
        );
    }
}

#[test]
fn shadowtls_outbound_parses_and_validates_fields() {
    let full = parse_outbound(json!({
        "type": "shadowtls",
        "server": "192.0.2.1",
        "port": 443,
        "version": 3,
        "password": "change-me",
        "sni": "example.com",
        "strict_mode": true,
        "client_fingerprint": "chrome",
        "insecure": false,
        "ca_cert_path": "ca.pem"
    }))
    .unwrap();
    let proto = &full.outbounds[0].protocol;
    assert_eq!(proto.protocol_name(), "shadowtls");
    assert_eq!(proto.endpoint(), Some(("192.0.2.1", 443)));
    assert_eq!(proto.auth_requirement(), AuthRequirement::PasswordOnly);
    let OutboundProtocolConfig::Shadowtls {
        version,
        strict_mode,
        client_fingerprint,
        ..
    } = proto
    else {
        panic!("expected shadowtls outbound");
    };
    assert_eq!(*version, 3);
    assert!(*strict_mode);
    assert_eq!(client_fingerprint.as_deref(), Some("chrome"));
    assert_eq!(
        RuntimeConfig::parse(&serde_json::to_string(&full).unwrap()).unwrap(),
        full
    );

    for invalid in [
        json!({"type": "shadowtls", "server": "", "port": 443, "password": "pw", "sni": "example.com"}),
        json!({"type": "shadowtls", "server": "192.0.2.1", "port": 0, "password": "pw", "sni": "example.com"}),
        json!({"type": "shadowtls", "server": "192.0.2.1", "port": 443, "version": 2, "password": "pw", "sni": "example.com"}),
        json!({"type": "shadowtls", "server": "192.0.2.1", "port": 443, "password": "", "sni": "example.com"}),
        json!({"type": "shadowtls", "server": "192.0.2.1", "port": 443, "password": "pw", "sni": ""}),
        json!({"type": "shadowtls", "server": "192.0.2.1", "port": 443, "password": "pw", "sni": "example.com", "client_fingerprint": "not-a-browser"}),
        json!({"type": "shadowtls", "server": "192.0.2.1", "port": 443, "password": "pw", "sni": "example.com", "ca_cert_path": "  "}),
        json!({"type": "shadowtls", "server": "192.0.2.1", "port": 443, "password": "pw", "sni": "example.com", "unknown": true}),
    ] {
        assert!(
            parse_outbound(invalid.clone()).is_err(),
            "expected failure for {invalid}"
        );
    }
}

#[test]
fn shadowtls_inbound_conflicts_with_auxiliary_tcp_listener_on_same_port() {
    let result = RuntimeConfig::parse(
        &json!({
            "inbounds": [
                {
                    "tag": "shadowtls-in",
                    "listen": {"address": "127.0.0.1", "port": 8443},
                    "protocol": {
                        "type": "shadowtls",
                        "password": "secret",
                        "handshake": {"server": "example.com", "port": 443},
                        "detour_server": "127.0.0.1",
                        "detour_port": 8388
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
    assert!(matches!(
        result,
        Err(ConfigError::DuplicateInboundListen { port: 8443, .. })
    ));
}
