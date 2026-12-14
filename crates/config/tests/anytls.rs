use serde_json::json;
use zero_config::{
    AuthRequirement, ConfigError, InboundProtocolConfig, OutboundProtocolConfig, RuntimeConfig,
};

fn parse_inbound(protocol: serde_json::Value) -> Result<RuntimeConfig, ConfigError> {
    RuntimeConfig::parse(
        &json!({
            "inbounds": [{
                "tag": "anytls-in",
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
            "outbounds": [{"tag": "anytls-out", "protocol": protocol}],
            "route": {"rules": [], "final": {"type": "route", "outbound": "anytls-out"}}
        })
        .to_string(),
    )
}

#[test]
fn anytls_inbound_parses_users_and_legacy_password_with_tls() {
    let with_users = parse_inbound(json!({
        "type": "anytls",
        "users": [
            {
                "password": "secret-1",
                "principal_key": "user-1",
                "up_bps": 1000,
                "down_bps": 2000,
                "device_limit": 3,
                "quota_remaining_bytes": 4096,
                "policy_revision": 7
            },
            {
                "password": "secret-2"
            }
        ],
        "padding_scheme": ["stop=8", "0=30-30", "1=100-400"],
        "tls": {
            "cert_path": "server.crt",
            "key_path": "server.key"
        },
        "up_bps": 5000,
        "down_bps": 10000
    }))
    .unwrap();

    let proto = &with_users.inbounds[0].protocol;
    assert_eq!(proto.protocol_name(), "anytls");
    assert!(proto.tls_config().is_some());
    assert_eq!(proto.rate_limits(), (Some(5000), Some(10000)));
    assert_eq!(proto.principal_policy_revisions(), vec![("user-1", 7)]);
    assert_eq!(proto.auth_requirement(), AuthRequirement::PasswordOnly);
    assert!(proto.socks5_users().is_empty());
    assert_eq!(
        RuntimeConfig::parse(&serde_json::to_string(&with_users).unwrap()).unwrap(),
        with_users
    );

    let legacy = parse_inbound(json!({
        "type": "anytls",
        "password": "legacy-secret",
        "tls": {
            "cert_path": "server.crt",
            "key_path": "server.key"
        }
    }))
    .unwrap();
    let InboundProtocolConfig::Anytls {
        password, users, ..
    } = &legacy.inbounds[0].protocol
    else {
        panic!("expected anytls inbound");
    };
    assert_eq!(password, "legacy-secret");
    assert!(users.is_empty());
}

#[test]
fn anytls_inbound_rejects_invalid_tls_credentials_and_padding() {
    let valid_tls = json!({"cert_path": "server.crt", "key_path": "server.key"});
    for invalid in [
        // TLS is mandatory for AnyTLS inbound
        json!({"type": "anytls", "password": "secret"}),
        // Incomplete TLS material
        json!({"type": "anytls", "password": "secret", "tls": {"cert_path": "server.crt", "key_path": ""}}),
        // Neither password nor users
        json!({"type": "anytls", "tls": valid_tls}),
        // Both legacy password and users
        json!({"type": "anytls", "password": "secret", "users": [{"password": "other"}], "tls": valid_tls}),
        // Empty user password
        json!({"type": "anytls", "users": [{"password": ""}], "tls": valid_tls}),
        // Duplicate user passwords
        json!({"type": "anytls", "users": [{"password": "dup"}, {"password": "dup"}], "tls": valid_tls}),
        // Empty principal_key
        json!({"type": "anytls", "users": [{"password": "p1", "principal_key": "  "}], "tls": valid_tls}),
        // Duplicate principal_key
        json!({
            "type": "anytls",
            "users": [
                {"password": "p1", "principal_key": "same"},
                {"password": "p2", "principal_key": "same"}
            ],
            "tls": valid_tls
        }),
        // Invalid padding schemes
        json!({"type": "anytls", "password": "secret", "padding_scheme": [], "tls": valid_tls}),
        json!({"type": "anytls", "password": "secret", "padding_scheme": ["0=30-30"], "tls": valid_tls}),
        json!({"type": "anytls", "password": "secret", "padding_scheme": ["stop=2", "0=c,30-30"], "tls": valid_tls}),
        json!({"type": "anytls", "password": "secret", "padding_scheme": ["stop=2\n0=30-30"], "tls": valid_tls}),
        json!({"type": "anytls", "password": "secret", "padding_scheme": ["stop=2", "0=0-10"], "tls": valid_tls}),
        // Unknown fields
        json!({"type": "anytls", "password": "secret", "tls": valid_tls, "extra": 1}),
        json!({"type": "anytls", "users": [{"password": "secret", "extra": 1}], "tls": valid_tls}),
    ] {
        assert!(
            parse_inbound(invalid.clone()).is_err(),
            "expected failure for {invalid}"
        );
    }
}

#[test]
fn anytls_outbound_parses_and_validates_fields() {
    let full = parse_outbound(json!({
        "type": "anytls",
        "server": "example.com",
        "port": 8443,
        "password": "change-me",
        "idle_session_check_interval_secs": 30,
        "idle_session_timeout_secs": 60,
        "min_idle_session": 2,
        "tls": {
            "server_name": "example.com",
            "ca_cert_path": "ca.pem"
        }
    }))
    .unwrap();
    let proto = &full.outbounds[0].protocol;
    assert_eq!(proto.protocol_name(), "anytls");
    assert_eq!(proto.endpoint(), Some(("example.com", 8443)));
    assert_eq!(proto.auth_requirement(), AuthRequirement::PasswordOnly);
    let OutboundProtocolConfig::Anytls {
        idle_session_check_interval_secs,
        idle_session_timeout_secs,
        min_idle_session,
        ..
    } = proto
    else {
        panic!("expected anytls outbound");
    };
    assert_eq!(*idle_session_check_interval_secs, Some(30));
    assert_eq!(*idle_session_timeout_secs, Some(60));
    assert_eq!(*min_idle_session, Some(2));
    assert_eq!(
        RuntimeConfig::parse(&serde_json::to_string(&full).unwrap()).unwrap(),
        full
    );

    for invalid in [
        json!({"type": "anytls", "server": "", "port": 8443, "password": "secret"}),
        json!({"type": "anytls", "server": "example.com", "port": 0, "password": "secret"}),
        json!({"type": "anytls", "server": "example.com", "port": 8443, "password": ""}),
        json!({"type": "anytls", "server": "example.com", "port": 8443, "password": "secret", "idle_session_check_interval_secs": 0}),
        json!({"type": "anytls", "server": "example.com", "port": 8443, "password": "secret", "idle_session_timeout_secs": 0}),
        json!({"type": "anytls", "server": "example.com", "port": 8443, "password": "secret", "min_idle_session": 4097}),
        json!({"type": "anytls", "server": "example.com", "port": 8443, "password": "secret", "tls": {"server_name": ""}}),
        json!({"type": "anytls", "server": "example.com", "port": 8443, "password": "secret", "tls": {"ca_cert_path": " "}}),
        json!({
            "type": "anytls",
            "server": "example.com",
            "port": 8443,
            "password": "secret",
            "tls": {"disable_sni": true, "options": {"ech_config_list": "udp://1.1.1.1"}}
        }),
        json!({"type": "anytls", "server": "example.com", "port": 8443, "password": "secret", "unknown": true}),
    ] {
        assert!(
            parse_outbound(invalid.clone()).is_err(),
            "expected failure for {invalid}"
        );
    }
}

#[test]
fn anytls_inbound_conflicts_with_auxiliary_tcp_listener_on_same_port() {
    let result = RuntimeConfig::parse(
        &json!({
            "inbounds": [
                {
                    "tag": "anytls-in",
                    "listen": {"address": "127.0.0.1", "port": 8443},
                    "protocol": {
                        "type": "anytls",
                        "password": "secret",
                        "tls": {"cert_path": "server.crt", "key_path": "server.key"}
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
