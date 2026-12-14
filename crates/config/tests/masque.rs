use serde_json::json;
use zero_config::{
    AuthRequirement, ConfigError, InboundProtocolConfig, OutboundProtocolConfig, RuntimeConfig,
};

fn parse_inbound(protocol: serde_json::Value) -> Result<RuntimeConfig, ConfigError> {
    RuntimeConfig::parse(
        &json!({
            "inbounds": [{
                "tag": "masque-in",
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
            "outbounds": [{"tag": "masque-out", "protocol": protocol}],
            "route": {"rules": [], "final": {"type": "route", "outbound": "masque-out"}}
        })
        .to_string(),
    )
}

#[test]
fn masque_inbound_parses_users_legacy_token_and_anonymous() {
    let with_users = parse_inbound(json!({
        "type": "masque",
        "mode": "both",
        "users": [
            {
                "token": "tok-alpha",
                "principal_key": "masque-user-1",
                "up_bps": 1000,
                "down_bps": 2000,
                "device_limit": 4,
                "quota_remaining_bytes": 8192,
                "policy_revision": 11
            },
            {
                "token": "tok-beta"
            }
        ],
        "cidr_pool": ["10.199.0.0/24", "fd00:199::/64"],
        "mtu": 1350,
        "cert_path": "server.crt",
        "key_path": "server.key",
        "congestion_control": "bbr",
        "zero_rtt_handshake": true,
        "max_idle_time_secs": 30,
        "alpn": ["h3"],
        "up_bps": 5000,
        "down_bps": 10000
    }))
    .unwrap();

    let proto = &with_users.inbounds[0].protocol;
    assert_eq!(proto.protocol_name(), "masque");
    assert!(proto.tls_config().is_none());
    assert_eq!(proto.rate_limits(), (Some(5000), Some(10000)));
    assert_eq!(
        proto.principal_policy_revisions(),
        vec![("masque-user-1", 11)]
    );
    assert_eq!(proto.auth_requirement(), AuthRequirement::Other);
    assert!(proto.socks5_users().is_empty());
    assert_eq!(
        RuntimeConfig::parse(&serde_json::to_string(&with_users).unwrap()).unwrap(),
        with_users
    );

    let legacy = parse_inbound(json!({
        "type": "masque",
        "auth_token": "single-token",
        "cert_path": "server.crt",
        "key_path": "server.key"
    }))
    .unwrap();
    let InboundProtocolConfig::Masque {
        auth_token,
        users,
        allow_anonymous,
        ..
    } = &legacy.inbounds[0].protocol
    else {
        panic!("expected masque inbound");
    };
    assert_eq!(auth_token.as_deref(), Some("single-token"));
    assert!(users.is_empty());
    assert!(!allow_anonymous);

    let anon = parse_inbound(json!({
        "type": "masque",
        "allow_anonymous": true,
        "cert_path": "server.crt",
        "key_path": "server.key"
    }))
    .unwrap();
    assert_eq!(anon.inbounds[0].protocol.protocol_name(), "masque");
}

#[test]
fn masque_inbound_rejects_invalid_credentials_tls_and_parameters() {
    for invalid in [
        // Missing auth_token, users, and allow_anonymous
        json!({"type": "masque"}),
        // Both legacy auth_token and users
        json!({"type": "masque", "auth_token": "tok1", "users": [{"token": "tok2"}]}),
        // Invalid token (empty or whitespace)
        json!({"type": "masque", "auth_token": ""}),
        json!({"type": "masque", "auth_token": "bad token"}),
        json!({"type": "masque", "users": [{"token": ""}]}),
        // Duplicate user tokens
        json!({"type": "masque", "users": [{"token": "dup"}, {"token": "dup"}]}),
        // Empty / duplicate principal_key
        json!({"type": "masque", "users": [{"token": "t1", "principal_key": " "}]}),
        json!({
            "type": "masque",
            "users": [
                {"token": "t1", "principal_key": "same"},
                {"token": "t2", "principal_key": "same"}
            ]
        }),
        // Invalid mode, CIDR pool, MTU, congestion_control, idle timeout, ALPN
        json!({"type": "masque", "auth_token": "tok", "mode": "tcp"}),
        json!({"type": "masque", "auth_token": "tok", "cidr_pool": ["not-a-cidr"]}),
        json!({"type": "masque", "auth_token": "tok", "mtu": 500}),
        json!({"type": "masque", "auth_token": "tok", "congestion_control": "brutal"}),
        json!({"type": "masque", "auth_token": "tok", "max_idle_time_secs": 0}),
        json!({"type": "masque", "auth_token": "tok", "alpn": [""]}),
        // Missing, unpaired, or empty cert_path / key_path
        json!({"type": "masque", "auth_token": "tok"}),
        json!({"type": "masque", "auth_token": "tok", "cert_path": "server.crt"}),
        json!({"type": "masque", "auth_token": "tok", "key_path": "server.key"}),
        json!({"type": "masque", "auth_token": "tok", "cert_path": "", "key_path": "server.key"}),
        json!({"type": "masque", "auth_token": "tok", "cert_path": "server.crt", "key_path": "  "}),
        // Unknown fields
        json!({"type": "masque", "auth_token": "tok", "extra": true}),
        json!({"type": "masque", "users": [{"token": "tok", "extra": true}]}),
    ] {
        assert!(
            parse_inbound(invalid.clone()).is_err(),
            "expected failure for {invalid}"
        );
    }
}

#[test]
fn masque_outbound_parses_and_validates_fields() {
    let minimal = parse_outbound(json!({
        "type": "masque",
        "server": "example.com",
        "port": 443
    }))
    .unwrap();
    let proto = &minimal.outbounds[0].protocol;
    assert_eq!(proto.protocol_name(), "masque");
    assert_eq!(proto.endpoint(), Some(("example.com", 443)));
    assert_eq!(proto.auth_requirement(), AuthRequirement::Other);

    let full = parse_outbound(json!({
        "type": "masque",
        "server": "192.0.2.1",
        "port": 443,
        "mode": "both",
        "auth_token": "my-secret-token",
        "udp_uri_template": "/.well-known/masque/udp/{target_host}/{target_port}/",
        "ip_uri_template": "/.well-known/masque/ip/{target}/{ipproto}/",
        "mtu": 1280,
        "congestion_control": "bbr",
        "zero_rtt_handshake": true,
        "max_idle_time_secs": 30,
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
    let OutboundProtocolConfig::Masque {
        mode,
        congestion_control,
        zero_rtt_handshake,
        server_name,
        ..
    } = &full.outbounds[0].protocol
    else {
        panic!("expected masque outbound");
    };
    assert_eq!(mode.as_deref(), Some("both"));
    assert_eq!(congestion_control.as_deref(), Some("bbr"));
    assert!(*zero_rtt_handshake);
    assert_eq!(server_name.as_deref(), Some("example.com"));
    assert_eq!(
        RuntimeConfig::parse(&serde_json::to_string(&full).unwrap()).unwrap(),
        full
    );

    for invalid in [
        json!({"type": "masque", "server": "", "port": 443}),
        json!({"type": "masque", "server": "example.com", "port": 0}),
        json!({"type": "masque", "server": "example.com", "port": 443, "mode": "invalid"}),
        json!({"type": "masque", "server": "example.com", "port": 443, "auth_token": ""}),
        json!({"type": "masque", "server": "example.com", "port": 443, "udp_uri_template": "no-leading-slash"}),
        json!({"type": "masque", "server": "example.com", "port": 443, "ip_uri_template": "/bad/{unclosed"}),
        json!({"type": "masque", "server": "example.com", "port": 443, "mtu": 100}),
        json!({"type": "masque", "server": "example.com", "port": 443, "congestion_control": "reno"}),
        json!({"type": "masque", "server": "example.com", "port": 443, "max_idle_time_secs": 0}),
        json!({"type": "masque", "server": "example.com", "port": 443, "alpn": [""]}),
        json!({"type": "masque", "server": "example.com", "port": 443, "server_name": ""}),
        json!({"type": "masque", "server": "example.com", "port": 443, "ca_cert_path": "  "}),
        // QUIC requires TLS 1.3
        json!({
            "type": "masque",
            "server": "example.com",
            "port": 443,
            "tls_options": {"parameters": {"max_version": "1.2"}}
        }),
        // ECH cannot be combined with disable_sni
        json!({
            "type": "masque",
            "server": "example.com",
            "port": 443,
            "disable_sni": true,
            "tls_options": {"ech_config_list": "udp://1.1.1.1"}
        }),
        // DNS-backed ECH requires a DNS server_name when server is an IP
        json!({
            "type": "masque",
            "server": "192.0.2.1",
            "port": 443,
            "tls_options": {"ech_config_list": "udp://1.1.1.1"}
        }),
        // Unknown field / invalid client_fingerprint
        json!({"type": "masque", "server": "example.com", "port": 443, "client_fingerprint": "invalid-fp"}),
        json!({"type": "masque", "server": "example.com", "port": 443, "unknown": true}),
    ] {
        assert!(
            parse_outbound(invalid.clone()).is_err(),
            "expected failure for {invalid}"
        );
    }
}

#[test]
fn masque_quic_inbound_allows_auxiliary_tcp_listener_on_same_port() {
    let config = RuntimeConfig::parse(
        &json!({
            "inbounds": [
                {
                    "tag": "masque-in",
                    "listen": {"address": "127.0.0.1", "port": 8443},
                    "protocol": {
                        "type": "masque",
                        "auth_token": "tok-1",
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
        "QUIC (UDP) MASQUE inbound should coexist with auxiliary TCP listener on same port: {config:?}"
    );
}
