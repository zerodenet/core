use serde_json::json;
use zero_config::{AuthRequirement, ConfigError, OutboundProtocolConfig, RuntimeConfig};

fn parse_http_outbound(protocol: serde_json::Value) -> Result<RuntimeConfig, ConfigError> {
    RuntimeConfig::parse(
        &json!({
            "inbounds": [],
            "outbounds": [{"tag": "http-out", "protocol": protocol}],
            "route": {"rules": [], "final": {"type": "route", "outbound": "http-out"}}
        })
        .to_string(),
    )
}

#[test]
fn http_outbound_parses_minimal_and_full_configurations() {
    let minimal = parse_http_outbound(json!({
        "type": "http",
        "server": "proxy.example.com",
        "port": 8080
    }))
    .unwrap();
    let proto = &minimal.outbounds[0].protocol;
    assert_eq!(proto.protocol_name(), "http");
    assert_eq!(proto.endpoint(), Some(("proxy.example.com", 8080)));
    assert_eq!(proto.auth_requirement(), AuthRequirement::UsernamePassword);
    assert_eq!(
        RuntimeConfig::parse(&serde_json::to_string(&minimal).unwrap()).unwrap(),
        minimal
    );

    let full = parse_http_outbound(json!({
        "type": "http",
        "server": "proxy.example.com",
        "port": 8443,
        "username": "alice",
        "password": "secret",
        "headers": {
            "User-Agent": "zero",
            "X-Custom-Header": "value"
        },
        "tls": {
            "server_name": "proxy.example.com",
            "ca_cert_path": "ca.pem",
            "alpn": ["http/1.1"]
        }
    }))
    .unwrap();
    let OutboundProtocolConfig::Http {
        server,
        port,
        username,
        password,
        headers,
        tls,
    } = &full.outbounds[0].protocol
    else {
        panic!("expected http outbound");
    };
    assert_eq!(server, "proxy.example.com");
    assert_eq!(*port, 8443);
    assert_eq!(username.as_deref(), Some("alice"));
    assert_eq!(password.as_deref(), Some("secret"));
    assert_eq!(headers.get("User-Agent").map(String::as_str), Some("zero"));
    assert_eq!(
        tls.as_deref().and_then(|t| t.server_name.as_deref()),
        Some("proxy.example.com")
    );
    assert_eq!(
        RuntimeConfig::parse(&serde_json::to_string(&full).unwrap()).unwrap(),
        full
    );
}

#[test]
fn http_outbound_normalizes_password_only_username_like_socks5() {
    let config = parse_http_outbound(json!({
        "type": "http",
        "server": "proxy.example.com",
        "port": 8080,
        "password": "secret"
    }))
    .unwrap();
    let OutboundProtocolConfig::Http {
        username, password, ..
    } = &config.outbounds[0].protocol
    else {
        panic!("expected http outbound");
    };
    assert_eq!(username.as_deref(), Some("secret"));
    assert_eq!(password.as_deref(), Some("secret"));
}

#[test]
fn http_outbound_rejects_invalid_endpoints_credentials_headers_and_tls() {
    for invalid in [
        json!({"type": "http", "server": "", "port": 8080}),
        json!({"type": "http", "server": "   ", "port": 8080}),
        json!({"type": "http", "server": "proxy.example.com", "port": 0}),
        json!({"type": "http", "server": "proxy.example.com", "port": 8080, "username": "alice"}),
        json!({"type": "http", "server": "proxy.example.com", "port": 8080, "username": "a:b", "password": "secret"}),
        json!({"type": "http", "server": "proxy.example.com", "port": 8080, "username": "alice\r\n", "password": "secret"}),
        json!({"type": "http", "server": "proxy.example.com", "port": 8080, "username": "alice", "password": "sec\nret"}),
        json!({"type": "http", "server": "proxy.example.com", "port": 8080, "username": "", "password": ""}),
        json!({"type": "http", "server": "proxy.example.com", "port": 8080, "headers": {"Host": "evil.example"}}),
        json!({"type": "http", "server": "proxy.example.com", "port": 8080, "headers": {"Proxy-Authorization": "Basic abc"}}),
        json!({"type": "http", "server": "proxy.example.com", "port": 8080, "headers": {"Bad Header": "value"}}),
        json!({"type": "http", "server": "proxy.example.com", "port": 8080, "headers": {"X-Test": "line1\r\nline2"}}),
        json!({"type": "http", "server": "proxy.example.com", "port": 8080, "tls": {"server_name": ""}}),
        json!({"type": "http", "server": "proxy.example.com", "port": 8080, "tls": {"ca_cert_path": "  "}}),
        json!({
            "type": "http",
            "server": "proxy.example.com",
            "port": 8443,
            "tls": {
                "disable_sni": true,
                "options": {"ech_config_list": "udp://1.1.1.1"}
            }
        }),
        json!({
            "type": "http",
            "server": "proxy.example.com",
            "port": 8443,
            "tls": {
                "client_fingerprint": "chrome",
                "options": {"backend": "open_ssl"}
            }
        }),
        json!({"type": "http", "server": "proxy.example.com", "port": 8080, "unknown_field": true}),
    ] {
        assert!(
            parse_http_outbound(invalid.clone()).is_err(),
            "expected failure for {invalid}"
        );
    }
}
