//! Client-owned HTTP Basic proxy inbound: encoded credential contract.
use zero_config::{AuthRequirement, ConfigError, InboundProtocolConfig, RuntimeConfig};

const TOKEN: &str = "testBase64Token0123456789";

fn inbound(protocol: &str, address: &str) -> String {
    format!(
        r#"{{
            "inbounds": [
                {{
                    "tag": "http-in",
                    "listen": {{ "address": "{address}", "port": 8080 }},
                    "protocol": {protocol}
                }}
            ],
            "route": {{ "rules": [], "final": {{ "type": "direct" }} }}
        }}"#
    )
}

fn parse(protocol: &str, address: &str) -> Result<RuntimeConfig, ConfigError> {
    RuntimeConfig::parse(&inbound(protocol, address))
}

fn basic(token: &str) -> String {
    format!(r#"{{ "type": "http_basic", "basic_token": "{token}" }}"#)
}

#[test]
fn parses_http_basic_inbound_as_the_http_protocol_with_a_redacted_debug() {
    let config = parse(&basic(TOKEN), "127.0.0.1").expect("valid loopback credential");
    let InboundProtocolConfig::HttpConnectAuthenticated { basic_token } =
        &config.inbounds[0].protocol
    else {
        panic!("expected the authenticated http variant");
    };
    assert_eq!(basic_token.0, TOKEN);
    // The wire protocol and its client-facing name stay `http`.
    assert_eq!(config.inbounds[0].protocol.protocol_name(), "http");
    assert_eq!(
        config.inbounds[0].protocol.auth_requirement(),
        AuthRequirement::UsernamePassword
    );
    // Neither the credential wrapper nor the containing protocol may print it.
    assert_eq!(
        format!("{basic_token:?}"),
        "HttpProxyBasicToken([redacted])"
    );
    let protocol = format!("{:?}", config.inbounds[0].protocol);
    assert!(
        !protocol.contains(TOKEN),
        "protocol debug leaked the credential: {protocol}"
    );
    assert!(protocol.contains("[redacted]"));
}

#[test]
fn http_basic_requires_the_exact_ipv4_loopback_contract() {
    // The authenticated client contract is IPv4 loopback only. Anything a
    // remote peer could reach is rejected before a listener is prepared.
    for address in ["0.0.0.0", "192.168.1.5", "::1", "localhost", "127.0.0.2"] {
        let error = parse(&basic(TOKEN), address).expect_err(address);
        assert!(
            matches!(error, ConfigError::InvalidInbound(_)),
            "{address}: {error:?}"
        );
    }
    assert!(parse(&basic(TOKEN), "127.0.0.1").is_ok());

    // The unauthenticated `http` inbound keeps its existing contract.
    assert!(parse(r#"{ "type": "http" }"#, "0.0.0.0").is_ok());
    assert!(parse(r#"{ "type": "http" }"#, "::").is_ok());
}

#[test]
fn http_basic_rejects_tokens_outside_the_encoded_credential_alphabet() {
    // Truncated, whitespace, non-base64 and over-long values must fail before
    // the listener is built instead of being silently accepted.
    for token in [
        "",
        "short",
        "dG9vLXNob3J0",
        "token with space",
        "dG9rZW4td2l0aC1iYW5nIQ!",
        "dXNlcjpwYXNzLXRva2VuLw-_",
    ] {
        assert!(
            parse(&basic(token), "127.0.0.1").is_err(),
            "token must be rejected: {token:?}"
        );
    }
    let oversized = "A".repeat(1025);
    assert!(parse(&basic(&oversized), "127.0.0.1").is_err());
    // Standard base64 padding characters are accepted.
    assert!(parse(&basic("testBase64Token0123456789+/=="), "127.0.0.1").is_ok());
    assert!(parse(&basic("dXNlcjpwYXNzLXRva2VuLTE2Ynl0ZXM="), "127.0.0.1").is_ok());
}

#[test]
fn http_basic_configuration_round_trips_through_its_own_json() {
    let config = parse(&basic(TOKEN), "127.0.0.1").unwrap();
    let encoded = serde_json::to_string(&config).expect("serialize runtime config");
    let decoded = RuntimeConfig::parse(&encoded).expect("reparse serialized runtime config");
    let InboundProtocolConfig::HttpConnectAuthenticated { basic_token } =
        &decoded.inbounds[0].protocol
    else {
        panic!("round trip lost the authenticated http variant");
    };
    assert_eq!(basic_token.0, TOKEN);
}
