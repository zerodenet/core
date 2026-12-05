use zero_config::{InboundProtocolConfig, RuntimeConfig, TransparentNetwork};

#[test]
fn parses_tproxy_and_redirect_inbounds_with_network_modes() {
    let config = RuntimeConfig::parse(
        r#"{
            "inbounds": [
                {
                    "tag": "tproxy-default",
                    "listen": { "address": "127.0.0.1", "port": 12345 },
                    "protocol": { "type": "tproxy" }
                },
                {
                    "tag": "tproxy-tcp",
                    "listen": { "address": "127.0.0.1", "port": 12346 },
                    "protocol": { "type": "tproxy", "network": "tcp" }
                },
                {
                    "tag": "tproxy-udp",
                    "listen": { "address": "127.0.0.1", "port": 12347 },
                    "protocol": { "type": "tproxy", "network": "udp" }
                },
                {
                    "tag": "redirect-in",
                    "listen": { "address": "127.0.0.1", "port": 12348 },
                    "protocol": { "type": "redirect" }
                }
            ],
            "route": { "rules": [], "final": { "type": "direct" } }
        }"#,
    )
    .expect("tproxy and redirect configs must parse and validate cross-platform");

    assert_eq!(config.inbounds.len(), 4);
    assert_eq!(
        config.inbounds[0].protocol,
        InboundProtocolConfig::Tproxy {
            network: TransparentNetwork::Both,
        }
    );
    assert_eq!(config.inbounds[0].protocol.protocol_name(), "tproxy");
    assert_eq!(
        config.inbounds[1].protocol,
        InboundProtocolConfig::Tproxy {
            network: TransparentNetwork::Tcp,
        }
    );
    assert_eq!(
        config.inbounds[2].protocol,
        InboundProtocolConfig::Tproxy {
            network: TransparentNetwork::Udp,
        }
    );
    assert_eq!(config.inbounds[3].protocol, InboundProtocolConfig::Redirect);
    assert_eq!(config.inbounds[3].protocol.protocol_name(), "redirect");
}

#[test]
fn parses_outbound_dial_routing_mark_and_forwards_to_dial_policy() {
    let config = RuntimeConfig::parse(
        r#"{
            "outbounds": [
                {
                    "tag": "direct-marked",
                    "protocol": { "type": "direct" },
                    "dial": { "routing_mark": 255 }
                },
                {
                    "tag": "direct-default",
                    "protocol": { "type": "direct" }
                }
            ],
            "route": { "rules": [], "final": { "type": "direct" } }
        }"#,
    )
    .expect("dial.routing_mark must parse cross-platform");

    let marked_dial = &config.outbounds[0].dial;
    assert!(!marked_dial.is_default());
    assert_eq!(marked_dial.routing_mark, Some(255));
    let policy = marked_dial.to_policy();
    assert_eq!(policy.routing_mark, Some(255));
    assert!(!policy.is_default());

    let default_dial = &config.outbounds[1].dial;
    assert!(default_dial.is_default());
    assert_eq!(default_dial.routing_mark, None);
    assert!(default_dial.to_policy().is_default());
}
