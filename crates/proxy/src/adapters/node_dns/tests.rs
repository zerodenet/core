use super::*;
fn config(node: &str, detour: &str) -> RuntimeConfig {
    RuntimeConfig::parse(&serde_json::json!({
        "runtime":{"dns":{"servers":{"node":{"type":"udp","host":"203.0.113.53","port":53,"detour":detour},"bootstrap":{"type":"system"}},"default_server":"node","policy":{"node_server":"node"}}},
        "outbounds":[{"tag":"direct","protocol":{"type":"direct"}},{"tag":"donor","protocol":{"type":"socks5","server":node,"port":1080}}],
        "outbound_groups":[{"tag":"choice","type":"fallback","outbounds":["direct","donor"]}],
        "route":{"final":{"type":"direct"}}
    }).to_string()).unwrap()
}
#[test]
fn node_detour_reuses_independent_direct_and_literal_donors_in_every_group_branch() {
    for tag in ["direct", "donor", "choice"] {
        let config = config("127.0.0.1", tag);
        assert!(validate(&config).is_ok(), "{tag}");
        assert!(
            zero_dns::native::validate_node_config(config.runtime.dns.as_ref()).is_err(),
            "standalone validation has no host detour provider"
        );
    }
    let mut recursive = config("requires.node.test", "choice");
    recursive.runtime.dns.as_mut().unwrap().policy.node_server = Some("node".into());
    assert!(
        validate(&recursive).is_err(),
        "an independent fallback must not hide a recursively bootstrapped donor"
    );
}
#[test]
fn selected_node_policy_ignores_unrelated_default_detour_bootstrap() {
    let mut config = config("requires.node.test", "donor");
    let dns = config.runtime.dns.as_mut().unwrap();
    dns.servers
        .insert("independent".into(), zero_config::DnsServerConfig::System);
    dns.policy.node_server = Some("independent".into());
    assert!(validate(&config).is_ok());
}
#[test]
fn node_detour_cycles_are_reported_before_recursing_or_opening_resources() {
    let mut config = config("127.0.0.1", "choice");
    config.outbound_groups[0].group = serde_json::from_value(serde_json::json!({
        "type":"relay","proxies":["choice"]
    }))
    .unwrap();
    let error = validate(&config).unwrap_err();
    assert!(error.to_string().contains("cycle"));
}
#[cfg(all(feature = "vless", feature = "socks5"))]
#[tokio::test]
async fn domain_vless_with_node_detour_selects_its_actual_factory_without_a_legacy_claim() {
    let mut config = config("127.0.0.1", "direct");
    let node: zero_config::OutboundConfig = serde_json::from_value(serde_json::json!({
        "tag":"consumer","protocol":{"type":"vless","server":"node.actual.test","port":443,
        "id":"11111111-2222-3333-4444-555555555555","grpc":{"service_names":["actual/Tun"]}}
    }))
    .unwrap();
    config.outbounds.push(node);
    let proxy = crate::Proxy::new(config.clone()).unwrap();
    let plan = proxy.tcp_runtime_services().components.clone().unwrap();
    let slot = plan
        .configured("consumer")
        .expect("actual domain gRPC factory");
    let role = slot.role_id();
    assert!(
        !plan.has_stream_loan_provider(role),
        "cold declarations are not installed native providers"
    );
    let config = proxy.engine().config();
    proxy
        .protocols
        .start_components(
            config.clone(),
            tokio::time::Instant::now() + std::time::Duration::from_secs(3),
        )
        .await
        .unwrap();
    proxy
        .protocols
        .commit_components(&config, || Ok(()))
        .unwrap();
    let actual = proxy.tcp_runtime_services().components.clone().unwrap();
    assert!(actual.has_stream_loan_provider(actual.configured("consumer").unwrap().role_id()));
    proxy
        .protocols
        .shutdown_components(tokio::time::Instant::now() + std::time::Duration::from_secs(3))
        .await
        .unwrap();
}

#[test]
fn node_detour_through_tailscale_is_rejected() {
    let config = RuntimeConfig::parse(
        &serde_json::json!({
            "runtime": {
                "dns": {
                    "servers": {
                        "node": {
                            "type": "udp",
                            "host": "203.0.113.53",
                            "port": 53,
                            "detour": "ts0"
                        }
                    },
                    "default_server": "node",
                    "policy": { "node_server": "node" }
                }
            },
            "endpoints": [
                {
                    "tag": "ts0",
                    "enabled": false,
                    "protocol": {
                        "type": "tailscale",
                        "control_url": "https://controlplane.tailscale.com",
                        "auth_key": "tskey-auth-test"
                    }
                }
            ],
            "route": { "final": { "type": "direct" } }
        })
        .to_string(),
    )
    .unwrap();
    let error = validate(&config).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert!(error.to_string().contains("independent carrier bootstrap"));
}
