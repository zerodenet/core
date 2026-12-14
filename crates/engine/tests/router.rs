use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use zero_config::RuntimeConfig;
use zero_engine::Engine;

#[test]
fn explicit_translation_mode_survives_config_roundtrip_and_engine_route_evaluation() {
    let config = RuntimeConfig::parse(
        r#"{"route":{"rules":[{
        "condition":{"type":"ip","values":["10.0.0.0/8"]},
        "action":{"type":"direct"},"mode":"translate"
    }],"final":{"type":"direct"},"final_mode":"translate"}}"#,
    )
    .unwrap();
    let serialized = serde_json::to_string(&config).unwrap();
    let config = RuntimeConfig::parse(&serialized).unwrap();
    let engine = Engine::new(config).unwrap();
    for address in [[10, 1, 1, 1], [192, 0, 2, 1]] {
        assert_eq!(
            engine
                .route_trace_with_inbound(&zero_core::Address::Ipv4(address), None, None)
                .route_mode,
            zero_engine::RouteMode::Translate
        );
    }
}

#[test]
fn route_mode_tracks_the_selected_rule_and_defaults_to_auto() {
    let config = RuntimeConfig::parse(
        r#"{
            "route": {
                "rules": [{
                    "condition": {"type": "ip", "values": ["10.0.0.0/8"]},
                    "action": {"type": "direct"},
                    "mode": "packet"
                }],
                "final": {"type": "direct"},
                "final_mode": "flow"
            }
        }"#,
    )
    .unwrap();
    let engine = Engine::new(config).unwrap();
    assert_eq!(
        engine
            .route_trace_with_inbound(&zero_core::Address::Ipv4([10, 1, 1, 1]), None, None)
            .route_mode,
        zero_engine::RouteMode::Packet
    );
    assert_eq!(
        engine
            .route_trace_with_inbound(&zero_core::Address::Ipv4([192, 0, 2, 1]), None, None)
            .route_mode,
        zero_engine::RouteMode::Flow
    );
    let default = Engine::new(
        RuntimeConfig::parse(r#"{"route":{"rules":[],"final":{"type":"direct"}}}"#).unwrap(),
    )
    .unwrap();
    assert_eq!(
        default
            .route_trace_with_inbound(&zero_core::Address::Ipv4([192, 0, 2, 1]), None, None)
            .route_mode,
        zero_engine::RouteMode::Auto
    );
}

#[test]
fn engine_rebuilds_automatic_wireguard_routes_on_reload() {
    let mut input = serde_json::json!({
        "outbounds":[
            {"tag":"a", "protocol":{"type":"wireguard", "private_key":"01".repeat(32),
                "addresses":["10.10.0.11/32"], "peers":[{"public_key":"02".repeat(32),
                    "endpoint":"127.0.0.1:51820", "allowed_ips":["10.10.0.0/24"]}]}},
            {"tag":"b", "protocol":{"type":"wireguard", "private_key":"03".repeat(32),
                "addresses":["10.68.1.1/24"], "peers":[{"public_key":"04".repeat(32),
                    "endpoint":"127.0.0.1:51821", "allowed_ips":["10.0.0.0/8"]}]}}
        ],
        "route":{"auto_outbounds":["a", "b"], "rules":[], "final":{"type":"direct"}}
    });
    let config = RuntimeConfig::parse(&input.to_string()).unwrap();
    let engine = Engine::new(config).unwrap();
    let address = zero_core::Address::Ipv4([10, 68, 1, 8]);
    assert_eq!(
        engine.route_for(&address),
        zero_router::RouteAction::Route("b".into())
    );
    let domain = zero_core::Address::Domain("host.internal.example".into());
    assert!(engine.route_requires_resolved_ip());
    assert!(matches!(
        engine
            .route_trace_with_inbound_and_resolved_ips(
                &domain,
                None,
                None,
                &[IpAddr::V4(Ipv4Addr::new(10, 10, 0, 8))],
            )
            .decision,
        zero_engine::RouteDecision::Route(ref tag) if tag == "a"
    ));

    input["outbounds"][1]["protocol"]["peers"][0]["allowed_ips"] =
        serde_json::json!(["172.20.0.0/16"]);
    engine
        .reload_config(RuntimeConfig::parse(&input.to_string()).unwrap())
        .unwrap();
    assert_eq!(engine.route_for(&address), zero_router::RouteAction::Direct);
    assert_eq!(
        engine.route_for(&zero_core::Address::Ipv4([172, 20, 0, 8])),
        zero_router::RouteAction::Route("b".into())
    );
}

#[test]
fn engine_builds_router_from_config() {
    let config = RuntimeConfig::parse(
        r#"{
            "inbounds": [],
            "outbounds": [],
            "route": {
                "rules": [
                    {
                        "condition": {
                            "type": "domain",
                            "values": ["blocked.example"]
                        },
                        "action": { "type": "reject" }
                    }
                ],
                "final": { "type": "direct" }
            }
        }"#,
    )
    .expect("config should parse");

    let engine = Engine::new(config).expect("engine should build");
    let action = engine.route_for(&zero_core::Address::Domain("blocked.example".to_owned()));

    assert!(matches!(action, zero_router::RouteAction::Reject));
}

#[test]
fn direct_mode_overrides_router_decision() {
    let config = RuntimeConfig::parse(
        r#"{
            "inbounds": [],
            "outbounds": [],
            "mode": { "type": "direct" },
            "route": {
                "rules": [
                    {
                        "condition": {
                            "type": "domain",
                            "values": ["blocked.example"]
                        },
                        "action": { "type": "reject" }
                    }
                ],
                "final": { "type": "direct" }
            }
        }"#,
    )
    .expect("config should parse");

    let engine = Engine::new(config).expect("engine should build");
    let action = engine.route_for(&zero_core::Address::Domain("blocked.example".to_owned()));

    assert!(matches!(action, zero_router::RouteAction::Direct));
}

#[test]
fn global_mode_routes_through_selector_group_tag() {
    let config = RuntimeConfig::parse(
        r#"{
            "inbounds": [],
            "outbounds": [
                {
                    "tag": "direct",
                    "protocol": { "type": "direct" }
                }
            ],
            "outbound_groups": [
                {
                    "tag": "proxy",
                    "type": "selector",
                    "outbounds": ["direct"]
                }
            ],
            "mode": {
                "type": "global",
                "outbound": "proxy"
            },
            "route": {
                "rules": [],
                "final": { "type": "reject" }
            }
        }"#,
    )
    .expect("config should parse");

    let engine = Engine::new(config).expect("engine should build");
    let action = engine.route_for(&zero_core::Address::Domain("example.com".to_owned()));

    assert!(matches!(
        action,
        zero_router::RouteAction::Route(ref tag) if tag == "proxy"
    ));
}

#[test]
fn rule_set_routes_domain_and_cidr_targets() {
    let project_dir = temp_test_dir("engine-rule-set-router");
    let domain_rules = project_dir.join("ads.txt");
    let cidr_rules = project_dir.join("lan.txt");
    fs::write(&domain_rules, "blocked.example\n.ads.local\n").expect("write domain rules");
    fs::write(&cidr_rules, "10.0.0.0/8\n").expect("write cidr rules");

    let config = RuntimeConfig::parse(&format!(
        r#"{{
            "outbounds": [
                {{
                    "tag": "direct",
                    "protocol": {{ "type": "direct" }}
                }},
                {{
                    "tag": "block",
                    "protocol": {{ "type": "block" }}
                }}
            ],
            "route": {{
                "rule_sets": [
                    {{
                        "tag": "ads",
                        "type": "file",
                        "path": "{}",
                        "format": "domain_list"
                    }},
                    {{
                        "tag": "lan",
                        "type": "file",
                        "path": "{}",
                        "format": "cidr_list"
                    }}
                ],
                "rules": [
                    {{
                        "condition": {{ "type": "rule_set", "tag": "ads" }},
                        "action": {{ "type": "route", "outbound": "block" }}
                    }},
                    {{
                        "condition": {{ "type": "rule_set", "tag": "lan" }},
                        "action": {{ "type": "route", "outbound": "direct" }}
                    }}
                ],
                "final": {{ "type": "direct" }}
            }}
        }}"#,
        escape_json_path(&domain_rules),
        escape_json_path(&cidr_rules),
    ))
    .expect("config should parse");

    let engine = Engine::new(config).expect("engine should build");

    let domain_action = engine.route_for(&zero_core::Address::Domain("api.ads.local".to_owned()));
    assert!(matches!(domain_action, zero_router::RouteAction::Route(ref tag) if tag == "block"));

    let ip_action = engine.route_for(&zero_core::Address::Ipv4([10, 1, 2, 3]));
    assert!(matches!(ip_action, zero_router::RouteAction::Route(ref tag) if tag == "direct"));

    cleanup_temp_dir(&project_dir);
}

#[test]
fn route_rules_can_match_inbound_tag_to_group() {
    let config = RuntimeConfig::parse(
        r#"{
            "inbounds": [
                {
                    "tag": "hk-in",
                    "listen": { "address": "127.0.0.1", "port": 7891 },
                    "protocol": { "type": "mixed" }
                },
                {
                    "tag": "jp-in",
                    "listen": { "address": "127.0.0.1", "port": 7892 },
                    "protocol": { "type": "mixed" }
                }
            ],
            "outbounds": [
                { "tag": "hk-a", "protocol": { "type": "direct" } },
                { "tag": "hk-b", "protocol": { "type": "direct" } },
                { "tag": "jp-a", "protocol": { "type": "direct" } },
                { "tag": "jp-b", "protocol": { "type": "direct" } }
            ],
            "outbound_groups": [
                {
                    "tag": "hk-lb",
                    "type": "load_balance",
                    "outbounds": ["hk-a", "hk-b"],
                    "strategy": "round_robin"
                },
                {
                    "tag": "jp-lb",
                    "type": "load_balance",
                    "outbounds": ["jp-a", "jp-b"],
                    "strategy": "round_robin"
                }
            ],
            "route": {
                "rules": [
                    {
                        "condition": { "type": "inbound", "values": ["hk-in"] },
                        "action": { "type": "route", "outbound": "hk-lb" }
                    },
                    {
                        "condition": { "type": "inbound", "values": ["jp-in"] },
                        "action": { "type": "route", "outbound": "jp-lb" }
                    }
                ],
                "final": { "type": "direct" }
            }
        }"#,
    )
    .expect("config should parse");

    let engine = Engine::new(config).expect("engine should build");
    let address = zero_core::Address::Domain("example.com".to_owned());

    let hk_action = engine.route_decision_with_inbound(&address, None, Some("hk-in"));
    assert!(matches!(
        hk_action,
        zero_engine::RouteDecision::Route(ref tag) if tag == "hk-lb"
    ));

    let jp_action = engine.route_decision_with_inbound(&address, None, Some("jp-in"));
    assert!(matches!(
        jp_action,
        zero_engine::RouteDecision::Route(ref tag) if tag == "jp-lb"
    ));

    let default_action = engine.route_decision_with_inbound(&address, None, None);
    assert!(matches!(default_action, zero_engine::RouteDecision::Direct));
}

#[test]
fn route_rules_evaluate_rich_session_conditions() {
    let config = RuntimeConfig::parse(
        r#"{
            "outbounds": [
                { "tag": "direct", "protocol": { "type": "direct" } },
                {
                    "tag": "proxy",
                    "protocol": {
                        "type": "socks5",
                        "server": "127.0.0.1",
                        "port": 1080
                    }
                }
            ],
            "route": {
                "rules": [
                    {
                        "condition": {
                            "type": "and",
                            "items": [
                                { "type": "network", "values": ["udp"] },
                                { "type": "port", "values": [443] },
                                { "type": "protocol", "values": ["quic"] }
                            ]
                        },
                        "action": { "type": "reject" }
                    },
                    {
                        "condition": {
                            "type": "process_name",
                            "values": ["qbittorrent.exe"]
                        },
                        "action": { "type": "route", "outbound": "direct" }
                    },
                    {
                        "condition": {
                            "type": "and",
                            "items": [
                                { "type": "source_ip", "values": ["192.168.10.0/24"] },
                                {
                                    "type": "not",
                                    "item": { "type": "port", "values": ["8000-8999"] }
                                },
                                { "type": "user", "values": ["alice"] }
                            ]
                        },
                        "action": { "type": "route", "outbound": "proxy" }
                    }
                ],
                "final": { "type": "direct" }
            }
        }"#,
    )
    .expect("config should parse");

    let engine = Engine::new(config).expect("engine should build");
    let snapshot = engine.runtime_snapshot();
    let target = zero_core::Address::Domain("example.com".to_owned());

    let quic_trace = engine
        .evaluate_route_context_in_snapshot(
            &snapshot,
            zero_router::RouteContext::new(&target)
                .with_network(Some("udp"))
                .with_port(Some(443))
                .with_protocol(Some("quic")),
            &[],
        )
        .trace;
    assert!(matches!(
        quic_trace.decision,
        zero_engine::RouteDecision::Reject
    ));

    let bt_trace = engine
        .evaluate_route_context_in_snapshot(
            &snapshot,
            zero_router::RouteContext::new(&target).with_process_name(Some("qBittorrent.exe")),
            &[],
        )
        .trace;
    assert!(matches!(
        bt_trace.decision,
        zero_engine::RouteDecision::Route(ref tag) if tag == "direct"
    ));

    let alice_https = engine
        .evaluate_route_context_in_snapshot(
            &snapshot,
            zero_router::RouteContext::new(&target)
                .with_source_ip(Some(IpAddr::V4(Ipv4Addr::new(192, 168, 10, 42))))
                .with_port(Some(443))
                .with_user(Some("alice")),
            &[],
        )
        .trace;
    assert!(matches!(
        alice_https.decision,
        zero_engine::RouteDecision::Route(ref tag) if tag == "proxy"
    ));

    let alice_port_8080 = engine
        .evaluate_route_context_in_snapshot(
            &snapshot,
            zero_router::RouteContext::new(&target)
                .with_source_ip(Some(IpAddr::V4(Ipv4Addr::new(192, 168, 10, 42))))
                .with_port(Some(8080))
                .with_user(Some("alice")),
            &[],
        )
        .trace;
    assert!(matches!(
        alice_port_8080.decision,
        zero_engine::RouteDecision::Direct
    ));
}

#[test]
fn zero_rule_ir_routes_mixed_domain_and_ip_matchers() {
    let project_dir = temp_test_dir("engine-zero-rule-ir-router");
    let matcher_path = project_dir.join("private.zero.json");
    let semantic = zero_rule::RuleSet::new(vec![
        zero_rule::Rule::DomainKeyword("telemetry".to_owned()),
        zero_rule::Rule::Ipv6Cidr("fd00::/8".parse().unwrap()),
    ]);
    fs::write(
        &matcher_path,
        zero_rule::protocol::encode_json(&semantic).expect("encode Zero Rule IR"),
    )
    .expect("write Zero Rule IR");

    let config = RuntimeConfig::parse(&format!(
        r#"{{
            "route": {{
                "rule_sets": [{{
                    "tag": "private",
                    "type": "file",
                    "path": "{}",
                    "format": "zero_rule_ir"
                }}],
                "rules": [{{
                    "condition": {{ "type": "rule_set", "tag": "private" }},
                    "action": {{ "type": "reject" }}
                }}],
                "final": {{ "type": "direct" }}
            }}
        }}"#,
        escape_json_path(&matcher_path),
    ))
    .expect("config should parse");
    let engine = Engine::new(config).expect("engine should build");

    assert!(matches!(
        engine.route_for(&zero_core::Address::Domain(
            "api.Telemetry.example".to_owned()
        )),
        zero_router::RouteAction::Reject
    ));
    assert!(matches!(
        engine.route_for(&zero_core::Address::Ipv6(
            "fd12::1".parse::<std::net::Ipv6Addr>().unwrap().octets()
        )),
        zero_router::RouteAction::Reject
    ));
    assert!(matches!(
        engine.route_for(&zero_core::Address::Domain("example.com".to_owned())),
        zero_router::RouteAction::Direct
    ));

    cleanup_temp_dir(&project_dir);
}

#[test]
fn domain_route_trace_can_fall_through_to_resolved_ip() {
    let config = RuntimeConfig::parse(
        r#"{
            "outbounds": [
                { "tag": "direct", "protocol": { "type": "direct" } },
                {
                    "tag": "proxy",
                    "protocol": {
                        "type": "socks5",
                        "server": "127.0.0.1",
                        "port": 1080
                    }
                }
            ],
            "route": {
                "rules": [
                    {
                        "condition": {
                            "type": "ip",
                            "values": ["10.0.0.0/8"]
                        },
                        "action": { "type": "route", "outbound": "direct" }
                    }
                ],
                "final": { "type": "route", "outbound": "proxy" }
            }
        }"#,
    )
    .expect("config should parse");
    let engine = Engine::new(config).expect("engine should build");
    let target = zero_core::Address::Domain("domestic.example".to_owned());

    let unresolved = engine.route_trace_with_inbound(&target, None, None);
    assert!(matches!(
        unresolved.decision,
        zero_engine::RouteDecision::Route(ref tag) if tag == "proxy"
    ));
    assert!(unresolved.matched_rule.is_none());

    let resolved = engine.route_trace_with_inbound_and_resolved_ips(
        &target,
        None,
        None,
        &[IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))],
    );
    assert!(matches!(
        resolved.decision,
        zero_engine::RouteDecision::Route(ref tag) if tag == "direct"
    ));
    assert_eq!(resolved.matched_rule.expect("matched IP rule").index, 0);
    assert!(engine.route_requires_resolved_ip());
}

#[test]
fn reload_replaces_zrs_router_snapshot() {
    let project_dir = temp_test_dir("engine-zrs-reload");
    let first_path = project_dir.join("first.zrs");
    let second_path = project_dir.join("second.zrs");
    write_zrs(&first_path, "first.example");
    write_zrs(&second_path, "second.example");

    let first_config = zrs_config(&first_path);
    let engine = Engine::new(first_config).expect("engine should build first ZRS router");
    assert_route_rejected(&engine, "first.example");
    assert_route_direct(&engine, "second.example");

    engine
        .reload_config(zrs_config(&second_path))
        .expect("reload second ZRS router");
    assert_route_direct(&engine, "first.example");
    assert_route_rejected(&engine, "second.example");

    cleanup_temp_dir(&project_dir);
}

fn write_zrs(path: &Path, domain: &str) {
    let (compiled, _) = zero_rule::RuleSetCompiler
        .compile(zero_rule::RuleSet::new(vec![zero_rule::Rule::DomainExact(
            domain.to_owned(),
        )]))
        .expect("compile ZRS matcher");
    fs::write(path, zero_rule::zrs::encode(&compiled).expect("encode ZRS")).expect("write ZRS");
}

fn zrs_config(path: &Path) -> RuntimeConfig {
    RuntimeConfig::parse(&format!(
        r#"{{
            "route": {{
                "rule_sets": [{{
                    "tag": "selected",
                    "type": "file",
                    "path": "{}",
                    "format": "zrs"
                }}],
                "rules": [{{
                    "condition": {{ "type": "rule_set", "tag": "selected" }},
                    "action": {{ "type": "reject" }}
                }}],
                "final": {{ "type": "direct" }}
            }}
        }}"#,
        escape_json_path(path),
    ))
    .expect("ZRS config should parse")
}

fn assert_route_rejected(engine: &Engine, domain: &str) {
    assert!(matches!(
        engine.route_for(&zero_core::Address::Domain(domain.to_owned())),
        zero_router::RouteAction::Reject
    ));
}

fn assert_route_direct(engine: &Engine, domain: &str) {
    assert!(matches!(
        engine.route_for(&zero_core::Address::Domain(domain.to_owned())),
        zero_router::RouteAction::Direct
    ));
}

fn temp_test_dir(prefix: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time after epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{nonce}"));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn cleanup_temp_dir(path: &Path) {
    let _ = fs::remove_dir_all(path);
}

fn escape_json_path(path: &Path) -> String {
    path.display().to_string().replace('\\', "\\\\")
}

#[test]
fn engine_evaluates_zero_trust_principal_and_spiffe_trust_domain_rules_from_config() {
    let config = RuntimeConfig::parse(
        r#"{
            "outbounds": [
                { "tag": "payments-net", "protocol": { "type": "direct" } },
                { "tag": "prod-egress", "protocol": { "type": "direct" } }
            ],
            "route": {
                "rules": [
                    {
                        "condition": {
                            "type": "and",
                            "items": [
                                { "type": "principal", "values": ["spiffe://prod.internal/ns/payments/*"] },
                                { "type": "port", "values": [5432] }
                            ]
                        },
                        "action": { "type": "route", "outbound": "payments-net" }
                    },
                    {
                        "condition": {
                            "type": "spiffe_trust_domain",
                            "values": ["PROD.INTERNAL"]
                        },
                        "action": { "type": "route", "outbound": "prod-egress" }
                    }
                ],
                "final": { "type": "reject" }
            }
        }"#,
    )
    .expect("zero-trust route config should parse");

    let engine = Engine::new(config).expect("engine should compile zero-trust rules");
    let snapshot = engine.runtime_snapshot();
    let target = zero_core::Address::Ipv4([10, 20, 0, 10]);

    let payments = engine
        .evaluate_route_context_in_snapshot(
            &snapshot,
            zero_router::RouteContext::new(&target)
                .with_port(Some(5432))
                .with_principal(Some("spiffe://prod.internal/ns/payments/sa/billing")),
            &[],
        )
        .trace;
    assert_eq!(
        payments.decision,
        zero_engine::RouteDecision::Route("payments-net".to_owned())
    );
    assert!(payments
        .matched_rule
        .as_ref()
        .is_some_and(|rule| rule.condition.contains("principal:")));

    let prod_other = engine
        .evaluate_route_context_in_snapshot(
            &snapshot,
            zero_router::RouteContext::new(&target)
                .with_port(Some(5432))
                .with_principal(Some("spiffe://prod.internal/ns/edge/sa/gw")),
            &[],
        )
        .trace;
    assert_eq!(
        prod_other.decision,
        zero_engine::RouteDecision::Route("prod-egress".to_owned())
    );
    assert!(prod_other
        .matched_rule
        .as_ref()
        .is_some_and(|rule| rule.condition == "spiffe_trust_domain: prod.internal"));

    let foreign = engine
        .evaluate_route_context_in_snapshot(
            &snapshot,
            zero_router::RouteContext::new(&target)
                .with_port(Some(5432))
                .with_principal(Some("spiffe://untrusted.external/ns/payments/sa/billing")),
            &[],
        )
        .trace;
    assert_eq!(foreign.decision, zero_engine::RouteDecision::Reject);

    // Invalid trust domain syntax must be rejected at config validation time.
    let invalid = RuntimeConfig::parse(
        r#"{
            "route": {
                "rules": [{
                    "condition": { "type": "spiffe_trust_domain", "values": ["prod.internal/ns/bad"] },
                    "action": { "type": "direct" }
                }],
                "final": { "type": "reject" }
            }
        }"#,
    );
    assert!(invalid.is_err());
}

#[test]
fn diagnostics_trace_route_evaluates_rich_context_bypass_and_validates_inputs() {
    use zero_api::{ApiErrorCode, CommandRequest, CommandService, DiagnosticsTraceRouteCommand};

    let config = RuntimeConfig::parse(
        r#"{
            "outbounds": [
                { "tag": "media", "protocol": { "type": "direct" } },
                { "tag": "work", "protocol": { "type": "direct" } },
                { "tag": "v4-proxy", "protocol": { "type": "direct" } }
            ],
            "route": {
                "bypass": [
                    { "type": "domain_exact", "values": ["bypass.local"] }
                ],
                "rules": [
                    {
                        "condition": { "type": "source_mac", "values": ["aa:bb:cc:dd:ee:01"] },
                        "action": { "type": "route", "outbound": "media" },
                        "mode": "flow"
                    },
                    {
                        "condition": { "type": "process_uid", "values": [10042] },
                        "action": { "type": "route", "outbound": "work" }
                    },
                    {
                        "condition": { "type": "ip_version", "values": [4] },
                        "action": { "type": "route", "outbound": "v4-proxy" }
                    }
                ],
                "final": { "type": "reject" }
            }
        }"#,
    )
    .expect("parse config");
    let engine = Engine::new(config).expect("build engine");
    let handle = zero_engine::EngineHandle::new(engine);

    // 1. Bypass rule takes precedence over normal rules.
    let bypass_resp = handle
        .execute(CommandRequest::DiagnosticsTraceRoute(
            DiagnosticsTraceRouteCommand {
                target: "bypass.local".to_owned(),
                port: 443,
                source_mac: Some("aa:bb:cc:dd:ee:01".to_owned()),
                ..Default::default()
            },
        ))
        .expect("trace bypass");
    let bypass_result = bypass_resp.result.expect("result");
    assert_eq!(bypass_result["route_action"], "direct");
    assert_eq!(bypass_result["route_mode"], "auto");

    // 2. source_mac matches rule #0 with explicit `flow` route_mode.
    let mac_resp = handle
        .execute(CommandRequest::DiagnosticsTraceRoute(
            DiagnosticsTraceRouteCommand {
                target: "video.example".to_owned(),
                port: 443,
                source_mac: Some("AA-BB-CC-DD-EE-01".to_owned()),
                ..Default::default()
            },
        ))
        .expect("trace mac");
    let mac_result = mac_resp.result.expect("result");
    assert_eq!(mac_result["route_action"]["route"], "media");
    assert_eq!(mac_result["route_mode"], "flow");
    assert_eq!(mac_result["matched_rule"]["index"], 0);

    // 3. process_uid matches rule #1.
    let uid_resp = handle
        .execute(CommandRequest::DiagnosticsTraceRoute(
            DiagnosticsTraceRouteCommand {
                target: "api.example".to_owned(),
                port: 443,
                process_uid: Some(10042),
                ..Default::default()
            },
        ))
        .expect("trace uid");
    let uid_result = uid_resp.result.expect("result");
    assert_eq!(uid_result["route_action"]["route"], "work");
    assert_eq!(uid_result["matched_rule"]["index"], 1);

    // 4. Dry-run resolved_ips evaluates IP-dependent rules without live DNS.
    let resolved_resp = handle
        .execute(CommandRequest::DiagnosticsTraceRoute(
            DiagnosticsTraceRouteCommand {
                target: "site.example".to_owned(),
                port: 443,
                resolved_ips: vec!["1.1.1.1".to_owned()],
                ..Default::default()
            },
        ))
        .expect("trace resolved_ips");
    let resolved_result = resolved_resp.result.expect("result");
    assert_eq!(resolved_result["route_action"]["route"], "v4-proxy");
    assert_eq!(resolved_result["matched_rule"]["index"], 2);

    // 5. Malformed source_mac / source_ip / resolved_ips fail with InvalidArgument.
    for bad in [
        DiagnosticsTraceRouteCommand {
            target: "a.example".to_owned(),
            source_mac: Some("not-a-mac".to_owned()),
            ..Default::default()
        },
        DiagnosticsTraceRouteCommand {
            target: "a.example".to_owned(),
            source_ip: Some("not-an-ip".to_owned()),
            ..Default::default()
        },
        DiagnosticsTraceRouteCommand {
            target: "a.example".to_owned(),
            resolved_ips: vec!["bad-ip".to_owned()],
            ..Default::default()
        },
    ] {
        let err = handle
            .execute(CommandRequest::DiagnosticsTraceRoute(bad))
            .expect_err("malformed trace_route input must be rejected");
        assert_eq!(err.code, ApiErrorCode::InvalidArgument);
    }
}
