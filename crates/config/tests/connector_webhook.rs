use zero_config::{EventSinkConfig, RuntimeConfig};

fn config(api: serde_json::Value) -> String {
    serde_json::json!({
        "inbounds": [],
        "outbounds": [],
        "route": {"rules": [], "final": {"type": "direct"}},
        "api": api
    })
    .to_string()
}

#[test]
fn webhook_uses_a_complete_url_and_opaque_headers() {
    let runtime = RuntimeConfig::parse(&config(serde_json::json!({
        "event_sinks": [{
            "type": "webhook",
            "tag": "receiver",
            "url": "https://receiver.example/custom/intake?tenant=west",
            "events": ["flow.completed"],
            "source_id": "edge-west",
            "headers": {
                "authorization": "Custom opaque-value",
                "x-tenant": "west"
            }
        }]
    })))
    .expect("generic webhook config");

    let EventSinkConfig::Webhook { url, headers, .. } = &runtime.api.event_sinks[0] else {
        panic!("expected webhook");
    };
    assert_eq!(url, "https://receiver.example/custom/intake?tenant=west");
    assert_eq!(
        headers.get("authorization").map(String::as_str),
        Some("Custom opaque-value")
    );
}

#[test]
fn webhook_registrations_can_share_an_address_and_split_event_capabilities() {
    let shared_url = "https://receiver.example/events";
    let runtime = RuntimeConfig::parse(&config(serde_json::json!({
        "event_sinks": [
            {
                "type": "webhook",
                "tag": "traffic-delivery",
                "url": shared_url,
                "events": ["flow.completed"]
            },
            {
                "type": "webhook",
                "tag": "operations-delivery",
                "url": shared_url,
                "events": ["engine.warning"]
            }
        ]
    })))
    .expect("multiple webhook registrations");

    assert_eq!(runtime.api.event_sinks.len(), 2);
    let urls = runtime
        .api
        .event_sinks
        .iter()
        .map(|sink| match sink {
            EventSinkConfig::Webhook { url, .. } => url.as_str(),
            EventSinkConfig::JsonLines { .. } => panic!("expected webhook"),
        })
        .collect::<Vec<_>>();
    assert_eq!(urls, [shared_url, shared_url]);
    assert_eq!(
        runtime.api.event_sinks[0].events(),
        ["flow.completed".to_owned()]
    );
    assert_eq!(
        runtime.api.event_sinks[1].events(),
        ["engine.warning".to_owned()]
    );
}

#[test]
fn removed_push_workflow_is_not_accepted_as_configuration() {
    let raw = serde_json::json!({
        "inbounds": [],
        "outbounds": [],
        "route": {"rules": [], "final": {"type": "direct"}},
        "push": {
            "url": "https://central.example",
            "node_id": "node-17"
        }
    })
    .to_string();

    let error = RuntimeConfig::parse(&raw).expect_err("removed push must remain rejected");
    assert!(
        error.to_string().contains("unknown field `push`"),
        "{error}"
    );
}

#[test]
fn webhook_header_names_and_values_must_not_be_empty() {
    for headers in [
        serde_json::json!({"": "value"}),
        serde_json::json!({"x-empty": ""}),
    ] {
        let error = RuntimeConfig::parse(&config(serde_json::json!({
            "event_sinks": [{
                "type": "webhook",
                "tag": "receiver",
                "url": "https://central.example/events",
                "headers": headers
            }]
        })))
        .expect_err("empty header part must fail");
        assert!(error.to_string().contains("must not be empty"), "{error}");
    }
}

#[test]
fn webhook_detour_and_fallback_direct_validate_targets_groups_endpoints_and_combinations() {
    let valid = serde_json::json!({
        "inbounds": [],
        "outbounds": [
            {
                "tag": "hk-socks",
                "protocol": { "type": "socks5", "server": "127.0.0.1", "port": 1080 }
            },
            {
                "tag": "jp-http",
                "protocol": { "type": "http", "server": "127.0.0.1", "port": 8080 }
            },
            {
                "tag": "direct-out",
                "protocol": { "type": "direct" }
            }
        ],
        "endpoints": [
            {
                "tag": "ts-exit",
                "enabled": true,
                "directions": { "inbound": false, "outbound": true },
                "protocol": { "type": "tailscale", "state_path": "ts-exit.state" }
            }
        ],
        "outbound_groups": [
            {
                "tag": "urltest-pool",
                "type": "url_test",
                "outbounds": ["hk-socks", "jp-http"],
                "interval_seconds": 60
            },
            {
                "tag": "management-pool",
                "type": "selector",
                "outbounds": ["urltest-pool", "ts-exit", "direct-out"],
                "default": "urltest-pool"
            }
        ],
        "route": { "rules": [], "final": { "type": "direct" } },
        "api": {
            "event_sinks": [
                {
                    "type": "webhook",
                    "tag": "default-direct",
                    "url": "https://collector.example.org/events"
                },
                {
                    "type": "webhook",
                    "tag": "via-group-strict",
                    "url": "https://collector.example.org/events",
                    "detour": "management-pool",
                    "fallback_direct": false
                },
                {
                    "type": "webhook",
                    "tag": "via-outbound-fallback",
                    "url": "https://collector.example.org/events",
                    "detour": "hk-socks",
                    "fallback_direct": true
                },
                {
                    "type": "webhook",
                    "tag": "via-endpoint",
                    "url": "https://collector.example.org/events",
                    "detour": "ts-exit"
                }
            ]
        }
    });

    let parsed = RuntimeConfig::parse(&valid.to_string()).expect("valid webhook detour config");
    assert_eq!(parsed.api.event_sinks[0].detour(), None);
    assert!(!parsed.api.event_sinks[0].fallback_direct());
    assert_eq!(parsed.api.event_sinks[1].detour(), Some("management-pool"));
    assert!(!parsed.api.event_sinks[1].fallback_direct());
    assert_eq!(parsed.api.event_sinks[2].detour(), Some("hk-socks"));
    assert!(parsed.api.event_sinks[2].fallback_direct());
    assert_eq!(parsed.api.event_sinks[3].detour(), Some("ts-exit"));

    // Default direct sink omits detour and fallback_direct when serialized.
    let serialized = serde_json::to_value(&parsed.api.event_sinks[0]).expect("serialize default");
    assert!(serialized.get("detour").is_none());
    assert!(serialized.get("fallback_direct").is_none());

    // `fallback_direct: true` without `detour` must be rejected.
    let err = RuntimeConfig::parse(&config(serde_json::json!({
        "event_sinks": [{
            "type": "webhook",
            "tag": "invalid-fallback",
            "url": "https://collector.example.org/events",
            "fallback_direct": true
        }]
    })))
    .expect_err("fallback_direct without detour must fail");
    assert!(err.to_string().contains("fallback_direct"), "{err}");

    // Empty detour must be rejected.
    let err = RuntimeConfig::parse(&config(serde_json::json!({
        "event_sinks": [{
            "type": "webhook",
            "tag": "empty-detour",
            "url": "https://collector.example.org/events",
            "detour": "   "
        }]
    })))
    .expect_err("empty detour must fail");
    assert!(err.to_string().contains("must not be empty"), "{err}");

    // Unknown detour target must be rejected.
    let err = RuntimeConfig::parse(&config(serde_json::json!({
        "event_sinks": [{
            "type": "webhook",
            "tag": "missing-detour",
            "url": "https://collector.example.org/events",
            "detour": "does-not-exist"
        }]
    })))
    .expect_err("unknown detour target must fail");
    assert!(err.to_string().contains("undefined route target"), "{err}");

    // `block` outbound cannot provide TCP.
    let block_cfg = serde_json::json!({
        "outbounds": [{ "tag": "reject", "protocol": { "type": "block" } }],
        "route": { "rules": [], "final": { "type": "direct" } },
        "api": {
            "event_sinks": [{
                "type": "webhook",
                "tag": "blocked-webhook",
                "url": "https://collector.example.org/events",
                "detour": "reject"
            }]
        }
    });
    let err = RuntimeConfig::parse(&block_cfg.to_string()).expect_err("block detour must fail");
    assert!(err.to_string().contains("cannot provide TCP"), "{err}");

    // UDP-only MASQUE outbound cannot provide TCP.
    let udp_masque_cfg = serde_json::json!({
        "outbounds": [{
            "tag": "masque-udp",
            "protocol": {
                "type": "masque",
                "server": "127.0.0.1",
                "port": 443,
                "mode": "connect-udp"
            }
        }],
        "outbound_groups": [{
            "tag": "bad-pool",
            "type": "selector",
            "outbounds": ["masque-udp"]
        }],
        "route": { "rules": [], "final": { "type": "direct" } },
        "api": {
            "event_sinks": [{
                "type": "webhook",
                "tag": "masque-udp-webhook",
                "url": "https://collector.example.org/events",
                "detour": "bad-pool"
            }]
        }
    });
    let err = RuntimeConfig::parse(&udp_masque_cfg.to_string())
        .expect_err("UDP-only masque detour must fail");
    assert!(err.to_string().contains("cannot provide TCP"), "{err}");

    // Disabled endpoint must be rejected as webhook detour.
    let disabled_ep_cfg = serde_json::json!({
        "endpoints": [{
            "tag": "ts-off",
            "enabled": false,
            "directions": { "inbound": false, "outbound": true },
            "protocol": { "type": "tailscale", "state_path": "ts-off.state" }
        }],
        "route": { "rules": [], "final": { "type": "direct" } },
        "api": {
            "event_sinks": [{
                "type": "webhook",
                "tag": "disabled-ep-webhook",
                "url": "https://collector.example.org/events",
                "detour": "ts-off"
            }]
        }
    });
    let err = RuntimeConfig::parse(&disabled_ep_cfg.to_string())
        .expect_err("disabled endpoint detour must fail");
    assert!(err.to_string().contains("disabled endpoint"), "{err}");

    // Inbound-only endpoint must be rejected as webhook detour.
    let inbound_only_ep_cfg = serde_json::json!({
        "endpoints": [{
            "tag": "ts-in",
            "enabled": true,
            "directions": { "inbound": true, "outbound": false },
            "protocol": { "type": "tailscale", "state_path": "ts-in.state" }
        }],
        "route": { "rules": [], "final": { "type": "direct" } },
        "api": {
            "event_sinks": [{
                "type": "webhook",
                "tag": "inbound-ep-webhook",
                "url": "https://collector.example.org/events",
                "detour": "ts-in"
            }]
        }
    });
    let err = RuntimeConfig::parse(&inbound_only_ep_cfg.to_string())
        .expect_err("inbound-only endpoint detour must fail");
    assert!(err.to_string().contains("cannot provide TCP"), "{err}");

    // Group reference cycle must be rejected.
    let cycle_cfg = serde_json::json!({
        "outbound_groups": [
            { "tag": "g1", "type": "selector", "outbounds": ["g2"] },
            { "tag": "g2", "type": "selector", "outbounds": ["g1"] }
        ],
        "route": { "rules": [], "final": { "type": "direct" } },
        "api": {
            "event_sinks": [{
                "type": "webhook",
                "tag": "cycle-webhook",
                "url": "https://collector.example.org/events",
                "detour": "g1"
            }]
        }
    });
    let err = RuntimeConfig::parse(&cycle_cfg.to_string()).expect_err("group cycle must fail");
    assert!(err.to_string().contains("cycle"), "{err}");

    // JSONL sink must not accept webhook-only detour/fallback_direct fields.
    let jsonl_cfg = config(serde_json::json!({
        "event_sinks": [{
            "type": "jsonl",
            "tag": "audit",
            "path": "events.jsonl",
            "detour": "direct"
        }]
    }));
    let err = RuntimeConfig::parse(&jsonl_cfg).expect_err("jsonl detour must fail");
    assert!(err.to_string().contains("unknown field"), "{err}");
}

#[test]
fn webhook_detour_rejects_unexecutable_group_nesting_while_allowing_executable_combos() {
    let base_outbounds = serde_json::json!([
        { "tag": "a", "protocol": { "type": "socks5", "server": "127.0.0.1", "port": 1081 } },
        { "tag": "b", "protocol": { "type": "socks5", "server": "127.0.0.1", "port": 1082 } },
        { "tag": "c", "protocol": { "type": "socks5", "server": "127.0.0.1", "port": 1083 } },
        { "tag": "d", "protocol": { "type": "socks5", "server": "127.0.0.1", "port": 1084 } }
    ]);

    let make_cfg = |groups: serde_json::Value, detour: Option<&str>| {
        let mut sink = serde_json::json!({
            "type": "webhook",
            "tag": "telemetry",
            "url": "https://collector.example.org/events"
        });
        if let Some(target) = detour {
            sink["detour"] = serde_json::json!(target);
        }
        serde_json::json!({
            "outbounds": base_outbounds,
            "outbound_groups": groups,
            "route": { "rules": [], "final": { "type": "direct" } },
            "api": { "event_sinks": [sink] }
        })
        .to_string()
    };

    // Unexecutable combinations must be rejected for webhook detour:
    // 1. relay=[fallback(a,b), c]
    let err = RuntimeConfig::parse(&make_cfg(
        serde_json::json!([
            { "tag": "fb", "type": "fallback", "outbounds": ["a", "b"] },
            { "tag": "bad-relay-fb", "type": "relay", "proxies": ["fb", "c"] }
        ]),
        Some("bad-relay-fb"),
    ))
    .expect_err("relay containing fallback must fail webhook validation");
    assert!(
        err.to_string().contains("cannot execute `fallback`"),
        "{err}"
    );

    // 2. relay=[load_balance(a,b), c]
    let err = RuntimeConfig::parse(&make_cfg(
        serde_json::json!([
            { "tag": "lb", "type": "load_balance", "outbounds": ["a", "b"] },
            { "tag": "bad-relay-lb", "type": "relay", "proxies": ["lb", "c"] }
        ]),
        Some("bad-relay-lb"),
    ))
    .expect_err("relay containing load_balance must fail webhook validation");
    assert!(
        err.to_string().contains("cannot execute `load_balance`"),
        "{err}"
    );

    // 3. fallback=[relay(a,b)]
    let err = RuntimeConfig::parse(&make_cfg(
        serde_json::json!([
            { "tag": "rl", "type": "relay", "proxies": ["a", "b"] },
            { "tag": "bad-fb-rl", "type": "fallback", "outbounds": ["rl"] }
        ]),
        Some("bad-fb-rl"),
    ))
    .expect_err("fallback containing relay must fail webhook validation");
    assert!(err.to_string().contains("cannot execute `relay`"), "{err}");

    // 4. load_balance=[relay(a,b)]
    let err = RuntimeConfig::parse(&make_cfg(
        serde_json::json!([
            { "tag": "rl", "type": "relay", "proxies": ["a", "b"] },
            { "tag": "bad-lb-rl", "type": "load_balance", "outbounds": ["rl"] }
        ]),
        Some("bad-lb-rl"),
    ))
    .expect_err("load_balance containing relay must fail webhook validation");
    assert!(err.to_string().contains("cannot execute `relay`"), "{err}");

    // 5. Indirect nesting through selector: relay=[selector(fallback(a,b), c), d]
    //    and shared selector used under Any before Relay must not poison visited cache.
    let err = RuntimeConfig::parse(&make_cfg(
        serde_json::json!([
            { "tag": "fb", "type": "fallback", "outbounds": ["a", "b"] },
            { "tag": "shared-sel", "type": "selector", "outbounds": ["fb", "c"], "default": "c" },
            { "tag": "bad-relay", "type": "relay", "proxies": ["shared-sel", "d"] },
            { "tag": "top", "type": "selector", "outbounds": ["shared-sel", "bad-relay"], "default": "shared-sel" }
        ]),
        Some("top"),
    ))
    .expect_err("indirect fallback inside relay via selector must fail webhook validation");
    assert!(
        err.to_string().contains("cannot execute `fallback`"),
        "{err}"
    );

    // 6. Indirect nesting through selector: fallback=[selector(relay(a,b), c)]
    let err = RuntimeConfig::parse(&make_cfg(
        serde_json::json!([
            { "tag": "rl", "type": "relay", "proxies": ["a", "b"] },
            { "tag": "sel", "type": "selector", "outbounds": ["rl", "c"], "default": "c" },
            { "tag": "bad-fb", "type": "fallback", "outbounds": ["sel"] }
        ]),
        Some("bad-fb"),
    ))
    .expect_err("indirect relay inside fallback via selector must fail webhook validation");
    assert!(err.to_string().contains("cannot execute `relay`"), "{err}");

    // Executable control combinations must remain valid:
    // relay=[selector(a,b), c], relay=[url_test(a,b), c], relay=[relay(a,b), c],
    // fallback=[selector(a,b), c], and selector=[relay, fallback, load_balance].
    RuntimeConfig::parse(&make_cfg(
        serde_json::json!([
            { "tag": "sel", "type": "selector", "outbounds": ["a", "b"], "default": "a" },
            { "tag": "ut", "type": "url_test", "outbounds": ["a", "b"], "interval_seconds": 60 },
            { "tag": "rl-sel", "type": "relay", "proxies": ["sel", "c"] },
            { "tag": "rl-ut", "type": "relay", "proxies": ["ut", "c"] },
            { "tag": "rl-inner", "type": "relay", "proxies": ["a", "b"] },
            { "tag": "rl-nested", "type": "relay", "proxies": ["rl-inner", "c"] },
            { "tag": "fb-sel", "type": "fallback", "outbounds": ["sel", "c"] },
            { "tag": "lb-sel", "type": "load_balance", "outbounds": ["sel", "c"] },
            { "tag": "top", "type": "selector", "outbounds": ["rl-sel", "rl-ut", "rl-nested", "fb-sel", "lb-sel"], "default": "rl-sel" }
        ]),
        Some("top"),
    ))
    .expect("executable group nesting combinations must remain accepted");

    // Unrelated business route groups not referenced by webhook detour remain unaffected.
    RuntimeConfig::parse(&make_cfg(
        serde_json::json!([
            { "tag": "rl", "type": "relay", "proxies": ["a", "b"] },
            { "tag": "unused-fb-rl", "type": "fallback", "outbounds": ["rl"] }
        ]),
        Some("c"),
    ))
    .expect("unrelated unreferenced groups must not affect webhook validation");
}

#[test]
fn webhook_detour_validates_relay_direct_hop_position_across_all_branches() {
    let base_outbounds = serde_json::json!([
        { "tag": "a", "protocol": { "type": "socks5", "server": "127.0.0.1", "port": 1081 } },
        { "tag": "b", "protocol": { "type": "socks5", "server": "127.0.0.1", "port": 1082 } },
        { "tag": "c", "protocol": { "type": "socks5", "server": "127.0.0.1", "port": 1083 } },
        { "tag": "d", "protocol": { "type": "direct" } }
    ]);

    let make_cfg = |groups: serde_json::Value, detour: &str| {
        serde_json::json!({
            "outbounds": base_outbounds,
            "outbound_groups": groups,
            "route": { "rules": [], "final": { "type": "direct" } },
            "api": {
                "event_sinks": [{
                    "type": "webhook",
                    "tag": "telemetry",
                    "url": "https://collector.example.org/events",
                    "detour": detour
                }]
            }
        })
        .to_string()
    };

    // 1. Direct at non-first hop: relay=[a, d] and relay=[d, d] must be rejected.
    for proxies in [serde_json::json!(["a", "d"]), serde_json::json!(["d", "d"])] {
        let err = RuntimeConfig::parse(&make_cfg(
            serde_json::json!([{ "tag": "bad-rl", "type": "relay", "proxies": proxies }]),
            "bad-rl",
        ))
        .expect_err("non-first direct hop in relay must be rejected");
        assert!(err.to_string().contains("non-first hop"), "{err}");
    }

    // 2. Direct reachable at non-first hop via selector: relay=[a, selector(b, d)] (even with default b).
    let err = RuntimeConfig::parse(&make_cfg(
        serde_json::json!([
            { "tag": "tail", "type": "selector", "outbounds": ["b", "d"], "default": "b" },
            { "tag": "bad-rl", "type": "relay", "proxies": ["a", "tail"] }
        ]),
        "bad-rl",
    ))
    .expect_err("selector branch with direct at non-first relay hop must be rejected");
    assert!(err.to_string().contains("non-first hop"), "{err}");

    // 3. Direct reachable at non-first hop via url_test: relay=[a, url_test(b, d)].
    let err = RuntimeConfig::parse(&make_cfg(
        serde_json::json!([
            { "tag": "tail-ut", "type": "url_test", "outbounds": ["b", "d"], "interval_seconds": 60 },
            { "tag": "bad-rl", "type": "relay", "proxies": ["a", "tail-ut"] }
        ]),
        "bad-rl",
    ))
    .expect_err("url_test branch with direct at non-first relay hop must be rejected");
    assert!(err.to_string().contains("non-first hop"), "{err}");

    // 4. Nested relay with direct at its own non-first hop: relay=[relay(a, d), c].
    let err = RuntimeConfig::parse(&make_cfg(
        serde_json::json!([
            { "tag": "inner-bad", "type": "relay", "proxies": ["a", "d"] },
            { "tag": "outer", "type": "relay", "proxies": ["inner-bad", "c"] }
        ]),
        "outer",
    ))
    .expect_err("nested relay with non-first direct hop must be rejected");
    assert!(err.to_string().contains("non-first hop"), "{err}");

    // 5. Nested relay whose first hop is direct, placed at a non-first hop of outer relay:
    //    relay=[a, relay(d, b)] expands to [a, d, b] where d is index 1 -> must be rejected.
    let err = RuntimeConfig::parse(&make_cfg(
        serde_json::json!([
            { "tag": "inner-prefix", "type": "relay", "proxies": ["d", "b"] },
            { "tag": "outer", "type": "relay", "proxies": ["a", "inner-prefix"] }
        ]),
        "outer",
    ))
    .expect_err("nested direct-prefix relay placed at non-first outer hop must be rejected");
    assert!(err.to_string().contains("non-first hop"), "{err}");

    // 6. Indirect nested direct-prefix relay placed at non-first hop via selector:
    //    relay=[a, selector(relay(d, b), c)].
    let err = RuntimeConfig::parse(&make_cfg(
        serde_json::json!([
            { "tag": "inner-prefix", "type": "relay", "proxies": ["d", "b"] },
            { "tag": "tail-sel", "type": "selector", "outbounds": ["c", "inner-prefix"], "default": "c" },
            { "tag": "outer", "type": "relay", "proxies": ["a", "tail-sel"] }
        ]),
        "outer",
    ))
    .expect_err("selector pointing to direct-prefix relay at non-first hop must be rejected");
    assert!(err.to_string().contains("non-first hop"), "{err}");

    // 7. Shared selector visited under Any and InsideRelayFirst before InsideRelayNonFirst
    //    must not poison the visited cache and allow non-first direct.
    let err = RuntimeConfig::parse(&make_cfg(
        serde_json::json!([
            { "tag": "shared", "type": "selector", "outbounds": ["d", "a"], "default": "a" },
            { "tag": "good-rl", "type": "relay", "proxies": ["shared", "b"] },
            { "tag": "bad-rl", "type": "relay", "proxies": ["b", "shared"] },
            { "tag": "top", "type": "selector", "outbounds": ["shared", "good-rl", "bad-rl"], "default": "shared" }
        ]),
        "top",
    ))
    .expect_err("shared subgroup reused at non-first relay hop must still reject direct");
    assert!(err.to_string().contains("non-first hop"), "{err}");

    // 8. Shared direct-prefix relay visited under Any and InsideRelayFirst before InsideRelayNonFirst.
    let err = RuntimeConfig::parse(&make_cfg(
        serde_json::json!([
            { "tag": "prefix-rl", "type": "relay", "proxies": ["d", "a"] },
            { "tag": "good-outer", "type": "relay", "proxies": ["prefix-rl", "b"] },
            { "tag": "bad-outer", "type": "relay", "proxies": ["b", "prefix-rl"] },
            { "tag": "top", "type": "selector", "outbounds": ["prefix-rl", "good-outer", "bad-outer"], "default": "prefix-rl" }
        ]),
        "top",
    ))
    .expect_err("shared direct-prefix relay reused at non-first outer hop must be rejected");
    assert!(err.to_string().contains("non-first hop"), "{err}");

    // 9. Valid direct prefixes and unrelated business route groups must remain accepted:
    //    - relay=[d, a]
    //    - relay=[selector(d, a), b]
    //    - relay=[url_test(d, a), b]
    //    - relay=[relay(d, a), b]
    //    - relay=[selector(relay(d, a), d), c]
    //    - fallback=[a, d] and load_balance=[a, d]
    //    - unrelated unused relay=[a, d] in business routing
    RuntimeConfig::parse(&make_cfg(
        serde_json::json!([
            { "tag": "prefix-sel", "type": "selector", "outbounds": ["d", "a"], "default": "d" },
            { "tag": "prefix-ut", "type": "url_test", "outbounds": ["d", "a"], "interval_seconds": 60 },
            { "tag": "rl-direct", "type": "relay", "proxies": ["d", "a"] },
            { "tag": "rl-sel", "type": "relay", "proxies": ["prefix-sel", "b"] },
            { "tag": "rl-ut", "type": "relay", "proxies": ["prefix-ut", "b"] },
            { "tag": "rl-nested", "type": "relay", "proxies": ["rl-direct", "c"] },
            { "tag": "prefix-or-nested", "type": "selector", "outbounds": ["rl-direct", "d"], "default": "d" },
            { "tag": "rl-branch-nested", "type": "relay", "proxies": ["prefix-or-nested", "c"] },
            { "tag": "fb-direct", "type": "fallback", "outbounds": ["a", "d"] },
            { "tag": "lb-direct", "type": "load_balance", "outbounds": ["a", "d"] },
            { "tag": "top", "type": "selector", "outbounds": ["d", "rl-direct", "rl-sel", "rl-ut", "rl-nested", "rl-branch-nested", "fb-direct", "lb-direct"], "default": "rl-direct" },
            { "tag": "unused-business-relay", "type": "relay", "proxies": ["a", "d"] }
        ]),
        "top",
    ))
    .expect("valid direct prefixes, candidate pools, and unrelated business routes must remain accepted");
}
