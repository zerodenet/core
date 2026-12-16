use serde_json::{json, Value};
use zero_config::{ModeConfig, RuntimeConfig};
use zero_core::Address;
use zero_engine::{Engine, RouteDecision};
use zero_runtime::configuration::RuntimeConfigPreparation;

#[test]
fn production_lookup_permission_equals_the_intersection_over_marker_subsets() {
    let domain = Address::Domain("probe.invalid".into());
    let mut context = zero_router::RouteContext::new(&domain);
    context.retained_ip = Some("192.0.2.80".parse().unwrap());
    for bypass in [false, true] {
        for op in ["and", "or"] {
            for signs in 0..4 {
                let mut permitted = [false; 4];
                for mask in 0..4 {
                    let leaf = |bit| {
                        let ip = json!({"type":"ip","values":["192.0.2.80/32"],"no_resolve":mask & bit != 0});
                        if signs & bit != 0 {
                            json!({"type":"not","item":ip})
                        } else {
                            ip
                        }
                    };
                    let condition = json!({"type":op,"items":[leaf(1),leaf(2)]});
                    let miss = json!({"type":"ip","values":["203.0.113.7/32"]});
                    let mut cfg = config(if bypass {
                        json!([condition, miss])
                    } else {
                        json!([])
                    });
                    if !bypass {
                        cfg.route.rules = serde_json::from_value(json!([
                            {"condition":condition,"action":{"type":"direct"}},
                            {"condition":miss,"action":{"type":"direct"}}
                        ]))
                        .unwrap();
                    }
                    let engine = Engine::new(cfg).unwrap();
                    let snapshot = engine.runtime_snapshot();
                    let evaluate =
                        || engine.evaluate_route_context_in_snapshot(&snapshot, context, &[]);
                    let actual = evaluate();
                    // This table always has an ordinary miss. Its legacy
                    // permission is exactly the actual first-pass miss.
                    permitted[mask as usize] = actual.trace.decision == RouteDecision::Reject;
                    let expected = (0..=mask)
                        .filter(|subset| subset & !mask == 0)
                        .all(|subset| permitted[subset as usize]);
                    assert_eq!(
                        actual.needs_resolution, expected,
                        "{op} {signs} {mask} bypass={bypass}"
                    );
                    engine.set_mode(ModeConfig::Global {
                        outbound: "proxy".into(),
                    });
                    assert_eq!(evaluate().needs_resolution, bypass && expected);
                    engine.set_mode(ModeConfig::Direct);
                    assert!(!evaluate().needs_resolution);
                }
            }
        }
    }
}

#[test]
fn no_resolve_reload_keeps_old_snapshot_and_invalidates_cached_rule_descriptions() {
    let policy = |known| {
        RuntimeConfig::parse(
            &json!({"route":{
                "rules":[{"condition":{"type":"ip","values":["10.0.0.0/8"],"no_resolve":known},
                          "action":{"type":"reject"}}],
                "final":{"type":"direct"}
            }})
            .to_string(),
        )
        .unwrap()
    };
    let engine = Engine::new(policy(false)).unwrap();
    let old = engine.runtime_snapshot();
    let mut cache = zero_engine::IpRouteCache::default();
    let mut description = |snapshot| {
        let result = engine.evaluate_ip_route_cached_in_snapshot(
            snapshot,
            "10.1.2.3".parse().unwrap(),
            None,
            &mut cache,
        );
        assert!(!result.needs_resolution);
        assert_eq!(result.trace.decision, RouteDecision::Reject);
        result.trace.matched_rule.unwrap().condition
    };
    assert_eq!(description(&old), "ip: 10.0.0.0/8");
    engine.reload_runtime_config(policy(true)).unwrap();
    let new = engine.runtime_snapshot();
    assert!(engine.route_requires_resolved_ip_in_snapshot(&old));
    assert!(!engine.route_requires_resolved_ip_in_snapshot(&new));
    assert_eq!(description(&new), "ip(no_resolve): 10.0.0.0/8");
    assert_eq!(description(&old), "ip: 10.0.0.0/8");
}

#[test]
fn rule_set_no_resolve_controls_static_dns_demand_and_bypass() {
    let project_dir = std::env::temp_dir().join(format!(
        "zero-engine-ruleset-no-resolve-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&project_dir).unwrap();
    let path = project_dir.join("private.txt");
    std::fs::write(&path, "10.0.0.0/8\n").unwrap();
    let path = path.display().to_string().replace('\\', "\\\\");
    let condition = |known| {
        if known {
            json!({"type":"rule_set","tag":"private","no_resolve":true})
        } else {
            json!({"type":"rule_set","tag":"private"})
        }
    };
    let config = |known: bool, extra_rule: bool, bypass: bool| {
        let mut rules = vec![json!({
            "condition": condition(known),
            "action": {"type":"reject"},
            "mode": "flow"
        })];
        if extra_rule {
            rules.push(json!({
                "condition": {"type":"ip","values":["10.0.0.0/8"]},
                "action": {"type":"direct"},
                "mode": "flow"
            }));
        }
        RuntimeConfig::parse(
            &json!({
                "outbounds":[{"tag":"proxy","protocol":{"type":"direct"}}],
                "route":{
                    "rule_sets":[{"tag":"private","type":"file","path":path,"format":"cidr_list"}],
                    "bypass": if bypass { json!([condition(known)]) } else { json!([]) },
                    "rules": rules,
                    "final":{"type":"route","outbound":"proxy"}
                }
            })
            .to_string(),
        )
        .unwrap()
    };

    let domain = Address::Domain("probe.invalid".into());
    let ips = ["10.1.2.3".parse().unwrap()];

    let marked = Engine::new(config(true, false, false)).unwrap();
    assert!(!marked.route_requires_resolved_ip());
    let snapshot = marked.runtime_snapshot();
    let unresolved = marked.evaluate_route_in_snapshot(&snapshot, &domain, None, None, &[]);
    assert!(!unresolved.needs_resolution);
    assert_eq!(
        unresolved.trace.decision,
        RouteDecision::Route("proxy".into())
    );
    let existing = marked.evaluate_route_in_snapshot(&snapshot, &domain, None, None, &ips);
    assert!(!existing.needs_resolution);
    assert_eq!(existing.trace.decision, RouteDecision::Reject);
    assert_eq!(
        marked
            .evaluate_route_in_snapshot(&snapshot, &Address::Ipv4([10, 1, 2, 3]), None, None, &[])
            .trace
            .decision,
        RouteDecision::Reject
    );

    let unmarked = Engine::new(config(false, false, false)).unwrap();
    assert!(unmarked.route_requires_resolved_ip());
    let snapshot = unmarked.runtime_snapshot();
    let unresolved = unmarked.evaluate_route_in_snapshot(&snapshot, &domain, None, None, &[]);
    assert!(unresolved.needs_resolution);
    assert_eq!(
        unresolved.trace.decision,
        RouteDecision::Route("proxy".into())
    );
    let resolved = unmarked.evaluate_route_in_snapshot(&snapshot, &domain, None, None, &ips);
    assert!(!resolved.needs_resolution);
    assert_eq!(resolved.trace.decision, RouteDecision::Reject);

    let ordered = Engine::new(config(true, true, false)).unwrap();
    assert!(ordered.route_requires_resolved_ip());
    let snapshot = ordered.runtime_snapshot();
    let unresolved = ordered.evaluate_route_in_snapshot(&snapshot, &domain, None, None, &[]);
    assert!(unresolved.needs_resolution);
    let resolved = ordered.route_after_lookup_in_snapshot(
        &snapshot,
        zero_router::RouteContext::new(&domain),
        &ips,
    );
    assert_eq!(resolved.decision, RouteDecision::Direct);
    assert_eq!(resolved.matched_rule.unwrap().index, 1);

    for (known, expected_rule) in [(true, Some(1)), (false, None)] {
        let engine = Engine::new(config(known, true, true)).unwrap();
        let snapshot = engine.runtime_snapshot();
        let unresolved = engine.evaluate_route_in_snapshot(&snapshot, &domain, None, None, &[]);
        assert!(unresolved.needs_resolution);
        let resolved = engine.route_after_lookup_in_snapshot(
            &snapshot,
            zero_router::RouteContext::new(&domain),
            &ips,
        );
        assert_eq!(resolved.decision, RouteDecision::Direct);
        assert_eq!(
            resolved.matched_rule.map(|matched| matched.index),
            expected_rule
        );
    }

    std::fs::remove_dir_all(&project_dir).unwrap();
}

#[test]
fn rule_set_no_resolve_reload_keeps_old_snapshot_and_cached_description() {
    let project_dir = std::env::temp_dir().join(format!(
        "zero-engine-ruleset-no-resolve-reload-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&project_dir).unwrap();
    let path = project_dir.join("private.txt");
    std::fs::write(&path, "10.0.0.0/8\n").unwrap();
    let path = path.display().to_string().replace('\\', "\\\\");
    let policy = |known| {
        RuntimeConfig::parse(
            &json!({
                "route":{
                    "rule_sets":[{"tag":"private","type":"file","path":path,"format":"cidr_list"}],
                    "rules":[{"condition":{
                        "type":"rule_set","tag":"private","no_resolve":known
                    },"action":{"type":"reject"}}],
                    "final":{"type":"direct"}
                }
            })
            .to_string(),
        )
        .unwrap()
    };
    let engine = Engine::new(policy(false)).unwrap();
    let old = engine.runtime_snapshot();
    let mut cache = zero_engine::IpRouteCache::default();
    let mut description = |snapshot| {
        let result = engine.evaluate_ip_route_cached_in_snapshot(
            snapshot,
            "10.1.2.3".parse().unwrap(),
            None,
            &mut cache,
        );
        assert!(!result.needs_resolution);
        assert_eq!(result.trace.decision, RouteDecision::Reject);
        result.trace.matched_rule.unwrap().condition
    };
    assert_eq!(description(&old), "rule_set: private");
    engine.reload_runtime_config(policy(true)).unwrap();
    let new = engine.runtime_snapshot();
    assert!(engine.route_requires_resolved_ip_in_snapshot(&old));
    assert!(!engine.route_requires_resolved_ip_in_snapshot(&new));
    assert_eq!(description(&new), "rule_set(no_resolve): private");
    assert_eq!(description(&old), "rule_set: private");
    std::fs::remove_dir_all(&project_dir).unwrap();
}

#[test]
fn no_resolve_bypass_uses_known_ips_without_requesting_dns_in_global_mode() {
    let engine = Engine::new(config(json!([
        {"type":"ip","values":["10.0.0.0/8"],"no_resolve":true},
        {"type":"geoip","values":["US"],"no_resolve":true}
    ])))
    .unwrap();
    let target = Address::Domain("probe.invalid".into());
    let snapshot = engine.runtime_snapshot();
    engine.set_mode(ModeConfig::Global {
        outbound: "proxy".into(),
    });
    let evaluate = |ips: &[std::net::IpAddr]| {
        let result = engine.evaluate_route_in_snapshot(&snapshot, &target, None, None, ips);
        assert!(!result.needs_resolution);
        result.trace.decision
    };
    assert_eq!(evaluate(&[]), RouteDecision::Route("proxy".into()));
    assert_eq!(
        evaluate(&["10.1.2.3".parse().unwrap()]),
        RouteDecision::Direct
    );
    engine.set_mode(ModeConfig::Direct);
    assert_eq!(evaluate(&[]), RouteDecision::Direct);
}

fn config(bypass: Value) -> RuntimeConfig {
    RuntimeConfig::parse(
        &json!({
            "outbounds":[{"tag":"proxy","protocol":{"type":"direct"}}],
            "route":{"bypass":bypass,"rules":[],"final":{"type":"reject"}}
        })
        .to_string(),
    )
    .unwrap()
}

#[test]
fn bypass_is_direct_in_rule_and_global_modes_and_survives_mode_changes() {
    let engine = Engine::new(config(json!([
        {"type":"ip","values":["192.168.0.0/16"]},
        {"type":"domain_regex","values":["^.*\\.internal\\.example$"]}
    ])))
    .unwrap();
    for mode in [
        ModeConfig::Rule,
        ModeConfig::Global {
            outbound: "proxy".into(),
        },
        ModeConfig::Direct,
    ] {
        engine.set_mode(mode);
        for address in [
            Address::Ipv4([192, 168, 0, 1]),
            Address::Domain("api.internal.example".into()),
        ] {
            assert_eq!(
                engine
                    .route_trace_with_inbound_and_resolved_ips(&address, None, None, &[])
                    .decision,
                RouteDecision::Direct
            );
        }
    }
    engine.set_mode(ModeConfig::Global {
        outbound: "proxy".into(),
    });
    assert_eq!(
        engine
            .route_trace_with_inbound_and_resolved_ips(
                &Address::Domain("public.example".into()),
                None,
                None,
                &[]
            )
            .decision,
        RouteDecision::Route("proxy".into())
    );
}

#[test]
fn bypass_uses_resolved_addresses_in_global_mode_without_changing_unmatched_traffic() {
    let engine = Engine::new(config(json!([{"type":"ip","values":["192.168.0.0/16"]}]))).unwrap();
    engine.set_mode(ModeConfig::Global {
        outbound: "proxy".into(),
    });
    assert!(engine.route_requires_resolved_ip());
    let address = Address::Domain("router.example".into());
    let ips = ["192.168.0.1".parse().unwrap()];
    assert_eq!(
        engine
            .route_trace_with_inbound_and_resolved_ips(&address, None, None, &ips)
            .decision,
        RouteDecision::Direct
    );
}

#[test]
fn reloading_bypass_does_not_change_old_snapshot_and_rejects_invalid_conditions() {
    let engine = Engine::new(config(json!([{"type":"ip","values":["192.168.0.0/16"]}]))).unwrap();
    let old = engine.runtime_snapshot();
    engine.reload_runtime_config(config(json!([]))).unwrap();
    let address = Address::Ipv4([192, 168, 0, 1]);
    assert_eq!(
        engine
            .route_trace_in_snapshot_with_inbound_and_resolved_ips(&old, &address, None, None, &[])
            .decision,
        RouteDecision::Direct
    );
    assert_eq!(
        engine
            .route_trace_with_inbound_and_resolved_ips(&address, None, None, &[])
            .decision,
        RouteDecision::Reject
    );
    let mut invalid = config(json!([]));
    // Typed callers must also fail preparation without publishing a snapshot.
    invalid.route.bypass =
        serde_json::from_value(json!([{"type":"domain_regex","values":["["]}])).unwrap();
    assert!(invalid.compile_route_bypass().is_err());
    let current = engine.runtime_snapshot();
    assert!(engine.reload_runtime_config(invalid).is_err());
    assert!(std::sync::Arc::ptr_eq(&current, &engine.runtime_snapshot()));
    assert_eq!(
        engine
            .route_trace_with_inbound_and_resolved_ips(&address, None, None, &[])
            .decision,
        RouteDecision::Reject
    );
}

#[test]
fn domain_bypass_is_final_even_when_both_rule_sets_contain_ip_conditions() {
    let mut config = config(json!([
        {"type":"domain", "values":["router.example"]},
        {"type":"sni", "values":["router.example"]},
        {"type":"ip", "values":["192.168.0.0/16"]}
    ]));
    config.route.rules = serde_json::from_value(json!([{
        "condition":{"type":"ip","values":["0.0.0.0/0"]},
        "action":{"type":"reject"}
    }]))
    .unwrap();
    let engine = Engine::new(config).unwrap();
    for mode in [
        ModeConfig::Rule,
        ModeConfig::Global {
            outbound: "proxy".into(),
        },
        ModeConfig::Direct,
    ] {
        engine.set_mode(mode);
        let snapshot = engine.runtime_snapshot();
        for (address, sni) in [
            (Address::Domain("router.example".into()), None),
            (
                Address::Domain("alias.example".into()),
                Some("router.example"),
            ),
        ] {
            let result = engine.evaluate_route_in_snapshot(&snapshot, &address, sni, None, &[]);
            assert_eq!(result.trace.decision, RouteDecision::Direct);
            assert!(!result.needs_resolution);
        }
    }
}

#[test]
fn ordinary_domain_match_still_requires_ip_bypass_resolution() {
    let mut config = config(json!([{"type":"ip","values":["192.168.0.0/16"]}]));
    config.route.rules = serde_json::from_value(json!([{
        "condition":{"type":"domain","values":["router.example"]},
        "action":{"type":"reject"}
    }]))
    .unwrap();
    let engine = Engine::new(config).unwrap();
    for mode in [
        ModeConfig::Rule,
        ModeConfig::Global {
            outbound: "proxy".into(),
        },
    ] {
        engine.set_mode(mode);
        let snapshot = engine.runtime_snapshot();
        let address = Address::Domain("router.example".into());
        let unresolved = engine.evaluate_route_in_snapshot(&snapshot, &address, None, None, &[]);
        assert!(unresolved.needs_resolution);
        let resolved = engine.evaluate_route_in_snapshot(
            &snapshot,
            &address,
            None,
            None,
            &["192.168.0.1".parse().unwrap()],
        );
        assert_eq!(resolved.trace.decision, RouteDecision::Direct);
        assert!(!resolved.needs_resolution);
    }
}

#[test]
fn a_direct_fallback_is_not_confused_with_a_final_bypass() {
    let config = RuntimeConfig::parse(&json!({"route":{
        "rules":[{"condition":{"type":"ip","values":["192.168.0.0/16"]},"action":{"type":"reject"}}],
        "final":{"type":"direct"}
    }}).to_string()).unwrap();
    let engine = Engine::new(config).unwrap();
    let snapshot = engine.runtime_snapshot();
    let address = Address::Domain("router.example".into());
    let result = engine.evaluate_route_in_snapshot(&snapshot, &address, None, None, &[]);
    assert_eq!(result.trace.decision, RouteDecision::Direct);
    assert!(result.needs_resolution);
    let result = engine.evaluate_route_in_snapshot(
        &snapshot,
        &address,
        None,
        None,
        &["192.168.0.1".parse().unwrap()],
    );
    assert_eq!(result.trace.decision, RouteDecision::Reject);
    assert!(!result.needs_resolution);
}
