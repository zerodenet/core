use super::*;
use serde_json::{json, Value};
use zero_engine::{RouteContext, RouteMode};
use zero_traits::IpAddress;

#[cfg(feature = "dns")]
#[path = "address_origin.rs"]
mod address_origin;

fn ip(known: bool, cidr: &str) -> Value {
    json!({"type":"ip", "values":[cidr], "no_resolve":known})
}

fn config(port: u16, bypass: Vec<Value>, conditions: Vec<Value>) -> RuntimeConfig {
    let rules: Vec<_> = conditions
        .iter()
        .enumerate()
        .map(|(index, condition)| {
            let action = if index == 0 { "reject" } else { "direct" };
            json!({"condition":condition,"action":{"type":action},"mode":"flow"})
        })
        .collect();
    RuntimeConfig::parse(
        &json!({
            "runtime":{"dns":{
                "servers":{"mock":{"type":"udp","host":"127.0.0.1","port":port}},
                "default_server":"mock",
                "policy":{"timeout_ms":300,"address_family":"ipv4_only"}
            }},
            "outbounds":[{"tag":"fallback","protocol":{"type":"direct"}}],
            "route":{"rules":rules,"bypass":bypass,"final":{"type":"route","outbound":"fallback"}}
        })
        .to_string(),
    )
    .unwrap()
}

fn config_with_route(port: u16, route: Value) -> RuntimeConfig {
    RuntimeConfig::parse(
        &json!({
            "runtime":{"dns":{
                "servers":{"mock":{"type":"udp","host":"127.0.0.1","port":port}},
                "default_server":"mock",
                "policy":{"timeout_ms":300,"address_family":"ipv4_only"}
            }},
            "outbounds":[{"tag":"fallback","protocol":{"type":"direct"}}],
            "route":route
        })
        .to_string(),
    )
    .unwrap()
}

fn session(target: Address, network: Network) -> Session {
    Session::new(1, target, 443, network, ProtocolType::UNKNOWN)
}

fn domain() -> Address {
    Address::Domain("probe.invalid".into())
}

fn check(trace: zero_engine::RouteTrace, index: Option<usize>, decision: RouteDecision) {
    assert_eq!(trace.mode, "rule");
    assert_eq!(trace.matched_rule.map(|m| m.index), index);
    assert_eq!(trace.decision, decision);
    assert_eq!(
        trace.route_mode,
        if index.is_some() {
            RouteMode::Flow
        } else {
            RouteMode::Auto
        }
    );
}

#[tokio::test]
async fn known_addresses_and_route_only_sniff_do_not_change_ordinary_rules() {
    use RouteDecision::{Direct, Reject};
    let address = Address::Ipv4([10, 1, 2, 3]);
    for marked in [true, false] {
        let rules = vec![
            ip(marked, "10.0.0.0/8"),
            json!({"type":"domain","values":["probe.invalid"]}),
        ];
        let proxy = crate::Proxy::new(config(53, vec![], rules)).unwrap();
        let services = proxy.tcp_runtime_services();
        for network in [Network::Tcp, Network::Udp] {
            let mut request = session(address.clone(), network);
            request.route_target = Some(domain());
            let trace = route_trace_for_session(&services, &request).await;
            if marked {
                check(trace, Some(0), Reject);
            } else {
                check(trace, Some(1), Direct);
            }
            assert_eq!(request.target, address);
            request.target = domain();
            request.route_target = None;
            request.original_target = Some(address.clone());
            let trace = route_trace_for_session(&services, &request).await;
            check(trace, Some(1), Direct);
            request.direct_target = Some(address.clone());
            let trace = route_trace_for_session(&services, &request).await;
            if marked {
                check(trace, Some(0), Reject);
            } else {
                check(trace, Some(1), Direct);
            }
            assert_eq!(request.direct_target.as_ref(), Some(&address));
        }
    }
    for (target, cidr) in [
        (address, "10.0.0.0/8"),
        (Address::Domain("10.1.2.3".into()), "10.0.0.0/8"),
        (Address::Ipv6([0; 16]), "::/128"),
        (Address::Domain("::1".into()), "::1/128"),
    ] {
        let proxy = crate::Proxy::new(config(53, vec![], vec![ip(true, cidr)])).unwrap();
        let services = proxy.tcp_runtime_services();
        let trace =
            super::super::route_with_lookup(&services, RouteContext::new(&target), |_| async {
                panic!("literal must not trigger DNS")
            })
            .await;
        check(trace, Some(0), Reject);
    }
}

#[tokio::test]
async fn nested_conditions_replay_only_after_reached_lookup_and_preserve_address_order() {
    let n = ip(true, "10.0.0.0/8");
    let r = ip(false, "10.0.0.0/8");
    let skip = json!({"type":"not","item":{"type":"domain","values":["probe.invalid"]}});
    let rules = vec![
        json!({"type":"or","items":[{"type":"and","items":[skip,r]},n]}),
        r,
    ];
    let proxy = crate::Proxy::new(config(53, vec![], rules)).unwrap();
    let services = proxy.tcp_runtime_services();
    let target = domain();
    let context = RouteContext::new(&target);
    let ips = ["192.0.2.1".parse().unwrap(), "10.1.2.3".parse().unwrap()];
    let evaluation =
        services
            .engine()
            .evaluate_route_context_in_snapshot(services.snapshot(), context, &ips);
    assert!(!evaluation.needs_resolution);
    check(evaluation.trace, Some(0), RouteDecision::Reject);
    for answers in [
        vec![],
        vec![IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([10, 1, 2, 3])],
    ] {
        let empty = answers.is_empty();
        let mut calls = 0;
        let trace = super::super::route_with_lookup(&services, context, |_| {
            calls += 1;
            async move { Ok(answers) }
        })
        .await;
        assert_eq!(calls, 1);
        if empty {
            check(trace, None, RouteDecision::Route("fallback".into()));
        } else {
            check(trace, Some(1), RouteDecision::Direct);
        }
    }
}

#[cfg(feature = "dns")]
#[tokio::test]
async fn rule_set_no_resolve_controls_dns_packets_and_exit_order() {
    use std::time::Duration;
    use zero_engine::EngineHandle;
    use RouteDecision::{Direct, Reject, Route};
    let dir = tempfile::tempdir().unwrap();
    let mixed_path = dir.path().join("mixed.json");
    std::fs::write(
        &mixed_path,
        r#"{"version":1,"rules":[
            {"type":"domain_suffix","value":"blocked.invalid"},
            {"type":"ipv4_cidr","value":"10.0.0.0/8"}
        ]}"#,
    )
    .unwrap();
    let marked = json!({"type":"rule_set","tag":"mixed","no_resolve":true});
    let unmarked = json!({"type":"rule_set","tag":"mixed"});
    let ordinary_ip = json!({"type":"ip","values":["10.0.0.0/8"]});
    let domain = |name: &str| json!({"type":"domain","values":[name]});
    let rule = |condition: Value, action: &str| json!({"condition":condition,"action":{"type":action},"mode":"flow"});
    let cases = vec![
        (
            "marked_ip_falls_through_without_dns",
            "probe.invalid",
            vec![],
            vec![rule(marked.clone(), "reject")],
            0,
            None,
            Route("fallback".into()),
        ),
        (
            "unmarked_ip_resolves_and_rejects",
            "probe.invalid",
            vec![],
            vec![rule(unmarked.clone(), "reject")],
            1,
            Some(0),
            Reject,
        ),
        (
            "marked_domain_matches_without_dns",
            "blocked.invalid",
            vec![],
            vec![rule(marked.clone(), "reject")],
            0,
            Some(0),
            Reject,
        ),
        (
            "marked_does_not_preempt_later_ordinary_rule",
            "probe.invalid",
            vec![],
            vec![
                rule(marked.clone(), "reject"),
                rule(ordinary_ip.clone(), "direct"),
            ],
            1,
            Some(1),
            Direct,
        ),
        (
            "nested_or_domain_short_circuits_before_marked",
            "probe.invalid",
            vec![],
            vec![
                rule(
                    json!({"type":"or","items":[domain("probe.invalid"),marked.clone()]}),
                    "reject",
                ),
                rule(ordinary_ip.clone(), "direct"),
            ],
            0,
            Some(0),
            Reject,
        ),
        (
            "nested_and_short_circuits_and_later_rule_resolves",
            "probe.invalid",
            vec![],
            vec![
                rule(
                    json!({"type":"and","items":[domain("other.invalid"),marked.clone()]}),
                    "reject",
                ),
                rule(ordinary_ip.clone(), "direct"),
            ],
            1,
            Some(1),
            Direct,
        ),
        (
            "marked_bypass_does_not_trigger_or_see_dns",
            "probe.invalid",
            vec![marked.clone()],
            vec![],
            0,
            None,
            Route("fallback".into()),
        ),
        (
            "marked_bypass_does_not_preempt_later_ordinary_rule",
            "probe.invalid",
            vec![marked.clone()],
            vec![rule(ordinary_ip.clone(), "direct")],
            1,
            Some(0),
            Direct,
        ),
        (
            "unmarked_bypass_resolves_and_is_final",
            "probe.invalid",
            vec![unmarked],
            vec![rule(ordinary_ip, "direct")],
            1,
            None,
            Direct,
        ),
    ];
    for (name, target, bypass, rules, packets, index, decision) in cases {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cfg = config_with_route(
            socket.local_addr().unwrap().port(),
            json!({
                "rule_sets":[{
                    "tag":"mixed","type":"file",
                    "path":mixed_path.display().to_string(),
                    "format":"zero_rule_ir"
                }],
                "bypass":bypass,
                "rules":rules,
                "final":{"type":"route","outbound":"fallback"}
            }),
        );
        let proxy = crate::Proxy::new(cfg.clone()).unwrap();
        let running = proxy.spawn();
        let handle =
            crate::ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone());
        handle
            .apply_runtime_config_and_wait(cfg, Duration::from_secs(5))
            .await
            .unwrap();
        let services = proxy.tcp_runtime_services();
        let request = session(Address::Domain(target.into()), Network::Tcp);
        let route = route_trace_for_session(&services, &request);
        tokio::pin!(route);
        let mut count = 0;
        let mut buf = [0; 512];
        let trace = loop {
            tokio::select! {
                result = socket.recv_from(&mut buf) => {
                    let (size, peer) = result.unwrap();
                    count += 1;
                    let response = zero_dns::udp::build_dns_response(
                        &buf[..size],
                        &[IpAddress::V4([10, 1, 2, 3])],
                    );
                    socket.send_to(&response, peer).await.unwrap();
                }
                trace = &mut route => break trace,
            }
        };
        running.shutdown().await.unwrap();
        assert_eq!(count, packets, "{name}");
        assert_eq!(trace.mode, "rule", "{name}");
        assert_eq!(trace.matched_rule.map(|m| m.index), index, "{name}");
        assert_eq!(trace.decision, decision, "{name}");
        assert_eq!(
            trace.route_mode,
            if index.is_some() {
                RouteMode::Flow
            } else {
                RouteMode::Auto
            },
            "{name}"
        );
    }
}

#[cfg(feature = "dns")]
#[tokio::test]
async fn routing_dns_packets_and_rule_order() {
    use std::time::Duration;
    use zero_engine::EngineHandle;
    use RouteDecision::{Direct, Reject, Route};
    let n = || ip(true, "10.0.0.0/8");
    let r = || ip(false, "10.0.0.0/8");
    let miss = || ip(false, "192.168.0.0/16");
    let d = || json!({"type":"domain","values":["probe.invalid"]});
    let fallback = || Route("fallback".into());
    for (bypass, rules, reply, packets, index, decision) in [
        (vec![], vec![n()], true, 0, None, fallback()),
        (vec![], vec![r()], true, 1, Some(0), Reject),
        (vec![], vec![n(), r()], true, 1, Some(1), Direct),
        (vec![], vec![n(), miss()], true, 1, None, fallback()),
        (vec![], vec![miss(), n()], true, 1, Some(1), Direct),
        (vec![], vec![r(), n()], true, 1, Some(0), Reject),
        (vec![], vec![r(), d()], true, 0, Some(1), Direct),
        (vec![], vec![d(), r()], true, 0, Some(0), Reject),
        (vec![], vec![n(), d()], true, 0, Some(1), Direct),
        (vec![miss()], vec![n()], true, 1, Some(0), Reject),
        (vec![r()], vec![n()], true, 1, None, Direct),
        (vec![n()], vec![r()], true, 1, Some(0), Reject),
        (vec![], vec![n(), r()], false, 1, None, fallback()),
    ] {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cfg = config(socket.local_addr().unwrap().port(), bypass, rules);
        let proxy = crate::Proxy::new(cfg.clone()).unwrap();
        let running = proxy.spawn();
        let handle =
            crate::ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone());
        handle
            .apply_runtime_config_and_wait(cfg, Duration::from_secs(5))
            .await
            .unwrap();
        let services = proxy.tcp_runtime_services();
        let request = session(domain(), Network::Tcp);
        let route = route_trace_for_session(&services, &request);
        tokio::pin!(route);
        let mut count = 0;
        let mut buf = [0; 512];
        let trace = loop {
            tokio::select! {
                result = socket.recv_from(&mut buf) => {
                    let (size, peer) = result.unwrap();
                    count += 1;
                    if reply {
                        let response = zero_dns::udp::build_dns_response(
                            &buf[..size], &[IpAddress::V4([10, 1, 2, 3])],
                        );
                        socket.send_to(&response, peer).await.unwrap();
                    }
                }
                trace = &mut route => break trace,
            }
        };
        running.shutdown().await.unwrap();
        assert_eq!(count, packets);
        check(trace, index, decision);
    }
}
