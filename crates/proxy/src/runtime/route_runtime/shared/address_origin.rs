use super::*;
use std::time::Duration;
use zero_core::TargetHostSource;
use zero_engine::EngineHandle;
use zero_traits::DnsResolver;

#[tokio::test]
async fn real_reverse_preserves_known_address() {
    for network in [Network::Tcp, Network::Udp] {
        let known = ip(true, "192.0.2.0/24");
        probe(
            network,
            true,
            false,
            known.clone(),
            0,
            Some(0),
            RouteDecision::Reject,
        )
        .await;
        probe(network, true, true, known, 0, None, RouteDecision::Direct).await;
    }
}

#[tokio::test]
async fn composite_cannot_join_two_addresses() {
    let ordinary = ip(false, "10.0.0.0/8");
    let known = ip(true, "192.0.2.0/24");
    for network in [Network::Tcp, Network::Udp] {
        for items in [json!([ordinary, known]), json!([known, ordinary])] {
            let and = json!({"type":"and","items":items});
            probe(
                network,
                false,
                false,
                and.clone(),
                1,
                None,
                RouteDecision::Reject,
            )
            .await;
            probe(network, false, true, and, 1, None, RouteDecision::Reject).await;
        }
        let same = json!({"type":"and","items":[ordinary,ip(true,"10.0.0.0/8")]});
        probe(
            network,
            false,
            false,
            same,
            1,
            Some(0),
            RouteDecision::Direct,
        )
        .await;
        let negated = json!({"type":"and","items":[ordinary,{"type":"not","item":known}]});
        probe(
            network,
            false,
            false,
            negated,
            1,
            Some(0),
            RouteDecision::Direct,
        )
        .await;
    }
}

async fn probe(
    network: Network,
    reverse: bool,
    bypass: bool,
    condition: Value,
    packets: usize,
    expected: Option<usize>,
    decision: RouteDecision,
) {
    let (action, fallback) = if reverse {
        ("reject", "direct")
    } else {
        ("direct", "reject")
    };
    let route = if bypass {
        json!({"bypass":[condition],"final":{"type":"reject"}})
    } else {
        json!({"rules":[{"condition":condition,"action":{"type":action},"mode":"flow"}],"final":{"type":fallback}})
    };
    let (count, trace) = run_route(network, reverse, route, &[IpAddress::V4([10, 1, 2, 3])]).await;
    assert_eq!(count, packets);
    check(trace, expected, decision);
}

#[tokio::test]
async fn retained_proof_cannot_visit_a_dead_operand() {
    let a = IpAddress::V4([192, 0, 2, 80]);
    let b = IpAddress::V4([10, 1, 2, 3]);
    let miss = ip(false, "203.0.113.7/32");
    let k = ip(true, "192.0.2.80/32");
    let not = |item: Value| json!({"type":"not","item":item});
    let p = ip(false, "198.51.100.0/24");
    let rb = ip(false, "10.1.2.3/32");
    let nb = ip(true, "10.1.2.3/32");
    for prefix in [vec![p], vec![rb.clone(), not(nb)], vec![rb, k.clone()]] {
        for x in [None, Some(miss.clone()), Some(ip(true, "203.0.113.7/32"))] {
            let mut operands = prefix.clone();
            operands.extend(x);
            let negated: Vec<_> = operands.iter().cloned().map(not).collect();
            for guard in [
                not(json!({"type":"and","items":operands})),
                json!({"type":"or","items":negated}),
            ] {
                let condition = json!({"type":"and","items":[guard,k]});
                for network in [Network::Tcp, Network::Udp] {
                    for bypass in [false, true] {
                        let route = json!({"bypass":[miss],"rules":[{"condition":condition,"action":{"type":"direct"},"mode":"flow"}],"final":{"type":"reject"}});
                        for answers in [&[b][..], &[a, b], &[b, a], &[a]] {
                            if bypass {
                                // The bypass already matches on the first pass, so it
                                // cannot itself force DNS. Exercise replay separately.
                                let cfg=RuntimeConfig::parse(&json!({"route":{"bypass":[miss,condition],"final":{"type":"reject"}}}).to_string()).unwrap();
                                let proxy = crate::Proxy::new(cfg).unwrap();
                                let target = domain();
                                let mut context = RouteContext::new(&target);
                                context.retained_ip = Some("192.0.2.80".parse().unwrap());
                                context.network = Some(if network == Network::Tcp {
                                    "tcp"
                                } else {
                                    "udp"
                                });
                                let ips = super::super::super::resolved_route_ips(
                                    answers.iter().copied(),
                                );
                                let trace = proxy.engine().route_after_lookup_in_snapshot(
                                    &proxy.engine().runtime_snapshot(),
                                    context,
                                    &ips,
                                );
                                check(
                                    trace,
                                    None,
                                    if answers.contains(&a) {
                                        RouteDecision::Direct
                                    } else {
                                        RouteDecision::Reject
                                    },
                                );
                                continue;
                            }
                            let (count, trace) =
                                run_route(network, false, route.clone(), answers).await;
                            assert_eq!(count, 1);
                            let direct = answers.contains(&a);
                            check(
                                trace,
                                direct.then_some(0),
                                if direct {
                                    RouteDecision::Direct
                                } else {
                                    RouteDecision::Reject
                                },
                            );
                        }
                    }
                }
            }
        }
    }
}

#[tokio::test]
async fn marker_addition_cannot_expose_a_new_lookup_in_either_table() {
    use RouteDecision::{Direct, Reject};
    let a = "192.0.2.80/32";
    let miss = ip(false, "203.0.113.7/32");
    let not = |item: Value| json!({"type":"not","item":item});
    let answer = [IpAddress::V4([10, 1, 2, 3])];
    for bypass in [false, true] {
        for (condition, packets, hit) in [
            (
                json!({"type":"or","items":[not(ip(false,a)),miss]}),
                0,
                true,
            ),
            (
                json!({"type":"or","items":[not(ip(true,a)),miss]}),
                0,
                false,
            ),
            (
                json!({"type":"and","items":[ip(false,a),not(ip(false,a))]}),
                1,
                false,
            ),
            (
                json!({"type":"and","items":[ip(true,a),not(ip(false,a))]}),
                0,
                true,
            ),
            (
                json!({"type":"and","items":[ip(true,a),not(ip(true,a))]}),
                0,
                false,
            ),
        ] {
            let route = if bypass {
                json!({"bypass":[condition,miss],"final":{"type":"reject"}})
            } else {
                json!({"rules":[{"condition":condition,"action":{"type":"direct"},"mode":"flow"},{"condition":miss,"action":{"type":"direct"}}],"final":{"type":"reject"}})
            };
            for network in [Network::Tcp, Network::Udp] {
                let (count, trace) = run_route(network, false, route.clone(), &answer).await;
                assert_eq!(count, packets);
                check(
                    trace,
                    (hit && !bypass).then_some(0),
                    if hit { Direct } else { Reject },
                );
            }
        }
    }
}

#[tokio::test]
async fn skipped_ordinary_leaf_cannot_open_answers_before_the_real_lookup() {
    let k = ip(true, "192.0.2.80/32");
    let r = ip(false, "10.1.2.3/32");
    let n = ip(true, "10.1.2.3/32");
    for prefix in [
        k.clone(),
        json!({"type":"or","items":[k,r]}),
        json!({"type":"or","items":[k,n]}),
    ] {
        let condition = json!({"type":"and","items":[prefix,r]});
        for network in [Network::Tcp, Network::Udp] {
            probe(
                network,
                false,
                false,
                condition.clone(),
                1,
                None,
                RouteDecision::Reject,
            )
            .await;
        }
    }
}

#[tokio::test]
async fn static_lookup_preserves_unmarked_routes_without_opening_dead_leaves() {
    let f = json!({"type":"domain","values":["other.invalid"]});
    let known = ip(true, "192.0.2.80/32");
    let miss = ip(true, "203.0.113.7/32");
    let ordinary = ip(false, "0.0.0.0/0");
    let rule = |condition: Value, action: &str| json!({"condition":condition,"action":{"type":action},"mode":"flow"});
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("private.txt");
    std::fs::write(&path, "10.0.0.0/8\n").unwrap();
    let set = json!({"type":"file","tag":"private","format":"cidr_list","path":path});
    for (x, lookup) in [
        (None, false),
        (Some(miss.clone()), false),
        (Some(ip(false, "203.0.113.7/32")), true),
        (Some(json!({"type":"ip","values":["203.0.113.7/32"]})), true),
        (Some(json!({"type":"geoip","values":["US"]})), true),
        (Some(json!({"type":"rule_set","tag":"private"})), true),
    ] {
        let dead = match x {
            None => f.clone(),
            Some(x) => json!({"type":"and","items":[f,x]}),
        };
        let second = json!({"type":"and","items":[known,{"type":"not","item":ordinary}]});
        let third = json!({"type":"or","items":[dead,miss]});
        for (bypass, rules, index, action) in [
            (
                vec![dead.clone()],
                vec![
                    rule(ordinary.clone(), "direct"),
                    rule(known.clone(), "reject"),
                ],
                Some(if lookup { 0 } else { 1 }),
                if lookup {
                    RouteDecision::Direct
                } else {
                    RouteDecision::Reject
                },
            ),
            (
                vec![dead],
                vec![rule(second, "direct")],
                (!lookup).then_some(0),
                if lookup {
                    RouteDecision::Reject
                } else {
                    RouteDecision::Direct
                },
            ),
            (
                vec![],
                vec![rule(third, "direct")],
                None,
                RouteDecision::Reject,
            ),
        ] {
            let route =
                json!({"rule_sets":[set],"bypass":bypass,"rules":rules,"final":{"type":"reject"}});
            for network in [Network::Tcp, Network::Udp] {
                let (packets, trace) = run_route(
                    network,
                    false,
                    route.clone(),
                    &[IpAddress::V4([10, 1, 2, 3])],
                )
                .await;
                assert_eq!(packets, usize::from(lookup));
                check(trace, index, action.clone());
            }
        }
    }
}

#[tokio::test]
async fn skipped_marker_cannot_supply_an_empty_dns_candidate() {
    let a = IpAddress::V4([192, 0, 2, 80]);
    let b = IpAddress::V4([10, 1, 2, 3]);
    let domain = json!({"type":"domain","values":["probe.invalid"]});
    let miss = ip(false, "203.0.113.7/32");
    let marked = ip(true, "203.0.113.7/32");
    let negative = json!({"type":"not","item":ip(false,"0.0.0.0/0")});
    for network in [Network::Tcp, Network::Udp] {
        for guard in [
            domain.clone(),
            json!({"type":"or","items":[domain,miss]}),
            json!({"type":"or","items":[domain,marked]}),
        ] {
            let route = json!({"bypass":[miss],"rules":[{"condition":{"type":"and","items":[guard,negative]},"action":{"type":"direct"},"mode":"flow"}],"final":{"type":"reject"}});
            for answers in [&[b][..], &[a, b], &[b, a], &[a]] {
                let (packets, trace) = run_route(network, false, route.clone(), answers).await;
                assert_eq!(packets, 1);
                check(trace, None, RouteDecision::Reject);
            }
        }
    }
}

#[tokio::test]
async fn nested_de_morgan_requires_one_candidate() {
    let not = |item: Value| json!({"type":"not","item":item});
    let n = ip(true, "192.0.2.80/32");
    let r = ip(false, "10.1.2.3/32");
    let condition = not(json!({"type":"or","items":[not(n.clone()),not(r.clone())]}));
    let negative = json!({"type":"and","items":[not(ip(true,"10.1.2.3/32")),r]});
    let same = not(json!({"type":"or","items":[not(n),not(ip(false,"192.0.2.80/32"))]}));
    let a = IpAddress::V4([192, 0, 2, 80]);
    let b = IpAddress::V4([10, 1, 2, 3]);
    for network in [Network::Tcp, Network::Udp] {
        for bypass in [false, true] {
            probe(
                network,
                false,
                bypass,
                condition.clone(),
                1,
                None,
                RouteDecision::Reject,
            )
            .await;
            probe(
                network,
                false,
                bypass,
                negative.clone(),
                1,
                None,
                RouteDecision::Reject,
            )
            .await;
            for (expr, direct) in [(&condition, false), (&same, true)] {
                let route = if bypass {
                    json!({"bypass":[expr],"final":{"type":"reject"}})
                } else {
                    json!({"rules":[{"condition":expr,"action":{"type":"direct"},"mode":"flow"}],"final":{"type":"reject"}})
                };
                for answers in [&[a, b][..], &[b, a], &[a]] {
                    let (count, trace) = run_route(network, false, route.clone(), answers).await;
                    assert_eq!(count, 1);
                    check(
                        trace,
                        (direct && !bypass).then_some(0),
                        if direct {
                            RouteDecision::Direct
                        } else {
                            RouteDecision::Reject
                        },
                    );
                }
            }
        }
    }
}

#[tokio::test]
async fn hidden_answer_cannot_enter_negated_branch() {
    hidden_answer("10.1.2.3/32").await;
}

#[tokio::test]
async fn hidden_answer_cannot_open_next_known_rule() {
    hidden_answer("203.0.113.7/32").await;
}

async fn hidden_answer(cidr: &str) {
    let a = IpAddress::V4([192, 0, 2, 80]);
    let b = IpAddress::V4([10, 1, 2, 3]);
    let first = json!({"type":"and","items":[
        {"type":"not","item":ip(true,"192.0.2.80/32")},ip(false,cidr)
    ]});
    for network in [Network::Tcp, Network::Udp] {
        for bypass in [false, true] {
            let mut route = json!({"rules":[
                {"condition":first,"action":{"type":"direct"},"mode":"flow"},
                {"condition":ip(true,"10.1.2.3/32"),"action":{"type":"direct"},"mode":"flow"},
                {"condition":ip(false,"10.1.2.3/32"),"action":{"type":"reject"},"mode":"flow"}
            ],"final":{"type":"reject"}});
            if bypass {
                route["bypass"] = json!([first]);
                route["rules"].as_array_mut().unwrap().remove(0);
            }
            let expected = if bypass { 1 } else { 2 };
            for answers in [&[b][..], &[a, b], &[b, a]] {
                let (count, trace) = run_route(network, false, route.clone(), answers).await;
                assert_eq!(
                    (
                        count,
                        trace.matched_rule.as_ref().map(|m| m.index),
                        &trace.decision
                    ),
                    (1, Some(expected), &RouteDecision::Reject)
                );
                check(trace, Some(expected), RouteDecision::Reject);
            }
        }
    }
}

async fn run_route(
    network: Network,
    reverse: bool,
    route: Value,
    answers: &[IpAddress],
) -> (usize, zero_engine::RouteTrace) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut cfg =
        serde_json::to_value(config(socket.local_addr().unwrap().port(), vec![], vec![])).unwrap();
    cfg["runtime"]["dns"]["reverse_mapping"] = json!({
        "max_entries":16,"max_domains_per_address":4,"max_ttl_seconds":60
    });
    cfg["route"] = route;
    let cfg = RuntimeConfig::parse(&cfg.to_string()).unwrap();
    let proxy = crate::Proxy::new(cfg.clone()).unwrap();
    let running = proxy.spawn();
    let handle = crate::ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone());
    handle
        .apply_runtime_config_and_wait(cfg, Duration::from_secs(5))
        .await
        .unwrap();
    let services = proxy.tcp_runtime_services();
    let snapshot = proxy.engine().runtime_snapshot();
    assert!(std::ptr::eq(services.snapshot(), snapshot.as_ref()));
    let original = Address::Ipv4([192, 0, 2, 80]);
    let mut request = session(original.clone(), network);
    let mut buf = [0; 512];
    if reverse {
        let seed = services.resolver().resolve("probe.invalid");
        let respond = async {
            let (size, peer) = socket.recv_from(&mut buf).await.unwrap();
            let reply =
                zero_dns::udp::build_dns_response(&buf[..size], &[IpAddress::V4([192, 0, 2, 80])]);
            socket.send_to(&reply, peer).await.unwrap();
        };
        let (answer, ()) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(seed, respond)
        })
        .await
        .unwrap();
        answer.unwrap();
        request.transparent_target = true;
        crate::runtime::target::resolve_dns_target(services.resolver(), &mut request)
            .await
            .unwrap();
        assert_eq!(
            request.target_host_source,
            Some(TargetHostSource::DnsReverse)
        );
        assert_eq!(request.direct_target, Some(original.clone()));
        assert_eq!(request.target, domain());
    } else {
        request.route_target = Some(domain());
    }
    let route = route_trace_for_session(&services, &request);
    tokio::pin!(route);
    let mut count = 0;
    let trace = loop {
        tokio::select! {
            result = socket.recv_from(&mut buf) => {
                let (size, peer) = result.unwrap();
                count += 1;
                let reply = zero_dns::udp::build_dns_response(&buf[..size], answers);
                socket.send_to(&reply, peer).await.unwrap();
            }
            trace = &mut route => break trace,
        }
    };
    assert!(std::sync::Arc::ptr_eq(
        &snapshot,
        &proxy.engine().runtime_snapshot()
    ));
    assert_eq!(
        request.direct_target.as_ref().unwrap_or(&request.target),
        &original
    );
    if !reverse {
        let target = domain();
        let mut context = RouteContext::new(&target);
        context.retained_ip = Some("192.0.2.80".parse().unwrap());
        let mut calls = 0;
        let injected = super::super::super::route_with_lookup(&services, context, |_| {
            calls += 1;
            async { Ok(answers.to_vec()) }
        })
        .await;
        assert_eq!(calls, count);
        assert_eq!(injected, trace);
    }
    running.shutdown().await.unwrap();
    (count, trace)
}

#[tokio::test]
async fn fake_ip_and_rewritten_original_are_not_known_addresses() {
    let cfg = RuntimeConfig::parse(&json!({
        "runtime":{"dns":{
            "servers":{"upstream":{"type":"system"}},"default_server":"upstream",
            "answer":{"type":"fake_ip","cidr":"198.18.0.0/15"}
        }},
        "route":{
            "url_rewrite":[{"from":"probe.invalid","to":"rewritten.invalid"}],
            "rules":[{"condition":ip(true,"0.0.0.0/0"),"action":{"type":"reject"},"mode":"flow"}],
            "final":{"type":"direct"}
        }
    }).to_string()).unwrap();
    let proxy = crate::Proxy::new(cfg).unwrap();
    let services = proxy.tcp_runtime_services();
    let runtime =
        super::super::super::TcpIngressRuntime::new(services.clone(), "test".into(), None);
    let query = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x05probe\x07invalid\0\0\x01\0\x01";
    let response = services.resolver().answer_udp_query(query).await.unwrap();
    let mapped = Address::Ipv4(response[response.len() - 4..].try_into().unwrap());
    let mut request = session(mapped.clone(), Network::Tcp);
    request.route_target = Some(domain());
    check(
        route_trace_for_session(&services, &request).await,
        None,
        RouteDecision::Direct,
    );
    request.route_target = None;
    crate::runtime::target::resolve_dns_target(services.resolver(), &mut request)
        .await
        .unwrap();
    assert_eq!(request.target_host_source, Some(TargetHostSource::FakeIp));
    assert_eq!(request.original_target, Some(mapped));
    check(
        route_trace_for_session(&services, &request).await,
        None,
        RouteDecision::Direct,
    );

    let mut request = session(domain(), Network::Tcp);
    request.direct_target = Some(Address::Ipv4([192, 0, 2, 80]));
    request.original_target = request.direct_target.clone();
    request.target_host_source = Some(TargetHostSource::TlsSni);
    check(
        route_trace_for_session(&services, &request).await,
        Some(0),
        RouteDecision::Reject,
    );
    runtime.apply_url_rewrite(&mut request);
    assert_eq!(request.target, Address::Domain("rewritten.invalid".into()));
    assert!(request.direct_target.is_none());
    check(
        route_trace_for_session(&services, &request).await,
        None,
        RouteDecision::Direct,
    );
}
