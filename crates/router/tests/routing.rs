use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use zero_core::Address;
use zero_router::{
    RouteAction, RouteContext, RouteMode, Rule, RuleCondition, RuleSet, RuleSetMatcher,
};
use zero_rule::{Rule as MatcherRule, RuleSet as MatcherRuleSet, RuleSetCompiler};

#[test]
fn empty_mapped_set_preserves_later_rules_and_final_action() {
    use zero_rule::zrs::{encode, MappedRuleSet, PrewarmPolicy, VerifyMode};
    let ir = zero_rule::protocol::decode_json(br#"{"version":1,"rules":[]}"#).unwrap();
    let (index, _) = RuleSetCompiler.compile(ir).unwrap();
    let path = std::env::temp_dir().join(format!("zero-routing-empty-{}.zrs", std::process::id()));
    std::fs::write(&path, encode(&index).unwrap()).unwrap();
    let mapped = MappedRuleSet::open(&path, VerifyMode::FullChecksum).unwrap();
    mapped.prewarm(PrewarmPolicy::Roots);
    assert_eq!(mapped.metadata().entry_count(), 0);
    let router = RuleSet::new(
        vec![
            Rule {
                condition: RuleCondition::RuleSet(RuleSetMatcher::new("empty", Arc::new(mapped))),
                action: RouteAction::Direct,
                mode: RouteMode::Flow,
            },
            Rule {
                condition: RuleCondition::Domain(vec!["blocked.invalid".into()]),
                action: RouteAction::Reject,
                mode: RouteMode::Flow,
            },
        ],
        RouteAction::Route("original".into()),
    );
    assert_eq!(
        router.decide(&Address::Domain("blocked.invalid".into()), None),
        RouteAction::Reject
    );
    assert_eq!(
        router.decide(&Address::Ipv4([192, 0, 2, 1]), None),
        RouteAction::Route("original".into())
    );
    drop(router);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn clash_process_name_uses_only_android_package_and_falls_through_on_unknown() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (index, _) = RuleSetCompiler
        .compile(MatcherRuleSet::new(vec![
            MatcherRule::ClashProcessName("com.Tool".into()),
            MatcherRule::DomainExact("other.invalid".into()),
            MatcherRule::Ipv4Cidr("192.0.2.0/24".parse().unwrap()),
        ]))
        .unwrap();
    let path = std::env::temp_dir().join(format!("zero-routing-clash-{}.zrs", std::process::id()));
    std::fs::write(&path, zero_rule::zrs::encode(&index).unwrap()).unwrap();
    let mapped =
        zero_rule::zrs::MappedRuleSet::open(&path, zero_rule::zrs::VerifyMode::FullChecksum)
            .unwrap();
    assert_eq!(mapped.metadata().counts.clash_process_name, 1);
    assert_eq!(mapped.metadata().counts.process_name, 0);
    assert_eq!(mapped.metadata().entry_count(), 3);
    for condition in [
        RuleCondition::ClashProcessName(vec!["com.Tool".into()]),
        RuleCondition::RuleSet(RuleSetMatcher::new("mixed", Arc::new(mapped))),
    ] {
        let mixed = matches!(condition, RuleCondition::RuleSet(_));
        let router = RuleSet::new(
            vec![
                Rule {
                    condition,
                    action: RouteAction::Reject,
                    mode: RouteMode::Flow,
                },
                Rule {
                    condition: RuleCondition::ProcessName(vec!["com.Tool".into()]),
                    action: RouteAction::Direct,
                    mode: RouteMode::Flow,
                },
            ],
            RouteAction::Route("original".into()),
        );
        let target = Address::Domain("com.tool".into());
        let context = RouteContext::new(&target);
        let demand = AtomicBool::new(false);
        assert_eq!(
            router.decide_with_context(context.probe_android_package(&demand)),
            router.final_action
        );
        assert!(demand.load(Ordering::Relaxed));
        assert_eq!(
            router.decide_with_context(context.with_android_package(Some("COM.TOOL"))),
            RouteAction::Reject
        );
        let process = context.with_process_name(Some("com.Tool"));
        if !cfg!(target_os = "android") {
            assert_eq!(router.decide_with_context(process), RouteAction::Reject);
        }
        for name in [None, Some(""), Some("com"), Some("com.tool.extra")] {
            assert_eq!(
                router.decide_with_context(context.with_android_package(name)),
                router.final_action
            );
            assert_eq!(
                router.decide_with_context(process.with_android_package(name)),
                RouteAction::Direct
            );
        }
        if mixed {
            for address in [
                Address::Domain("other.invalid".into()),
                Address::Ipv4([192, 0, 2, 5]),
            ] {
                demand.store(false, Ordering::Relaxed);
                assert_eq!(
                    router.decide_with_context(
                        RouteContext::new(&address).probe_android_package(&demand)
                    ),
                    RouteAction::Reject
                );
                assert!(!demand.load(Ordering::Relaxed));
            }
        }
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn process_name_and_mixed_zrs_preserve_route_order_and_final() {
    let (index, _) = RuleSetCompiler
        .compile(MatcherRuleSet::new(vec![
            MatcherRule::ProcessName("Tool.exe".into()),
            MatcherRule::DomainSuffix("other.invalid".into()),
            MatcherRule::Ipv4Cidr("192.0.2.0/24".parse().unwrap()),
        ]))
        .unwrap();
    let bytes = zero_rule::zrs::encode(&index).unwrap();
    let path =
        std::env::temp_dir().join(format!("zero-routing-process-{}.zrs", std::process::id()));
    std::fs::write(&path, bytes).unwrap();
    let mapped =
        zero_rule::zrs::MappedRuleSet::open(&path, zero_rule::zrs::VerifyMode::FullChecksum)
            .unwrap();
    for condition in [
        RuleCondition::ProcessName(vec!["Tool.exe".into()]),
        RuleCondition::RuleSet(RuleSetMatcher::new("mixed", Arc::new(mapped))),
    ] {
        let router = RuleSet::new(
            vec![Rule {
                condition: RuleCondition::And(vec![
                    condition,
                    RuleCondition::Port(vec![zero_router::PortRange::single(443).unwrap()]),
                ]),
                action: RouteAction::Reject,
                mode: RouteMode::Flow,
            }],
            RouteAction::Route("original".into()),
        );
        let target = Address::Domain("tool.exe".into());
        let context = RouteContext::new(&target).with_port(Some(443));
        for name in [None, Some("other"), Some("tool.exe.old")] {
            let trace = router.decide_trace_with_context(context.with_process_name(name));
            assert_eq!(trace.action, router.final_action);
            assert_eq!(trace.matched_rule, None);
        }
        let known = context.with_process_name(Some("TOOL.EXE"));
        assert_eq!(router.decide_with_context(known), RouteAction::Reject);
        assert_eq!(
            router.decide_with_context(known.with_port(Some(80))),
            router.final_action
        );
        assert_eq!(
            router.decide_with_context(context.with_process_path(Some("/usr/bin/tool.exe"))),
            RouteAction::Reject
        );
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "manual route replay timing; run with --ignored --nocapture"]
fn nested_replay_timing() {
    use std::{hint::black_box, time::Instant};
    let domain = Address::Domain("probe.invalid".into());
    let mut context = RouteContext::new(&domain);
    context.retained_ip = Some("192.0.2.80".parse().unwrap());
    let answers: Vec<_> = (1..=8)
        .map(|i| IpAddr::V4(Ipv4Addr::new(10, 1, 2, i)))
        .collect();
    let n = RuleCondition::KnownIp(vec!["192.0.2.80/32".parse().unwrap()]);
    let miss = RuleCondition::Ip(vec!["203.0.113.7/32".parse().unwrap()]);
    let not = |item| RuleCondition::Not(Box::new(item));
    for (name, condition) in [
        ("ordinary", miss.clone()),
        ("and", RuleCondition::And(vec![n.clone(), miss.clone()])),
        ("nested", not(RuleCondition::Or(vec![not(n), not(miss)]))),
    ] {
        let router = RuleSet::new(
            vec![Rule {
                condition,
                action: RouteAction::Direct,
                mode: RouteMode::Flow,
            }],
            RouteAction::Reject,
        );
        let mut samples = [0; 7];
        for sample in &mut samples {
            let start = Instant::now();
            for _ in 0..20_000 {
                let trace = router.decide_trace_with_visibility(
                    black_box(context),
                    black_box(&answers),
                    &mut false,
                );
                assert_eq!(black_box(trace.action), RouteAction::Reject);
            }
            *sample = start.elapsed().as_nanos() / 20_000;
        }
        samples.sort_unstable();
        println!("{name}: {} ns/route {samples:?}", samples[3]);
    }
}

#[test]
fn nested_de_morgan_requires_one_candidate() {
    let not = |item| RuleCondition::Not(Box::new(item));
    let a = "192.0.2.80".parse().unwrap();
    let b = "10.1.2.3".parse().unwrap();
    let domain = Address::Domain("probe.invalid".into());
    let mut context = RouteContext::new(&domain);
    context.retained_ip = Some(a);
    for (cidr, expected) in [
        ("10.1.2.3/32", RouteAction::Reject),
        ("192.0.2.80/32", RouteAction::Direct),
    ] {
        let n = RuleCondition::KnownIp(vec!["192.0.2.80/32".parse().unwrap()]);
        let r = RuleCondition::Ip(vec![cidr.parse().unwrap()]);
        for condition in [
            RuleCondition::And(vec![n.clone(), r.clone()]),
            not(RuleCondition::Or(vec![not(n.clone()), not(r.clone())])),
            not(not(RuleCondition::And(vec![n, r]))),
        ] {
            let router = RuleSet::new(
                vec![Rule {
                    condition,
                    action: RouteAction::Direct,
                    mode: RouteMode::Flow,
                }],
                RouteAction::Reject,
            );
            for answers in [&[b][..], &[a, b], &[b, a], &[a]] {
                let mut visible = false;
                let trace = router.decide_trace_with_visibility(context, answers, &mut visible);
                assert!(visible);
                assert_eq!(
                    trace.action,
                    if answers.contains(&a) {
                        expected.clone()
                    } else {
                        RouteAction::Reject
                    },
                    "{answers:?}"
                );
            }
        }
    }
}

#[test]
fn nested_visibility_and_negative_evidence_are_candidate_local() {
    use RuleCondition::{And, Or};
    let not = |item| RuleCondition::Not(Box::new(item));
    let known = |cidr: &str| RuleCondition::KnownIp(vec![cidr.parse().unwrap()]);
    let a = known("192.0.2.80/32");
    let b = known("10.1.2.3/32");
    let r = RuleCondition::Ip(vec!["10.1.2.3/32".parse().unwrap()]);
    let miss = RuleCondition::Ip(vec!["203.0.113.7/32".parse().unwrap()]);
    let domain = Address::Domain("probe.invalid".into());
    let mut context = RouteContext::new(&domain);
    let retained = Some("192.0.2.80".parse().unwrap());
    let answers = ["10.1.2.3".parse().unwrap()];
    let negative = And(vec![not(b.clone()), r.clone()]);
    let cross = And(vec![a.clone(), r.clone()]);
    for (condition, ip, entry, opened, direct) in [
        (negative.clone(), retained, false, true, false),
        (negative.clone(), retained, true, true, false),
        (negative, None, false, true, true),
        (
            not(Or(vec![a.clone(), not(r.clone())])),
            retained,
            false,
            false,
            false,
        ),
        (
            not(Or(vec![a.clone(), not(r.clone())])),
            retained,
            true,
            true,
            true,
        ),
        (
            Or(vec![cross.clone(), b.clone()]),
            retained,
            false,
            true,
            true,
        ),
        (
            Or(vec![cross.clone(), miss.clone()]),
            retained,
            false,
            true,
            false,
        ),
        (
            not(And(vec![not(cross), not(b)])),
            retained,
            false,
            true,
            true,
        ),
        (
            And(vec![Or(vec![a.clone(), miss]), r]),
            retained,
            false,
            true,
            false,
        ),
    ] {
        context.retained_ip = ip;
        let router = RuleSet::new(
            vec![Rule {
                condition,
                action: RouteAction::Direct,
                mode: RouteMode::Flow,
            }],
            RouteAction::Reject,
        );
        let mut visible = entry;
        let trace = router.decide_trace_with_visibility(context, &answers, &mut visible);
        assert_eq!(
            (visible, trace.action == RouteAction::Direct),
            (opened, direct)
        );
    }
}

#[test]
fn no_resolve_double_negation_keeps_the_same_address_constraint() {
    let retained = RuleCondition::KnownIp(vec!["192.0.2.80/32".parse().unwrap()]);
    let ordinary = RuleCondition::Ip(vec!["10.1.2.3/32".parse().unwrap()]);
    let not = |item| RuleCondition::Not(Box::new(item));
    let router = RuleSet::new(
        vec![Rule {
            condition: RuleCondition::And(vec![not(not(retained)), ordinary]),
            action: RouteAction::Direct,
            mode: RouteMode::Flow,
        }],
        RouteAction::Reject,
    );
    let domain = Address::Domain("probe.invalid".into());
    let mut context = RouteContext::new(&domain);
    context.retained_ip = Some("192.0.2.80".parse().unwrap());
    let mut visible = false;
    let trace =
        router.decide_trace_with_visibility(context, &["10.1.2.3".parse().unwrap()], &mut visible);
    assert!(visible);
    assert_eq!(trace.action, RouteAction::Reject);
}

#[test]
fn no_resolve_geoip_matches_existing_addresses_with_a_country_database() {
    let reader = country_db();
    let router = RuleSet::with_geoip(
        vec![Rule {
            condition: RuleCondition::KnownGeoIp(vec!["US".into()]),
            action: RouteAction::Reject,
            mode: RouteMode::Auto,
        }],
        RouteAction::Direct,
        reader,
    );
    assert!(!router.requires_resolved_ip());
    let domain = Address::Domain("probe.invalid".into());
    let context = RouteContext::new(&domain);
    let ips = ["192.0.2.1".parse().unwrap(), "10.1.2.3".parse().unwrap()];
    assert_eq!(router.decide(&domain, None), RouteAction::Direct);
    let trace = router.decide_trace_with_context_and_resolved_ips(context, &ips);
    assert_eq!(trace.action, RouteAction::Reject);
    assert_eq!(
        trace.matched_rule.unwrap().condition,
        "geoip(no_resolve): US"
    );
    let replay = router.decide_trace_with_visibility(context, &ips, &mut false);
    assert_eq!(replay.action, RouteAction::Direct);
}

fn country_db() -> Arc<maxminddb::Reader<Vec<u8>>> {
    // Minimal MMDB: one 24-bit node. The low IPv4 half points at the first
    // country record (node_count + 16); the high half has no record.
    let mut data = vec![0, 0, 17, 0, 0, 1];
    data.extend([0; 16]);
    data.extend(b"\xe1\x47country\xe1\x48iso_code\x42US");
    data.extend(b"\xab\xcd\xefMaxMind.com\xe9");
    data.extend(b"\x5bbinary_format_major_version\xa1\x02");
    data.extend(b"\x5bbinary_format_minor_version\xa0");
    data.extend(b"\x4bbuild_epoch\x00\x02");
    data.extend(b"\x4ddatabase_type\x47Country");
    data.extend(b"\x4bdescription\xe0\x4aip_version\xa1\x04");
    data.extend(b"\x49languages\x00\x04\x4anode_count\xc1\x01");
    data.extend(b"\x4brecord_size\xa1\x18");
    Arc::new(maxminddb::Reader::from_source(data).unwrap())
}

#[test]
fn mixed_candidate_paths_match_single_address_short_circuit_traces() {
    use RuleCondition::{And, Ip, KnownIp, Not, Or};
    let not = |item| Not(Box::new(item));
    let net = |cidr: &str| vec![cidr.parse().unwrap()];
    let a = KnownIp(net("192.0.2.80/32"));
    let b = KnownIp(net("10.1.2.3/32"));
    let r = Ip(net("10.1.2.3/32"));
    let leaves = [
        a.clone(),
        b.clone(),
        not(b),
        r.clone(),
        not(r),
        Ip(net("203.0.113.7/32")),
        KnownIp(net("203.0.113.7/32")),
    ];
    let target = Address::Domain("probe.invalid".into());
    let dns = RouteContext::new(&target);
    let mut retained = dns;
    retained.retained_ip = Some("192.0.2.80".parse().unwrap());
    let answers = ["10.1.2.3".parse().unwrap()];
    for x in &leaves {
        for y in &leaves {
            for z in &leaves {
                let terms = vec![x.clone(), y.clone(), z.clone()];
                let inverse: Vec<_> = terms.iter().cloned().map(not).collect();
                for pair in [
                    [not(And(terms.clone())), Or(inverse.clone())],
                    [not(Or(terms)), And(inverse)],
                ] {
                    let mut previous = None;
                    for guard in pair {
                        let condition = And(vec![guard, a.clone()]);
                        let router = RuleSet::new(
                            vec![Rule {
                                condition: condition.clone(),
                                action: RouteAction::Direct,
                                mode: RouteMode::Flow,
                            }],
                            RouteAction::Reject,
                        );
                        // Separate single-address oracles: a DNS answer can
                        // evaluate the complete rule. A retained-only path
                        // must finish before demanding a destination lookup.
                        let mut demanded = false;
                        let first =
                            router.decide_trace_with_visibility(retained, &[], &mut demanded);
                        let expected = router.decide_with_context_and_resolved_ips(dns, &answers)
                            == RouteAction::Direct
                            || (!demanded && first.action == RouteAction::Direct);
                        let actual = router
                            .decide_with_context_and_resolved_ips(retained, &answers)
                            == RouteAction::Direct;
                        assert_eq!(actual, expected, "{condition:?}");
                        if let Some(last) = previous.replace((actual, demanded)) {
                            assert_eq!(last, (actual, demanded));
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn ordinary_tautology_needs_an_eligible_address_even_when_dns_already_ran() {
    use RuleCondition::{And, Ip, KnownIp, Not, Or};
    let net = "192.0.2.80/32".parse().unwrap();
    let a = KnownIp(vec![net]);
    let q = Ip(vec![net]);
    let target = Address::Domain("probe.invalid".into());
    let mut ctx = RouteContext::new(&target);
    let retained = "192.0.2.80".parse().unwrap();
    ctx.retained_ip = Some(retained);
    for (condition, needs_address) in [
        (a.clone(), false),
        (And(vec![a, Or(vec![q.clone(), Not(Box::new(q))])]), true),
    ] {
        let router = RuleSet::new(
            vec![Rule {
                condition,
                action: RouteAction::Direct,
                mode: RouteMode::Flow,
            }],
            RouteAction::Reject,
        );
        let mut demanded = false;
        router.decide_trace_with_visibility(ctx, &[], &mut demanded);
        assert_eq!(demanded, needs_address);
        for answer in [retained, "10.1.2.3".parse().unwrap()] {
            let direct =
                router.decide_with_context_and_resolved_ips(ctx, &[answer]) == RouteAction::Direct;
            assert_eq!(direct, !needs_address || answer == retained);
        }
    }
}

#[test]
fn retained_only_candidate_has_no_ordinary_positive_or_negative_evidence() {
    use RuleCondition::{And, Domain, KnownIp, Not, Or};
    let (compiled, _) = RuleSetCompiler
        .compile(MatcherRuleSet::new(vec![MatcherRule::Ipv4Cidr(
            "10.0.0.0/8".parse().unwrap(),
        )]))
        .unwrap();
    let domain = Address::Domain("probe.invalid".into());
    let mut context = RouteContext::new(&domain);
    context.retained_ip = Some("192.0.2.80".parse().unwrap());
    let ips = ["10.1.2.3".parse().unwrap()];
    let known = KnownIp(vec!["192.0.2.80/32".parse().unwrap()]);
    let dead = And(vec![Domain(vec!["other.invalid".into()]), known.clone()]);
    for ordinary in [
        RuleCondition::Ip(vec!["10.0.0.0/8".parse().unwrap()]),
        RuleCondition::GeoIp(vec!["US".into()]),
        RuleCondition::RuleSet(RuleSetMatcher::new("private", Arc::new(compiled))),
    ] {
        let negative = Not(Box::new(ordinary.clone()));
        let skipped = KnownIp(vec!["203.0.113.7/32".parse().unwrap()]);
        let impossible = And(vec![ordinary.clone(), negative.clone(), skipped]);
        let unreachable = And(vec![Domain(vec!["other.invalid".into()]), ordinary.clone()]);
        for (condition, opened) in [(unreachable, false), (ordinary.clone(), true)] {
            let router = RuleSet::with_geoip(
                vec![Rule {
                    condition,
                    action: RouteAction::Direct,
                    mode: RouteMode::Flow,
                }],
                RouteAction::Reject,
                country_db(),
            );
            let mut visible = false;
            router.decide_trace_with_visibility(context, &[], &mut visible);
            assert_eq!(visible, opened);
        }
        for (condition, expected, opens) in [
            (
                And(vec![Not(Box::new(impossible)), known.clone()]),
                RouteAction::Reject,
                true,
            ),
            (
                Or(vec![negative.clone(), dead.clone()]),
                RouteAction::Reject,
                true,
            ),
            (
                And(vec![known.clone(), negative.clone()]),
                RouteAction::Reject,
                true,
            ),
            (
                Or(vec![negative.clone(), known.clone()]),
                RouteAction::Reject,
                true,
            ),
            (
                Not(Box::new(And(vec![
                    ordinary.clone(),
                    Not(Box::new(known.clone())),
                ]))),
                RouteAction::Reject,
                true,
            ),
            // An independent alternative is still reachable on the same
            // answer, or on the retained IP before any lookup is required.
            (
                Or(vec![
                    negative.clone(),
                    KnownIp(vec!["10.1.2.3/32".parse().unwrap()]),
                ]),
                RouteAction::Direct,
                true,
            ),
            (
                Or(vec![known.clone(), ordinary]),
                RouteAction::Direct,
                false,
            ),
        ] {
            let router = RuleSet::with_geoip(
                vec![Rule {
                    condition,
                    action: RouteAction::Direct,
                    mode: RouteMode::Flow,
                }],
                RouteAction::Reject,
                country_db(),
            );
            assert_eq!(
                router.decide_with_context_and_resolved_ips(context, &ips),
                expected
            );
            for entry in [false, true] {
                let mut visible = entry;
                assert_eq!(
                    router
                        .decide_trace_with_visibility(context, &ips, &mut visible)
                        .action,
                    expected
                );
                assert_eq!(visible, entry || opens);
            }
        }
    }
}

#[test]
fn ip_rule_set_opens_visibility_only_for_later_no_resolve_conditions() {
    let (compiled, _) = RuleSetCompiler
        .compile(MatcherRuleSet::new(vec![MatcherRule::Ipv4Cidr(
            "192.0.2.0/24".parse().unwrap(),
        )]))
        .unwrap();
    let known = Rule {
        condition: RuleCondition::KnownIp(vec!["10.0.0.0/8".parse().unwrap()]),
        action: RouteAction::Reject,
        mode: RouteMode::Flow,
    };
    let ordinary = Rule {
        condition: RuleCondition::RuleSet(RuleSetMatcher::new("private", Arc::new(compiled))),
        action: RouteAction::Direct,
        mode: RouteMode::Auto,
    };
    let router = RuleSet::new(vec![known.clone(), ordinary, known], RouteAction::Direct);
    assert!(router.requires_resolved_ip());
    let domain = Address::Domain("probe.invalid".into());
    let context = RouteContext::new(&domain);
    let ips = ["203.0.113.1".parse().unwrap(), "10.1.2.3".parse().unwrap()];
    let trace = router.decide_trace_with_visibility(context, &ips, &mut false);
    assert_eq!(trace.action, RouteAction::Reject);
    assert_eq!(trace.matched_rule.unwrap().index, 2);
}

#[test]
fn known_rule_set_matches_existing_facts_without_opening_visibility() {
    let (mixed, _) = RuleSetCompiler
        .compile(MatcherRuleSet::new(vec![
            MatcherRule::DomainSuffix("blocked.invalid".into()),
            MatcherRule::Ipv4Cidr("10.0.0.0/8".parse().unwrap()),
        ]))
        .unwrap();
    let mixed = Arc::new(mixed);
    let marked = RuleSet::new(
        vec![Rule {
            condition: RuleCondition::KnownRuleSet(RuleSetMatcher::new("mixed", mixed.clone())),
            action: RouteAction::Reject,
            mode: RouteMode::Flow,
        }],
        RouteAction::Route("final".into()),
    );
    assert!(!marked.requires_resolved_ip());
    assert_eq!(
        marked.decide(&Address::Domain("api.blocked.invalid".into()), None),
        RouteAction::Reject
    );
    assert_eq!(
        marked.decide(&Address::Ipv4([10, 1, 2, 3]), None),
        RouteAction::Reject
    );

    let domain = Address::Domain("probe.invalid".into());
    let context = RouteContext::new(&domain);
    let ips = ["10.1.2.3".parse().unwrap()];
    let mut visible = false;
    let trace = marked.decide_trace_with_visibility(context, &ips, &mut visible);
    assert_eq!(trace.action, RouteAction::Route("final".into()));
    assert!(!visible);
    assert_eq!(
        marked.decide_with_context_and_resolved_ips(context, &ips),
        RouteAction::Reject
    );
    let mut retained = context;
    retained.retained_ip = Some("10.1.2.3".parse().unwrap());
    assert_eq!(
        marked.decide_with_context_and_resolved_ips(retained, &[]),
        RouteAction::Reject
    );

    let ordinary = RuleSet::new(
        vec![Rule {
            condition: RuleCondition::RuleSet(RuleSetMatcher::new("mixed", mixed)),
            action: RouteAction::Reject,
            mode: RouteMode::Flow,
        }],
        RouteAction::Route("final".into()),
    );
    assert!(ordinary.requires_resolved_ip());
    let mut visible = false;
    let trace = ordinary.decide_trace_with_visibility(context, &ips, &mut visible);
    assert_eq!(trace.action, RouteAction::Reject);
    assert!(visible);
}

#[test]
fn known_rule_set_preserves_rule_order_and_later_resolution() {
    let (mixed, _) = RuleSetCompiler
        .compile(MatcherRuleSet::new(vec![
            MatcherRule::DomainSuffix("blocked.invalid".into()),
            MatcherRule::Ipv4Cidr("10.0.0.0/8".parse().unwrap()),
        ]))
        .unwrap();
    let router = RuleSet::new(
        vec![
            Rule {
                condition: RuleCondition::KnownRuleSet(RuleSetMatcher::new(
                    "mixed",
                    Arc::new(mixed),
                )),
                action: RouteAction::Reject,
                mode: RouteMode::Flow,
            },
            Rule {
                condition: RuleCondition::Ip(vec!["10.0.0.0/8".parse().unwrap()]),
                action: RouteAction::Route("resolved".into()),
                mode: RouteMode::Auto,
            },
        ],
        RouteAction::Route("final".into()),
    );
    assert!(router.requires_resolved_ip());
    let domain = Address::Domain("probe.invalid".into());
    let context = RouteContext::new(&domain);
    let ips = ["10.1.2.3".parse().unwrap()];

    let mut visible = false;
    let trace = router.decide_trace_with_visibility(context, &ips, &mut visible);
    assert_eq!(trace.action, RouteAction::Route("resolved".into()));
    assert_eq!(trace.matched_rule.unwrap().index, 1);
    assert!(visible);

    let mut visible = true;
    let trace = router.decide_trace_with_visibility(context, &ips, &mut visible);
    assert_eq!(trace.action, RouteAction::Reject);
    assert_eq!(trace.matched_rule.unwrap().index, 0);
    assert!(visible);

    let blocked = Address::Domain("api.blocked.invalid".into());
    let mut visible = false;
    let trace =
        router.decide_trace_with_visibility(RouteContext::new(&blocked), &ips, &mut visible);
    assert_eq!(trace.action, RouteAction::Reject);
    assert_eq!(trace.matched_rule.unwrap().index, 0);
    assert!(!visible);

    let mut retained = context;
    retained.retained_ip = Some("10.1.2.3".parse().unwrap());
    let mut visible = false;
    let trace = router.decide_trace_with_visibility(retained, &[], &mut visible);
    assert_eq!(trace.action, RouteAction::Reject);
    assert_eq!(trace.matched_rule.unwrap().index, 0);
    assert!(!visible);
}

#[test]
fn known_rule_set_nested_short_circuit_matches_known_ip_semantics() {
    use RuleCondition::{And, Domain, Ip, KnownIp, Not, Or};
    let set = |tag: &str, cidr: &str| {
        let (compiled, _) = RuleSetCompiler
            .compile(MatcherRuleSet::new(vec![MatcherRule::Ipv4Cidr(
                cidr.parse().unwrap(),
            )]))
            .unwrap();
        RuleCondition::KnownRuleSet(RuleSetMatcher::new(tag, Arc::new(compiled)))
    };
    let a = "192.0.2.80/32";
    let b = "10.1.2.3/32";
    let not = |item| Not(Box::new(item));
    let conditions = |use_set: bool| {
        let a_leaf = if use_set {
            set("a", a)
        } else {
            KnownIp(vec![a.parse().unwrap()])
        };
        let b_leaf = if use_set {
            set("b", b)
        } else {
            KnownIp(vec![b.parse().unwrap()])
        };
        let r_b = Ip(vec![b.parse().unwrap()]);
        vec![
            And(vec![
                not(Domain(vec!["other.invalid".into()])),
                a_leaf.clone(),
            ]),
            Or(vec![Domain(vec!["probe.invalid".into()]), b_leaf.clone()]),
            And(vec![Domain(vec!["other.invalid".into()]), b_leaf.clone()]),
            not(Or(vec![not(a_leaf.clone()), not(r_b.clone())])),
            And(vec![
                not(Or(vec![not(a_leaf.clone()), not(r_b.clone())])),
                a_leaf.clone(),
            ]),
            Or(vec![not(r_b), a_leaf]),
        ]
    };
    let domain = Address::Domain("probe.invalid".into());
    let mut context = RouteContext::new(&domain);
    context.retained_ip = Some("192.0.2.80".parse().unwrap());
    let answers = ["10.1.2.3".parse().unwrap()];
    let mut compared = 0;
    for (ip_condition, set_condition) in conditions(false).into_iter().zip(conditions(true)) {
        let router = |condition| {
            RuleSet::new(
                vec![Rule {
                    condition,
                    action: RouteAction::Direct,
                    mode: RouteMode::Flow,
                }],
                RouteAction::Reject,
            )
        };
        let ip_router = router(ip_condition);
        let set_router = router(set_condition);
        for entry in [false, true] {
            for answers in [&[][..], &answers[..]] {
                let mut ip_visible = entry;
                let mut set_visible = entry;
                let ip_trace =
                    ip_router.decide_trace_with_visibility(context, answers, &mut ip_visible);
                let set_trace =
                    set_router.decide_trace_with_visibility(context, answers, &mut set_visible);
                assert_eq!(set_visible, ip_visible);
                assert_eq!(set_trace.action, ip_trace.action);
                compared += 1;
            }
        }
    }
    assert_eq!(compared, 24);

    // Nested short circuit does not visit a later marked leaf or open answers.
    let short = RuleSet::new(
        vec![Rule {
            condition: Or(vec![Domain(vec!["probe.invalid".into()]), set("b", b)]),
            action: RouteAction::Direct,
            mode: RouteMode::Flow,
        }],
        RouteAction::Reject,
    );
    let mut visible = false;
    let trace = short.decide_trace_with_visibility(context, &answers, &mut visible);
    assert_eq!(trace.action, RouteAction::Direct);
    assert!(!visible);
}

#[test]
fn routes_domain_suffix_to_reject() {
    let rules = vec![Rule {
        condition: RuleCondition::Domain(vec!["blocked.example".to_owned()]),
        action: RouteAction::Reject,
        mode: RouteMode::Auto,
    }];
    let ruleset = RuleSet::new(rules, RouteAction::Direct);

    let action = ruleset.decide(&Address::Domain("api.blocked.example".to_owned()), None);

    assert_eq!(action, RouteAction::Reject);
}

#[test]
fn borrowed_decision_reuses_ruleset_action() {
    let rules = vec![Rule {
        condition: RuleCondition::Domain(vec!["blocked.example".to_owned()]),
        action: RouteAction::Reject,
        mode: RouteMode::Auto,
    }];
    let ruleset = RuleSet::new(rules, RouteAction::Direct);

    let action = ruleset.decide_ref(&Address::Domain("api.blocked.example".to_owned()), None);

    assert_eq!(action, &RouteAction::Reject);
}

#[test]
fn route_condition_uses_zero_rule_matcher_and_reports_its_tag() {
    let (compiled, _) = RuleSetCompiler
        .compile(MatcherRuleSet::new(vec![
            MatcherRule::DomainSuffix("example.com".to_owned()),
            MatcherRule::Ipv4Cidr("10.0.0.0/8".parse().unwrap()),
        ]))
        .expect("compile matcher set");
    let ruleset = RuleSet::new(
        vec![Rule {
            condition: RuleCondition::RuleSet(RuleSetMatcher::new("private", Arc::new(compiled))),
            action: RouteAction::Reject,
            mode: RouteMode::Auto,
        }],
        RouteAction::Direct,
    );

    assert_eq!(
        ruleset.decide(&Address::Domain("api.Example.COM".to_owned()), None),
        RouteAction::Reject
    );
    assert_eq!(
        ruleset.decide(&Address::Ipv4([10, 2, 3, 4]), None),
        RouteAction::Reject
    );

    let trace = ruleset.decide_trace(&Address::Domain("api.example.com".to_owned()), None);
    assert_eq!(
        trace.matched_rule.expect("matched rule").condition,
        "rule_set: private"
    );
}

#[test]
fn unresolved_domain_can_be_rechecked_against_resolved_ip_rules() {
    let ruleset = RuleSet::new(
        vec![Rule {
            condition: RuleCondition::Ip(vec!["10.0.0.0/8".parse().unwrap()]),
            action: RouteAction::Direct,
            mode: RouteMode::Auto,
        }],
        RouteAction::Route("proxy".to_owned()),
    );
    let address = Address::Domain("domestic.example".to_owned());
    let context = RouteContext::new(&address);

    assert_eq!(
        ruleset.decide_with_context(context),
        RouteAction::Route("proxy".to_owned())
    );
    assert_eq!(
        ruleset.decide_with_context_and_resolved_ips(
            context,
            &[
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
                IpAddr::V4(Ipv4Addr::new(10, 2, 3, 4)),
            ],
        ),
        RouteAction::Direct
    );
}

#[test]
fn rule_set_query_keeps_domain_and_resolved_ip_facts_together() {
    let (compiled, _) = RuleSetCompiler
        .compile(MatcherRuleSet::new(vec![
            MatcherRule::DomainSuffix("private.example".to_owned()),
            MatcherRule::Ipv4Cidr("10.0.0.0/8".parse().unwrap()),
        ]))
        .expect("compile matcher set");
    let ruleset = RuleSet::new(
        vec![Rule {
            condition: RuleCondition::RuleSet(RuleSetMatcher::new("private", Arc::new(compiled))),
            action: RouteAction::Direct,
            mode: RouteMode::Auto,
        }],
        RouteAction::Route("proxy".to_owned()),
    );
    let address = Address::Domain("unlisted.example".to_owned());

    let trace = ruleset.decide_trace_with_context_and_resolved_ips(
        RouteContext::new(&address),
        &[IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))],
    );

    assert_eq!(trace.action, RouteAction::Direct);
    assert_eq!(trace.matched_rule.expect("matched IP rule").index, 0);
}

#[test]
fn and_conditions_use_one_resolved_ip_at_a_time() {
    let ruleset = RuleSet::new(
        vec![Rule {
            condition: RuleCondition::And(vec![
                RuleCondition::Ip(vec!["10.0.0.0/8".parse().unwrap()]),
                RuleCondition::Ip(vec!["192.168.0.0/16".parse().unwrap()]),
            ]),
            action: RouteAction::Direct,
            mode: RouteMode::Auto,
        }],
        RouteAction::Route("proxy".to_owned()),
    );
    let address = Address::Domain("multi-address.example".to_owned());

    assert_eq!(
        ruleset.decide_with_context_and_resolved_ips(
            RouteContext::new(&address),
            &[
                IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)),
            ],
        ),
        RouteAction::Route("proxy".to_owned())
    );
}

#[test]
fn rich_session_conditions_match_port_source_network_protocol_process_user_and_not() {
    use zero_router::PortRange;

    let ruleset = RuleSet::new(
        vec![
            Rule {
                condition: RuleCondition::ProcessName(vec!["qbittorrent.exe".to_owned()]),
                action: RouteAction::Direct,
                mode: RouteMode::Auto,
            },
            Rule {
                condition: RuleCondition::ProcessPath(vec![
                    "C:\\Program Files\\Games\\*".to_owned()
                ]),
                action: RouteAction::Direct,
                mode: RouteMode::Auto,
            },
            Rule {
                condition: RuleCondition::Protocol(vec!["bittorrent".to_owned()]),
                action: RouteAction::Reject,
                mode: RouteMode::Auto,
            },
            Rule {
                condition: RuleCondition::And(vec![
                    RuleCondition::Network(vec!["udp".to_owned()]),
                    RuleCondition::Port(vec![PortRange::single(443).unwrap()]),
                ]),
                action: RouteAction::Reject,
                mode: RouteMode::Auto,
            },
            Rule {
                condition: RuleCondition::And(vec![
                    RuleCondition::SourceIp(vec!["192.168.10.0/24".parse().unwrap()]),
                    RuleCondition::SourcePort(vec![PortRange::new(10_000, 20_000).unwrap()]),
                    RuleCondition::Not(Box::new(RuleCondition::User(vec!["vip".to_owned()]))),
                ]),
                action: RouteAction::Route("lan-proxy".to_owned()),
                mode: RouteMode::Auto,
            },
        ],
        RouteAction::Route("default".to_owned()),
    );
    let addr = Address::Domain("example.com".to_owned());

    assert_eq!(
        ruleset.decide_with_context(
            RouteContext::new(&addr).with_process_name(Some("qBittorrent.exe"))
        ),
        RouteAction::Direct
    );
    assert_eq!(
        ruleset.decide_with_context(
            RouteContext::new(&addr)
                .with_process_path(Some("C:/Program Files/Games/Steam/game.exe"))
        ),
        RouteAction::Direct
    );
    assert_eq!(
        ruleset.decide_with_context(RouteContext::new(&addr).with_protocol(Some("BitTorrent"))),
        RouteAction::Reject
    );
    assert_eq!(
        ruleset.decide_with_context(
            RouteContext::new(&addr)
                .with_network(Some("udp"))
                .with_port(Some(443))
        ),
        RouteAction::Reject
    );
    assert_eq!(
        ruleset.decide_with_context(
            RouteContext::new(&addr)
                .with_source_ip(Some("192.168.10.42".parse().unwrap()))
                .with_source_port(Some(15_000))
                .with_user(Some("guest"))
        ),
        RouteAction::Route("lan-proxy".to_owned())
    );
    assert_eq!(
        ruleset.decide_with_context(
            RouteContext::new(&addr)
                .with_source_ip(Some("192.168.10.42".parse().unwrap()))
                .with_source_port(Some(15_000))
                .with_user(Some("vip"))
        ),
        RouteAction::Route("default".to_owned())
    );
}

#[test]
fn domain_only_rules_do_not_request_dns_backed_route_facts() {
    let (compiled, _) = RuleSetCompiler
        .compile(MatcherRuleSet::new(vec![MatcherRule::DomainSuffix(
            "example.com".to_owned(),
        )]))
        .expect("compile domain matcher set");
    let ruleset = RuleSet::new(
        vec![Rule {
            condition: RuleCondition::RuleSet(RuleSetMatcher::new("domains", Arc::new(compiled))),
            action: RouteAction::Direct,
            mode: RouteMode::Auto,
        }],
        RouteAction::Route("proxy".to_owned()),
    );

    assert!(!ruleset.requires_resolved_ip());
}

#[test]
fn domain_encoded_strict_ip_literals_match_ipv4_and_ipv6_cidr_and_ruleset_rules() {
    let (compiled_cidr, _) = RuleSetCompiler
        .compile(MatcherRuleSet::new(vec![MatcherRule::Ipv4Cidr(
            "10.20.0.0/16".parse().unwrap(),
        )]))
        .expect("compile cidr matcher set");

    let ruleset = RuleSet::new(
        vec![
            Rule {
                condition: RuleCondition::Ip(vec!["16.10.1.1/32".parse().unwrap()]),
                action: RouteAction::Route("exact-32".to_owned()),
                mode: RouteMode::Auto,
            },
            Rule {
                condition: RuleCondition::Ip(vec!["16.0.0.0/8".parse().unwrap()]),
                action: RouteAction::Route("slash-8".to_owned()),
                mode: RouteMode::Auto,
            },
            Rule {
                condition: RuleCondition::Ip(vec!["2001:db8:abcd::/48".parse().unwrap()]),
                action: RouteAction::Route("ipv6-48".to_owned()),
                mode: RouteMode::Auto,
            },
            Rule {
                condition: RuleCondition::RuleSet(RuleSetMatcher::new(
                    "private-cidr",
                    Arc::new(compiled_cidr),
                )),
                action: RouteAction::Route("ruleset-cidr".to_owned()),
                mode: RouteMode::Auto,
            },
            Rule {
                condition: RuleCondition::Domain(vec!["example.com".to_owned()]),
                action: RouteAction::Route("domain-rule".to_owned()),
                mode: RouteMode::Auto,
            },
        ],
        RouteAction::Route("default".to_owned()),
    );

    // Exact /32 match: Address::Ipv4 and Address::Domain("16.10.1.1") must agree.
    assert_eq!(
        ruleset.decide(&Address::Ipv4([16, 10, 1, 1]), None),
        RouteAction::Route("exact-32".to_owned())
    );
    assert_eq!(
        ruleset.decide(&Address::Domain("16.10.1.1".to_owned()), None),
        RouteAction::Route("exact-32".to_owned())
    );

    // /8 match: Address::Ipv4 and Address::Domain("16.20.30.40") must agree.
    assert_eq!(
        ruleset.decide(&Address::Ipv4([16, 20, 30, 40]), None),
        RouteAction::Route("slash-8".to_owned())
    );
    assert_eq!(
        ruleset.decide(&Address::Domain("16.20.30.40".to_owned()), None),
        RouteAction::Route("slash-8".to_owned())
    );

    // IPv6 bare and bracketed literals match IPv6 CIDR.
    assert_eq!(
        ruleset.decide(&Address::Domain("2001:db8:abcd::1".to_owned()), None),
        RouteAction::Route("ipv6-48".to_owned())
    );
    assert_eq!(
        ruleset.decide(&Address::Domain("[2001:db8:abcd::1]".to_owned()), None),
        RouteAction::Route("ipv6-48".to_owned())
    );

    // RuleSet IP-CIDR matches domain-encoded IPv4 literal too.
    assert_eq!(
        ruleset.decide(&Address::Domain("10.20.30.40".to_owned()), None),
        RouteAction::Route("ruleset-cidr".to_owned())
    );

    // Ambiguous/malformed strings must NOT falsely match IP CIDR rules.
    for non_ip in [
        "016.10.1.1",
        "16.10.1.1.",
        "16.10.1",
        "[16.10.1.1]",
        "16.10.1.1.example.org",
    ] {
        assert_eq!(
            ruleset.decide(&Address::Domain(non_ip.to_owned()), None),
            RouteAction::Route("default".to_owned()),
            "malformed/ambiguous `{non_ip}` must not match IP CIDR"
        );
    }

    // Ordinary domain rules remain intact.
    assert_eq!(
        ruleset.decide(&Address::Domain("api.example.com".to_owned()), None),
        RouteAction::Route("domain-rule".to_owned())
    );
}
