use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use zero_core::Address;
use zero_router::{
    RouteAction, RouteContext, RouteMode, Rule, RuleCondition, RuleSet, RuleSetMatcher,
};
use zero_rule::{Rule as MatcherRule, RuleSet as MatcherRuleSet, RuleSetCompiler};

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

#[test]
fn matches_principal_exact_prefix_and_spiffe_trust_domain_for_zero_trust_microsegmentation() {
    let ruleset = RuleSet::new(
        vec![
            Rule {
                condition: RuleCondition::And(vec![
                    RuleCondition::Principal(vec![
                        "spiffe://prod.internal/ns/payments/*".to_owned()
                    ]),
                    RuleCondition::Ip(vec!["10.20.0.0/16".parse().unwrap()]),
                ]),
                action: RouteAction::Route("payments-egress".to_owned()),
                mode: RouteMode::Auto,
            },
            Rule {
                condition: RuleCondition::Principal(vec!["alice@corp.example".to_owned()]),
                action: RouteAction::Route("corp-egress".to_owned()),
                mode: RouteMode::Auto,
            },
            Rule {
                condition: RuleCondition::SpiffeTrustDomain(vec!["prod.internal".to_owned()]),
                action: RouteAction::Direct,
                mode: RouteMode::Auto,
            },
        ],
        RouteAction::Reject,
    );

    let db_addr = Address::Ipv4([10, 20, 1, 5]);
    let other_addr = Address::Ipv4([10, 99, 1, 5]);

    // Segment-boundary prefix match allows payments workload to payments DB CIDR.
    assert_eq!(
        ruleset.decide_with_context(
            RouteContext::new(&db_addr)
                .with_principal(Some("spiffe://prod.internal/ns/payments/sa/checkout"))
        ),
        RouteAction::Route("payments-egress".to_owned())
    );

    // Prefix boundary prevents `payments/*` from matching `payroll/*`; falls through to trust domain.
    assert_eq!(
        ruleset.decide_with_context(
            RouteContext::new(&db_addr)
                .with_principal(Some("spiffe://prod.internal/ns/payroll/sa/worker"))
        ),
        RouteAction::Direct
    );

    // Exact non-SPIFFE principal matches cleanly and does not trigger SPIFFE trust-domain rules.
    assert_eq!(
        ruleset.decide_with_context(
            RouteContext::new(&other_addr).with_principal(Some("alice@corp.example"))
        ),
        RouteAction::Route("corp-egress".to_owned())
    );

    // Untrusted domain / unauthenticated traffic fails closed to final Reject.
    assert_eq!(
        ruleset.decide_with_context(
            RouteContext::new(&db_addr)
                .with_principal(Some("spiffe://staging.internal/ns/payments/sa/checkout"))
        ),
        RouteAction::Reject
    );
    assert_eq!(
        ruleset.decide_with_context(
            RouteContext::new(&db_addr).with_principal(Some("spiffe://prod.internal/"))
        ),
        RouteAction::Reject
    );
    assert_eq!(
        ruleset.decide_with_context(RouteContext::new(&db_addr)),
        RouteAction::Reject
    );

    // Fallback: callers setting only `with_user` still evaluate principal/SPIFFE conditions.
    assert_eq!(
        ruleset.decide_with_context(
            RouteContext::new(&db_addr).with_user(Some("spiffe://PROD.INTERNAL/ns/edge/sa/gw"))
        ),
        RouteAction::Direct
    );
}

#[test]
fn matches_source_mac_and_tracks_on_demand_requirement() {
    let tv_mac = zero_core::MacAddress::parse("AA:BB:CC:DD:EE:01").expect("colon MAC");
    let console_mac = zero_core::MacAddress::parse("aa-bb-cc-dd-ee-02").expect("dash MAC");
    assert_eq!(tv_mac.to_string(), "aa:bb:cc:dd:ee:01");
    assert_eq!(console_mac.to_string(), "aa:bb:cc:dd:ee:02");
    assert!(zero_core::MacAddress::parse("aa:bb-cc:dd:ee:01").is_none());
    assert!(zero_core::MacAddress::parse("zz:bb:cc:dd:ee:01").is_none());

    let plain = RuleSet::new(
        vec![Rule {
            condition: RuleCondition::Domain(vec!["example.com".to_owned()]),
            action: RouteAction::Direct,
            mode: RouteMode::Auto,
        }],
        RouteAction::Reject,
    );
    assert!(!plain.requires_source_mac());

    let ruleset = RuleSet::new(
        vec![Rule {
            condition: RuleCondition::And(vec![
                RuleCondition::SourceMac(vec![tv_mac, console_mac]),
                RuleCondition::Not(Box::new(RuleCondition::Ip(vec!["192.168.0.0/16"
                    .parse()
                    .unwrap()]))),
            ]),
            action: RouteAction::Route("lan-media".to_owned()),
            mode: RouteMode::Auto,
        }],
        RouteAction::Direct,
    );
    assert!(ruleset.requires_source_mac());

    let dst = Address::Ipv4([1, 1, 1, 1]);
    let trace =
        ruleset.decide_trace_with_context(RouteContext::new(&dst).with_source_mac(Some(tv_mac)));
    assert_eq!(trace.action, RouteAction::Route("lan-media".to_owned()));
    assert!(trace
        .matched_rule
        .as_ref()
        .is_some_and(|m| m.condition.contains("source_mac: aa:bb:cc:dd:ee:01")));

    let other_mac = zero_core::MacAddress::parse("11:22:33:44:55:66").unwrap();
    assert_eq!(
        ruleset.decide_with_context(RouteContext::new(&dst).with_source_mac(Some(other_mac))),
        RouteAction::Direct
    );
    assert_eq!(
        ruleset.decide_with_context(RouteContext::new(&dst)),
        RouteAction::Direct
    );
}

#[test]
fn matches_process_path_regex_and_process_uid_and_flags_flow_context() {
    let ip_only = RuleSet::new(
        vec![Rule {
            condition: RuleCondition::Ip(vec!["10.0.0.0/8".parse().unwrap()]),
            action: RouteAction::Direct,
            mode: RouteMode::Auto,
        }],
        RouteAction::Reject,
    );
    assert!(!ip_only.requires_process_info());
    assert!(!ip_only.requires_flow_context());

    let ruleset = RuleSet::new(
        vec![
            Rule {
                condition: RuleCondition::ProcessPathRegex(vec![zero_router::CompiledRegex::new(
                    r"(?i)^C:/Program Files/Games/.*\.exe$".to_owned(),
                )
                .unwrap()]),
                action: RouteAction::Route("gaming".to_owned()),
                mode: RouteMode::Auto,
            },
            Rule {
                condition: RuleCondition::ProcessUid(vec![1000, 10042]),
                action: RouteAction::Route("work-profile".to_owned()),
                mode: RouteMode::Auto,
            },
        ],
        RouteAction::Direct,
    );
    assert!(ruleset.requires_process_info());
    assert!(ruleset.requires_flow_context());

    let dst = Address::Ipv4([1, 1, 1, 1]);
    // Windows backslash path still matches forward-slash regex via normalized fallback.
    let game_trace = ruleset.decide_trace_with_context(
        RouteContext::new(&dst)
            .with_process_path(Some(r"C:\Program Files\Games\Launcher\game.exe")),
    );
    assert_eq!(game_trace.action, RouteAction::Route("gaming".to_owned()));
    assert!(game_trace
        .matched_rule
        .as_ref()
        .is_some_and(|m| m.condition.contains("process_path_regex:")));

    // UID matches cleanly (e.g., Linux/macOS/Android app UID).
    let uid_trace =
        ruleset.decide_trace_with_context(RouteContext::new(&dst).with_process_uid(Some(10042)));
    assert_eq!(
        uid_trace.action,
        RouteAction::Route("work-profile".to_owned())
    );
    assert!(uid_trace
        .matched_rule
        .as_ref()
        .is_some_and(|m| m.condition.contains("process_uid: 1000, 10042")));

    // Non-matching UID falls through to Direct.
    assert_eq!(
        ruleset.decide_with_context(RouteContext::new(&dst).with_process_uid(Some(0))),
        RouteAction::Direct
    );
}

#[test]
fn matches_domain_exact_ip_version_private_ip_and_zero_alloc_helpers() {
    let ruleset = RuleSet::new(
        vec![
            Rule {
                condition: RuleCondition::DomainExact(vec!["login.example.com".to_owned()]),
                action: RouteAction::Route("auth-proxy".to_owned()),
                mode: RouteMode::Auto,
            },
            Rule {
                condition: RuleCondition::IpIsPrivate(true),
                action: RouteAction::Direct,
                mode: RouteMode::Auto,
            },
            Rule {
                condition: RuleCondition::And(vec![
                    RuleCondition::SourceIpIsPrivate(true),
                    RuleCondition::IpVersion(vec![6]),
                ]),
                action: RouteAction::Route("lan-v6".to_owned()),
                mode: RouteMode::Auto,
            },
            Rule {
                condition: RuleCondition::IpVersion(vec![4]),
                action: RouteAction::Route("v4-out".to_owned()),
                mode: RouteMode::Auto,
            },
        ],
        RouteAction::Reject,
    );
    assert!(ruleset.requires_resolved_ip());
    assert!(ruleset.requires_flow_context());

    // Exact domain matches exact (case-insensitive / trailing dot) but NOT subdomains.
    assert_eq!(
        ruleset.decide(&Address::Domain("LOGIN.EXAMPLE.COM.".to_owned()), None),
        RouteAction::Route("auth-proxy".to_owned())
    );
    assert_eq!(
        ruleset.decide(&Address::Domain("sub.login.example.com".to_owned()), None),
        RouteAction::Reject
    );

    // Private / reserved destination IPs (RFC1918, CGNAT, ULA, IPv4-mapped private) go Direct.
    for private_ip in [
        Address::Ipv4([10, 0, 0, 1]),
        Address::Ipv4([100, 64, 1, 2]),
        Address::Ipv4([172, 16, 5, 1]),
        Address::Ipv4([192, 168, 1, 1]),
        Address::Ipv4([198, 18, 0, 10]),
        Address::Ipv6(
            "fd12:3456:789a::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        ),
        Address::Ipv6(
            "::ffff:192.168.1.10"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        ),
    ] {
        assert_eq!(
            ruleset.decide(&private_ip, None),
            RouteAction::Direct,
            "expected private IP {private_ip:?} to match IpIsPrivate(true)"
        );
    }

    // Public IPv6 from a private LAN client hits `lan-v6`; from public source falls to Reject.
    let public_v6 = Address::Ipv6(
        "2606:4700:4700::1111"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    assert_eq!(
        ruleset.decide_with_context(
            RouteContext::new(&public_v6).with_source_ip(Some("192.168.10.20".parse().unwrap()))
        ),
        RouteAction::Route("lan-v6".to_owned())
    );
    assert_eq!(
        ruleset.decide_with_context(
            RouteContext::new(&public_v6).with_source_ip(Some("8.8.8.8".parse().unwrap()))
        ),
        RouteAction::Reject
    );

    // Resolved domain IPv4 matches IpVersion([4]).
    let domain = Address::Domain("public.example.org".to_owned());
    assert_eq!(
        ruleset.decide_with_context_and_resolved_ips(
            RouteContext::new(&domain),
            &["1.1.1.1".parse().unwrap()]
        ),
        RouteAction::Route("v4-out".to_owned())
    );

    // ASN and SourceGeoIp fail closed when DB is not attached, and report accurate requirements.
    let asn_only = RuleSet::new(
        vec![Rule {
            condition: RuleCondition::Asn(vec![13335]),
            action: RouteAction::Direct,
            mode: RouteMode::Auto,
        }],
        RouteAction::Reject,
    );
    assert!(asn_only.requires_resolved_ip());
    assert!(!asn_only.requires_flow_context());
    assert_eq!(
        asn_only.decide(&Address::Ipv4([1, 1, 1, 1]), None),
        RouteAction::Reject
    );
}
