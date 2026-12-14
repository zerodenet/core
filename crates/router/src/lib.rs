use std::net::IpAddr;
use std::sync::Arc;

use zero_core::{Address, MacAddress};

mod condition;
mod matcher;
mod rule_set;

pub use condition::{condition_describe, CompiledRegex, PortRange, RuleCondition};
pub use rule_set::RuleSetMatcher;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RouteMode {
    #[default]
    Auto,
    Packet,
    Flow,
    /// L4 flow conversion for TCP/UDP, explicit Packet source translation for Echo.
    Translate,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum RouteAction {
    Route(String),
    #[default]
    Direct,
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub condition: RuleCondition,
    pub action: RouteAction,
    pub mode: RouteMode,
}

#[derive(Clone)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
    pub final_action: RouteAction,
    pub final_mode: RouteMode,
    pub geoip_db: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
    pub asn_db: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
}

impl std::fmt::Debug for RuleSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuleSet")
            .field("rules", &self.rules)
            .field("final_action", &self.final_action)
            .field("final_mode", &self.final_mode)
            .field("geoip_db", &self.geoip_db.is_some())
            .field("asn_db", &self.asn_db.is_some())
            .finish()
    }
}

impl RuleSet {
    pub fn new(rules: Vec<Rule>, final_action: RouteAction) -> Self {
        Self {
            rules,
            final_action,
            final_mode: RouteMode::Auto,
            geoip_db: None,
            asn_db: None,
        }
    }

    pub fn with_geoip(
        rules: Vec<Rule>,
        final_action: RouteAction,
        db: Arc<maxminddb::Reader<Vec<u8>>>,
    ) -> Self {
        Self {
            rules,
            final_action,
            final_mode: RouteMode::Auto,
            geoip_db: Some(db),
            asn_db: None,
        }
    }

    pub fn with_asn_db(mut self, db: Arc<maxminddb::Reader<Vec<u8>>>) -> Self {
        self.asn_db = Some(db);
        self
    }

    fn find_matching_rule<'a>(
        &'a self,
        context: RouteContext<'_>,
        resolved_ips: &[IpAddr],
    ) -> Option<(usize, &'a Rule)> {
        let normalized_address = match context.address {
            Address::Domain(_) => context.address.as_ip_literal().map(Address::from_ip),
            _ => None,
        };
        let context = match normalized_address.as_ref() {
            Some(address) => RouteContext { address, ..context },
            None => context,
        };
        let geoip_db = self.geoip_db.as_deref();
        let asn_db = self.asn_db.as_deref();

        // Zero-allocation fast path when no rule references an external `rule_set` matcher.
        if !self
            .rules
            .iter()
            .any(|rule| condition::uses_rule_set(&rule.condition))
        {
            return self.rules.iter().enumerate().find(|(_, rule)| {
                if resolved_ips.is_empty() || !matches!(context.address, Address::Domain(_)) {
                    condition::condition_matches(
                        &rule.condition,
                        context,
                        geoip_db,
                        asn_db,
                        None,
                        None,
                    )
                } else {
                    resolved_ips.iter().any(|&ip| {
                        condition::condition_matches(
                            &rule.condition,
                            context,
                            geoip_db,
                            asn_db,
                            None,
                            Some(ip),
                        )
                    })
                }
            });
        }

        let route_queries = condition::prepare_route_queries(context.address, resolved_ips);
        self.rules.iter().enumerate().find(|(_, rule)| {
            route_queries.iter().any(|query| {
                condition::condition_matches(
                    &rule.condition,
                    context,
                    geoip_db,
                    asn_db,
                    query.rule_query(),
                    query.resolved_ip(),
                )
            })
        })
    }

    pub fn decide_ref(&self, address: &Address, sni: Option<&str>) -> &RouteAction {
        self.decide_ref_with_context(RouteContext::new(address).with_sni(sni))
    }

    pub fn decide_ref_with_context(&self, context: RouteContext<'_>) -> &RouteAction {
        self.decide_ref_with_context_and_resolved_ips(context, &[])
    }

    pub fn decide_ref_with_context_and_resolved_ips(
        &self,
        context: RouteContext<'_>,
        resolved_ips: &[IpAddr],
    ) -> &RouteAction {
        self.find_matching_rule(context, resolved_ips)
            .map(|(_, rule)| &rule.action)
            .unwrap_or(&self.final_action)
    }

    pub fn decide(&self, address: &Address, sni: Option<&str>) -> RouteAction {
        self.decide_ref(address, sni).clone()
    }

    pub fn decide_with_context(&self, context: RouteContext<'_>) -> RouteAction {
        self.decide_ref_with_context(context).clone()
    }

    pub fn decide_with_context_and_resolved_ips(
        &self,
        context: RouteContext<'_>,
        resolved_ips: &[IpAddr],
    ) -> RouteAction {
        self.decide_ref_with_context_and_resolved_ips(context, resolved_ips)
            .clone()
    }

    /// Like [`decide`](Self::decide) but also returns which rule matched
    /// (index + condition summary), for `diagnostics.trace_route`.
    /// `matched_rule` is `None` when the decision came from `final_action`.
    pub fn decide_trace(&self, address: &Address, sni: Option<&str>) -> RouteDecision {
        self.decide_trace_with_context(RouteContext::new(address).with_sni(sni))
    }

    pub fn decide_trace_with_context(&self, context: RouteContext<'_>) -> RouteDecision {
        self.decide_trace_with_context_and_resolved_ips(context, &[])
    }

    pub fn decide_trace_with_context_and_resolved_ips(
        &self,
        context: RouteContext<'_>,
        resolved_ips: &[IpAddr],
    ) -> RouteDecision {
        if let Some((index, rule)) = self.find_matching_rule(context, resolved_ips) {
            RouteDecision {
                action: rule.action.clone(),
                mode: rule.mode,
                matched_rule: Some(MatchedRule {
                    index,
                    condition: condition_describe(&rule.condition),
                }),
            }
        } else {
            RouteDecision {
                action: self.final_action.clone(),
                mode: self.final_mode,
                matched_rule: None,
            }
        }
    }

    pub fn requires_resolved_ip(&self) -> bool {
        self.rules
            .iter()
            .any(|rule| condition::requires_resolved_ip(&rule.condition))
    }

    /// Returns true if any rule in this set matches on client L2 MAC address.
    pub fn requires_source_mac(&self) -> bool {
        self.rules
            .iter()
            .any(|rule| condition::requires_source_mac(&rule.condition))
    }

    /// Returns true if any rule in this set matches on local process metadata.
    pub fn requires_process_info(&self) -> bool {
        self.rules
            .iter()
            .any(|rule| condition::requires_process_info(&rule.condition))
    }

    /// Returns true if any rule requires L4/session/endpoint/process/MAC context
    /// beyond destination IP + inbound tag (meaning raw-IP packet fast-path must
    /// defer TCP/UDP traffic to L4 Flow routing).
    pub fn requires_flow_context(&self) -> bool {
        self.rules
            .iter()
            .any(|rule| condition::requires_flow_context(&rule.condition))
    }
}

/// The rule that produced a routing decision (for `diagnostics.trace_route`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedRule {
    /// 0-based index into `RuleSet::rules`.
    pub index: usize,
    /// Human-readable condition summary (see [`condition_describe`]).
    pub condition: String,
}

/// A routing decision plus the rule that produced it (if any).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDecision {
    pub action: RouteAction,
    pub mode: RouteMode,
    /// `None` when the decision came from `final_action` (no rule matched).
    pub matched_rule: Option<MatchedRule>,
}

#[derive(Debug, Clone, Copy)]
pub struct RouteContext<'a> {
    pub address: &'a Address,
    pub sni: Option<&'a str>,
    pub inbound_tag: Option<&'a str>,
    pub port: Option<u16>,
    pub source_ip: Option<IpAddr>,
    pub source_port: Option<u16>,
    pub source_mac: Option<MacAddress>,
    pub network: Option<&'a str>,
    pub protocol: Option<&'a str>,
    pub process_name: Option<&'a str>,
    pub process_path: Option<&'a str>,
    pub process_uid: Option<u32>,
    pub user: Option<&'a str>,
    pub principal: Option<&'a str>,
}

impl<'a> RouteContext<'a> {
    pub const fn new(address: &'a Address) -> Self {
        Self {
            address,
            sni: None,
            inbound_tag: None,
            port: None,
            source_ip: None,
            source_port: None,
            source_mac: None,
            network: None,
            protocol: None,
            process_name: None,
            process_path: None,
            process_uid: None,
            user: None,
            principal: None,
        }
    }

    pub const fn with_sni(mut self, sni: Option<&'a str>) -> Self {
        self.sni = sni;
        self
    }

    pub const fn with_inbound_tag(mut self, inbound_tag: Option<&'a str>) -> Self {
        self.inbound_tag = inbound_tag;
        self
    }

    pub const fn with_port(mut self, port: Option<u16>) -> Self {
        self.port = port;
        self
    }

    pub const fn with_source_ip(mut self, source_ip: Option<IpAddr>) -> Self {
        self.source_ip = source_ip;
        self
    }

    pub const fn with_source_port(mut self, source_port: Option<u16>) -> Self {
        self.source_port = source_port;
        self
    }

    pub const fn with_source_mac(mut self, source_mac: Option<MacAddress>) -> Self {
        self.source_mac = source_mac;
        self
    }

    pub const fn with_network(mut self, network: Option<&'a str>) -> Self {
        self.network = network;
        self
    }

    pub const fn with_protocol(mut self, protocol: Option<&'a str>) -> Self {
        self.protocol = protocol;
        self
    }

    pub const fn with_process_name(mut self, process_name: Option<&'a str>) -> Self {
        self.process_name = process_name;
        self
    }

    pub const fn with_process_path(mut self, process_path: Option<&'a str>) -> Self {
        self.process_path = process_path;
        self
    }

    pub const fn with_process_uid(mut self, process_uid: Option<u32>) -> Self {
        self.process_uid = process_uid;
        self
    }

    pub const fn with_user(mut self, user: Option<&'a str>) -> Self {
        self.user = user;
        self
    }

    pub const fn with_principal(mut self, principal: Option<&'a str>) -> Self {
        self.principal = principal;
        self
    }
}

/// Result of dispatching a domain through [`DomainDispatcher::select_trace`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainDispatchMatch<'a, T> {
    pub target: &'a T,
    pub matched_rule_index: Option<usize>,
}

/// Ordered, first-match-wins dispatch over the shared domain condition model.
///
/// DNS uses this to select one named resolver without inheriting traffic-route
/// action semantics or maintaining a second wildcard matcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainDispatcher<T> {
    rules: Vec<(RuleCondition, T)>,
    default: T,
}

impl<T> DomainDispatcher<T> {
    pub fn new(rules: Vec<(RuleCondition, T)>, default: T) -> Self {
        Self { rules, default }
    }

    pub fn select(&self, domain: &str) -> &T {
        self.select_trace(domain).target
    }

    /// Select the target for `domain` together with the 0-based index of the
    /// matching dispatch rule, or `None` when falling through to the default.
    pub fn select_trace(&self, domain: &str) -> DomainDispatchMatch<'_, T> {
        let address = Address::Domain(domain.to_owned());
        let context = RouteContext::new(&address);
        let queries = if self
            .rules
            .iter()
            .any(|(rule, _)| condition::uses_rule_set(rule))
        {
            Some(condition::prepare_route_queries(&address, &[]))
        } else {
            None
        };
        self.rules
            .iter()
            .enumerate()
            .find(|(_, (rule, _))| match &queries {
                Some(queries) => queries.iter().any(|query| {
                    condition::condition_matches(
                        rule,
                        context,
                        None,
                        None,
                        query.rule_query(),
                        query.resolved_ip(),
                    )
                }),
                None => condition::condition_matches(rule, context, None, None, None, None),
            })
            .map(|(index, (_, value))| DomainDispatchMatch {
                target: value,
                matched_rule_index: Some(index),
            })
            .unwrap_or(DomainDispatchMatch {
                target: &self.default,
                matched_rule_index: None,
            })
    }

    pub fn rules(&self) -> &[(RuleCondition, T)] {
        &self.rules
    }

    pub fn default(&self) -> &T {
        &self.default
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipnet::IpNet;

    fn rs(rules: Vec<Rule>, final_action: RouteAction) -> RuleSet {
        RuleSet::new(rules, final_action)
    }

    #[test]
    fn decide_trace_reports_matched_rule_index_and_condition() {
        let rules = vec![
            Rule {
                condition: RuleCondition::Domain(vec!["example.com".to_owned()]),
                action: RouteAction::Reject,
                mode: RouteMode::Auto,
            },
            Rule {
                condition: RuleCondition::Ip(vec!["10.0.0.0/8".parse().unwrap()]),
                action: RouteAction::Route("proxy".to_owned()),
                mode: RouteMode::Auto,
            },
        ];
        let router = rs(rules, RouteAction::Direct);

        // First rule matches.
        let d = router.decide_trace(&Address::Domain("example.com".to_owned()), None);
        assert_eq!(d.action, RouteAction::Reject);
        let matched = d.matched_rule.expect("rule matched");
        assert_eq!(matched.index, 0);
        assert!(matched.condition.contains("domain: example.com"));

        // Second rule matches.
        let d = router.decide_trace(&Address::Ipv4([10, 1, 2, 3]), None);
        assert_eq!(d.action, RouteAction::Route("proxy".to_owned()));
        assert_eq!(d.matched_rule.as_ref().unwrap().index, 1);
        assert!(d
            .matched_rule
            .as_ref()
            .unwrap()
            .condition
            .contains("ip: 10.0.0.0/8"));
    }

    #[test]
    fn decide_trace_final_action_has_no_matched_rule() {
        let router = rs(vec![], RouteAction::Direct);
        let d = router.decide_trace(&Address::Domain("unmatched.example".to_owned()), None);
        assert_eq!(d.action, RouteAction::Direct);
        assert!(d.matched_rule.is_none());
    }

    #[test]
    fn condition_describe_covers_variants() {
        assert_eq!(
            condition_describe(&RuleCondition::Inbound(vec![
                "hk-in".into(),
                "jp-in".into()
            ])),
            "inbound: hk-in, jp-in"
        );
        assert_eq!(
            condition_describe(&RuleCondition::Domain(vec!["a.com".into(), "b.com".into()])),
            "domain: a.com, b.com"
        );
        let ip: IpNet = "192.168.0.0/16".parse().unwrap();
        assert_eq!(
            condition_describe(&RuleCondition::Ip(vec![ip])),
            "ip: 192.168.0.0/16"
        );
        assert_eq!(
            condition_describe(&RuleCondition::And(vec![
                RuleCondition::DomainKeyword(vec!["login".into()]),
                RuleCondition::GeoIp(vec!["CN".into()]),
            ])),
            "and(domain_keyword: login, geoip: CN)"
        );
    }

    #[test]
    fn inbound_condition_matches_route_context() {
        let router = rs(
            vec![Rule {
                condition: RuleCondition::Inbound(vec!["hk-in".to_owned()]),
                action: RouteAction::Route("hk-lb".to_owned()),
                mode: RouteMode::Auto,
            }],
            RouteAction::Direct,
        );
        let address = Address::Domain("example.com".to_owned());

        let matched =
            router.decide_with_context(RouteContext::new(&address).with_inbound_tag(Some("hk-in")));
        assert_eq!(matched, RouteAction::Route("hk-lb".to_owned()));

        let missing = router.decide_with_context(RouteContext::new(&address));
        assert_eq!(missing, RouteAction::Direct);
    }

    #[test]
    fn inbound_condition_composes_with_domain_condition() {
        let router = rs(
            vec![Rule {
                condition: RuleCondition::And(vec![
                    RuleCondition::Inbound(vec!["hk-in".to_owned()]),
                    RuleCondition::Domain(vec!["example.com".to_owned()]),
                ]),
                action: RouteAction::Route("hk-lb".to_owned()),
                mode: RouteMode::Auto,
            }],
            RouteAction::Direct,
        );

        let address = Address::Domain("api.example.com".to_owned());
        let matched =
            router.decide_with_context(RouteContext::new(&address).with_inbound_tag(Some("hk-in")));
        assert_eq!(matched, RouteAction::Route("hk-lb".to_owned()));

        let wrong_inbound =
            router.decide_with_context(RouteContext::new(&address).with_inbound_tag(Some("jp-in")));
        assert_eq!(wrong_inbound, RouteAction::Direct);
    }

    #[test]
    fn domain_dispatcher_reuses_ordered_route_conditions() {
        let dispatcher = DomainDispatcher::new(
            vec![
                (
                    RuleCondition::Domain(vec!["internal.example".to_owned()]),
                    "private",
                ),
                (
                    RuleCondition::DomainKeyword(vec!["telemetry".to_owned()]),
                    "filtered",
                ),
            ],
            "public",
        );

        assert_eq!(dispatcher.select("api.internal.example"), &"private");
        assert_eq!(dispatcher.select("telemetry.vendor.example"), &"filtered");
        assert_eq!(dispatcher.select("example.com"), &"public");
    }

    #[test]
    fn domain_dispatcher_select_trace_reports_rule_index_or_default() {
        let dispatcher = DomainDispatcher::new(
            vec![
                (
                    RuleCondition::Domain(vec!["internal.example".to_owned()]),
                    "private",
                ),
                (
                    RuleCondition::DomainKeyword(vec!["telemetry".to_owned()]),
                    "filtered",
                ),
            ],
            "public",
        );

        let first = dispatcher.select_trace("api.internal.example");
        assert_eq!(first.target, &"private");
        assert_eq!(first.matched_rule_index, Some(0));

        let second = dispatcher.select_trace("telemetry.vendor.example");
        assert_eq!(second.target, &"filtered");
        assert_eq!(second.matched_rule_index, Some(1));

        let default = dispatcher.select_trace("example.com");
        assert_eq!(default.target, &"public");
        assert_eq!(default.matched_rule_index, None);
    }
}
