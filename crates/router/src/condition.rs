use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use ipnet::IpNet;
use zero_core::Address;
use zero_rule::PreparedRuleQuery;

use crate::{RouteContext, RuleSetMatcher};

pub(crate) struct PreparedRouteQuery {
    rule_query: Option<PreparedRuleQuery>,
    resolved_ip: Option<IpAddr>,
}

impl PreparedRouteQuery {
    pub(crate) fn rule_query(&self) -> Option<&PreparedRuleQuery> {
        self.rule_query.as_ref()
    }

    pub(crate) fn resolved_ip(&self) -> Option<IpAddr> {
        self.resolved_ip
    }
}

/// Wrapper around compiled regex -- compares by original pattern string.
#[derive(Clone)]
pub struct CompiledRegex {
    pattern: String,
    re: Arc<regex::Regex>,
}

impl std::fmt::Debug for CompiledRegex {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CompiledRegex")
            .field("pattern", &self.pattern)
            .finish()
    }
}

impl PartialEq for CompiledRegex {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern
    }
}

impl Eq for CompiledRegex {}

impl CompiledRegex {
    pub fn new(pattern: String) -> Result<Self, regex::Error> {
        Ok(Self {
            re: Arc::new(regex::Regex::new(&pattern)?),
            pattern,
        })
    }

    /// The original pattern string this regex was compiled from.
    pub fn pattern(&self) -> &str {
        &self.pattern
    }
}

/// Inclusive TCP/UDP port range (`start <= end`, both `1..=65535`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn single(port: u16) -> Result<Self, String> {
        if port == 0 {
            return Err("port must be between 1 and 65535".to_owned());
        }
        Ok(Self {
            start: port,
            end: port,
        })
    }

    pub fn new(start: u16, end: u16) -> Result<Self, String> {
        if start == 0 || end == 0 {
            return Err("port range bounds must be between 1 and 65535".to_owned());
        }
        if start > end {
            return Err(format!("invalid port range `{start}-{end}`: start > end"));
        }
        Ok(Self { start, end })
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if let Some((start, end)) = trimmed.split_once('-') {
            let start = start
                .trim()
                .parse::<u16>()
                .map_err(|error| format!("invalid port range start `{trimmed}`: {error}"))?;
            let end = end
                .trim()
                .parse::<u16>()
                .map_err(|error| format!("invalid port range end `{trimmed}`: {error}"))?;
            Self::new(start, end)
        } else {
            let port = trimmed
                .parse::<u16>()
                .map_err(|error| format!("invalid port `{trimmed}`: {error}"))?;
            Self::single(port)
        }
    }

    pub const fn contains(self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

impl std::fmt::Display for PortRange {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.start == self.end {
            write!(formatter, "{}", self.start)
        } else {
            write!(formatter, "{}-{}", self.start, self.end)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleCondition {
    Inbound(Vec<String>),
    Domain(Vec<String>),
    DomainKeyword(Vec<String>),
    DomainRegex(Vec<CompiledRegex>),
    Ip(Vec<IpNet>),
    KnownIp(Vec<IpNet>),
    RuleSet(RuleSetMatcher),
    KnownRuleSet(RuleSetMatcher),
    GeoIp(Vec<String>),
    KnownGeoIp(Vec<String>),
    Sni(Vec<String>),
    Port(Vec<PortRange>),
    SourceIp(Vec<IpNet>),
    SourcePort(Vec<PortRange>),
    Network(Vec<String>),
    Protocol(Vec<String>),
    ProcessName(Vec<String>),
    ClashProcessName(Vec<String>),
    ProcessPath(Vec<String>),
    User(Vec<String>),
    Not(Box<RuleCondition>),
    And(Vec<RuleCondition>),
    Or(Vec<RuleCondition>),
}

/// Human-readable summary of a [`RuleCondition`], for diagnostics/trace.
pub fn condition_describe(condition: &RuleCondition) -> String {
    let join = |values: &[String]| values.join(", ");
    let join_ports = |values: &[PortRange]| {
        values
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    match condition {
        RuleCondition::Inbound(values) => format!("inbound: {}", join(values)),
        RuleCondition::Domain(values) => format!("domain: {}", join(values)),
        RuleCondition::DomainKeyword(values) => format!("domain_keyword: {}", join(values)),
        RuleCondition::DomainRegex(values) => {
            let patterns: Vec<&str> = values.iter().map(CompiledRegex::pattern).collect();
            format!("domain_regex: {}", patterns.join(", "))
        }
        RuleCondition::Ip(values) | RuleCondition::KnownIp(values) => {
            let networks: Vec<String> = values.iter().map(ToString::to_string).collect();
            let kind = if matches!(condition, RuleCondition::KnownIp(_)) {
                "ip(no_resolve)"
            } else {
                "ip"
            };
            format!("{kind}: {}", networks.join(", "))
        }
        RuleCondition::RuleSet(rule_set) => format!("rule_set: {}", rule_set.tag()),
        RuleCondition::KnownRuleSet(rule_set) => {
            format!("rule_set(no_resolve): {}", rule_set.tag())
        }
        RuleCondition::GeoIp(values) => format!("geoip: {}", join(values)),
        RuleCondition::KnownGeoIp(values) => format!("geoip(no_resolve): {}", join(values)),
        RuleCondition::Sni(values) => format!("sni: {}", join(values)),
        RuleCondition::Port(values) => format!("port: {}", join_ports(values)),
        RuleCondition::SourceIp(values) => {
            let networks: Vec<String> = values.iter().map(ToString::to_string).collect();
            format!("source_ip: {}", networks.join(", "))
        }
        RuleCondition::SourcePort(values) => format!("source_port: {}", join_ports(values)),
        RuleCondition::Network(values) => format!("network: {}", join(values)),
        RuleCondition::Protocol(values) => format!("protocol: {}", join(values)),
        RuleCondition::ClashProcessName(values) => format!("clash_process_name: {}", join(values)),
        RuleCondition::ProcessName(values) => format!("process_name: {}", join(values)),
        RuleCondition::ProcessPath(values) => format!("process_path: {}", join(values)),
        RuleCondition::User(values) => format!("user: {}", join(values)),
        RuleCondition::Not(inner) => format!("not({})", condition_describe(inner)),
        RuleCondition::And(items) => {
            let inner: Vec<String> = items.iter().map(condition_describe).collect();
            format!("and({})", inner.join(", "))
        }
        RuleCondition::Or(items) => {
            let inner: Vec<String> = items.iter().map(condition_describe).collect();
            format!("or({})", inner.join(", "))
        }
    }
}

pub(crate) fn condition_matches(
    condition: &RuleCondition,
    context: RouteContext<'_>,
    geoip_db: Option<&maxminddb::Reader<Vec<u8>>>,
    rule_query: Option<&PreparedRuleQuery>,
    resolved_ip: Option<IpAddr>,
    visible: &mut bool,
) -> bool {
    // Replay a routing lookup in condition order, including short-circuit groups.
    if !*visible {
        match condition {
            RuleCondition::Ip(_) | RuleCondition::GeoIp(_) => *visible = true,
            RuleCondition::RuleSet(set) => *visible = set.requires_destination_ip(),
            RuleCondition::KnownRuleSet(_) => {}
            _ => {}
        }
    }
    let resolved = if *visible { resolved_ip } else { None };
    let address = |known_only: bool| {
        destination_ip(context.address, resolved).or(context.retained_ip.filter(|_| known_only))
    };
    let process = || {
        context
            .process_name
            .or_else(|| context.process_path.and_then(path_basename))
    };
    let clash = || match context.clash_owner {
        crate::ClashOwner::Process => process(),
        crate::ClashOwner::AndroidPackage(package) => package,
        crate::ClashOwner::PendingAndroid(demand) => {
            demand.store(true, std::sync::atomic::Ordering::Relaxed);
            None
        }
    };
    let mut matches = |item: &RuleCondition| {
        condition_matches(item, context, geoip_db, rule_query, resolved_ip, visible)
    };
    match condition {
        RuleCondition::Inbound(tags) => context
            .inbound_tag
            .map(|inbound_tag| tags.iter().any(|tag| tag == inbound_tag))
            .unwrap_or(false),
        RuleCondition::Domain(patterns) => match context.address {
            Address::Domain(domain) => patterns
                .iter()
                .any(|pattern| domain_matches(pattern, domain)),
            _ => false,
        },
        RuleCondition::DomainKeyword(keywords) => match context.address {
            Address::Domain(domain) => keywords.iter().any(|keyword| {
                domain
                    .to_ascii_lowercase()
                    .contains(&keyword.to_ascii_lowercase())
            }),
            _ => false,
        },
        RuleCondition::DomainRegex(patterns) => match context.address {
            Address::Domain(domain) => patterns.iter().any(|regex| regex.re.is_match(domain)),
            _ => false,
        },
        RuleCondition::Ip(networks) | RuleCondition::KnownIp(networks) => {
            address(matches!(condition, RuleCondition::KnownIp(_)))
                .is_some_and(|address| networks.iter().any(|network| network.contains(&address)))
        }
        RuleCondition::RuleSet(rule_set) => {
            rule_query.is_some_and(|query| rule_set.matches(query))
                || (rule_set.requires_process_name()
                    && process().is_some_and(|name| rule_set.matches_process_name(name)))
                || (rule_set.requires_clash_process_name()
                    && clash().is_some_and(|name| rule_set.matches_clash_process_name(name)))
        }
        RuleCondition::KnownRuleSet(rule_set) => {
            let known_address = address(true);
            let query_matches = rule_query.is_some_and(|query| {
                if query.destination_ip() == known_address {
                    rule_set.matches(query)
                } else {
                    rule_set.matches(&query.with_destination_ip(known_address))
                }
            });
            query_matches
                || (rule_set.requires_process_name()
                    && process().is_some_and(|name| rule_set.matches_process_name(name)))
                || (rule_set.requires_clash_process_name()
                    && clash().is_some_and(|name| rule_set.matches_clash_process_name(name)))
        }
        RuleCondition::GeoIp(codes) | RuleCondition::KnownGeoIp(codes) => geoip_db
            .map(|database| {
                address(matches!(condition, RuleCondition::KnownGeoIp(_))).is_some_and(|address| {
                    database
                        .lookup::<maxminddb::geoip2::Country>(address)
                        .ok()
                        .and_then(|country| country.country)
                        .and_then(|country| country.iso_code)
                        .map(|code| {
                            codes
                                .iter()
                                .any(|candidate| candidate.eq_ignore_ascii_case(code))
                        })
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false),
        RuleCondition::Sni(patterns) => context
            .sni
            .map(|sni| patterns.iter().any(|pattern| domain_matches(pattern, sni)))
            .unwrap_or(false),
        RuleCondition::Port(ranges) => context
            .port
            .map(|port| ranges.iter().any(|range| range.contains(port)))
            .unwrap_or(false),
        RuleCondition::SourceIp(networks) => context
            .source_ip
            .map(|ip| networks.iter().any(|network| network.contains(&ip)))
            .unwrap_or(false),
        RuleCondition::SourcePort(ranges) => context
            .source_port
            .map(|port| ranges.iter().any(|range| range.contains(port)))
            .unwrap_or(false),
        RuleCondition::Network(values) => context
            .network
            .map(|network| {
                values
                    .iter()
                    .any(|candidate| candidate.eq_ignore_ascii_case(network))
            })
            .unwrap_or(false),
        RuleCondition::Protocol(values) => context
            .protocol
            .map(|protocol| {
                values
                    .iter()
                    .any(|candidate| candidate.eq_ignore_ascii_case(protocol))
            })
            .unwrap_or(false),
        RuleCondition::ClashProcessName(values) => clash().is_some_and(|name| {
            values.iter().any(|value| {
                let value = value.trim();
                if name.is_ascii() && value.is_ascii() {
                    name.eq_ignore_ascii_case(value)
                } else {
                    zero_rule::clash_name_key(name) == zero_rule::clash_name_key(value)
                }
            })
        }),
        RuleCondition::ProcessName(values) => {
            let observed = process();
            observed
                .map(|name| {
                    values
                        .iter()
                        .any(|candidate| candidate.trim().eq_ignore_ascii_case(name))
                })
                .unwrap_or(false)
        }
        RuleCondition::ProcessPath(values) => context
            .process_path
            .map(|path| {
                let normalized = normalize_path(path);
                values
                    .iter()
                    .any(|candidate| path_matches(&normalize_path(candidate), &normalized))
            })
            .unwrap_or(false),
        RuleCondition::User(values) => context
            .user
            .map(|user| values.iter().any(|candidate| candidate == user))
            .unwrap_or(false),
        RuleCondition::Not(inner) => !matches(inner),
        RuleCondition::And(conditions) => conditions.iter().all(matches),
        RuleCondition::Or(conditions) => conditions.iter().any(matches),
    }
}

pub(crate) fn prepare_route_queries(
    address: &Address,
    resolved_ips: &[IpAddr],
) -> Vec<PreparedRouteQuery> {
    match address {
        Address::Domain(domain) if resolved_ips.is_empty() => vec![PreparedRouteQuery {
            rule_query: PreparedRuleQuery::new(Some(domain), None).ok(),
            resolved_ip: None,
        }],
        Address::Domain(domain) => resolved_ips
            .iter()
            .map(|address| PreparedRouteQuery {
                rule_query: PreparedRuleQuery::new(Some(domain), Some(*address)).ok(),
                resolved_ip: Some(*address),
            })
            .collect(),
        Address::Ipv4(bytes) => prepare_ip_route_query(IpAddr::V4(Ipv4Addr::from(*bytes))),
        Address::Ipv6(bytes) => prepare_ip_route_query(IpAddr::V6(Ipv6Addr::from(*bytes))),
    }
}

fn prepare_ip_route_query(address: IpAddr) -> Vec<PreparedRouteQuery> {
    PreparedRuleQuery::new(None, Some(address))
        .map(|rule_query| PreparedRouteQuery {
            rule_query: Some(rule_query),
            resolved_ip: None,
        })
        .into_iter()
        .collect()
}

pub(crate) fn uses_retained_ip(condition: &RuleCondition) -> bool {
    match condition {
        RuleCondition::KnownIp(_)
        | RuleCondition::KnownGeoIp(_)
        | RuleCondition::KnownRuleSet(_) => true,
        RuleCondition::Not(inner) => uses_retained_ip(inner),
        RuleCondition::And(items) | RuleCondition::Or(items) => items.iter().any(uses_retained_ip),
        _ => false,
    }
}

// An unresolved ordinary IP leaf is false. Each marked position can keep
// its actual value or become false independently. Propagating the desired
// truth value through NOT/AND/OR finds a witness in one traversal, without
// enumerating subsets or changing any real route/visibility state.
pub(crate) fn can_match_with_fewer_markers(
    condition: &RuleCondition,
    wanted: bool,
    context: RouteContext<'_>,
    geoip_db: Option<&maxminddb::Reader<Vec<u8>>>,
    query: Option<&PreparedRuleQuery>,
) -> bool {
    let can = |item, value| can_match_with_fewer_markers(item, value, context, geoip_db, query);
    match condition {
        RuleCondition::Not(inner) => can(inner, !wanted),
        RuleCondition::And(items) | RuleCondition::Or(items) => {
            if matches!(condition, RuleCondition::And(_)) == wanted {
                items.iter().all(|item| can(item, wanted))
            } else {
                items.iter().any(|item| can(item, wanted))
            }
        }
        RuleCondition::KnownIp(_)
        | RuleCondition::KnownGeoIp(_)
        | RuleCondition::KnownRuleSet(_)
            if !wanted =>
        {
            true
        }
        _ => condition_matches(condition, context, geoip_db, query, None, &mut true) == wanted,
    }
}

// Before lookup a retained prefix determines reachability. Once a different
// answer opens, the prefix cannot prove a result on that answer.
struct Evidence {
    matched: bool,
    local: bool,
}

#[derive(Clone, Copy)]
enum Candidate<'a> {
    Answer(&'a PreparedRouteQuery),
    // Only destination-independent rule sets can consume this query.
    Retained(Option<&'a PreparedRuleQuery>),
}

// None means this candidate cannot execute the next leaf. It is neither a
// boolean nor a branch miss: no enclosing NOT, AND or OR can resume it.
fn candidate_evidence(
    condition: &RuleCondition,
    context: RouteContext<'_>,
    geoip_db: Option<&maxminddb::Reader<Vec<u8>>>,
    candidate: Candidate<'_>,
    visible: &mut bool,
) -> Option<Evidence> {
    if !*visible {
        match condition {
            RuleCondition::Not(inner) => {
                let mut result = candidate_evidence(inner, context, geoip_db, candidate, visible)?;
                result.matched = !result.matched;
                return Some(result);
            }
            RuleCondition::Or(items) | RuleCondition::And(items) => {
                let and = matches!(condition, RuleCondition::And(_));
                let mut local = true;
                for item in items {
                    let part = candidate_evidence(item, context, geoip_db, candidate, visible)?;
                    // On the DNS projection an obsolete prefix cannot decide
                    // later alternatives once the answer becomes visible.
                    if part.matched != and && (!*visible || part.local) {
                        return Some(part);
                    }
                    local &= part.local;
                }
                return Some(Evidence {
                    matched: and,
                    local,
                });
            }
            _ => {}
        }
    }
    let marked = matches!(
        condition,
        RuleCondition::KnownIp(_) | RuleCondition::KnownGeoIp(_) | RuleCondition::KnownRuleSet(_)
    );
    let (rule_query, ip) = match candidate {
        Candidate::Answer(query) => (query.rule_query(), query.resolved_ip()),
        Candidate::Retained(_) if requires_resolved_ip(condition) => return None,
        Candidate::Retained(query) => (query, None),
    };
    let matched = condition_matches(condition, context, geoip_db, rule_query, ip, visible);
    let local = matches!(candidate, Candidate::Retained(_)) || *visible || !marked;
    Some(Evidence { matched, local })
}

/// A candidate owns the entire condition tree, including its short circuits.
pub(crate) fn matches_candidates(
    condition: &RuleCondition,
    context: RouteContext<'_>,
    geoip_db: Option<&maxminddb::Reader<Vec<u8>>>,
    queries: &[PreparedRouteQuery],
    retained: bool,
    visible: &mut bool,
) -> bool {
    let at_entry = *visible;
    let uses_known = context.retained_ip.is_some() && uses_retained_ip(condition);
    let matched = queries.iter().any(|query| {
        let mut opened = at_entry;
        let matched = if !at_entry
            && uses_known
            && query.resolved_ip().is_some()
            && query.resolved_ip() != context.retained_ip
        {
            candidate_evidence(
                condition,
                context,
                geoip_db,
                Candidate::Answer(query),
                &mut opened,
            )
            .is_some_and(|result| result.matched && result.local)
        } else {
            condition_matches(
                condition,
                context,
                geoip_db,
                query.rule_query(),
                query.resolved_ip(),
                &mut opened,
            )
        };
        // Never let a later answer see or undo a lookup in the same rule.
        *visible |= opened;
        matched
    });
    // A retained-only address is one independent candidate, not a projection
    // per answer. It never sees a DNS IP, even to decide short-circuit order.
    matched
        || (retained
            && uses_known
            && candidate_evidence(
                condition,
                context,
                geoip_db,
                Candidate::Retained(queries.first().and_then(PreparedRouteQuery::rule_query)),
                &mut false,
            )
            .is_some_and(|result| result.matched))
}

pub(crate) fn has_retained_candidate(context: RouteContext<'_>, answers: &[IpAddr]) -> bool {
    !answers.is_empty()
        && matches!(context.address, Address::Domain(_))
        && context.retained_ip.is_some_and(|ip| !answers.contains(&ip))
}

pub(crate) fn requires_resolved_ip(condition: &RuleCondition) -> bool {
    match condition {
        RuleCondition::Ip(_) | RuleCondition::GeoIp(_) => true,
        RuleCondition::KnownIp(_)
        | RuleCondition::KnownGeoIp(_)
        | RuleCondition::KnownRuleSet(_) => false,
        RuleCondition::RuleSet(rule_set) => rule_set.requires_destination_ip(),
        RuleCondition::Not(inner) => requires_resolved_ip(inner),
        RuleCondition::And(conditions) | RuleCondition::Or(conditions) => {
            conditions.iter().any(requires_resolved_ip)
        }
        RuleCondition::Inbound(_)
        | RuleCondition::Domain(_)
        | RuleCondition::DomainKeyword(_)
        | RuleCondition::DomainRegex(_)
        | RuleCondition::Sni(_)
        | RuleCondition::Port(_)
        | RuleCondition::SourceIp(_)
        | RuleCondition::SourcePort(_)
        | RuleCondition::Network(_)
        | RuleCondition::Protocol(_)
        | RuleCondition::ClashProcessName(_)
        | RuleCondition::ProcessName(_)
        | RuleCondition::ProcessPath(_)
        | RuleCondition::User(_) => false,
    }
}

fn path_basename(path: &str) -> Option<&str> {
    path.rsplit(['/', '\\']).find(|segment| !segment.is_empty())
}

fn normalize_path(path: &str) -> String {
    path.trim().replace('\\', "/").to_ascii_lowercase()
}

fn path_matches(pattern: &str, actual: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix("/*") {
        actual == prefix || actual.starts_with(&format!("{prefix}/"))
    } else if let Some(prefix) = pattern.strip_suffix('/') {
        actual.starts_with(&format!("{prefix}/"))
    } else {
        actual == pattern
    }
}

fn domain_matches(pattern: &str, domain: &str) -> bool {
    let pattern = pattern.trim().trim_start_matches('.').to_ascii_lowercase();
    let domain = domain.to_ascii_lowercase();

    domain == pattern || domain.ends_with(&format!(".{pattern}"))
}

fn address_to_ip(address: &Address) -> Option<IpAddr> {
    match address {
        Address::Domain(_) => None,
        Address::Ipv4(bytes) => Some(IpAddr::V4(Ipv4Addr::from(*bytes))),
        Address::Ipv6(bytes) => Some(IpAddr::V6(Ipv6Addr::from(*bytes))),
    }
}

fn destination_ip(address: &Address, resolved_ip: Option<IpAddr>) -> Option<IpAddr> {
    address_to_ip(address).or(resolved_ip)
}
