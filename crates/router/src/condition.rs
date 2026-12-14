use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use ipnet::IpNet;
use zero_core::{Address, MacAddress};
use zero_rule::PreparedRuleQuery;

use crate::matcher::{
    contains_ignore_ascii_case, domain_exact_matches, domain_matches, is_private_or_reserved_ip,
    path_basename, path_matches, principal_matches, spiffe_trust_domain,
};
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
    /// Exact ASCII case-insensitive domain match (no subdomain matching).
    DomainExact(Vec<String>),
    DomainKeyword(Vec<String>),
    DomainRegex(Vec<CompiledRegex>),
    Ip(Vec<IpNet>),
    /// Destination IP version (`4` or `6`).
    IpVersion(Vec<u8>),
    /// Whether destination IP is private, loopback, link-local, CGNAT, ULA, or reserved.
    IpIsPrivate(bool),
    RuleSet(RuleSetMatcher),
    GeoIp(Vec<String>),
    /// Destination Autonomous System Number (requires `asn_database`).
    Asn(Vec<u32>),
    Sni(Vec<String>),
    Port(Vec<PortRange>),
    SourceIp(Vec<IpNet>),
    /// Whether client source IP is private/reserved.
    SourceIpIsPrivate(bool),
    /// GeoIP country code lookup against client source IP (uses `geoip_database`).
    SourceGeoIp(Vec<String>),
    SourcePort(Vec<PortRange>),
    /// Match L2 client hardware MAC address (canonicalized 6-octet IEEE 802 address).
    SourceMac(Vec<MacAddress>),
    Network(Vec<String>),
    Protocol(Vec<String>),
    ProcessName(Vec<String>),
    ProcessPath(Vec<String>),
    /// Regex match against local process executable path (matched against raw and `/`-normalized path).
    ProcessPathRegex(Vec<CompiledRegex>),
    /// Match local process owner UID (Linux/macOS/Android).
    ProcessUid(Vec<u32>),
    User(Vec<String>),
    /// Exact or segment-boundary `/*` prefix match against authenticated principal identity.
    Principal(Vec<String>),
    /// ASCII case-insensitive match against the trust domain of a SPIFFE URI principal.
    SpiffeTrustDomain(Vec<String>),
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
        RuleCondition::DomainExact(values) => format!("domain_exact: {}", join(values)),
        RuleCondition::DomainKeyword(values) => format!("domain_keyword: {}", join(values)),
        RuleCondition::DomainRegex(values) => {
            let patterns: Vec<&str> = values.iter().map(CompiledRegex::pattern).collect();
            format!("domain_regex: {}", patterns.join(", "))
        }
        RuleCondition::Ip(values) => {
            let networks: Vec<String> = values.iter().map(ToString::to_string).collect();
            format!("ip: {}", networks.join(", "))
        }
        RuleCondition::IpVersion(values) => {
            let versions: Vec<String> = values.iter().map(ToString::to_string).collect();
            format!("ip_version: {}", versions.join(", "))
        }
        RuleCondition::IpIsPrivate(expected) => format!("ip_is_private: {expected}"),
        RuleCondition::RuleSet(rule_set) => format!("rule_set: {}", rule_set.tag()),
        RuleCondition::GeoIp(values) => format!("geoip: {}", join(values)),
        RuleCondition::Asn(values) => {
            let asns: Vec<String> = values.iter().map(ToString::to_string).collect();
            format!("asn: {}", asns.join(", "))
        }
        RuleCondition::Sni(values) => format!("sni: {}", join(values)),
        RuleCondition::Port(values) => format!("port: {}", join_ports(values)),
        RuleCondition::SourceIp(values) => {
            let networks: Vec<String> = values.iter().map(ToString::to_string).collect();
            format!("source_ip: {}", networks.join(", "))
        }
        RuleCondition::SourceIpIsPrivate(expected) => format!("source_ip_is_private: {expected}"),
        RuleCondition::SourceGeoIp(values) => format!("source_geoip: {}", join(values)),
        RuleCondition::SourcePort(values) => format!("source_port: {}", join_ports(values)),
        RuleCondition::SourceMac(values) => {
            let macs: Vec<String> = values.iter().map(ToString::to_string).collect();
            format!("source_mac: {}", macs.join(", "))
        }
        RuleCondition::Network(values) => format!("network: {}", join(values)),
        RuleCondition::Protocol(values) => format!("protocol: {}", join(values)),
        RuleCondition::ProcessName(values) => format!("process_name: {}", join(values)),
        RuleCondition::ProcessPath(values) => format!("process_path: {}", join(values)),
        RuleCondition::ProcessPathRegex(values) => {
            let patterns: Vec<&str> = values.iter().map(CompiledRegex::pattern).collect();
            format!("process_path_regex: {}", patterns.join(", "))
        }
        RuleCondition::ProcessUid(values) => {
            let uids: Vec<String> = values.iter().map(ToString::to_string).collect();
            format!("process_uid: {}", uids.join(", "))
        }
        RuleCondition::User(values) => format!("user: {}", join(values)),
        RuleCondition::Principal(values) => format!("principal: {}", join(values)),
        RuleCondition::SpiffeTrustDomain(values) => {
            format!("spiffe_trust_domain: {}", join(values))
        }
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
    asn_db: Option<&maxminddb::Reader<Vec<u8>>>,
    rule_query: Option<&PreparedRuleQuery>,
    resolved_ip: Option<IpAddr>,
) -> bool {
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
        RuleCondition::DomainExact(patterns) => match context.address {
            Address::Domain(domain) => patterns
                .iter()
                .any(|pattern| domain_exact_matches(pattern, domain)),
            _ => false,
        },
        RuleCondition::DomainKeyword(keywords) => match context.address {
            Address::Domain(domain) => keywords
                .iter()
                .any(|keyword| contains_ignore_ascii_case(domain, keyword)),
            _ => false,
        },
        RuleCondition::DomainRegex(patterns) => match context.address {
            Address::Domain(domain) => patterns.iter().any(|regex| regex.re.is_match(domain)),
            _ => false,
        },
        RuleCondition::Ip(networks) => destination_ip(context.address, resolved_ip)
            .map(|address| networks.iter().any(|network| network.contains(&address)))
            .unwrap_or(false),
        RuleCondition::IpVersion(versions) => destination_ip(context.address, resolved_ip)
            .map(|address| {
                let version = match address {
                    IpAddr::V4(_) => 4u8,
                    IpAddr::V6(_) => 6u8,
                };
                versions.contains(&version)
            })
            .unwrap_or(false),
        RuleCondition::IpIsPrivate(expected) => destination_ip(context.address, resolved_ip)
            .map(|address| is_private_or_reserved_ip(address) == *expected)
            .unwrap_or(false),
        RuleCondition::RuleSet(rule_set) => rule_query
            .map(|query| rule_set.matches(query))
            .unwrap_or(false),
        RuleCondition::GeoIp(codes) => geoip_db
            .and_then(|database| {
                destination_ip(context.address, resolved_ip)
                    .map(|address| geoip_matches(database, address, codes))
            })
            .unwrap_or(false),
        RuleCondition::Asn(asns) => asn_db
            .and_then(|database| {
                destination_ip(context.address, resolved_ip).map(|address| {
                    database
                        .lookup::<maxminddb::geoip2::Asn>(address)
                        .ok()
                        .and_then(|entry| entry.autonomous_system_number)
                        .is_some_and(|asn| asns.contains(&asn))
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
        RuleCondition::SourceIpIsPrivate(expected) => context
            .source_ip
            .map(|ip| is_private_or_reserved_ip(ip) == *expected)
            .unwrap_or(false),
        RuleCondition::SourceGeoIp(codes) => geoip_db
            .and_then(|database| {
                context
                    .source_ip
                    .map(|address| geoip_matches(database, address, codes))
            })
            .unwrap_or(false),
        RuleCondition::SourcePort(ranges) => context
            .source_port
            .map(|port| ranges.iter().any(|range| range.contains(port)))
            .unwrap_or(false),
        RuleCondition::SourceMac(macs) => context
            .source_mac
            .map(|mac| macs.contains(&mac))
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
        RuleCondition::ProcessName(values) => {
            let observed = context
                .process_name
                .or_else(|| context.process_path.and_then(path_basename));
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
            .map(|path| values.iter().any(|candidate| path_matches(candidate, path)))
            .unwrap_or(false),
        RuleCondition::ProcessPathRegex(patterns) => context
            .process_path
            .map(|path| {
                if patterns.iter().any(|regex| regex.re.is_match(path)) {
                    return true;
                }
                if path.contains('\\') {
                    let slash_normalized = path.replace('\\', "/");
                    return patterns
                        .iter()
                        .any(|regex| regex.re.is_match(&slash_normalized));
                }
                false
            })
            .unwrap_or(false),
        RuleCondition::ProcessUid(uids) => context
            .process_uid
            .map(|uid| uids.contains(&uid))
            .unwrap_or(false),
        RuleCondition::User(values) => context
            .user
            .map(|user| values.iter().any(|candidate| candidate == user))
            .unwrap_or(false),
        RuleCondition::Principal(values) => context
            .principal
            .or(context.user)
            .map(|principal| {
                values
                    .iter()
                    .any(|pattern| principal_matches(pattern, principal))
            })
            .unwrap_or(false),
        RuleCondition::SpiffeTrustDomain(values) => context
            .principal
            .or(context.user)
            .and_then(spiffe_trust_domain)
            .map(|domain| {
                values
                    .iter()
                    .any(|candidate| candidate.eq_ignore_ascii_case(domain))
            })
            .unwrap_or(false),
        RuleCondition::Not(inner) => {
            !condition_matches(inner, context, geoip_db, asn_db, rule_query, resolved_ip)
        }
        RuleCondition::And(conditions) => conditions.iter().all(|item| {
            condition_matches(item, context, geoip_db, asn_db, rule_query, resolved_ip)
        }),
        RuleCondition::Or(conditions) => conditions.iter().any(|item| {
            condition_matches(item, context, geoip_db, asn_db, rule_query, resolved_ip)
        }),
    }
}

fn geoip_matches(database: &maxminddb::Reader<Vec<u8>>, address: IpAddr, codes: &[String]) -> bool {
    database
        .lookup::<maxminddb::geoip2::Country>(address)
        .ok()
        .and_then(|country| country.country)
        .and_then(|country| country.iso_code)
        .is_some_and(|code| {
            codes
                .iter()
                .any(|candidate| candidate.eq_ignore_ascii_case(code))
        })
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

pub(crate) fn requires_resolved_ip(condition: &RuleCondition) -> bool {
    match condition {
        RuleCondition::Ip(_)
        | RuleCondition::IpVersion(_)
        | RuleCondition::IpIsPrivate(_)
        | RuleCondition::GeoIp(_)
        | RuleCondition::Asn(_) => true,
        RuleCondition::RuleSet(rule_set) => rule_set.requires_destination_ip(),
        RuleCondition::Not(inner) => requires_resolved_ip(inner),
        RuleCondition::And(conditions) | RuleCondition::Or(conditions) => {
            conditions.iter().any(requires_resolved_ip)
        }
        RuleCondition::Inbound(_)
        | RuleCondition::Domain(_)
        | RuleCondition::DomainExact(_)
        | RuleCondition::DomainKeyword(_)
        | RuleCondition::DomainRegex(_)
        | RuleCondition::Sni(_)
        | RuleCondition::Port(_)
        | RuleCondition::SourceIp(_)
        | RuleCondition::SourceIpIsPrivate(_)
        | RuleCondition::SourceGeoIp(_)
        | RuleCondition::SourcePort(_)
        | RuleCondition::SourceMac(_)
        | RuleCondition::Network(_)
        | RuleCondition::Protocol(_)
        | RuleCondition::ProcessName(_)
        | RuleCondition::ProcessPath(_)
        | RuleCondition::ProcessPathRegex(_)
        | RuleCondition::ProcessUid(_)
        | RuleCondition::User(_)
        | RuleCondition::Principal(_)
        | RuleCondition::SpiffeTrustDomain(_) => false,
    }
}

pub(crate) fn uses_rule_set(condition: &RuleCondition) -> bool {
    match condition {
        RuleCondition::RuleSet(_) => true,
        RuleCondition::Not(inner) => uses_rule_set(inner),
        RuleCondition::And(conditions) | RuleCondition::Or(conditions) => {
            conditions.iter().any(uses_rule_set)
        }
        _ => false,
    }
}

pub(crate) fn requires_source_mac(condition: &RuleCondition) -> bool {
    match condition {
        RuleCondition::SourceMac(_) => true,
        RuleCondition::Not(inner) => requires_source_mac(inner),
        RuleCondition::And(conditions) | RuleCondition::Or(conditions) => {
            conditions.iter().any(requires_source_mac)
        }
        _ => false,
    }
}

pub(crate) fn requires_process_info(condition: &RuleCondition) -> bool {
    match condition {
        RuleCondition::ProcessName(_)
        | RuleCondition::ProcessPath(_)
        | RuleCondition::ProcessPathRegex(_)
        | RuleCondition::ProcessUid(_) => true,
        RuleCondition::Not(inner) => requires_process_info(inner),
        RuleCondition::And(conditions) | RuleCondition::Or(conditions) => {
            conditions.iter().any(requires_process_info)
        }
        _ => false,
    }
}

pub(crate) fn requires_flow_context(condition: &RuleCondition) -> bool {
    match condition {
        RuleCondition::Sni(_)
        | RuleCondition::Port(_)
        | RuleCondition::SourceIp(_)
        | RuleCondition::SourceIpIsPrivate(_)
        | RuleCondition::SourceGeoIp(_)
        | RuleCondition::SourcePort(_)
        | RuleCondition::SourceMac(_)
        | RuleCondition::Network(_)
        | RuleCondition::Protocol(_)
        | RuleCondition::ProcessName(_)
        | RuleCondition::ProcessPath(_)
        | RuleCondition::ProcessPathRegex(_)
        | RuleCondition::ProcessUid(_)
        | RuleCondition::User(_)
        | RuleCondition::Principal(_)
        | RuleCondition::SpiffeTrustDomain(_) => true,
        RuleCondition::Not(inner) => requires_flow_context(inner),
        RuleCondition::And(conditions) | RuleCondition::Or(conditions) => {
            conditions.iter().any(requires_flow_context)
        }
        RuleCondition::Inbound(_)
        | RuleCondition::Domain(_)
        | RuleCondition::DomainExact(_)
        | RuleCondition::DomainKeyword(_)
        | RuleCondition::DomainRegex(_)
        | RuleCondition::Ip(_)
        | RuleCondition::IpVersion(_)
        | RuleCondition::IpIsPrivate(_)
        | RuleCondition::RuleSet(_)
        | RuleCondition::GeoIp(_)
        | RuleCondition::Asn(_) => false,
    }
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
