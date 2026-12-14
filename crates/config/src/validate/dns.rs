use std::collections::HashSet;

use crate::{
    ConfigError, DnsConfig, DnsServerConfig, RouteRuleSetConfig, RuleConditionConfig,
    RuleSetFormatConfig, RuntimeOptionsConfig,
};

use super::validate_tag;

pub(super) fn validate_dns_config(
    runtime: &RuntimeOptionsConfig,
    dns: &DnsConfig,
    rule_sets: &[RouteRuleSetConfig],
    rule_set_tags: &HashSet<String>,
    route_target_tags: &HashSet<String>,
) -> Result<(), ConfigError> {
    validate_servers(dns, route_target_tags)?;
    validate_hosts(dns)?;
    validate_policy(dns)?;
    validate_cache_and_answer(dns)?;

    for (index, dispatch) in dns.dispatch.iter().enumerate() {
        match (dispatch.rcode, dispatch.server.is_empty()) {
            (Some(_), false) => {
                return Err(ConfigError::InvalidDns(format!(
                    "dns dispatch {index}: cannot specify both `server` and `rcode`"
                )));
            }
            (Some(_), true) => {}
            (None, true) => {
                return Err(ConfigError::InvalidDns(format!(
                    "dns dispatch {index}: must specify either `server` or `rcode`"
                )));
            }
            (None, false) => {
                if !dns.servers.contains_key(&dispatch.server) {
                    return Err(ConfigError::InvalidDns(format!(
                        "dns dispatch {index}: references undefined server `{}`",
                        dispatch.server
                    )));
                }
            }
        }
        validate_dns_condition(&dispatch.condition, rule_sets, rule_set_tags)
            .map_err(|error| ConfigError::InvalidDns(format!("dns dispatch {index}: {error}")))?;
    }

    validate_fake_ip_tun_overlap(runtime, dns)
}

pub(super) fn validate_hosts_map<F>(
    field: &str,
    hosts: &std::collections::BTreeMap<String, Vec<std::net::IpAddr>>,
    make_error: F,
) -> Result<(), ConfigError>
where
    F: Fn(String) -> ConfigError,
{
    let mut seen = HashSet::with_capacity(hosts.len());
    for (host, addresses) in hosts {
        let normalized = crate::normalize_host_pattern(host)
            .map_err(|reason| make_error(format!("`{field}` contains {reason}")))?;
        if !seen.insert(normalized.clone()) {
            return Err(make_error(format!(
                "`{field}` contains duplicate host entry `{host}` (normalized `{normalized}`)"
            )));
        }
        if addresses.is_empty() {
            return Err(make_error(format!(
                "`{field}.{host}` must contain at least one IP address"
            )));
        }
    }
    Ok(())
}

fn validate_hosts(dns: &DnsConfig) -> Result<(), ConfigError> {
    validate_hosts_map("dns.hosts", &dns.hosts, ConfigError::InvalidDns)
}

fn validate_policy(dns: &DnsConfig) -> Result<(), ConfigError> {
    validate_timeout("`dns.policy.timeout_ms`", dns.policy.timeout_ms)?;
    for (tag, timeout_ms) in &dns.policy.server_timeout_ms {
        validate_server_reference(dns, "`dns.policy.server_timeout_ms`", tag)?;
        validate_timeout(
            &format!("`dns.policy.server_timeout_ms.{tag}`"),
            *timeout_ms,
        )?;
    }

    validate_fallbacks(
        dns,
        "`dns.policy.fallback_servers`",
        &dns.policy.fallback_servers,
    )?;
    validate_role(
        dns,
        "node",
        dns.policy.node_server.as_deref(),
        &dns.policy.node_fallback_servers,
    )?;
    validate_role(
        dns,
        "direct",
        dns.policy.direct_server.as_deref(),
        &dns.policy.direct_fallback_servers,
    )?;
    validate_node_detour_isolation(dns)?;
    Ok(())
}

fn validate_node_detour_isolation(dns: &DnsConfig) -> Result<(), ConfigError> {
    let has_detour = dns.servers.values().any(|server| server.detour().is_some());
    if has_detour && dns.policy.node_server.is_none() {
        return Err(ConfigError::InvalidDns(
            "DNS detours require `dns.policy.node_server` so proxy-node resolution cannot recurse through its own outbound"
                .to_owned(),
        ));
    }

    // A selected Node server can use an independently bootstrapped carrier.
    // The owning adapter validates its actual donor graph before preparation;
    // config cannot reject every detour as if it implied recursive resolution.
    Ok(())
}

fn validate_timeout(field: &str, timeout_ms: u64) -> Result<(), ConfigError> {
    if timeout_ms == 0 || timeout_ms > 120_000 {
        return Err(ConfigError::InvalidDns(format!(
            "{field} must be between 1 and 120000"
        )));
    }
    Ok(())
}

fn validate_server_reference(dns: &DnsConfig, field: &str, tag: &str) -> Result<(), ConfigError> {
    if !dns.servers.contains_key(tag) {
        return Err(ConfigError::InvalidDns(format!(
            "{field} references undefined server `{tag}`"
        )));
    }
    Ok(())
}

fn validate_fallbacks(
    dns: &DnsConfig,
    field: &str,
    fallbacks: &[String],
) -> Result<(), ConfigError> {
    let mut seen = HashSet::new();
    for tag in fallbacks {
        validate_server_reference(dns, field, tag)?;
        if !seen.insert(tag) {
            return Err(ConfigError::InvalidDns(format!(
                "{field} contains duplicate server `{tag}`"
            )));
        }
    }
    Ok(())
}

fn validate_role(
    dns: &DnsConfig,
    role: &str,
    server: Option<&str>,
    fallbacks: &[String],
) -> Result<(), ConfigError> {
    let server_field = format!("`dns.policy.{role}_server`");
    let fallback_field = format!("`dns.policy.{role}_fallback_servers`");
    if let Some(server) = server {
        validate_server_reference(dns, &server_field, server)?;
    } else if !fallbacks.is_empty() {
        return Err(ConfigError::InvalidDns(format!(
            "{fallback_field} requires {server_field}"
        )));
    }
    validate_fallbacks(dns, &fallback_field, fallbacks)?;
    if let Some(server) =
        server.filter(|server| fallbacks.iter().any(|fallback| fallback == server))
    {
        return Err(ConfigError::InvalidDns(format!(
            "{fallback_field} must not repeat primary server `{server}`"
        )));
    }
    Ok(())
}

fn validate_servers(
    dns: &DnsConfig,
    route_target_tags: &HashSet<String>,
) -> Result<(), ConfigError> {
    if dns.servers.is_empty() {
        return Err(ConfigError::InvalidDns(
            "`dns.servers` must contain at least one named backend".to_owned(),
        ));
    }

    let mut server_tags = HashSet::new();
    for (tag, server) in &dns.servers {
        validate_tag("DNS server", tag, &mut server_tags)
            .map_err(|error| ConfigError::InvalidDns(error.to_string()))?;
        if let Some(host) = server.host() {
            if host.trim().is_empty() {
                return Err(ConfigError::InvalidDns(format!(
                    "dns server `{tag}`: host must not be empty"
                )));
            }
            if server.port() == Some(0) {
                return Err(ConfigError::InvalidDns(format!(
                    "dns server `{tag}`: port must be greater than 0"
                )));
            }
        }
        if let DnsServerConfig::Doh { path, .. } = server {
            if !path.starts_with('/') {
                return Err(ConfigError::InvalidDns(format!(
                    "dns server `{tag}`: DoH path must start with `/`"
                )));
            }
        }
        if let Some(detour) = server.detour() {
            if !route_target_tags.contains(detour) {
                return Err(ConfigError::InvalidDns(format!(
                    "dns server `{tag}` references undefined detour `{detour}`"
                )));
            }
            if matches!(server, DnsServerConfig::Doq { .. }) {
                return Err(ConfigError::InvalidDns(format!(
                    "dns server `{tag}`: DoQ detour is unsupported because a proxy-aware UDP/QUIC carrier is not available"
                )));
            }
        }
        if !matches!(server, DnsServerConfig::System) {
            server
                .endpoint_addresses()
                .map_err(|error| ConfigError::InvalidDns(format!("dns server `{tag}`: {error}")))?;
        }
    }

    if !dns.servers.contains_key(&dns.default_server) {
        return Err(ConfigError::InvalidDns(format!(
            "`dns.default_server` references undefined server `{}`",
            dns.default_server
        )));
    }
    Ok(())
}

fn validate_cache_and_answer(dns: &DnsConfig) -> Result<(), ConfigError> {
    if dns
        .cache
        .as_ref()
        .is_some_and(|cache| cache.max_entries == 0)
    {
        return Err(ConfigError::InvalidDns(
            "`dns.cache.max_entries` must be greater than 0".to_owned(),
        ));
    }

    if let Some(reverse) = &dns.reverse_mapping {
        if reverse.max_entries == 0 {
            return Err(ConfigError::InvalidDns(
                "`dns.reverse_mapping.max_entries` must be greater than 0".to_owned(),
            ));
        }
        if reverse.max_domains_per_address < 2 {
            return Err(ConfigError::InvalidDns(
                "`dns.reverse_mapping.max_domains_per_address` must be at least 2 so shared addresses remain ambiguous".to_owned(),
            ));
        }
        if reverse.max_ttl_seconds == 0 {
            return Err(ConfigError::InvalidDns(
                "`dns.reverse_mapping.max_ttl_seconds` must be greater than 0".to_owned(),
            ));
        }
    }

    let Some(fake_ip) = dns.fake_ip() else {
        return Ok(());
    };
    let usable_ipv4 = match fake_ip.cidr.parse::<ipnet::IpNet>() {
        Ok(ipnet::IpNet::V4(net)) if net.prefix_len() <= 30 => {
            ((1_u128 << (32 - net.prefix_len())) - 2).min(usize::MAX as u128) as usize
        }
        Ok(ipnet::IpNet::V4(_)) => {
            return Err(ConfigError::InvalidDns(
                "`dns.answer.cidr` prefix length is too large for a fake-IP pool; minimum is /30 (4 addresses)".to_owned(),
            ));
        }
        Ok(ipnet::IpNet::V6(_)) => {
            return Err(ConfigError::InvalidDns(
                "`dns.answer.cidr` currently supports IPv4 only".to_owned(),
            ));
        }
        Err(_) => {
            return Err(ConfigError::InvalidDns(format!(
                "`dns.answer.cidr` is not a valid CIDR: {}",
                fake_ip.cidr
            )));
        }
    };
    let usable_ipv6 = fake_ip
        .ipv6_cidr
        .map(|cidr| match cidr.parse::<ipnet::IpNet>() {
            Ok(ipnet::IpNet::V6(net)) if net.prefix_len() <= 126 => {
                let host_bits = 128 - net.prefix_len();
                Ok(if u32::from(host_bits) >= usize::BITS {
                    usize::MAX
                } else {
                    1_usize << host_bits
                })
            }
            Ok(ipnet::IpNet::V6(_)) => Err(ConfigError::InvalidDns(
                "`dns.answer.ipv6_cidr` prefix length is too large for a fake-IP pool; minimum is /126 (4 addresses)".to_owned(),
            )),
            Ok(ipnet::IpNet::V4(_)) => Err(ConfigError::InvalidDns(
                "`dns.answer.ipv6_cidr` must be an IPv6 CIDR".to_owned(),
            )),
            Err(_) => Err(ConfigError::InvalidDns(format!(
                "`dns.answer.ipv6_cidr` is not a valid CIDR: {cidr}"
            ))),
        })
        .transpose()?;
    let usable_addresses = usable_ipv6.map_or(usable_ipv4, |usable| usable.min(usable_ipv4));
    if fake_ip.ttl_seconds == 0 {
        return Err(ConfigError::InvalidDns(
            "`dns.answer.ttl_seconds` must be greater than 0".to_owned(),
        ));
    }
    if fake_ip
        .max_entries
        .is_some_and(|max_entries| max_entries == 0 || max_entries > usable_addresses)
    {
        return Err(ConfigError::InvalidDns(format!(
            "`dns.answer.max_entries` must be between 1 and the {usable_addresses} usable addresses in the configured pool"
        )));
    }
    Ok(())
}

fn validate_dns_condition(
    condition: &RuleConditionConfig,
    rule_sets: &[RouteRuleSetConfig],
    rule_set_tags: &HashSet<String>,
) -> Result<(), ConfigError> {
    match condition {
        RuleConditionConfig::Inbound { .. }
        | RuleConditionConfig::Ip { .. }
        | RuleConditionConfig::IpVersion { .. }
        | RuleConditionConfig::IpIsPrivate { .. }
        | RuleConditionConfig::GeoIp { .. }
        | RuleConditionConfig::Asn { .. }
        | RuleConditionConfig::Sni { .. }
        | RuleConditionConfig::Port { .. }
        | RuleConditionConfig::SourceIp { .. }
        | RuleConditionConfig::SourceIpIsPrivate { .. }
        | RuleConditionConfig::SourceGeoIp { .. }
        | RuleConditionConfig::SourcePort { .. }
        | RuleConditionConfig::SourceMac { .. }
        | RuleConditionConfig::Network { .. }
        | RuleConditionConfig::Protocol { .. }
        | RuleConditionConfig::ProcessName { .. }
        | RuleConditionConfig::ProcessPath { .. }
        | RuleConditionConfig::ProcessPathRegex { .. }
        | RuleConditionConfig::ProcessUid { .. }
        | RuleConditionConfig::User { .. }
        | RuleConditionConfig::Principal { .. }
        | RuleConditionConfig::SpiffeTrustDomain { .. } => {
            return Err(ConfigError::InvalidRuleCondition(
                "condition requires facts unavailable before DNS resolution".to_owned(),
            ));
        }
        RuleConditionConfig::RuleSet { tag }
            if matches!(
                rule_sets
                    .iter()
                    .find(|rule_set| rule_set.tag == *tag)
                    .map(|rule_set| rule_set.format),
                Some(RuleSetFormatConfig::CidrList)
            ) =>
        {
            return Err(ConfigError::InvalidRuleCondition(format!(
                "rule set `{tag}` is CIDR-only and cannot dispatch a pre-resolution DNS query"
            )));
        }
        RuleConditionConfig::Not { item } => {
            validate_dns_condition(item, rule_sets, rule_set_tags)?;
        }
        RuleConditionConfig::And { items } | RuleConditionConfig::Or { items } => {
            for item in items {
                validate_dns_condition(item, rule_sets, rule_set_tags)?;
            }
        }
        RuleConditionConfig::Domain { .. }
        | RuleConditionConfig::DomainExact { .. }
        | RuleConditionConfig::DomainKeyword { .. }
        | RuleConditionConfig::DomainRegex { .. }
        | RuleConditionConfig::RuleSet { .. } => {}
    }
    condition.validate(&HashSet::new(), rule_set_tags)
}

fn validate_fake_ip_tun_overlap(
    runtime: &RuntimeOptionsConfig,
    dns: &DnsConfig,
) -> Result<(), ConfigError> {
    let (Some(tun), Some(fake_ip)) = (runtime.tun.as_ref(), dns.fake_ip()) else {
        return Ok(());
    };
    let mut pools = vec![fake_ip
        .cidr
        .parse::<ipnet::IpNet>()
        .map_err(|error| ConfigError::InvalidDns(format!("invalid fake-IP CIDR: {error}")))?];
    if let Some(cidr) = fake_ip.ipv6_cidr {
        pools.push(cidr.parse::<ipnet::IpNet>().map_err(|error| {
            ConfigError::InvalidDns(format!("invalid IPv6 fake-IP CIDR: {error}"))
        })?);
    }
    let primary = parse_address(&tun.addr, "TUN")?;
    let secondary = if let Some(secondary) = tun.secondary_addr.as_deref() {
        Some(parse_address(secondary, "secondary TUN")?)
    } else if tun.dual_stack {
        Some(if primary.is_ipv4() {
            "fd66::1".parse().expect("static IPv6 address")
        } else {
            "10.66.0.1".parse().expect("static IPv4 address")
        })
    } else {
        None
    };

    let mut owned = vec![primary];
    if let Some(secondary) = secondary {
        owned.push(secondary);
    }
    owned.extend(owned.clone().into_iter().filter_map(next_ip));

    if let Some(address) = owned
        .into_iter()
        .find(|address| pools.iter().any(|pool| pool.contains(address)))
    {
        return Err(ConfigError::InvalidRuntime(format!(
            "Fake-IP pool overlaps TUN-owned address `{address}`; choose non-overlapping `dns.answer.cidr` and `dns.answer.ipv6_cidr` values"
        )));
    }
    Ok(())
}

fn parse_address(value: &str, role: &str) -> Result<std::net::IpAddr, ConfigError> {
    value
        .split('/')
        .next()
        .unwrap_or_default()
        .parse()
        .map_err(|error| ConfigError::InvalidRuntime(format!("invalid {role} address: {error}")))
}

fn next_ip(address: std::net::IpAddr) -> Option<std::net::IpAddr> {
    match address {
        std::net::IpAddr::V4(address) => address
            .to_bits()
            .checked_add(1)
            .map(std::net::Ipv4Addr::from_bits)
            .map(std::net::IpAddr::V4),
        std::net::IpAddr::V6(address) => address
            .to_bits()
            .checked_add(1)
            .map(std::net::Ipv6Addr::from_bits)
            .map(std::net::IpAddr::V6),
    }
}
