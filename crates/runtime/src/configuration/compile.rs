use std::collections::HashMap;
use std::path::Path;

use zero_router::{RouteAction, Rule, RuleCondition, RuleSet, RuleSetMatcher};

use super::io::ConfigurationIo;
use super::rule_sets::{compile_rule_sets, compile_rule_sets_owned, CompiledRuleSets};
use zero_config::{
    ConfigError, DnsConfig, RouteActionConfig, RouteConfig, RouteRuleConfig, RuleConditionConfig,
    RuntimeConfig,
};

pub trait RuntimeConfigPreparation {
    fn compile_route_bypass(&self) -> Result<RuleSet, ConfigError>;
    fn compile_route(&self) -> Result<RuleSet, ConfigError>;
    fn compile_dns_dispatch(
        &self,
    ) -> Result<Option<zero_router::DomainDispatcher<String>>, ConfigError>;
}
trait RouteCompilation {
    fn compile(
        &self,
        compiled_rule_sets: &CompiledRuleSets,
        geoip: Option<std::sync::Arc<maxminddb::Reader<Vec<u8>>>>,
        asn: Option<std::sync::Arc<maxminddb::Reader<Vec<u8>>>>,
    ) -> Result<RuleSet, ConfigError>;
}
pub trait DnsConfigPreparation {
    fn compile_dispatch(
        &self,
        rule_sets: &[zero_config::RouteRuleSetConfig],
        base_dir: Option<&Path>,
    ) -> Result<zero_router::DomainDispatcher<String>, ConfigError>;
}
trait DnsCompilation {
    fn compile_dispatch_with(
        &self,
        compiled_rule_sets: &CompiledRuleSets,
    ) -> Result<zero_router::DomainDispatcher<String>, ConfigError>;
}
trait RuleCompilation {
    fn compile(
        &self,
        compiled_rule_sets: &HashMap<String, RuleSetMatcher>,
    ) -> Result<Rule, ConfigError>;
}
trait ConditionCompilation {
    fn compile(
        &self,
        compiled_rule_sets: &HashMap<String, RuleSetMatcher>,
    ) -> Result<RuleCondition, ConfigError>;
}

impl RuntimeConfigPreparation for RuntimeConfig {
    fn compile_route_bypass(&self) -> Result<RuleSet, ConfigError> {
        super::with_cold_io(|owner| {
            if self.route.bypass.is_empty() {
                return Ok(RuleSet::new(Vec::new(), RouteAction::Reject));
            }
            let resources = self.route.bypass.iter().any(bypass_uses_resources);
            let compiled = if resources {
                compile_rule_sets_owned(&self.route.rule_sets, self.source_dir(), owner)?
            } else {
                CompiledRuleSets::new()
            };
            let geoip = if resources {
                load_mmdb(
                    "geoip",
                    self.route.geoip_database.as_deref(),
                    self.source_dir(),
                    owner,
                )?
            } else {
                None
            };
            let asn = if resources {
                load_mmdb(
                    "asn",
                    self.route.asn_database.as_deref(),
                    self.source_dir(),
                    owner,
                )?
            } else {
                None
            };
            compile_bypass(&self.route, &compiled, geoip, asn)
        })
    }
    fn compile_route(&self) -> Result<RuleSet, ConfigError> {
        super::with_cold_io(|owner| {
            let compiled =
                compile_rule_sets_owned(&self.route.rule_sets, self.source_dir(), owner)?;
            let geoip = load_mmdb(
                "geoip",
                self.route.geoip_database.as_deref(),
                self.source_dir(),
                owner,
            )?;
            let asn = load_mmdb(
                "asn",
                self.route.asn_database.as_deref(),
                self.source_dir(),
                owner,
            )?;
            compile_route(self, &compiled, geoip, asn)
        })
    }
    fn compile_dns_dispatch(
        &self,
    ) -> Result<Option<zero_router::DomainDispatcher<String>>, ConfigError> {
        self.runtime
            .dns
            .as_ref()
            .map(|dns| dns.compile_dispatch(&self.route.rule_sets, self.source_dir()))
            .transpose()
    }
}

fn compile_route(
    config: &RuntimeConfig,
    compiled: &CompiledRuleSets,
    geoip: Option<std::sync::Arc<maxminddb::Reader<Vec<u8>>>>,
    asn: Option<std::sync::Arc<maxminddb::Reader<Vec<u8>>>>,
) -> Result<RuleSet, ConfigError> {
    let mut router = config.route.compile(compiled, geoip, asn)?;
    router.rules.extend(
        config
            .automatic_route_prefixes()?
            .into_iter()
            .map(|(prefix, tag)| Rule {
                condition: RuleCondition::Ip(vec![prefix]),
                action: RouteAction::Route(tag),
                mode: zero_router::RouteMode::Auto,
            }),
    );
    Ok(router)
}
fn compile_bypass(
    route: &RouteConfig,
    compiled: &CompiledRuleSets,
    geoip: Option<std::sync::Arc<maxminddb::Reader<Vec<u8>>>>,
    asn: Option<std::sync::Arc<maxminddb::Reader<Vec<u8>>>>,
) -> Result<RuleSet, ConfigError> {
    let mut bypass = route.clone();
    bypass.rules = bypass
        .bypass
        .iter()
        .cloned()
        .map(|condition| RouteRuleConfig {
            condition,
            action: RouteActionConfig::Direct,
            mode: zero_config::RouteModeConfig::Auto,
        })
        .collect();
    bypass.final_action = RouteActionConfig::Reject;
    bypass.final_mode = zero_config::RouteModeConfig::Auto;
    bypass.compile(compiled, geoip, asn)
}

pub(super) fn prepare(
    config: &RuntimeConfig,
    owner: &ConfigurationIo,
) -> Result<super::PreparedRouting, ConfigError> {
    let compiled = compile_rule_sets_owned(&config.route.rule_sets, config.source_dir(), owner)?;
    let geoip = load_mmdb(
        "geoip",
        config.route.geoip_database.as_deref(),
        config.source_dir(),
        owner,
    )?;
    let asn = load_mmdb(
        "asn",
        config.route.asn_database.as_deref(),
        config.source_dir(),
        owner,
    )?;
    let router = compile_route(config, &compiled, geoip.clone(), asn.clone())?;
    let bypass_needs_resources = config.route.bypass.iter().any(bypass_uses_resources);
    let bypass_geoip = bypass_needs_resources.then_some(geoip).flatten();
    let bypass_asn = bypass_needs_resources.then_some(asn).flatten();
    Ok(super::PreparedRouting {
        router: std::sync::Arc::new(router),
        bypass: std::sync::Arc::new(compile_bypass(
            &config.route,
            &compiled,
            bypass_geoip,
            bypass_asn,
        )?),
        dns_dispatch: config
            .runtime
            .dns
            .as_ref()
            .map(|dns| dns.compile_dispatch_with(&compiled))
            .transpose()?,
    })
}

fn load_mmdb(
    kind: &str,
    path: Option<&str>,
    base_dir: Option<&Path>,
    owner: &ConfigurationIo,
) -> Result<Option<std::sync::Arc<maxminddb::Reader<Vec<u8>>>>, ConfigError> {
    path.map(|path| {
        let resolved = resolve_path(path, base_dir);
        let data = owner.read(&resolved).map_err(|source| {
            ConfigError::InvalidRuleSet(format!(
                "failed to read {kind} database at {}: {source}",
                resolved.display()
            ))
        })?;
        maxminddb::Reader::from_source(data)
            .map(std::sync::Arc::new)
            .map_err(|error| {
                ConfigError::InvalidRuleSet(format!("invalid {kind} database: {error}"))
            })
    })
    .transpose()
}

impl RouteCompilation for RouteConfig {
    fn compile(
        &self,
        compiled_rule_sets: &CompiledRuleSets,
        geoip: Option<std::sync::Arc<maxminddb::Reader<Vec<u8>>>>,
        asn: Option<std::sync::Arc<maxminddb::Reader<Vec<u8>>>>,
    ) -> Result<RuleSet, ConfigError> {
        let mut rules = Vec::with_capacity(self.rules.len());

        for rule in &self.rules {
            rules.push(rule.compile(compiled_rule_sets)?);
        }

        let mut router = if let Some(reader) = geoip {
            RuleSet::with_geoip(rules, self.final_action.compile(), reader)
        } else {
            RuleSet::new(rules, self.final_action.compile())
        };
        if let Some(reader) = asn {
            router = router.with_asn_db(reader);
        }
        router.final_mode = self.final_mode.compile();
        Ok(router)
    }
}

impl DnsConfigPreparation for DnsConfig {
    fn compile_dispatch(
        &self,
        rule_sets: &[zero_config::RouteRuleSetConfig],
        base_dir: Option<&Path>,
    ) -> Result<zero_router::DomainDispatcher<String>, ConfigError> {
        let compiled_rule_sets = compile_rule_sets(rule_sets, base_dir)?;
        self.compile_dispatch_with(&compiled_rule_sets)
    }
}

impl DnsCompilation for DnsConfig {
    fn compile_dispatch_with(
        &self,
        compiled_rule_sets: &CompiledRuleSets,
    ) -> Result<zero_router::DomainDispatcher<String>, ConfigError> {
        let rules = self
            .dispatch
            .iter()
            .map(|rule| {
                let target = rule
                    .rcode
                    .map(|rcode| rcode.dispatch_sentinel().to_owned())
                    .unwrap_or_else(|| rule.server.clone());
                Ok((rule.condition.compile(compiled_rule_sets)?, target))
            })
            .collect::<Result<Vec<_>, ConfigError>>()?;
        Ok(zero_router::DomainDispatcher::new(
            rules,
            self.default_server.clone(),
        ))
    }
}

fn resolve_path(path: &str, base_dir: Option<&Path>) -> std::path::PathBuf {
    let candidate = std::path::Path::new(path);
    if candidate.is_absolute() {
        return candidate.to_path_buf();
    }
    match base_dir {
        Some(base_dir) => base_dir.join(candidate),
        None => candidate.to_path_buf(),
    }
}

impl RuleCompilation for RouteRuleConfig {
    fn compile(
        &self,
        compiled_rule_sets: &HashMap<String, RuleSetMatcher>,
    ) -> Result<Rule, ConfigError> {
        Ok(Rule {
            condition: self.condition.compile(compiled_rule_sets)?,
            action: self.action.compile(),
            mode: self.mode.compile(),
        })
    }
}

impl ConditionCompilation for RuleConditionConfig {
    fn compile(
        &self,
        compiled_rule_sets: &HashMap<String, RuleSetMatcher>,
    ) -> Result<RuleCondition, ConfigError> {
        match self {
            Self::Inbound { values } => {
                validate_non_empty_values("inbound", values)?;
                Ok(RuleCondition::Inbound(values.clone()))
            }
            Self::Domain { values } => {
                validate_domain_values(values)?;
                Ok(RuleCondition::Domain(values.clone()))
            }
            Self::DomainExact { values } => {
                validate_non_empty_values("domain_exact", values)?;
                Ok(RuleCondition::DomainExact(values.clone()))
            }
            Self::DomainKeyword { values } => {
                validate_domain_values(values)?;
                Ok(RuleCondition::DomainKeyword(values.clone()))
            }
            Self::DomainRegex { values } => {
                let compiled: Result<Vec<_>, _> = values
                    .iter()
                    .map(|p| zero_router::CompiledRegex::new(p.clone()))
                    .collect();
                match compiled {
                    Ok(regexes) => Ok(RuleCondition::DomainRegex(regexes)),
                    Err(e) => Err(ConfigError::InvalidRuleCondition(format!(
                        "invalid regex pattern: {e}"
                    ))),
                }
            }
            Self::Ip { values } => {
                if values.is_empty() {
                    return Err(ConfigError::InvalidRuleCondition(
                        "`ip` condition requires at least one CIDR".to_owned(),
                    ));
                }

                Ok(RuleCondition::Ip(values.clone()))
            }
            Self::IpVersion { values } => {
                if values.is_empty() {
                    return Err(ConfigError::InvalidRuleCondition(
                        "`ip_version` condition requires at least one value (`4` or `6`)"
                            .to_owned(),
                    ));
                }
                for &version in values {
                    if version != 4 && version != 6 {
                        return Err(ConfigError::InvalidRuleCondition(format!(
                            "invalid `ip_version` value `{version}`: expected `4` or `6`"
                        )));
                    }
                }
                Ok(RuleCondition::IpVersion(values.clone()))
            }
            Self::IpIsPrivate { value } => Ok(RuleCondition::IpIsPrivate(*value)),
            Self::RuleSet { tag } => compiled_rule_sets
                .get(tag)
                .cloned()
                .map(RuleCondition::RuleSet)
                .ok_or_else(|| ConfigError::UndefinedRuleSetTag { tag: tag.clone() }),
            Self::GeoIp { values } => {
                if values.is_empty() {
                    return Err(ConfigError::InvalidRuleCondition(
                        "`geoip` condition requires at least one country code".to_owned(),
                    ));
                }
                Ok(RuleCondition::GeoIp(values.clone()))
            }
            Self::Asn { values } => {
                if values.is_empty() {
                    return Err(ConfigError::InvalidRuleCondition(
                        "`asn` condition requires at least one ASN".to_owned(),
                    ));
                }
                Ok(RuleCondition::Asn(values.clone()))
            }
            Self::Sni { values } => {
                validate_domain_values(values)?;
                Ok(RuleCondition::Sni(values.clone()))
            }
            Self::Port { values } => {
                let ranges = compile_port_ranges("port", values)?;
                Ok(RuleCondition::Port(ranges))
            }
            Self::SourceIp { values } => {
                if values.is_empty() {
                    return Err(ConfigError::InvalidRuleCondition(
                        "`source_ip` condition requires at least one CIDR".to_owned(),
                    ));
                }
                Ok(RuleCondition::SourceIp(values.clone()))
            }
            Self::SourceIpIsPrivate { value } => Ok(RuleCondition::SourceIpIsPrivate(*value)),
            Self::SourceGeoIp { values } => {
                validate_non_empty_values("source_geoip", values)?;
                Ok(RuleCondition::SourceGeoIp(values.clone()))
            }
            Self::SourcePort { values } => {
                let ranges = compile_port_ranges("source_port", values)?;
                Ok(RuleCondition::SourcePort(ranges))
            }
            Self::SourceMac { values } => {
                validate_non_empty_values("source_mac", values)?;
                let mut macs = Vec::with_capacity(values.len());
                for raw in values {
                    let mac = zero_core::MacAddress::parse(raw).ok_or_else(|| {
                        ConfigError::InvalidRuleCondition(format!(
                            "invalid `source_mac` address `{raw}`: expected 6 hex octets separated by `:` or `-`"
                        ))
                    })?;
                    macs.push(mac);
                }
                Ok(RuleCondition::SourceMac(macs))
            }
            Self::Network { values } => {
                validate_non_empty_values("network", values)?;
                Ok(RuleCondition::Network(
                    values
                        .iter()
                        .map(|v| v.trim().to_ascii_lowercase())
                        .collect(),
                ))
            }
            Self::Protocol { values } => {
                validate_non_empty_values("protocol", values)?;
                Ok(RuleCondition::Protocol(
                    values
                        .iter()
                        .map(|v| v.trim().to_ascii_lowercase())
                        .collect(),
                ))
            }
            Self::ProcessName { values } => {
                validate_non_empty_values("process_name", values)?;
                Ok(RuleCondition::ProcessName(values.clone()))
            }
            Self::ProcessPath { values } => {
                validate_non_empty_values("process_path", values)?;
                Ok(RuleCondition::ProcessPath(values.clone()))
            }
            Self::ProcessPathRegex { values } => {
                validate_non_empty_values("process_path_regex", values)?;
                let compiled: Result<Vec<_>, _> = values
                    .iter()
                    .map(|p| zero_router::CompiledRegex::new(p.clone()))
                    .collect();
                match compiled {
                    Ok(regexes) => Ok(RuleCondition::ProcessPathRegex(regexes)),
                    Err(e) => Err(ConfigError::InvalidRuleCondition(format!(
                        "invalid `process_path_regex` pattern: {e}"
                    ))),
                }
            }
            Self::ProcessUid { values } => {
                if values.is_empty() {
                    return Err(ConfigError::InvalidRuleCondition(
                        "`process_uid` condition requires at least one UID".to_owned(),
                    ));
                }
                Ok(RuleCondition::ProcessUid(values.clone()))
            }
            Self::User { values } => {
                validate_non_empty_values("user", values)?;
                Ok(RuleCondition::User(values.clone()))
            }
            Self::Principal { values } => {
                validate_non_empty_values("principal", values)?;
                Ok(RuleCondition::Principal(values.clone()))
            }
            Self::SpiffeTrustDomain { values } => {
                validate_non_empty_values("spiffe_trust_domain", values)?;
                Ok(RuleCondition::SpiffeTrustDomain(
                    values
                        .iter()
                        .map(|v| v.trim().to_ascii_lowercase())
                        .collect(),
                ))
            }
            Self::Not { item } => Ok(RuleCondition::Not(Box::new(
                item.compile(compiled_rule_sets)?,
            ))),
            Self::And { items } => {
                compile_nested_condition("and", items, compiled_rule_sets, RuleCondition::And)
            }
            Self::Or { items } => {
                compile_nested_condition("or", items, compiled_rule_sets, RuleCondition::Or)
            }
        }
    }
}

fn validate_domain_values(values: &[String]) -> Result<(), ConfigError> {
    validate_non_empty_values("domain", values)
}

fn validate_non_empty_values(kind: &str, values: &[String]) -> Result<(), ConfigError> {
    if values.is_empty() {
        return Err(ConfigError::InvalidRuleCondition(format!(
            "`{kind}` condition requires at least one value"
        )));
    }

    if values.iter().any(|value| value.trim().is_empty()) {
        return Err(ConfigError::InvalidRuleCondition(format!(
            "`{kind}` condition does not allow empty values"
        )));
    }

    Ok(())
}

fn compile_nested_condition<F>(
    kind: &'static str,
    items: &[RuleConditionConfig],
    compiled_rule_sets: &HashMap<String, RuleSetMatcher>,
    wrap: F,
) -> Result<RuleCondition, ConfigError>
where
    F: Fn(Vec<RuleCondition>) -> RuleCondition,
{
    if items.is_empty() {
        return Err(ConfigError::InvalidRuleCondition(format!(
            "`{kind}` condition requires at least one nested condition"
        )));
    }

    let mut compiled = Vec::with_capacity(items.len());
    for item in items {
        compiled.push(item.compile(compiled_rule_sets)?);
    }

    Ok(wrap(compiled))
}

fn compile_port_ranges(
    kind: &str,
    values: &[zero_config::PortSpecConfig],
) -> Result<Vec<zero_router::PortRange>, ConfigError> {
    if values.is_empty() {
        return Err(ConfigError::InvalidRuleCondition(format!(
            "`{kind}` condition requires at least one port or port range"
        )));
    }
    values
        .iter()
        .map(|spec| {
            spec.to_port_range().map_err(|error| {
                ConfigError::InvalidRuleCondition(format!("invalid `{kind}` value: {error}"))
            })
        })
        .collect()
}

fn bypass_uses_resources(condition: &RuleConditionConfig) -> bool {
    match condition {
        RuleConditionConfig::RuleSet { .. }
        | RuleConditionConfig::GeoIp { .. }
        | RuleConditionConfig::SourceGeoIp { .. }
        | RuleConditionConfig::Asn { .. } => true,
        RuleConditionConfig::Not { item } => bypass_uses_resources(item),
        RuleConditionConfig::And { items } | RuleConditionConfig::Or { items } => {
            items.iter().any(bypass_uses_resources)
        }
        _ => false,
    }
}
