use ipnet::IpNet;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    /// Direct-access exceptions evaluated before rule/global mode selection.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bypass: Vec<RuleConditionConfig>,
    /// Shared rule-set resources consumed by traffic routing and DNS dispatch.
    #[serde(default)]
    pub rule_sets: Vec<RouteRuleSetConfig>,
    #[serde(default)]
    pub rules: Vec<RouteRuleConfig>,
    /// Concrete outbounds whose protocol advertises destination prefixes.
    /// User rules run first; advertised routes use longest-prefix match before `final`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auto_outbounds: Vec<String>,
    #[serde(rename = "final")]
    pub final_action: RouteActionConfig,
    #[serde(default, skip_serializing_if = "RouteModeConfig::is_auto")]
    pub final_mode: RouteModeConfig,
    /// Path to a GeoLite2-Country.mmdb file for `geoip` and `source_geoip` conditions.
    #[serde(default)]
    pub geoip_database: Option<String>,
    /// Path to a GeoLite2-ASN.mmdb file for the `asn` condition.
    #[serde(default)]
    pub asn_database: Option<String>,
    /// URL rewrite rules applied before routing.
    #[serde(default)]
    pub url_rewrite: Vec<UrlRewriteRule>,
}

/// Domain rewrite rule: `from` or `from_regex` ->`to`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UrlRewriteRule {
    /// Exact domain to match.
    #[serde(default)]
    pub from: Option<String>,
    /// Regex pattern to match against the domain.
    #[serde(default)]
    pub from_regex: Option<String>,
    /// Replacement domain.  Supports `$1`, `$2`, etc. for regex captures.
    pub to: String,
    /// If set, return an HTTP redirect response (e.g. 302) instead of
    /// silently rewriting the target.  Only meaningful for HTTP-based
    /// protocols; SOCKS5 etc. ignore this and silently rewrite.
    #[serde(default)]
    pub status_code: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteRuleSetConfig {
    pub tag: String,
    #[serde(rename = "type")]
    pub source_type: RuleSetSourceType,
    /// Path to a local file, or fallback cache path for URL sources.
    pub path: String,
    /// URL to fetch the rule set from (required when type = "url").
    #[serde(default)]
    pub url: Option<String>,
    /// Re-fetch interval in seconds (default 86400 = 24h).
    #[serde(default = "default_rule_set_update_interval")]
    pub update_interval_seconds: u64,
    pub format: RuleSetFormatConfig,
}

impl RouteRuleSetConfig {
    pub fn source_path(&self) -> &str {
        &self.path
    }
}

/// Compatibility alias for code written against the short-lived top-level
/// rule-set model. Serialized configuration uses `route.rule_sets`.
pub type RuleSetConfig = RouteRuleSetConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleSetSourceType {
    #[serde(rename = "file")]
    File,
    #[serde(rename = "url")]
    Url,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleSetFormatConfig {
    #[serde(rename = "domain_list")]
    DomainList,
    #[serde(rename = "cidr_list")]
    CidrList,
    #[serde(rename = "zero_rule_ir", alias = "zero_ir")]
    ZeroRuleIr,
    #[serde(rename = "zrs")]
    Zrs,
}

fn default_rule_set_update_interval() -> u64 {
    86400
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteRuleConfig {
    pub condition: RuleConditionConfig,
    pub action: RouteActionConfig,
    #[serde(default, skip_serializing_if = "RouteModeConfig::is_auto")]
    pub mode: RouteModeConfig,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteModeConfig {
    #[default]
    Auto,
    Packet,
    Flow,
    /// TCP/UDP use Flow; ICMP Echo requires an outbound-addressed Packet adapter.
    Translate,
}

impl RouteModeConfig {
    pub const fn is_auto(&self) -> bool {
        matches!(self, Self::Auto)
    }

    pub const fn compile(self) -> zero_router::RouteMode {
        match self {
            Self::Auto => zero_router::RouteMode::Auto,
            Self::Packet => zero_router::RouteMode::Packet,
            Self::Flow => zero_router::RouteMode::Flow,
            Self::Translate => zero_router::RouteMode::Translate,
        }
    }
}

/// Port selector accepting either a single integer (`443`) or a string range (`"8000-8080"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PortSpecConfig {
    Single(u16),
    Range(String),
}

impl PortSpecConfig {
    pub fn to_port_range(&self) -> Result<zero_router::PortRange, String> {
        match self {
            Self::Single(port) => zero_router::PortRange::single(*port),
            Self::Range(raw) => zero_router::PortRange::parse(raw),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum RuleConditionConfig {
    #[serde(rename = "inbound")]
    Inbound { values: Vec<String> },
    #[serde(rename = "domain")]
    Domain { values: Vec<String> },
    /// Exact ASCII case-insensitive domain match (does not match subdomains).
    #[serde(rename = "domain_exact")]
    DomainExact { values: Vec<String> },
    #[serde(rename = "domain_keyword")]
    DomainKeyword { values: Vec<String> },
    #[serde(rename = "domain_regex")]
    DomainRegex { values: Vec<String> },
    #[serde(rename = "ip")]
    Ip { values: Vec<IpNet> },
    /// Match destination IP version (`4` and/or `6`).
    #[serde(rename = "ip_version")]
    IpVersion { values: Vec<u8> },
    /// Match whether destination IP is private, loopback, link-local, CGNAT, ULA, or reserved.
    #[serde(rename = "ip_is_private")]
    IpIsPrivate {
        #[serde(default = "default_true")]
        value: bool,
    },
    #[serde(rename = "rule_set")]
    RuleSet { tag: String },
    #[serde(rename = "geoip")]
    GeoIp { values: Vec<String> },
    /// Match destination Autonomous System Number (requires `route.asn_database`).
    #[serde(rename = "asn")]
    Asn { values: Vec<u32> },
    #[serde(rename = "sni")]
    Sni { values: Vec<String> },
    #[serde(rename = "port")]
    Port { values: Vec<PortSpecConfig> },
    #[serde(rename = "source_ip")]
    SourceIp { values: Vec<IpNet> },
    /// Match whether client source IP is private/reserved.
    #[serde(rename = "source_ip_is_private")]
    SourceIpIsPrivate {
        #[serde(default = "default_true")]
        value: bool,
    },
    /// Match GeoIP country code against client source IP (uses `route.geoip_database`).
    #[serde(rename = "source_geoip")]
    SourceGeoIp { values: Vec<String> },
    #[serde(rename = "source_port")]
    SourcePort { values: Vec<PortSpecConfig> },
    /// Match client L2 hardware MAC address (`aa:bb:cc:dd:ee:ff` or `AA-BB-CC-DD-EE-FF`).
    #[serde(rename = "source_mac")]
    SourceMac { values: Vec<String> },
    #[serde(rename = "network")]
    Network { values: Vec<String> },
    #[serde(rename = "protocol")]
    Protocol { values: Vec<String> },
    #[serde(rename = "process_name")]
    ProcessName { values: Vec<String> },
    #[serde(rename = "process_path")]
    ProcessPath { values: Vec<String> },
    /// Regex match against local process executable path.
    #[serde(rename = "process_path_regex")]
    ProcessPathRegex { values: Vec<String> },
    /// Match local process owner UID (Linux/macOS/Android).
    #[serde(rename = "process_uid")]
    ProcessUid { values: Vec<u32> },
    #[serde(rename = "user")]
    User { values: Vec<String> },
    /// Match authenticated principal identity (exact or segment-boundary `/*` prefix).
    #[serde(rename = "principal")]
    Principal { values: Vec<String> },
    /// Match SPIFFE trust domain from `spiffe://<trust-domain>/<workload-path>`.
    #[serde(rename = "spiffe_trust_domain")]
    SpiffeTrustDomain { values: Vec<String> },
    #[serde(rename = "not")]
    Not { item: Box<RuleConditionConfig> },
    #[serde(rename = "and")]
    And { items: Vec<RuleConditionConfig> },
    #[serde(rename = "or")]
    Or { items: Vec<RuleConditionConfig> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum RouteActionConfig {
    #[serde(rename = "direct")]
    Direct,
    #[serde(rename = "reject")]
    Reject,
    #[serde(rename = "route")]
    Route { outbound: String },
}
