use serde::{Deserialize, Serialize};

use crate::Permission;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "method", content = "params")]
pub enum CommandRequest {
    #[serde(rename = "stats.reset")]
    StatsReset(crate::StatsResetCommand),
    #[serde(rename = "config.validate")]
    ConfigValidate(ConfigValidateCommand),
    #[serde(rename = "config.apply")]
    ConfigApply(ConfigApplyCommand),
    #[serde(rename = "config.apply_runtime")]
    ConfigApplyRuntime(ConfigApplyCommand),
    #[serde(rename = "packet_routes.close")]
    PacketRouteClose(crate::PacketRouteCloseCommand),
    #[serde(rename = "flows.close")]
    FlowClose(FlowCloseCommand),
    #[serde(rename = "principals.revoke")]
    PrincipalRevoke(PrincipalRevokeCommand),
    #[serde(rename = "policies.select")]
    PolicySelect(PolicySelectCommand),
    #[serde(rename = "probes.run")]
    ProbesRun(ProbeRun),
    #[serde(rename = "probes.snapshot")]
    ProbesSnapshot(ProbeSnapshot),
    #[serde(rename = "probes.cancel")]
    ProbesCancel(ProbeCancel),
    #[serde(rename = "policies.probe")]
    PolicyProbe(PolicyProbeCommand),
    #[serde(rename = "diagnostics.probe_target")]
    DiagnosticsProbeTarget(DiagnosticsProbeTargetCommand),
    #[serde(rename = "diagnostics.probe_outbound")]
    DiagnosticsProbeOutbound(DiagnosticsProbeOutboundCommand),
    #[serde(rename = "diagnostics.probe_tcp_half_close")]
    DiagnosticsProbeTcpHalfClose(DiagnosticsProbeTcpHalfCloseCommand),
    #[serde(rename = "diagnostics.dns_lookup")]
    DiagnosticsDnsLookup(DiagnosticsDnsLookupCommand),
    #[serde(rename = "diagnostics.dns_cache")]
    DiagnosticsDnsCache(DiagnosticsDnsCacheCommand),
    #[serde(rename = "diagnostics.fakeip_lookup")]
    DiagnosticsFakeipLookup(DiagnosticsFakeipLookupCommand),
    #[serde(rename = "fakeip.clear")]
    FakeIpClear(FakeIpClearCommand),
    #[serde(rename = "diagnostics.trace_route")]
    DiagnosticsTraceRoute(DiagnosticsTraceRouteCommand),
    #[serde(rename = "mode.set")]
    ModeSet(ModeSetCommand),
    #[serde(rename = "tun.start")]
    TunStart(TunStartCommand),
    #[serde(rename = "tun.stop")]
    TunStop(TunStopCommand),
    #[serde(rename = "endpoints.set_state")]
    EndpointSetState(crate::EndpointSetStateCommand),
    #[serde(rename = "endpoints.set_directions")]
    EndpointSetDirections(crate::EndpointSetDirectionsCommand),
    #[serde(rename = "endpoints.restart")]
    EndpointRestart(crate::EndpointOperationCommand),
    #[serde(rename = "endpoints.clear_overrides")]
    EndpointClearOverrides(crate::EndpointOperationCommand),
    #[serde(rename = "endpoints.diagnose")]
    EndpointDiagnose(crate::EndpointDiagnoseCommand),
    #[serde(rename = "tun.recover")]
    TunRecover(TunRecoverCommand),
    #[serde(rename = "maintenance.notify")]
    MaintenanceNotify(crate::MaintenanceNotifyCommand),
}

impl CommandRequest {
    pub fn required_permission(&self) -> Permission {
        match self {
            Self::ConfigValidate(_) | Self::ConfigApply(_) | Self::ConfigApplyRuntime(_) => {
                Permission::Config
            }
            Self::FlowClose(_)
            | Self::PrincipalRevoke(_)
            | Self::PolicySelect(_)
            | Self::PolicyProbe(_) => Permission::Control,
            Self::ProbesRun(_)
            | Self::ProbesSnapshot(_)
            | Self::ProbesCancel(_)
            | Self::PacketRouteClose(_)
            | Self::StatsReset(_)
            | Self::DiagnosticsProbeTarget(_)
            | Self::DiagnosticsProbeOutbound(_)
            | Self::DiagnosticsProbeTcpHalfClose(_)
            | Self::DiagnosticsDnsLookup(_)
            | Self::DiagnosticsDnsCache(_)
            | Self::DiagnosticsFakeipLookup(_)
            | Self::FakeIpClear(_)
            | Self::DiagnosticsTraceRoute(_)
            | Self::ModeSet(_)
            | Self::TunStart(_)
            | Self::TunRecover(_)
            | Self::TunStop(_)
            | Self::EndpointSetState(_)
            | Self::EndpointSetDirections(_)
            | Self::EndpointRestart(_)
            | Self::EndpointClearOverrides(_)
            | Self::EndpointDiagnose(_)
            | Self::MaintenanceNotify(_) => Permission::Admin,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandResponse {
    #[serde(default)]
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
}

impl CommandResponse {
    pub fn accepted() -> Self {
        Self {
            accepted: true,
            result: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigValidateCommand {
    pub config: serde_json::Value,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowCloseCommand {
    #[serde(default)]
    pub flow_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalRevokeCommand {
    #[serde(default)]
    pub principal_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Also mark the principal disabled in the runtime policy registry until
    /// config reload / reinstate.
    #[serde(default)]
    pub block_reconnect: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySelectCommand {
    #[serde(default)]
    pub policy_tag: String,
    #[serde(default)]
    pub target_tag: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyProbeCommand {
    #[serde(default)]
    pub policy_tag: String,
    /// Optional caller-supplied correlation identity. An empty value is
    /// treated as absent and the core generates an operation identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigApplyCommand {
    #[serde(default)]
    pub config: serde_json::Value,
}

impl Default for ConfigApplyCommand {
    fn default() -> Self {
        Self {
            config: serde_json::Value::Null,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsProbeTargetCommand {
    #[serde(default)]
    pub target_tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
}

/// Probe a single outbound **through the proxy** (full TLS + protocol
/// handshake, then an HTTP HEAD to `url`, measuring time to first byte).
///
/// Unlike [`DiagnosticsProbeTargetCommand`] (direct TCP reachability) and
/// `policies.probe` (async, group-level), this is **synchronous** and
/// measures a single node's end-to-end proxy latency — what a GUI needs for
/// "tap one node to test it".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsProbeOutboundCommand {
    /// Tag of the outbound (leaf or fallback group) to probe.
    #[serde(default)]
    pub target_tag: String,
    /// Legacy command-level URL override. `runtime.latency_test_url` takes
    /// precedence when configured; otherwise this value is used before the
    /// built-in default.
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
}

/// Probe a single concrete outbound member for TCP half-close post-EOF response
/// delivery against the deployer-configured controlled target.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsProbeTcpHalfCloseCommand {
    /// Tag of the outbound member to probe.
    #[serde(default)]
    pub target_tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeSetCommand {
    /// One of: "rule", "global", "direct"
    #[serde(default)]
    pub mode: String,
    /// Required when mode is "global" — the outbound tag to route all traffic to.
    #[serde(default)]
    pub outbound: Option<String>,
}

/// Record type filter for `diagnostics.dns_lookup`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum DnsLookupRecordType {
    A,
    Aaaa,
    Both,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsDnsLookupCommand {
    #[serde(default)]
    pub hostname: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_type: Option<DnsLookupRecordType>,
}

/// Inspect the DNS resolver cache (`diagnostics.dns_cache`).
///
/// With `domain`, reports whether that domain is cached plus its addresses
/// and remaining TTL. Without `domain`, lists live cache entries (capped).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsDnsCacheCommand {
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Query the fake-IP mapping (`diagnostics.fakeip_lookup`).
///
/// Exactly one of `domain` (forward: domain → fake IP, no allocation) or
/// `ip` (reverse: fake IP → domain) should be set.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsFakeipLookupCommand {
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub ip: Option<String>,
}

/// Clear fake-IP mappings (`fakeip.clear`).
///
/// Omit both selectors to clear every mapping. Set exactly one of `domain` or
/// `ip` to remove one mapping in both directions. Persistent runtime state is
/// compacted as part of the same operation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FakeIpClearCommand {
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub ip: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsTraceRouteCommand {
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub port: u16,
    /// Transport network (`"tcp"`, `"udp"`, `"icmp"`). Defaults to `"tcp"`.
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub inbound_tag: Option<String>,
    /// Optional TLS SNI for matching `sni` rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// Optional client source IP (`"192.168.1.50"` or `"fd00::1"`) for matching
    /// `source_ip`, `source_ip_is_private`, and `source_geoip` rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<String>,
    /// Optional client source port for matching `source_port` rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_port: Option<u16>,
    /// Optional client L2 MAC address (`"aa:bb:cc:dd:ee:ff"` or `"AA-BB-CC-DD-EE-FF"`)
    /// for matching `source_mac` rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_mac: Option<String>,
    /// Optional sniffed/application protocol (e.g. `"tls"`, `"http"`, `"quic"`)
    /// for matching `protocol` rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_protocol: Option<String>,
    /// Optional local process name for matching `process_name` rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    /// Optional local process executable path for matching `process_path` and
    /// `process_path_regex` rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_path: Option<String>,
    /// Optional local process owner UID for matching `process_uid` rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_uid: Option<u32>,
    /// Optional authenticated username for matching `user` rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Optional authenticated principal identity (e.g. SPIFFE URI) for matching
    /// `principal` and `spiffe_trust_domain` rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    /// Optional pre-resolved destination IPs for deterministic dry-run evaluation
    /// of `ip`, `ip_version`, `ip_is_private`, `geoip`, and `asn` rules without
    /// performing live DNS queries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_ips: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunStartCommand {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub addr: String,
    /// Optional command-level override. When omitted, the runtime uses
    /// `runtime.network.mtu` from the active configuration.
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default = "default_tun_mask")]
    pub mask: String,
    /// Optional CIDR address for the other IP family in dual-stack mode.
    #[serde(default)]
    pub secondary_addr: Option<String>,
    #[serde(default)]
    pub tag: String,
    /// Install split default routes through the TUN device.
    #[serde(default = "default_true")]
    pub auto_route: bool,
    /// Destination CIDRs captured by automatic TUN routes. Empty means full tunnel.
    #[serde(default)]
    pub include_cidrs: Vec<String>,
    /// Destination CIDRs removed from the automatic capture plan.
    #[serde(default)]
    pub exclude_cidrs: Vec<String>,
    /// Install split-default routes for both IPv4 and IPv6.
    #[serde(default = "default_true")]
    pub dual_stack: bool,
    /// Fail startup and roll back if automatic route installation fails.
    #[serde(default = "default_true")]
    pub strict_route: bool,
    /// Intercept UDP/TCP port 53 from the TUN stack and answer through Zero DNS.
    #[serde(default = "default_true")]
    pub dns_hijack: bool,
}

impl Default for TunStartCommand {
    fn default() -> Self {
        Self {
            name: None,
            addr: String::new(),
            mtu: None,
            mask: default_tun_mask(),
            secondary_addr: None,
            tag: String::new(),
            auto_route: true,
            include_cidrs: Vec::new(),
            exclude_cidrs: Vec::new(),
            dual_stack: true,
            strict_route: true,
            dns_hijack: true,
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_tun_mask() -> String {
    "255.255.255.0".to_owned()
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunStopCommand {}

/// Immediately audit and recover the running TUN network routes.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TunRecoverCommand {}

/// shared_probes_v1. One target is a single probe, multiple targets form a batch.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeRun {
    pub target_tags: Vec<String>,
    pub url: Option<String>,
    pub operation_id: Option<String>,
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeSnapshot {
    #[serde(default)]
    pub target_tags: Vec<String>,
    pub url: Option<String>,
    #[serde(default)]
    pub history: bool,
    pub operation_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeCancel {
    pub operation_id: String,
}

#[cfg(test)]
mod tests;
