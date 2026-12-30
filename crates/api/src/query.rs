use serde::{Deserialize, Serialize};
mod decode;
mod encode;

use crate::{ApiCapabilities, Network, Permission, SinkStatus};

// ── QueryRequest ────────────────────────────────────────────────────

/// Typed query request enum with forward-compatible deserialization.
///
/// Unknown query types from newer clients deserialize into `Unknown`
/// instead of causing a serde error. This allows old servers to gracefully
/// reject new query types while preserving the raw request data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryRequest {
    Capabilities(CapabilitiesQuery),
    Health(HealthQuery),
    Config(ConfigQuery),
    Runtime(RuntimeQuery),
    Stats(StatsQuery),
    DeviceLoad(DeviceLoadQuery),
    RecentDnsQueries(crate::DnsQueryFilter),
    TrafficStat(crate::TrafficGetQuery),
    TrafficStats(crate::TrafficListQuery),
    PrincipalFlows(PrincipalFlowsQuery),
    Principals(PrincipalsQuery),
    ActiveFlows(FlowListQuery),
    RecentFlows(FlowListQuery),
    Flow(FlowGetQuery),
    Policies(PoliciesQuery),
    Policy(PolicyGetQuery),
    Diagnostics(DiagnosticsQuery),
    Sinks(SinksQuery),
    TunStatus(TunStatusQuery),
    PacketRoutes(crate::PacketRouteListQuery),
    PacketRoute(crate::PacketRouteGetQuery),
    Endpoints(crate::EndpointListQuery),
    Endpoint(crate::EndpointGetQuery),
    EndpointDetails(crate::EndpointGetQuery),
    MaintenanceStatus(crate::MaintenanceStatusQuery),
    /// Catch-all for unknown query types from newer clients.
    Unknown(serde_json::Value),
}

impl QueryRequest {
    pub fn required_permission(&self) -> Permission {
        match self {
            Self::MaintenanceStatus(_) => Permission::Admin,
            _ => Permission::Read,
        }
    }
}

// ── QueryResponse ───────────────────────────────────────────────────

/// Typed query response enum with forward-compatible deserialization.
///
/// Unknown response types from newer servers deserialize into `Unknown`
/// instead of causing a serde error.  This allows old consumers to stay
/// alive when connected to newer server versions.
#[derive(Debug, Clone, PartialEq)]
pub enum QueryResponse {
    Capabilities(ApiCapabilities),
    Health(HealthSnapshot),
    Config(crate::ConfigSnapshot),
    Runtime(crate::RuntimeSnapshot),
    Stats(crate::StatsSnapshot),
    DeviceLoad(Option<crate::DeviceLoadSnapshot>),
    RecentDnsQueries(Vec<crate::DnsQueryRecord>),
    TrafficStat(crate::TrafficSnapshot),
    TrafficStats(crate::TrafficListSnapshot),
    PrincipalFlows(crate::PrincipalFlowsSnapshot),
    Principals(crate::PrincipalsSnapshot),
    ActiveFlows(Vec<crate::FlowSnapshot>),
    RecentFlows(Vec<crate::CompletedFlowSnapshot>),
    Flow(crate::FlowSnapshot),
    Policies(Vec<crate::PolicySnapshot>),
    Policy(crate::PolicySnapshot),
    Diagnostics(serde_json::Value),
    Sinks(SinkStatusSnapshot),
    TunStatus(TunStatusSnapshot),
    PacketRoutes(crate::PacketRouteListSnapshot),
    PacketRoute(crate::PacketRouteSnapshot),
    Endpoints(crate::EndpointListSnapshot),
    Endpoint(crate::EndpointSnapshot),
    EndpointDetails(crate::EndpointDetailsSnapshot),
    MaintenanceStatus(crate::MaintenanceStatusSnapshot),
    /// Catch-all for unknown response types from newer servers.
    /// Preserves the raw JSON so consumers can inspect it if needed.
    Unknown(serde_json::Value),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitiesQuery;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthQuery;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigQuery;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeQuery;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatsQuery;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceLoadQuery;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalFlowsQuery;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalsQuery;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoliciesQuery;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsQuery;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinksQuery;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowListQuery {
    pub limit: Option<usize>,
    pub filter: FlowFilter,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowFilter {
    pub principal_key: Option<String>,
    pub inbound_tag: Option<String>,
    pub network: Option<Network>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowGetQuery {
    #[serde(default)]
    pub flow_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyGetQuery {
    #[serde(default)]
    pub policy_tag: String,
}

fn is_zero_usize(value: &usize) -> bool {
    *value == 0
}

/// Rollback/recovery outcome for the most recent terminated external
/// configuration operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigRollbackStatus {
    /// No rollback was needed because the active runtime state was not modified.
    NotNeeded,
    /// Active runtime state was confirmed restored to the previous effective configuration.
    Restored,
    /// Rollback or recovery failed.
    Failed,
    /// Rollback or recovery outcome could not be confirmed (e.g. cleanup remains pending).
    Unconfirmed,
    #[serde(other)]
    Unknown,
}

/// Concise, sanitized status of the most recent terminated external
/// configuration apply/reload operation. Contains no raw configuration
/// contents or credentials.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigApplyHealthSnapshot {
    #[serde(default)]
    pub succeeded: bool,
    /// Stable lifecycle phase (`"prepare"`, `"reconcile"`, `"rollback"`, `"complete"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    /// True when retrying a valid configuration apply is expected to be safe.
    #[serde(default)]
    pub retryable: bool,
    /// Rollback/recovery outcome when an apply fails.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_status: Option<ConfigRollbackStatus>,
    /// Concise sanitized diagnostic summary on failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub recorded_at_unix_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthSnapshot {
    #[serde(default)]
    pub engine_build_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_commit: Option<String>,
    /// Lowercase hex SHA-256 of the running executable image, captured once at
    /// daemon startup (matches `release-manifest.json`'s `binary_sha256` and
    /// `zero build-info --json`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_sha256: Option<String>,
    /// Compilation target triple of the running kernel binary (e.g.
    /// `x86_64-unknown-linux-musl`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default)]
    pub core_instance_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_unix_ms: Option<u64>,
    #[serde(default)]
    pub healthy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_alive: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarding_ready: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub degraded_reasons: Vec<String>,
    /// Number of catalog components currently isolated by supervision faults.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub isolated_components: usize,
    /// Number of inbound sources currently isolated by supervision faults.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub isolated_inbounds: usize,
    /// Number of configured enabled inbound listeners currently absent from
    /// the live runtime (e.g. awaiting or after failed automatic recovery).
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub missing_inbounds: usize,
    /// True when components or inbound resources have unconfirmed cleanup or
    /// recovery work pending.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pending_cleanup: bool,
    /// First current blocker per owner class. Historical apply errors are separate.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cleanup_waits: Vec<CleanupWait>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_retryable_now: Option<bool>,
    /// Concise status of the most recent configuration apply/reload attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_config_apply: Option<ConfigApplyHealthSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_budget: Option<MetadataBudgetHealthSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inbound_listeners: Vec<InboundListenerHealthSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outbound_devices: Vec<OutboundDeviceHealthSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_link: Option<crate::ControlLinkStatus>,
}

/// Only fixed labels and numeric original identities, never tags or configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupWait {
    pub source: String,
    pub component: Option<u64>,
    pub generation: Option<u64>,
    pub stage: String,
    pub elapsed_ms: Option<u64>,
    pub confirmed: usize,
}

/// Read-only snapshot of the process-global packet/driver metadata budget.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataBudgetHealthSnapshot {
    #[serde(default)]
    pub occupied_allocations: usize,
    #[serde(default)]
    pub limit_allocations: usize,
    #[serde(default)]
    pub occupied_bytes: usize,
    #[serde(default)]
    pub limit_bytes: usize,
    #[serde(default)]
    pub exhausted: bool,
}

/// Lifecycle/health state of a configured or active inbound listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboundListenerState {
    Starting,
    Ready,
    Isolated,
    Recovering,
    Missing,
    CircuitOpen,
}

/// Automatic recovery phase for an isolated or missing inbound listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboundListenerRecoveryPhase {
    Scheduled,
    ClosingOld,
    Rebuilding,
    Recovered,
    CircuitOpen,
}

/// Redacted structured summary of the latest supervision fault for an inbound listener.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundListenerFailureSnapshot {
    #[serde(default)]
    pub operation: String,
    #[serde(default)]
    pub stage: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub impact: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_error: Option<i32>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(default)]
    pub recorded_at_unix_ms: u64,
}

/// Bounded automatic recovery progress for an inbound listener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundListenerRecoverySnapshot {
    pub phase: InboundListenerRecoveryPhase,
    #[serde(default)]
    pub attempts: u32,
    #[serde(default)]
    pub max_attempts: u32,
    #[serde(default)]
    pub recovery_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_retry_at_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovered_at_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Read-only snapshot of an inbound listener's readiness, isolation, recovery,
/// admission capacity wait and accepted-task failure retention state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundListenerHealthSnapshot {
    #[serde(default)]
    pub tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<InboundListenerState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready: Option<bool>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub isolated: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub missing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_component: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failure: Option<InboundListenerFailureSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<InboundListenerRecoverySnapshot>,
    #[serde(default)]
    pub capacity_waiting: bool,
    #[serde(default)]
    pub capacity_wait_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity_wait_since_unix_ms: Option<u64>,
    #[serde(default)]
    pub retained_failures: usize,
    #[serde(default)]
    pub unhanded_off_failures: usize,
    #[serde(default)]
    pub handed_off_failures: usize,
    #[serde(default)]
    pub reserved_failure_cells: usize,
    #[serde(default)]
    pub total_failure_cells: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retained_failure_limit: Option<usize>,
    #[serde(default)]
    pub total_received_failures: u64,
    #[serde(default)]
    pub total_handed_off_failures: u64,
    #[serde(default)]
    pub total_reclaimed_failures: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundDeviceHealthSnapshot {
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub peer_index: usize,
    #[serde(default)]
    pub state: OutboundDeviceHealthState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_handshake_age_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_authenticated_packet_age_ms: Option<u64>,
    #[serde(default)]
    pub endpoint_resolution_failed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<OutboundDeviceDiagnosticsSnapshot>,
}

/// Non-blocking point-in-time L3 stack/carrier backpressure and quiescence facts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundDeviceDiagnosticsSnapshot {
    #[serde(default)]
    pub incarnation: u64,
    #[serde(default)]
    pub retired: bool,
    #[serde(default)]
    pub closed: bool,
    #[serde(default)]
    pub carrier_kind: OutboundDeviceCarrierKind,
    #[serde(default)]
    pub forwarded_queue_used: usize,
    #[serde(default)]
    pub forwarded_queue_capacity: usize,
    #[serde(default)]
    pub return_frames_used: usize,
    #[serde(default)]
    pub return_frames_limit: usize,
    #[serde(default)]
    pub return_bytes_used: u64,
    #[serde(default)]
    pub return_bytes_limit: u64,
    #[serde(default)]
    pub logical_users_quiescent: bool,
    #[serde(default)]
    pub packet_returns_quiescent: bool,
    #[serde(default)]
    pub udp_quiescent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_active_connections: Option<usize>,
    #[serde(default)]
    pub tcp_control_packets_pending: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiescence_blocker: Option<OutboundDeviceQuiescenceBlocker>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timer_phase: Option<OutboundDeviceTimerPhase>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consecutive_failed_rounds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backoff_active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_probe_in_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_outer_tx_age_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_outer_tx_error_age_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_authenticated_rx_age_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer_tx_packets: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer_tx_errors: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticated_rx_packets: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundDeviceTimerPhase {
    Active,
    Retrying,
    ParkedExpired,
    KeepaliveProbing,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundDeviceCarrierKind {
    EndpointShared,
    DirectNative,
    ProxiedLogical,
    ProxiedLogicalPending,
    ProxiedLogicalStopped,
    #[default]
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundDeviceQuiescenceBlocker {
    LogicalUsers,
    PacketReturns,
    ForwardedPackets,
    UdpSocketsOrFragments,
    TcpConnectionsContended,
    TcpConnectionsOrControl,
    #[serde(other)]
    Other,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundDeviceHealthState {
    #[default]
    NotStarted,
    EndpointUnresolved,
    AwaitingHandshake,
    RecentlyHandshaken,
    Reachable,
    Degraded,
    Stopped,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkStatusSnapshot {
    #[serde(default)]
    pub sinks: Vec<SinkStatus>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunStatusQuery;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunFamilyEgressAvailability {
    #[default]
    Unknown,
    Available,
    Unavailable,
}

impl TunFamilyEgressAvailability {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Available => "available",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunFamilyEgressSnapshot {
    #[serde(default)]
    pub availability: TunFamilyEgressAvailability,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunLifecyclePhase {
    Stopped,
    Starting,
    Running,
    Stopping,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunStatusSnapshot {
    #[serde(default)]
    pub running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle_phase: Option<TunLifecyclePhase>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
    /// All effective interface addresses, including an automatically selected
    /// secondary address in dual-stack mode.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    /// Local TUN runtime and managed route readiness. This does not assert
    /// end-to-end DNS, Internet, or proxy-node connectivity.
    #[serde(default)]
    pub healthy: bool,
    #[serde(default)]
    pub auto_route: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include_cidrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_cidrs: Vec<String>,
    #[serde(default)]
    pub dual_stack: bool,
    #[serde(default)]
    pub strict_route: bool,
    #[serde(default)]
    pub dns_hijack: bool,
    /// Whether the committed DNS runtime has a Fake-IP allocator available.
    #[serde(default)]
    pub fake_ip_enabled: bool,
    /// Number of UDP/TCP DNS requests intercepted by this TUN lifetime.
    #[serde(default)]
    pub dns_hijacked_queries: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_interface_v4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_interface_v6: Option<String>,
    #[serde(default)]
    pub ipv4_egress: TunFamilyEgressSnapshot,
    #[serde(default)]
    pub ipv6_egress: TunFamilyEgressSnapshot,
    #[serde(default)]
    pub network_generation: u64,
    /// Last network generation restored by the outbound reconciler, when active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconciled_network_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_family_policy: Option<String>,
    #[serde(default)]
    pub ipv6_to_ipv4_fallbacks: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub managed_by_config: bool,
}
