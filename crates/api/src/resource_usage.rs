//! Optional `diagnostics.resource_usage`. Absence means unsupported, not idle.
//! Scope, Host and endpoint budgets can charge the same operation. Never sum
//! them as connections or native file descriptors.
use serde::{Deserialize, Serialize};

pub const CAPABILITY: &str = "diagnostic_resource_usage_v1";
pub const MAX_ROWS: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResourceUsage {
    pub version: u32,
    pub engine_started_at_unix_ms: u64,
    pub sampled_at_unix_ms: u64,
    /// Inclusive upper bounds, followed by one implicit overflow bucket.
    /// Histogram counts are disjoint, not cumulative across buckets.
    pub bucket_upper_us: [u64; 7],
    pub truncated: bool,
    pub rows: Vec<ResourceRow>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    HostCarrier,
    Stream,
    DnsQuery,
    DnsBlocking,
    DohDriverTask,
    DnsQueryScope,
    DnsBlockingScope,
    DohDriverScope,
    DohDriver,
    Inbound,
    Task,
    Control,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct Instance {
    pub component: u64,
    pub generation: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct Rejections {
    pub capacity: u64,
    pub local_grant: u64,
    pub stopped: u64,
    pub wait_timeout: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct StreamPhases {
    pub opening: usize,
    pub active_published: usize,
    pub closing_native: usize,
    pub awaiting_caller_ack: usize,
}

/// Counts are slots. `owner_id` identifies a finite budget within this Host,
/// including shared books without a unique component. Replacement starts a
/// new peak and rejection series. `retired` is a last observation, not proof
/// of native closure. Missing histograms are unavailable, not zero duration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResourceRow {
    pub owner_id: u64,
    pub kind: ResourceKind,
    pub instance: Option<Instance>,
    pub retired: bool,
    pub limit: usize,
    pub current: usize,
    pub peak: usize,
    pub rejected: Rejections,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_rejected_by: Option<Instance>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phases: Option<StreamPhases>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admission_wait_us: Option<[u64; 8]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native_close_us: Option<[u64; 8]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caller_ack_us: Option<[u64; 8]>,
}
