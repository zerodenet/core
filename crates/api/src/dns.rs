use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsQueryOrigin {
    #[default]
    Wire,
    Internal,
    NodeBootstrap,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsQueryOutcome {
    CacheHit,
    FakeIp,
    #[default]
    UpstreamAnswer,
    NxDomain,
    Error,
}

/// Standardized completion record for one DNS query observed by the kernel.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsQueryRecord {
    #[serde(default)]
    pub query_id: u64,
    #[serde(default)]
    pub occurred_at_unix_ms: u64,
    #[serde(default)]
    pub origin: DnsQueryOrigin,
    #[serde(default)]
    pub qname: String,
    #[serde(default)]
    pub qtype: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_tag: Option<String>,
    #[serde(default)]
    pub outcome: DnsQueryOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rcode: Option<String>,
    #[serde(default)]
    pub answers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u32>,
    #[serde(default)]
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsQueryFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<DnsQueryOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}
