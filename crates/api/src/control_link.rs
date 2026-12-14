use serde::{Deserialize, Serialize};

/// Lifecycle phase of the outbound reverse control link (`api.control.connect`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlLinkPhase {
    /// No remote controller URLs are currently configured.
    #[default]
    Disabled,
    /// Actively dialing and negotiating with a remote controller endpoint.
    Connecting,
    /// Authenticated bidirectional control session is live.
    Connected,
    /// Waiting in jittered exponential backoff before the next dial attempt.
    Backoff,
    /// Permanently shut down after supervisor cancellation and task join.
    Stopped,
}

/// Structured runtime status snapshot for an outbound reverse control link.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlLinkStatus {
    #[serde(default)]
    pub phase: ControlLinkPhase,
    #[serde(default)]
    pub configured_endpoints: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connected_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_scheme: Option<String>,
    #[serde(default)]
    pub connect_attempts: u64,
    #[serde(default)]
    pub successful_connects: u64,
    #[serde(default)]
    pub disconnects: u64,
    #[serde(default)]
    pub consecutive_failures: u64,
    #[serde(default)]
    pub reconfigurations: u64,
    #[serde(default)]
    pub queries_handled: u64,
    #[serde(default)]
    pub commands_handled: u64,
    #[serde(default)]
    pub events_forwarded: u64,
    #[serde(default)]
    pub active_subscription: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connected_since_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_disconnect_at_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_at_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_backoff_ms: Option<u64>,
}
