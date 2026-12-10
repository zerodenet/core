use serde::{Deserialize, Serialize};

/// Control-plane request frame shared by local IPC and outbound reverse
/// control links (`api.control.connect`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlRequest {
    /// Execute a read-only query.
    Query {
        #[serde(default)]
        id: Option<serde_json::Value>,
        request: crate::QueryRequest,
    },
    /// Execute a mutating command.
    Command {
        #[serde(default)]
        id: Option<serde_json::Value>,
        method: String,
        params: serde_json::Value,
    },
    /// Subscribe to live events on this control channel.
    Subscribe {
        #[serde(default)]
        id: Option<serde_json::Value>,
        events: Option<Vec<String>>,
    },
    /// Application-level ping to verify liveness and echo correlation id.
    Ping {
        #[serde(default)]
        id: Option<serde_json::Value>,
    },
}
