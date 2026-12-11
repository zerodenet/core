//! Runtime owner limits and production options.
use super::*;

mod options;
pub use options::RuntimeOptionsConfig;

mod mobile;
pub use mobile::RuntimeProfile;

pub const DEFAULT_LATENCY_TEST_URL: &str = "http://www.gstatic.com/generate_204";
pub const DEFAULT_EVENT_LOG_CAPACITY: usize = 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LatencyTestMode {
    /// Dial through the outbound and measure the first HTTP response.
    #[default]
    EndToEnd,
    /// Prefer a second HEAD on the same established HTTP/1.1 tunnel; retain
    /// the first measurement when the peer does not allow reuse.
    Unified,
}

mod budgets;
mod defaults;

mod navigation;
