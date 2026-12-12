//! Event and statistical observability owned by the engine.

mod dns;
mod event_log;
mod stats;

pub(crate) use dns::{filtered_iter as filter_dns_queries, DnsQueryHistory};
pub use stats::SessionOutcome;

pub(crate) use event_log::{
    active_flow_record, completed_flow_record, EngineEventLog, PreparedSubscriber, QueuedEvent,
    SnapshotBasis, SubscriberLimits, SubscriberRegistration, SubscriberStorage,
};
pub use event_log::{EndpointTransitionReporter, OriginalEventHistory, RetainedReplay};
pub(crate) use stats::{EngineStats, StatsQueryGuard, StatsQueryView};

pub(crate) mod traffic;
