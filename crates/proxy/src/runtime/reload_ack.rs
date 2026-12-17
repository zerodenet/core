//! Proxy publication receipt; the generic host owns its lifetime.
use std::sync::Arc;
use tokio::sync::oneshot;
use zero_api::ConfigRollbackStatus;

/// Structured outcome of an internal proxy/configuration reload failure,
/// preserving exact stage and rollback/recovery status for outer transaction
/// recording without letting internal compensation overwrite outer outcomes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProxyReloadFailure {
    pub(crate) message: String,
    pub(crate) stage: &'static str,
    pub(crate) rollback_status: ConfigRollbackStatus,
}

impl ProxyReloadFailure {
    pub(crate) fn new(
        message: impl Into<String>,
        stage: &'static str,
        rollback_status: ConfigRollbackStatus,
    ) -> Self {
        Self {
            message: message.into(),
            stage,
            rollback_status,
        }
    }

    pub(crate) fn prepare_not_needed(message: impl Into<String>) -> Self {
        Self::new(message, "prepare", ConfigRollbackStatus::NotNeeded)
    }

    pub(crate) fn rollback_unconfirmed(message: impl Into<String>) -> Self {
        Self::new(message, "rollback", ConfigRollbackStatus::Unconfirmed)
    }

    pub(crate) fn rollback_failed(message: impl Into<String>) -> Self {
        Self::new(message, "rollback", ConfigRollbackStatus::Failed)
    }
}

impl std::fmt::Display for ProxyReloadFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

pub(crate) struct PendingReloadAck {
    pub(super) expected: Arc<zero_engine::EngineRuntimeSnapshot>,
    pub(super) previous: Arc<zero_engine::EngineRuntimeSnapshot>,
    pub(super) compensating: bool,
    pub(super) wire: Option<super::handle::configuration::wire_budget::WireCandidate>,
    pub(super) sender: oneshot::Sender<Result<(), ProxyReloadFailure>>,
}

impl std::fmt::Debug for PendingReloadAck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingReloadAck")
            .field(
                "same_baseline",
                &self.expected.same_committed_baseline(&self.previous),
            )
            .field("compensating", &self.compensating)
            .field(
                "wire_metadata_committed",
                &self
                    .wire
                    .as_ref()
                    .map(|wire| wire.policy().metadata_committed()),
            )
            .field("receiver_closed", &self.sender.is_closed())
            .finish_non_exhaustive()
    }
}
