//! Proxy publication receipt; the generic host owns its lifetime.
use std::sync::Arc;
use tokio::sync::oneshot;
use zero_api::ConfigRollbackStatus;
use zero_engine::ConfigRollbackImpairment;

/// Structured outcome of an internal proxy/configuration reload failure,
/// preserving exact stage, rollback/recovery status, and live runtime
/// impairment semantics for outer transaction recording.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProxyReloadFailure {
    pub(crate) message: String,
    pub(crate) stage: &'static str,
    pub(crate) rollback_status: ConfigRollbackStatus,
    /// Live runtime impairment caused by this failure when rollback or
    /// recovery itself failed or remained unconfirmed (as opposed to async
    /// resource cleanup tracked live via `pending_cleanup`).
    pub(crate) runtime_impairment: Option<ConfigRollbackImpairment>,
    /// True only when this failure confirmed a complete rollback across every
    /// participating subsystem (proxy, DNS, source, and attached reconciler).
    pub(crate) full_rollback_confirmed: bool,
}

impl ProxyReloadFailure {
    pub(crate) fn new(
        message: impl Into<String>,
        stage: &'static str,
        rollback_status: ConfigRollbackStatus,
    ) -> Self {
        let runtime_impairment = match rollback_status {
            ConfigRollbackStatus::Failed => Some(ConfigRollbackImpairment::Failed),
            ConfigRollbackStatus::Unconfirmed => Some(ConfigRollbackImpairment::Unconfirmed),
            _ => None,
        };
        Self {
            message: message.into(),
            stage,
            rollback_status,
            runtime_impairment,
            full_rollback_confirmed: false,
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

    /// Rollback restored previous listeners/services, while an async retired
    /// resource close is still finishing (observed live via `pending_cleanup`).
    pub(crate) fn restored_with_live_pending_cleanup(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            stage: "rollback",
            rollback_status: ConfigRollbackStatus::Unconfirmed,
            runtime_impairment: None,
            full_rollback_confirmed: false,
        }
    }

    pub(crate) fn with_full_rollback_confirmed(mut self) -> Self {
        self.full_rollback_confirmed = true;
        self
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
