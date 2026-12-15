//! Controller-neutral maintenance notification and status contracts (`maintenance.notify.v1`).
//!
//! Zero only validates, persists, and hands off explicitly allowlisted
//! maintenance notifications to a host-owned external executor. Arbitrary
//! remote command execution is intentionally absent.

use serde::{Deserialize, Serialize};

/// Capability feature code advertised in `ApiCapabilities.features` only when
/// host configuration explicitly enables `api.maintenance.enabled`.
pub const MAINTENANCE_NOTIFY_CAPABILITY: &str = "maintenance.notify.v1";

/// Maximum length (in ASCII digits) accepted for a canonical decimal `operation_id`.
pub const MAX_MAINTENANCE_OPERATION_ID_LEN: usize = 64;

/// Strictly allowlisted maintenance operation kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaintenanceKind {
    KernelUpdate,
}

impl MaintenanceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KernelUpdate => "kernel_update",
        }
    }
}

/// Lifecycle states for a handed-off maintenance operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaintenanceOperationState {
    Accepted,
    Running,
    Succeeded,
    RolledBack,
    Failed,
    RollbackFailed,
}

impl MaintenanceOperationState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::RolledBack => "rolled_back",
            Self::Failed => "failed",
            Self::RollbackFailed => "rollback_failed",
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::RolledBack | Self::Failed | Self::RollbackFailed
        )
    }
}

/// Validates that `operation_id` is a canonical unsigned base-10 decimal string
/// (non-empty, ASCII digits only, no leading zeros when multi-digit, bounded length).
pub fn validate_maintenance_operation_id(operation_id: &str) -> Result<(), String> {
    if operation_id.is_empty() {
        return Err("operation_id must not be empty".to_owned());
    }
    if operation_id.len() > MAX_MAINTENANCE_OPERATION_ID_LEN {
        return Err(format!(
            "operation_id exceeds maximum length of {MAX_MAINTENANCE_OPERATION_ID_LEN} digits"
        ));
    }
    if !operation_id.bytes().all(|b| b.is_ascii_digit()) {
        return Err("operation_id must be a canonical unsigned decimal string".to_owned());
    }
    if operation_id.len() > 1 && operation_id.starts_with('0') {
        return Err("operation_id must not contain leading zeros".to_owned());
    }
    Ok(())
}

/// Parameters for the `maintenance.notify` control command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceNotifyCommand {
    pub operation_id: String,
    pub kind: MaintenanceKind,
}

/// Acknowledgement payload returned by `maintenance.notify`.
///
/// Acknowledgement means only that the notification was validated and durably
/// handed off to the external host executor — never that the upgrade completed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceNotifyAck {
    pub operation_id: String,
    pub kind: MaintenanceKind,
    pub state: MaintenanceOperationState,
    #[serde(default)]
    pub deduplicated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_at_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Parameters for the `maintenance.status` query.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceStatusQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
}

/// Status record of one handed-off maintenance operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceOperationStatus {
    pub operation_id: String,
    pub kind: MaintenanceKind,
    pub state: MaintenanceOperationState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_at_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_version: Option<String>,
}

/// Response payload for `maintenance.status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceStatusSnapshot {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<MaintenanceOperationStatus>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_operations: Vec<MaintenanceOperationStatus>,
}
