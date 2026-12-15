//! Controller-neutral maintenance notification and status contracts (`maintenance.notify.v1`).
//!
//! Zero only validates, persists, and hands off explicitly allowlisted
//! maintenance notifications to a host-owned external executor over a
//! host-authorized, bound reverse WSS session. Arbitrary remote command
//! execution is intentionally absent.

use std::collections::HashSet;
use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

/// Capability feature code advertised in `ApiCapabilities.features` ONLY on a
/// bound, authenticated reverse WSS session when `--maintenance-dir` is enabled.
pub const MAINTENANCE_NOTIFY_CAPABILITY: &str = "maintenance.notify.v1";

/// Maximum UTF-8 frame size (in bytes) accepted for maintenance requests.
pub const MAX_MAINTENANCE_REQUEST_BYTES: usize = 1024;

/// Maximum JSON file size (in bytes) accepted for local handoff files
/// (`binding.json`, `request.json`, `receipt.json`).
pub const MAX_MAINTENANCE_HANDOFF_FILE_BYTES: usize = 4096;

/// Single maintenance request timeout in seconds.
pub const MAINTENANCE_REQUEST_TIMEOUT_SECS: u64 = 10;

/// Maximum JSON nesting depth accepted by the strict duplicate-key validator.
const MAX_STRICT_JSON_DEPTH: usize = 32;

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

    /// Whether a strictly larger `operation_id` may replace the current task.
    ///
    /// `rollback_failed` requires explicit manual recovery and NEVER allows
    /// automatic replacement by a newer operation.
    pub const fn allows_successor(self) -> bool {
        matches!(self, Self::Succeeded | Self::RolledBack | Self::Failed)
    }

    /// Whether the external executor is permitted to persist this state in
    /// `receipt.json`. The executor must never write `accepted`.
    pub const fn is_valid_executor_receipt_state(self) -> bool {
        !matches!(self, Self::Accepted)
    }
}

/// Parse and validate that `operation_id` is a canonical base-10 unsigned
/// integer in the range `1..=18446744073709551615` (`1..=u64::MAX`), with no
/// sign, whitespace, or leading zeros.
pub fn parse_maintenance_operation_id(operation_id: &str) -> Result<u64, String> {
    if operation_id.is_empty() {
        return Err("operation_id must not be empty".to_owned());
    }
    if !operation_id.bytes().all(|b| b.is_ascii_digit()) {
        return Err("operation_id must be a canonical unsigned decimal string".to_owned());
    }
    if operation_id.starts_with('0') {
        return Err("operation_id must be >= 1 without leading zeros".to_owned());
    }
    let parsed = operation_id
        .parse::<u64>()
        .map_err(|_| "operation_id exceeds u64::MAX (18446744073709551615)".to_owned())?;
    if parsed == 0 {
        return Err("operation_id must be >= 1".to_owned());
    }
    Ok(parsed)
}

/// Validate that `operation_id` is a canonical base-10 string in `1..=u64::MAX`.
pub fn validate_maintenance_operation_id(operation_id: &str) -> Result<(), String> {
    parse_maintenance_operation_id(operation_id).map(|_| ())
}

/// Validate that a JSON document is syntactically well-formed and contains no
/// duplicate keys in any JSON object (including Unicode-escaped equivalents).
pub fn validate_json_no_duplicate_keys(raw: &str) -> Result<(), String> {
    let mut de = serde_json::Deserializer::from_str(raw);
    NoDuplicateKeysSeed { depth: 0 }
        .deserialize(&mut de)
        .map_err(|err| err.to_string())?;
    de.end().map_err(|err| err.to_string())
}

struct NoDuplicateKeysSeed {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for NoDuplicateKeysSeed {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        if self.depth > MAX_STRICT_JSON_DEPTH {
            return Err(serde::de::Error::custom(
                "JSON nesting depth limit exceeded",
            ));
        }
        deserializer.deserialize_any(NoDuplicateKeysVisitor { depth: self.depth })
    }
}

struct NoDuplicateKeysVisitor {
    depth: usize,
}

impl<'de> Visitor<'de> for NoDuplicateKeysVisitor {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_string<E>(self, _: String) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let next_depth = self.depth + 1;
        while seq
            .next_element_seed(NoDuplicateKeysSeed { depth: next_depth })?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let next_depth = self.depth + 1;
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate JSON key `{key}`"
                )));
            }
            map.next_value_seed(NoDuplicateKeysSeed { depth: next_depth })?;
        }
        Ok(())
    }
}

/// Parameters for the `maintenance.notify` control command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceNotifyCommand {
    pub operation_id: String,
    pub kind: MaintenanceKind,
}

/// Acknowledgement payload returned by `maintenance.notify`.
///
/// Acknowledgement means only that the notification was validated and durably
/// handed off to the external host executor — never that the upgrade completed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceNotifyAck {
    pub operation_id: String,
    pub kind: MaintenanceKind,
    pub state: MaintenanceOperationState,
    pub duplicate: bool,
}

/// Parameters for the `maintenance.status` query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceStatusQuery {
    pub operation_id: String,
}

/// Response payload for `maintenance.status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceStatusSnapshot {
    pub operation_id: String,
    pub kind: MaintenanceKind,
    pub state: MaintenanceOperationState,
}
