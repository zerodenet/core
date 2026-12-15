//! Strict wire-frame classification and validation for `maintenance.notify.v1`.
//!
//! Enforces the frozen v1 request requirements before serde can silently merge
//! duplicate keys or accept non-positive IDs:
//! - UTF-8 single frame, max 1024 bytes
//! - Reject duplicate JSON keys anywhere in the frame
//! - Require positive integer `id` (`>= 1`)
//! - Reject unknown/extra envelope and payload fields
//! - Reject non-string, zero, leading-zero, or `> u64::MAX` `operation_id`
//! - Reject unknown `kind`

use zero_api::{
    parse_maintenance_operation_id, validate_json_no_duplicate_keys, ApiError, ApiErrorCode,
    MaintenanceNotifyCommand, MaintenanceStatusQuery, MAX_MAINTENANCE_REQUEST_BYTES,
};

use super::SessionMaintenanceContext;

/// Outcome of inspecting one inbound WebSocket text frame for maintenance APIs.
pub(crate) enum MaintenanceFrameClassification {
    /// Not a maintenance request; fall through to standard control-link dispatch.
    NotMaintenance,
    /// Maintenance request rejected synchronously with a contract error.
    Error {
        id: Option<serde_json::Value>,
        error: ApiError,
    },
    /// Validated `maintenance.notify` command ready for async execution.
    Notify {
        id: serde_json::Value,
        command: MaintenanceNotifyCommand,
    },
    /// Validated `maintenance.status` query ready for async execution.
    Status {
        id: serde_json::Value,
        query: MaintenanceStatusQuery,
    },
}

#[derive(Clone, Copy)]
enum MaintenanceRoute {
    Notify,
    Status,
}

/// Inspect a raw JSON control frame and, if it targets `maintenance.notify` or
/// `maintenance.status`, enforce the frozen v1 authorization and framing rules.
pub(crate) fn classify_maintenance_frame(
    raw: &str,
    ctx: &SessionMaintenanceContext,
) -> MaintenanceFrameClassification {
    let Some(route) = detect_maintenance_route(raw) else {
        return MaintenanceFrameClassification::NotMaintenance;
    };

    let lenient_id = extract_id_lenient(raw);

    // 1. Host enablement check (Case 17: disabled -> feature_disabled).
    if !ctx.is_enabled() {
        return MaintenanceFrameClassification::Error {
            id: lenient_id,
            error: ApiError::new(
                ApiErrorCode::FeatureDisabled,
                "maintenance capability is disabled",
            ),
        };
    }

    // 2. Session authorization & binding check (Case 16: wrong source -> permission_denied).
    if let Err(error) = ctx.verify_session_access() {
        return MaintenanceFrameClassification::Error {
            id: lenient_id,
            error,
        };
    }

    // 3. Frozen frame byte limit (<= 1024 UTF-8 bytes).
    if raw.len() > MAX_MAINTENANCE_REQUEST_BYTES {
        return MaintenanceFrameClassification::Error {
            id: lenient_id,
            error: ApiError::new(
                ApiErrorCode::InvalidArgument,
                format!(
                    "maintenance request exceeds maximum size of {MAX_MAINTENANCE_REQUEST_BYTES} bytes"
                ),
            ),
        };
    }

    // 4. Reject duplicate JSON keys anywhere in the frame.
    if let Err(reason) = validate_json_no_duplicate_keys(raw) {
        return MaintenanceFrameClassification::Error {
            id: lenient_id,
            error: ApiError::new(
                ApiErrorCode::InvalidArgument,
                format!("invalid maintenance JSON frame: {reason}"),
            ),
        };
    }

    // 5. Parse as JSON object and strictly validate top-level envelope & positive integer `id`.
    let value: serde_json::Value = match serde_json::from_str(raw) {
        Ok(value) => value,
        Err(error) => {
            return MaintenanceFrameClassification::Error {
                id: lenient_id,
                error: ApiError::new(
                    ApiErrorCode::InvalidArgument,
                    format!("invalid maintenance request JSON: {error}"),
                ),
            };
        }
    };

    let Some(obj) = value.as_object() else {
        return MaintenanceFrameClassification::Error {
            id: lenient_id,
            error: ApiError::new(
                ApiErrorCode::InvalidArgument,
                "maintenance request must be a JSON object",
            ),
        };
    };

    let id = match validate_positive_id(obj.get("id")) {
        Ok(id) => id,
        Err(error) => {
            return MaintenanceFrameClassification::Error {
                id: lenient_id,
                error,
            };
        }
    };

    match route {
        MaintenanceRoute::Notify => parse_notify_envelope(obj, id),
        MaintenanceRoute::Status => parse_status_envelope(obj, id),
    }
}

fn parse_notify_envelope(
    obj: &serde_json::Map<String, serde_json::Value>,
    id: serde_json::Value,
) -> MaintenanceFrameClassification {
    for key in obj.keys() {
        if !matches!(key.as_str(), "type" | "id" | "method" | "params") {
            return MaintenanceFrameClassification::Error {
                id: Some(id),
                error: ApiError::new(
                    ApiErrorCode::InvalidArgument,
                    format!("unexpected top-level field `{key}` in maintenance.notify request"),
                ),
            };
        }
    }
    if obj.get("type").and_then(serde_json::Value::as_str) != Some("command")
        || obj.get("method").and_then(serde_json::Value::as_str) != Some("maintenance.notify")
    {
        return MaintenanceFrameClassification::Error {
            id: Some(id),
            error: ApiError::new(
                ApiErrorCode::InvalidArgument,
                "invalid maintenance.notify command envelope",
            ),
        };
    }
    let Some(params) = obj.get("params") else {
        return MaintenanceFrameClassification::Error {
            id: Some(id),
            error: ApiError::new(
                ApiErrorCode::InvalidArgument,
                "maintenance.notify requires `params` object",
            ),
        };
    };
    let command: MaintenanceNotifyCommand = match serde_json::from_value(params.clone()) {
        Ok(command) => command,
        Err(error) => {
            return MaintenanceFrameClassification::Error {
                id: Some(id),
                error: ApiError::new(
                    ApiErrorCode::InvalidArgument,
                    format!("invalid maintenance.notify params: {error}"),
                ),
            };
        }
    };
    if let Err(reason) = parse_maintenance_operation_id(&command.operation_id) {
        return MaintenanceFrameClassification::Error {
            id: Some(id),
            error: ApiError::new(ApiErrorCode::InvalidArgument, reason),
        };
    }
    MaintenanceFrameClassification::Notify { id, command }
}

fn parse_status_envelope(
    obj: &serde_json::Map<String, serde_json::Value>,
    id: serde_json::Value,
) -> MaintenanceFrameClassification {
    for key in obj.keys() {
        if !matches!(key.as_str(), "type" | "id" | "request") {
            return MaintenanceFrameClassification::Error {
                id: Some(id),
                error: ApiError::new(
                    ApiErrorCode::InvalidArgument,
                    format!("unexpected top-level field `{key}` in maintenance.status request"),
                ),
            };
        }
    }
    if obj.get("type").and_then(serde_json::Value::as_str) != Some("query") {
        return MaintenanceFrameClassification::Error {
            id: Some(id),
            error: ApiError::new(
                ApiErrorCode::InvalidArgument,
                "invalid maintenance.status query envelope",
            ),
        };
    }
    let Some(req_obj) = obj.get("request").and_then(serde_json::Value::as_object) else {
        return MaintenanceFrameClassification::Error {
            id: Some(id),
            error: ApiError::new(
                ApiErrorCode::InvalidArgument,
                "maintenance.status requires `request` object",
            ),
        };
    };
    if req_obj.len() != 1 {
        return MaintenanceFrameClassification::Error {
            id: Some(id),
            error: ApiError::new(
                ApiErrorCode::InvalidArgument,
                "maintenance.status request must contain only `maintenance.status`",
            ),
        };
    }
    let Some(inner) = req_obj.get("maintenance.status") else {
        return MaintenanceFrameClassification::Error {
            id: Some(id),
            error: ApiError::new(
                ApiErrorCode::InvalidArgument,
                "missing `maintenance.status` payload",
            ),
        };
    };
    let query: MaintenanceStatusQuery = match serde_json::from_value(inner.clone()) {
        Ok(query) => query,
        Err(error) => {
            return MaintenanceFrameClassification::Error {
                id: Some(id),
                error: ApiError::new(
                    ApiErrorCode::InvalidArgument,
                    format!("invalid maintenance.status query: {error}"),
                ),
            };
        }
    };
    if let Err(reason) = parse_maintenance_operation_id(&query.operation_id) {
        return MaintenanceFrameClassification::Error {
            id: Some(id),
            error: ApiError::new(ApiErrorCode::InvalidArgument, reason),
        };
    }
    MaintenanceFrameClassification::Status { id, query }
}

fn validate_positive_id(raw_id: Option<&serde_json::Value>) -> Result<serde_json::Value, ApiError> {
    let Some(value) = raw_id else {
        return Err(ApiError::new(
            ApiErrorCode::InvalidArgument,
            "maintenance request requires a positive integer `id`",
        ));
    };
    match value.as_u64() {
        Some(n) if n >= 1 => Ok(value.clone()),
        _ => Err(ApiError::new(
            ApiErrorCode::InvalidArgument,
            "maintenance request `id` must be a positive integer",
        )),
    }
}

/// Detect whether `raw` targets `maintenance.notify` or `maintenance.status`
/// without letting duplicate-key overwriting hide a maintenance frame.
fn detect_maintenance_route(raw: &str) -> Option<MaintenanceRoute> {
    if !raw.contains("maintenance") && !raw.contains("\\u") {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(raw).ok()?;
    let obj = value.as_object()?;
    match obj.get("type").and_then(serde_json::Value::as_str) {
        Some("command")
            if obj.get("method").and_then(serde_json::Value::as_str)
                == Some("maintenance.notify") =>
        {
            return Some(MaintenanceRoute::Notify);
        }
        Some("query")
            if obj
                .get("request")
                .and_then(serde_json::Value::as_object)
                .is_some_and(|req| req.contains_key("maintenance.status")) =>
        {
            return Some(MaintenanceRoute::Status);
        }
        _ => {}
    }
    None
}

fn extract_id_lenient(raw: &str) -> Option<serde_json::Value> {
    serde_json::from_str::<serde_json::Value>(raw)
        .ok()
        .and_then(|value| value.get("id").cloned())
}
