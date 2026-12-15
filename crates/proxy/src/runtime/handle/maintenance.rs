//! Durable, zero-RCE host handoff coordinator for `maintenance.notify.v1`.
//!
//! Zero validates and persists allowlisted maintenance notifications into a
//! host-owned directory (`<handoff_dir>/requests/<operation_id>.json`) and
//! reads back progress written by an external host executor from
//! `<handoff_dir>/status/<operation_id>.json`.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zero_api::{
    validate_maintenance_operation_id, ApiError, ApiErrorCode, ApiResult, CommandResponse,
    MaintenanceKind, MaintenanceNotifyAck, MaintenanceNotifyCommand, MaintenanceOperationState,
    MaintenanceOperationStatus, MaintenanceStatusQuery, MaintenanceStatusSnapshot, KERNEL_VERSION,
};

use super::model::ProxyHandle;

const REQUEST_SCHEMA_ID: &str = "zero.maintenance.request.v1";
const REQUESTS_SUBDIR: &str = "requests";
const STATUS_SUBDIR: &str = "status";
const MAX_RECORD_FILE_BYTES: u64 = 64 * 1024;
const MAX_SCANNED_RECORDS: usize = 128;
const MAX_RECENT_RETURNED: usize = 32;

static HANDOFF_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn handoff_lock() -> &'static Mutex<()> {
    HANDOFF_LOCK.get_or_init(|| Mutex::new(()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedRequest {
    #[serde(default)]
    schema_id: String,
    operation_id: String,
    kind: MaintenanceKind,
    #[serde(default = "default_accepted")]
    state: MaintenanceOperationState,
    accepted_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    core_instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    current_version: Option<String>,
}

const fn default_accepted() -> MaintenanceOperationState {
    MaintenanceOperationState::Accepted
}

#[derive(Debug, Clone, Deserialize)]
struct ExecutorStatusFile {
    #[serde(default)]
    operation_id: Option<String>,
    #[serde(default)]
    kind: Option<MaintenanceKind>,
    state: MaintenanceOperationState,
    #[serde(default)]
    updated_at_unix_ms: Option<u64>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    target_version: Option<String>,
    #[serde(default)]
    current_version: Option<String>,
}

pub(super) fn execute_maintenance_notify(
    handle: &ProxyHandle,
    command: &MaintenanceNotifyCommand,
) -> ApiResult<CommandResponse> {
    let config = handle.proxy.engine.config();
    if !config.api.maintenance.enabled {
        return Err(ApiError::new(
            ApiErrorCode::Unsupported,
            "maintenance.notify.v1 is disabled by host configuration",
        ));
    }

    validate_maintenance_operation_id(&command.operation_id).map_err(invalid_operation_id)?;

    let allowed = config.api.maintenance.effective_allowed_kinds();
    if !allowed.contains(&command.kind) {
        return Err(ApiError::new(
            ApiErrorCode::PermissionDenied,
            format!(
                "maintenance kind `{}` is not allowlisted by host configuration",
                command.kind.as_str()
            ),
        ));
    }

    let handoff_dir = resolve_handoff_dir(handle, &config)?;
    let _guard = handoff_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    // 1. Idempotency / same-operation conflict check against durable disk state.
    if let Some(existing) = load_operation_status(&handoff_dir, &command.operation_id)? {
        if existing.kind != command.kind {
            return Err(ApiError::new(
                ApiErrorCode::Conflict,
                format!(
                    "operation_id `{}` already exists with kind `{}`",
                    command.operation_id,
                    existing.kind.as_str()
                ),
            ));
        }
        let ack = MaintenanceNotifyAck {
            operation_id: existing.operation_id,
            kind: existing.kind,
            state: existing.state,
            deduplicated: true,
            accepted_at_unix_ms: existing.accepted_at_unix_ms,
            updated_at_unix_ms: existing.updated_at_unix_ms,
            message: existing.message,
        };
        return Ok(CommandResponse {
            accepted: true,
            result: Some(serde_json::to_value(ack).map_err(|err| {
                ApiError::new(
                    ApiErrorCode::Internal,
                    format!("serialize maintenance ack: {err}"),
                )
            })?),
        });
    }

    // 2. Reject concurrent in-flight maintenance operations with a different ID.
    let existing_ops = scan_all_operations(&handoff_dir)?;
    if let Some(active) = existing_ops.iter().find(|op| !op.state.is_terminal()) {
        return Err(ApiError::new(
            ApiErrorCode::Conflict,
            format!(
                "another maintenance operation `{}` ({}) is already in progress",
                active.operation_id,
                active.state.as_str()
            ),
        ));
    }

    // 3. Persist the request atomically for the external host executor.
    let now_ms = unix_now_ms();
    let record = PersistedRequest {
        schema_id: REQUEST_SCHEMA_ID.to_owned(),
        operation_id: command.operation_id.clone(),
        kind: command.kind,
        state: MaintenanceOperationState::Accepted,
        accepted_at_unix_ms: now_ms,
        core_instance_id: Some(handle.proxy.engine.core_instance_id().to_owned()),
        current_version: Some(KERNEL_VERSION.to_owned()),
    };

    let requests_dir = handoff_dir.join(REQUESTS_SUBDIR);
    let status_dir = handoff_dir.join(STATUS_SUBDIR);
    ensure_handoff_dir(&requests_dir)?;
    ensure_handoff_dir(&status_dir)?;

    let request_path = requests_dir.join(format!("{}.json", command.operation_id));
    let bytes = serde_json::to_vec_pretty(&record).map_err(|err| {
        ApiError::new(
            ApiErrorCode::Internal,
            format!("serialize maintenance request: {err}"),
        )
    })?;
    write_atomic(&request_path, &bytes).map_err(|err| {
        ApiError::new(
            ApiErrorCode::Internal,
            format!("persist maintenance handoff request: {err}"),
        )
    })?;

    tracing::info!(
        operation_id = %command.operation_id,
        kind = command.kind.as_str(),
        handoff_dir = %handoff_dir.display(),
        "maintenance notification accepted and handed off to external executor"
    );

    let ack = MaintenanceNotifyAck {
        operation_id: record.operation_id,
        kind: record.kind,
        state: MaintenanceOperationState::Accepted,
        deduplicated: false,
        accepted_at_unix_ms: Some(now_ms),
        updated_at_unix_ms: Some(now_ms),
        message: None,
    };
    Ok(CommandResponse {
        accepted: true,
        result: Some(serde_json::to_value(ack).map_err(|err| {
            ApiError::new(
                ApiErrorCode::Internal,
                format!("serialize maintenance ack: {err}"),
            )
        })?),
    })
}

pub(super) fn query_maintenance_status(
    handle: &ProxyHandle,
    query: &MaintenanceStatusQuery,
) -> ApiResult<MaintenanceStatusSnapshot> {
    let config = handle.proxy.engine.config();
    if !config.api.maintenance.enabled {
        return Err(ApiError::new(
            ApiErrorCode::Unsupported,
            "maintenance.notify.v1 is disabled by host configuration",
        ));
    }

    let handoff_dir = resolve_handoff_dir(handle, &config)?;

    if let Some(op_id) = query.operation_id.as_deref() {
        validate_maintenance_operation_id(op_id).map_err(invalid_operation_id)?;
        let Some(status) = load_operation_status(&handoff_dir, op_id)? else {
            return Err(ApiError::new(
                ApiErrorCode::NotFound,
                format!("maintenance operation `{op_id}` not found"),
            ));
        };
        return Ok(MaintenanceStatusSnapshot {
            enabled: true,
            operation: Some(status),
            recent_operations: Vec::new(),
        });
    }

    let mut recent = scan_all_operations(&handoff_dir)?;
    recent.truncate(MAX_RECENT_RETURNED);
    let latest = recent.first().cloned();
    Ok(MaintenanceStatusSnapshot {
        enabled: true,
        operation: latest,
        recent_operations: recent,
    })
}

fn resolve_handoff_dir(
    handle: &ProxyHandle,
    config: &zero_config::RuntimeConfig,
) -> ApiResult<PathBuf> {
    let raw = config
        .api
        .maintenance
        .handoff_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::new(
                ApiErrorCode::Internal,
                "api.maintenance.handoff_dir is not configured",
            )
        })?;
    let path = PathBuf::from(raw);
    if path.is_absolute() {
        return Ok(path);
    }
    let base = config.source_dir.clone().or_else(|| {
        handle
            .proxy
            .engine
            .config_path()
            .and_then(|p| p.parent().map(Path::to_path_buf))
    });
    Ok(match base {
        Some(dir) => dir.join(path),
        None => path,
    })
}

fn load_operation_status(
    handoff_dir: &Path,
    operation_id: &str,
) -> ApiResult<Option<MaintenanceOperationStatus>> {
    let req_path = handoff_dir
        .join(REQUESTS_SUBDIR)
        .join(format!("{operation_id}.json"));
    let status_path = handoff_dir
        .join(STATUS_SUBDIR)
        .join(format!("{operation_id}.json"));

    let request = read_optional_json::<PersistedRequest>(&req_path)?;
    if let Some(ref req) = request {
        if req.operation_id != operation_id {
            return Err(ApiError::new(
                ApiErrorCode::Internal,
                format!("corrupted maintenance request file for `{operation_id}`"),
            ));
        }
    }

    let exec_status = read_optional_json::<ExecutorStatusFile>(&status_path)?;
    if let Some(ref st) = exec_status {
        if st
            .operation_id
            .as_deref()
            .is_some_and(|id| id != operation_id)
        {
            return Err(ApiError::new(
                ApiErrorCode::Internal,
                format!("mismatched operation_id in executor status file for `{operation_id}`"),
            ));
        }
    }

    match (request, exec_status) {
        (None, None) => Ok(None),
        (Some(req), None) => Ok(Some(MaintenanceOperationStatus {
            operation_id: req.operation_id,
            kind: req.kind,
            state: req.state,
            accepted_at_unix_ms: Some(req.accepted_at_unix_ms),
            updated_at_unix_ms: Some(req.accepted_at_unix_ms),
            message: None,
            target_version: None,
            current_version: Some(
                req.current_version
                    .unwrap_or_else(|| KERNEL_VERSION.to_owned()),
            ),
        })),
        (Some(req), Some(st)) => {
            if let Some(st_kind) = st.kind {
                if st_kind != req.kind {
                    return Err(ApiError::new(
                        ApiErrorCode::Internal,
                        format!("mismatched kind in executor status file for `{operation_id}`"),
                    ));
                }
            }
            let updated_at = st
                .updated_at_unix_ms
                .or_else(|| file_mtime_unix_ms(&status_path))
                .unwrap_or(req.accepted_at_unix_ms);
            Ok(Some(MaintenanceOperationStatus {
                operation_id: req.operation_id,
                kind: req.kind,
                state: st.state,
                accepted_at_unix_ms: Some(req.accepted_at_unix_ms),
                updated_at_unix_ms: Some(updated_at),
                message: st.message,
                target_version: st.target_version,
                current_version: Some(
                    st.current_version
                        .unwrap_or_else(|| KERNEL_VERSION.to_owned()),
                ),
            }))
        }
        (None, Some(st)) => {
            let kind = st.kind.unwrap_or(MaintenanceKind::KernelUpdate);
            let updated_at = st
                .updated_at_unix_ms
                .or_else(|| file_mtime_unix_ms(&status_path));
            Ok(Some(MaintenanceOperationStatus {
                operation_id: operation_id.to_owned(),
                kind,
                state: st.state,
                accepted_at_unix_ms: updated_at,
                updated_at_unix_ms: updated_at,
                message: st.message,
                target_version: st.target_version,
                current_version: Some(
                    st.current_version
                        .unwrap_or_else(|| KERNEL_VERSION.to_owned()),
                ),
            }))
        }
    }
}

fn scan_all_operations(handoff_dir: &Path) -> ApiResult<Vec<MaintenanceOperationStatus>> {
    let mut ids = BTreeSet::new();
    for subdir in [REQUESTS_SUBDIR, STATUS_SUBDIR] {
        let dir = handoff_dir.join(subdir);
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(ApiError::new(
                    ApiErrorCode::Internal,
                    format!("read maintenance directory `{}`: {err}", dir.display()),
                ));
            }
        };
        for entry in entries.flatten() {
            if ids.len() >= MAX_SCANNED_RECORDS {
                break;
            }
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            let Some(stem) = name.strip_suffix(".json") else {
                continue;
            };
            if validate_maintenance_operation_id(stem).is_ok() {
                ids.insert(stem.to_owned());
            }
        }
    }

    let mut ops = Vec::with_capacity(ids.len());
    for id in ids {
        match load_operation_status(handoff_dir, &id) {
            Ok(Some(status)) => ops.push(status),
            Ok(None) => {}
            Err(err) => {
                tracing::warn!(operation_id = %id, %err, "skipping invalid maintenance handoff record");
            }
        }
    }
    ops.sort_by(|a, b| {
        b.updated_at_unix_ms
            .unwrap_or(0)
            .cmp(&a.updated_at_unix_ms.unwrap_or(0))
            .then_with(|| {
                b.accepted_at_unix_ms
                    .unwrap_or(0)
                    .cmp(&a.accepted_at_unix_ms.unwrap_or(0))
            })
            .then_with(|| cmp_decimal_id_desc(&a.operation_id, &b.operation_id))
    });
    Ok(ops)
}

fn cmp_decimal_id_desc(a: &str, b: &str) -> std::cmp::Ordering {
    b.len().cmp(&a.len()).then_with(|| b.cmp(a))
}

fn read_optional_json<T: serde::de::DeserializeOwned>(path: &Path) -> ApiResult<Option<T>> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(ApiError::new(
                ApiErrorCode::Internal,
                format!("read maintenance file `{}`: {err}", path.display()),
            ));
        }
    };
    let mut limited = file.take(MAX_RECORD_FILE_BYTES + 1);
    let mut buf = Vec::new();
    limited.read_to_end(&mut buf).map_err(|err| {
        ApiError::new(
            ApiErrorCode::Internal,
            format!("read maintenance file `{}`: {err}", path.display()),
        )
    })?;
    if buf.len() as u64 > MAX_RECORD_FILE_BYTES {
        return Err(ApiError::new(
            ApiErrorCode::Internal,
            format!(
                "maintenance file `{}` exceeds {} byte limit",
                path.display(),
                MAX_RECORD_FILE_BYTES
            ),
        ));
    }
    let parsed = serde_json::from_slice(&buf).map_err(|err| {
        ApiError::new(
            ApiErrorCode::Internal,
            format!("parse maintenance file `{}`: {err}", path.display()),
        )
    })?;
    Ok(Some(parsed))
}

fn ensure_handoff_dir(dir: &Path) -> ApiResult<()> {
    fs::create_dir_all(dir).map_err(|err| {
        ApiError::new(
            ApiErrorCode::Internal,
            format!("create maintenance directory `{}`: {err}", dir.display()),
        )
    })
}

fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("maintenance");
    let tmp_name = format!(".{name}.{pid}.{nanos}.tmp");
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let write_res = (|| -> io::Result<()> {
        let mut file = open_temp_file(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        #[cfg(unix)]
        if let Some(parent) = path.parent() {
            let dir = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            if let Ok(handle) = fs::File::open(dir) {
                let _ = handle.sync_all();
            }
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

#[cfg(unix)]
fn open_temp_file(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .open(path)
}

#[cfg(not(unix))]
fn open_temp_file(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

fn file_mtime_unix_ms(path: &Path) -> Option<u64> {
    let modified = fs::metadata(path).ok()?.modified().ok()?;
    let ms = modified.duration_since(UNIX_EPOCH).ok()?.as_millis();
    Some(ms.min(u128::from(u64::MAX)) as u64)
}

fn invalid_operation_id(message: String) -> ApiError {
    let mut err = ApiError::new(ApiErrorCode::InvalidArgument, message);
    err.field_path = Some("operation_id".to_owned());
    err
}

#[cfg(test)]
mod tests;
