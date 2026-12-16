//! Local durable handoff protocol for `maintenance.notify.v1`.
//!
//! Layout inside `<maintenance-dir>` (dir `0700`, files `0600`, no symlinks):
//! - `binding.json`  — written last by host installer: `{"url":"wss://...","source_id":"..."}`
//! - `handoff.lock`  — cross-process flock serializing short file transactions
//! - `request.json`  — written exclusively by Zero: `{"operation_id":"42","kind":"kernel_update"}`
//! - `receipt.json`  — written exclusively by executor: `{"operation_id":"42","kind":"kernel_update","state":"running"}`

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fs2::FileExt;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zero_api::{
    parse_maintenance_operation_id, validate_json_no_duplicate_keys, ApiError, ApiErrorCode,
    ApiResult, MaintenanceKind, MaintenanceNotifyAck, MaintenanceNotifyCommand,
    MaintenanceOperationState, MaintenanceStatusQuery, MaintenanceStatusSnapshot,
    MAX_MAINTENANCE_HANDOFF_FILE_BYTES,
};
use zero_config::{parse_control_connect_url, ControlConnectScheme};

const BINDING_FILE: &str = "binding.json";
const LOCK_FILE: &str = "handoff.lock";
const REQUEST_FILE: &str = "request.json";
const RECEIPT_FILE: &str = "receipt.json";

const LOCK_POLL_INITIAL: Duration = Duration::from_millis(5);
const LOCK_POLL_MAX: Duration = Duration::from_millis(25);

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Cooperative deadline and cancellation fence shared between the async
/// control-link caller and the blocking handoff file transaction worker.
///
/// Any timeout or session disconnect sets `cancelled` BEFORE the worker
/// acquires `handoff.lock` or enters `atomic_write_request`, guaranteeing that
/// an expired/cancelled request never produces a late write to `request.json`.
#[derive(Debug, Clone)]
pub(crate) struct TransactionControl {
    deadline: Instant,
    cancelled: Arc<AtomicBool>,
}

impl TransactionControl {
    pub(crate) fn new(deadline: Instant, cancelled: Arc<AtomicBool>) -> Self {
        Self {
            deadline,
            cancelled,
        }
    }

    fn check_before_commit(&self) -> ApiResult<()> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(ApiError::new(
                ApiErrorCode::Internal,
                "maintenance handoff cancelled before commit",
            ));
        }
        if Instant::now() >= self.deadline {
            return Err(ApiError::new(
                ApiErrorCode::Internal,
                "maintenance handoff timed out waiting for handoff.lock",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingRecord {
    url: String,
    source_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestRecord {
    operation_id: String,
    kind: MaintenanceKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptRecord {
    operation_id: String,
    kind: MaintenanceKind,
    state: MaintenanceOperationState,
}

#[derive(Debug)]
enum DerivedState {
    Empty,
    Active {
        operation_id: u64,
        operation_id_str: String,
        kind: MaintenanceKind,
        state: MaintenanceOperationState,
    },
}

/// Verify `<dir>` and `<dir>/binding.json` against the active reverse WSS session.
pub(crate) fn verify_binding(
    dir: &Path,
    expected_url: &str,
    expected_source_id: &str,
) -> ApiResult<()> {
    verify_directory_security(dir)?;
    let binding_path = dir.join(BINDING_FILE);
    let Some(binding) = read_strict_json_file::<BindingRecord>(&binding_path)? else {
        return Err(ApiError::new(
            ApiErrorCode::PermissionDenied,
            "maintenance binding.json is not present",
        ));
    };
    validate_binding_record(&binding)?;
    if binding.url != expected_url || binding.source_id != expected_source_id {
        return Err(ApiError::new(
            ApiErrorCode::PermissionDenied,
            "reverse control session does not match maintenance binding",
        ));
    }
    Ok(())
}

/// Execute `maintenance.notify` inside `handoff.lock`.
pub(crate) fn execute_notify(
    dir: &Path,
    expected_url: &str,
    expected_source_id: &str,
    command: MaintenanceNotifyCommand,
    control: &TransactionControl,
) -> ApiResult<MaintenanceNotifyAck> {
    let incoming_id = parse_maintenance_operation_id(&command.operation_id)
        .map_err(|reason| ApiError::new(ApiErrorCode::InvalidArgument, reason))?;

    control.check_before_commit()?;

    // Check directory & binding BEFORE touching handoff.lock so unauthorized
    // sessions never create or touch files in the directory.
    verify_binding(dir, expected_url, expected_source_id)?;

    let _lock = acquire_handoff_lock(dir, control)?;
    control.check_before_commit()?;

    // Re-verify binding under lock so concurrent rebind cannot race.
    verify_binding(dir, expected_url, expected_source_id)?;

    let current = derive_current_state(dir)?;
    match current {
        DerivedState::Empty => {
            control.check_before_commit()?;
            let record = RequestRecord {
                operation_id: command.operation_id.clone(),
                kind: command.kind,
            };
            atomic_write_request(dir, &record)?;
            Ok(MaintenanceNotifyAck {
                operation_id: command.operation_id,
                kind: command.kind,
                state: MaintenanceOperationState::Accepted,
                duplicate: false,
            })
        }
        DerivedState::Active {
            operation_id,
            operation_id_str,
            kind,
            state,
        } => {
            if incoming_id == operation_id {
                if command.kind != kind {
                    return Err(ApiError::new(
                        ApiErrorCode::Conflict,
                        "maintenance operation kind conflict",
                    ));
                }
                // Idempotent duplicate notification: do not rewrite or retrigger.
                return Ok(MaintenanceNotifyAck {
                    operation_id: operation_id_str,
                    kind,
                    state,
                    duplicate: true,
                });
            }
            if incoming_id < operation_id {
                return Err(ApiError::new(
                    ApiErrorCode::Conflict,
                    "maintenance operation_id is older than the current operation",
                ));
            }
            if !state.allows_successor() {
                return Err(ApiError::new(
                    ApiErrorCode::Conflict,
                    "current maintenance operation has not reached a replaceable terminal state",
                ));
            }
            control.check_before_commit()?;
            let record = RequestRecord {
                operation_id: command.operation_id.clone(),
                kind: command.kind,
            };
            atomic_write_request(dir, &record)?;
            Ok(MaintenanceNotifyAck {
                operation_id: command.operation_id,
                kind: command.kind,
                state: MaintenanceOperationState::Accepted,
                duplicate: false,
            })
        }
    }
}

/// Execute read-only `maintenance.status` inside `handoff.lock`.
pub(crate) fn execute_status(
    dir: &Path,
    expected_url: &str,
    expected_source_id: &str,
    query: MaintenanceStatusQuery,
    control: &TransactionControl,
) -> ApiResult<MaintenanceStatusSnapshot> {
    let queried_id = parse_maintenance_operation_id(&query.operation_id)
        .map_err(|reason| ApiError::new(ApiErrorCode::InvalidArgument, reason))?;

    control.check_before_commit()?;
    verify_binding(dir, expected_url, expected_source_id)?;

    let _lock = acquire_handoff_lock(dir, control)?;
    control.check_before_commit()?;
    verify_binding(dir, expected_url, expected_source_id)?;

    match derive_current_state(dir)? {
        DerivedState::Empty => Err(ApiError::new(
            ApiErrorCode::NotFound,
            "maintenance operation not found",
        )),
        DerivedState::Active {
            operation_id,
            operation_id_str,
            kind,
            state,
        } => {
            if queried_id != operation_id {
                return Err(ApiError::new(
                    ApiErrorCode::NotFound,
                    "maintenance operation not found",
                ));
            }
            Ok(MaintenanceStatusSnapshot {
                operation_id: operation_id_str,
                kind,
                state,
            })
        }
    }
}

fn validate_binding_record(binding: &BindingRecord) -> ApiResult<()> {
    let parsed = parse_control_connect_url(&binding.url).map_err(|reason| {
        ApiError::new(
            ApiErrorCode::Internal,
            format!("invalid maintenance binding url: {reason}"),
        )
    })?;
    if parsed.scheme != ControlConnectScheme::Wss || parsed.raw_url != binding.url {
        return Err(ApiError::new(
            ApiErrorCode::Internal,
            "maintenance binding url must be a canonical wss:// URL",
        ));
    }
    if binding.source_id.trim().is_empty() || binding.source_id.trim() != binding.source_id {
        return Err(ApiError::new(
            ApiErrorCode::Internal,
            "maintenance binding source_id must be a non-empty trimmed string",
        ));
    }
    Ok(())
}

fn derive_current_state(dir: &Path) -> ApiResult<DerivedState> {
    let request_opt = read_strict_json_file::<RequestRecord>(&dir.join(REQUEST_FILE))?;
    let receipt_opt = read_strict_json_file::<ReceiptRecord>(&dir.join(RECEIPT_FILE))?;

    match (request_opt, receipt_opt) {
        (None, None) => Ok(DerivedState::Empty),
        (None, Some(_)) => Err(ApiError::new(
            ApiErrorCode::Internal,
            "orphan maintenance receipt.json without request.json",
        )),
        (Some(req), None) => {
            let req_id = parse_maintenance_operation_id(&req.operation_id).map_err(|reason| {
                ApiError::new(
                    ApiErrorCode::Internal,
                    format!("corrupt request.json operation_id: {reason}"),
                )
            })?;
            Ok(DerivedState::Active {
                operation_id: req_id,
                operation_id_str: req.operation_id,
                kind: req.kind,
                state: MaintenanceOperationState::Accepted,
            })
        }
        (Some(req), Some(rec)) => {
            let req_id = parse_maintenance_operation_id(&req.operation_id).map_err(|reason| {
                ApiError::new(
                    ApiErrorCode::Internal,
                    format!("corrupt request.json operation_id: {reason}"),
                )
            })?;
            let rec_id = parse_maintenance_operation_id(&rec.operation_id).map_err(|reason| {
                ApiError::new(
                    ApiErrorCode::Internal,
                    format!("corrupt receipt.json operation_id: {reason}"),
                )
            })?;
            if !rec.state.is_valid_executor_receipt_state() {
                return Err(ApiError::new(
                    ApiErrorCode::Internal,
                    "corrupt receipt.json: executor must not write `accepted` state",
                ));
            }
            if rec_id > req_id {
                return Err(ApiError::new(
                    ApiErrorCode::Internal,
                    "corrupt maintenance handoff: receipt operation_id is ahead of request",
                ));
            }
            if rec_id == req_id {
                if rec.kind != req.kind {
                    return Err(ApiError::new(
                        ApiErrorCode::Internal,
                        "corrupt maintenance handoff: receipt kind does not match request",
                    ));
                }
                return Ok(DerivedState::Active {
                    operation_id: req_id,
                    operation_id_str: req.operation_id,
                    kind: req.kind,
                    state: rec.state,
                });
            }
            // rec_id < req_id: only valid if the earlier receipt reached a replaceable terminal state.
            if !rec.state.allows_successor() {
                return Err(ApiError::new(
                    ApiErrorCode::Internal,
                    "corrupt maintenance handoff: earlier receipt is not in a replaceable terminal state",
                ));
            }
            Ok(DerivedState::Active {
                operation_id: req_id,
                operation_id_str: req.operation_id,
                kind: req.kind,
                state: MaintenanceOperationState::Accepted,
            })
        }
    }
}

struct HandoffLockGuard {
    file: File,
}

impl Drop for HandoffLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn acquire_handoff_lock(dir: &Path, control: &TransactionControl) -> ApiResult<HandoffLockGuard> {
    let lock_path = dir.join(LOCK_FILE);
    let mut backoff = LOCK_POLL_INITIAL;

    loop {
        control.check_before_commit()?;

        let file = open_or_create_secure_rw(&lock_path)?;
        verify_open_file_security(&file, &lock_path)?;

        match file.try_lock_exclusive() {
            Ok(()) => {
                let guard = HandoffLockGuard { file };
                if !verify_lock_identity_matches_path(&guard.file, &lock_path)? {
                    drop(guard);
                    continue;
                }
                control.check_before_commit()?;
                return Ok(guard);
            }
            Err(error) if is_lock_contended(&error) => {
                drop(file);
                let remaining = control.deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() || control.cancelled.load(Ordering::Acquire) {
                    control.check_before_commit()?;
                }
                std::thread::sleep(backoff.min(remaining));
                backoff = (backoff * 2).min(LOCK_POLL_MAX);
            }
            Err(error) => {
                return Err(ApiError::new(
                    ApiErrorCode::Internal,
                    format!("acquire maintenance handoff.lock failed: {error}"),
                ));
            }
        }
    }
}

fn is_lock_contended(error: &io::Error) -> bool {
    if error.kind() == io::ErrorKind::WouldBlock {
        return true;
    }
    let contended = fs2::lock_contended_error();
    error.kind() == contended.kind() && error.raw_os_error() == contended.raw_os_error()
}

#[cfg(unix)]
fn verify_lock_identity_matches_path(file: &File, lock_path: &Path) -> ApiResult<bool> {
    use std::os::unix::fs::MetadataExt;

    let fd_meta = file.metadata().map_err(|error| {
        ApiError::new(
            ApiErrorCode::Internal,
            format!("stat locked handoff.lock failed: {error}"),
        )
    })?;
    let path_meta = match fs::symlink_metadata(lock_path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(ApiError::new(
                ApiErrorCode::Internal,
                format!("stat handoff.lock path failed: {error}"),
            ));
        }
    };
    if path_meta.file_type().is_symlink() || !path_meta.is_file() {
        return Err(ApiError::new(
            ApiErrorCode::Internal,
            "handoff.lock must be a regular file, not a symlink",
        ));
    }
    Ok(fd_meta.dev() == path_meta.dev() && fd_meta.ino() == path_meta.ino())
}

#[cfg(not(unix))]
fn verify_lock_identity_matches_path(_file: &File, _lock_path: &Path) -> ApiResult<bool> {
    Ok(true)
}

fn atomic_write_request(dir: &Path, record: &RequestRecord) -> ApiResult<()> {
    let payload = serde_json::to_vec(record).map_err(|error| {
        ApiError::new(
            ApiErrorCode::Internal,
            format!("serialize request.json failed: {error}"),
        )
    })?;
    if payload.len() > MAX_MAINTENANCE_HANDOFF_FILE_BYTES {
        return Err(ApiError::new(
            ApiErrorCode::Internal,
            "serialized request.json exceeds 4096-byte limit",
        ));
    }

    let target = dir.join(REQUEST_FILE);
    // Reject if an existing request.json is a symlink or has bad permissions/owner.
    if let Some(existing) = open_existing_secure_ro(&target)? {
        verify_open_file_security(&existing, &target)?;
        drop(existing);
    }

    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!(".{REQUEST_FILE}.tmp.{}.{seq}", std::process::id()));
    let mut tmp_file = create_secure_temp(&tmp_path)?;

    let write_res = (|| -> io::Result<()> {
        tmp_file.write_all(&payload)?;
        tmp_file.sync_all()?;
        Ok(())
    })();
    drop(tmp_file);

    if let Err(error) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(ApiError::new(
            ApiErrorCode::Internal,
            format!("write maintenance request temp file failed: {error}"),
        ));
    }

    if let Err(error) = fs::rename(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ApiError::new(
            ApiErrorCode::Internal,
            format!("atomic rename to request.json failed: {error}"),
        ));
    }

    sync_directory(dir)?;
    Ok(())
}

fn read_strict_json_file<T: DeserializeOwned>(path: &Path) -> ApiResult<Option<T>> {
    let Some(mut file) = open_existing_secure_ro(path)? else {
        return Ok(None);
    };
    verify_open_file_security(&file, path)?;

    let mut raw = Vec::new();
    let max_read = (MAX_MAINTENANCE_HANDOFF_FILE_BYTES + 1) as u64;
    std::io::Read::by_ref(&mut file)
        .take(max_read)
        .read_to_end(&mut raw)
        .map_err(|error| {
            ApiError::new(
                ApiErrorCode::Internal,
                format!("read {} failed: {error}", path.display()),
            )
        })?;
    if raw.len() > MAX_MAINTENANCE_HANDOFF_FILE_BYTES {
        return Err(ApiError::new(
            ApiErrorCode::Internal,
            format!(
                "{} exceeds maximum handoff file size of {MAX_MAINTENANCE_HANDOFF_FILE_BYTES} bytes",
                path.display()
            ),
        ));
    }
    let text = std::str::from_utf8(&raw).map_err(|error| {
        ApiError::new(
            ApiErrorCode::Internal,
            format!("{} is not valid UTF-8: {error}", path.display()),
        )
    })?;
    validate_json_no_duplicate_keys(text).map_err(|reason| {
        ApiError::new(
            ApiErrorCode::Internal,
            format!("{} failed strict JSON validation: {reason}", path.display()),
        )
    })?;
    let parsed: T = serde_json::from_str(text).map_err(|error| {
        ApiError::new(
            ApiErrorCode::Internal,
            format!("{} failed schema decoding: {error}", path.display()),
        )
    })?;
    Ok(Some(parsed))
}

#[cfg(unix)]
fn expected_unix_owner() -> (u32, u32) {
    // SAFETY: geteuid/getegid are thread-safe POSIX syscalls with no preconditions.
    let euid = unsafe { libc::geteuid() };
    let egid = unsafe { libc::getegid() };
    if euid == 0 {
        (0, 0)
    } else {
        (euid, egid)
    }
}

#[cfg(unix)]
fn verify_directory_security(dir: &Path) -> ApiResult<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(ApiError::new(
                ApiErrorCode::PermissionDenied,
                "maintenance directory does not exist",
            ));
        }
        Err(error) => {
            return Err(ApiError::new(
                ApiErrorCode::Internal,
                format!("inspect maintenance directory failed: {error}"),
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(ApiError::new(
            ApiErrorCode::Internal,
            "maintenance directory must be a real directory, not a symlink",
        ));
    }

    let fd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
        .map_err(|error| {
            ApiError::new(
                ApiErrorCode::Internal,
                format!("open maintenance directory safely failed: {error}"),
            )
        })?;
    let stat = fd.metadata().map_err(|error| {
        ApiError::new(
            ApiErrorCode::Internal,
            format!("stat maintenance directory failed: {error}"),
        )
    })?;
    let (want_uid, want_gid) = expected_unix_owner();
    if stat.uid() != want_uid || stat.gid() != want_gid {
        return Err(ApiError::new(
            ApiErrorCode::Internal,
            "maintenance directory has untrusted owner",
        ));
    }
    if (stat.mode() & 0o777) != 0o700 {
        return Err(ApiError::new(
            ApiErrorCode::Internal,
            "maintenance directory permissions must be 0700",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_directory_security(dir: &Path) -> ApiResult<()> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(ApiError::new(
                ApiErrorCode::PermissionDenied,
                "maintenance directory does not exist",
            ));
        }
        Err(error) => {
            return Err(ApiError::new(
                ApiErrorCode::Internal,
                format!("inspect maintenance directory failed: {error}"),
            ));
        }
    };
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return Err(ApiError::new(
            ApiErrorCode::Internal,
            "maintenance directory must be a real directory, not a symlink",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn open_existing_secure_ro(path: &Path) -> ApiResult<Option<File>> {
    use std::os::unix::fs::OpenOptionsExt;

    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(ApiError::new(
            ApiErrorCode::Internal,
            format!("open {} safely failed: {error}", path.display()),
        )),
    }
}

#[cfg(not(unix))]
fn open_existing_secure_ro(path: &Path) -> ApiResult<Option<File>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ApiError::new(
                ApiErrorCode::Internal,
                format!("inspect {} failed: {error}", path.display()),
            ));
        }
    };
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return Err(ApiError::new(
            ApiErrorCode::Internal,
            format!("{} must be a regular file, not a symlink", path.display()),
        ));
    }
    let file = OpenOptions::new().read(true).open(path).map_err(|error| {
        ApiError::new(
            ApiErrorCode::Internal,
            format!("open {} failed: {error}", path.display()),
        )
    })?;
    Ok(Some(file))
}

#[cfg(unix)]
fn open_or_create_secure_rw(path: &Path) -> ApiResult<File> {
    use std::os::unix::fs::OpenOptionsExt;

    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| {
            ApiError::new(
                ApiErrorCode::Internal,
                format!("open {} safely failed: {error}", path.display()),
            )
        })
}

#[cfg(not(unix))]
fn open_or_create_secure_rw(path: &Path) -> ApiResult<File> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.is_file() {
                return Err(ApiError::new(
                    ApiErrorCode::Internal,
                    format!("{} must be a regular file, not a symlink", path.display()),
                ));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(ApiError::new(
                ApiErrorCode::Internal,
                format!("inspect {} failed: {error}", path.display()),
            ));
        }
    }
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|error| {
            ApiError::new(
                ApiErrorCode::Internal,
                format!("open {} failed: {error}", path.display()),
            )
        })
}

#[cfg(unix)]
fn create_secure_temp(path: &Path) -> ApiResult<File> {
    use std::os::unix::fs::OpenOptionsExt;

    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| {
            ApiError::new(
                ApiErrorCode::Internal,
                format!("create temp file {} failed: {error}", path.display()),
            )
        })
}

#[cfg(not(unix))]
fn create_secure_temp(path: &Path) -> ApiResult<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| {
            ApiError::new(
                ApiErrorCode::Internal,
                format!("create temp file {} failed: {error}", path.display()),
            )
        })
}

#[cfg(unix)]
fn verify_open_file_security(file: &File, path: &Path) -> ApiResult<()> {
    use std::os::unix::fs::MetadataExt;

    let meta = file.metadata().map_err(|error| {
        ApiError::new(
            ApiErrorCode::Internal,
            format!("stat {} failed: {error}", path.display()),
        )
    })?;
    if !meta.is_file() {
        return Err(ApiError::new(
            ApiErrorCode::Internal,
            format!("{} must be a regular file", path.display()),
        ));
    }
    let (want_uid, want_gid) = expected_unix_owner();
    if meta.uid() != want_uid || meta.gid() != want_gid {
        return Err(ApiError::new(
            ApiErrorCode::Internal,
            format!("{} has untrusted owner", path.display()),
        ));
    }
    if (meta.mode() & 0o777) != 0o600 {
        return Err(ApiError::new(
            ApiErrorCode::Internal,
            format!("{} permissions must be 0600", path.display()),
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_open_file_security(file: &File, path: &Path) -> ApiResult<()> {
    let meta = file.metadata().map_err(|error| {
        ApiError::new(
            ApiErrorCode::Internal,
            format!("stat {} failed: {error}", path.display()),
        )
    })?;
    if !meta.is_file() {
        return Err(ApiError::new(
            ApiErrorCode::Internal,
            format!("{} must be a regular file", path.display()),
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(any(unix, windows)))]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

#[cfg(unix)]
fn sync_directory(dir: &Path) -> ApiResult<()> {
    use std::os::unix::fs::OpenOptionsExt;

    let dir_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
        .map_err(|error| {
            ApiError::new(
                ApiErrorCode::Internal,
                format!("open maintenance directory for fsync failed: {error}"),
            )
        })?;
    dir_file.sync_all().map_err(|error| {
        ApiError::new(
            ApiErrorCode::Internal,
            format!("fsync maintenance directory failed: {error}"),
        )
    })
}

#[cfg(not(unix))]
fn sync_directory(_dir: &Path) -> ApiResult<()> {
    Ok(())
}
