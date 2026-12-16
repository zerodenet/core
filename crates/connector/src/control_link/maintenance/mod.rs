//! Host-authorized `maintenance.notify.v1` session guard, framing, and local handoff.
//!
//! Maintenance operations are disabled by default and can ONLY be enabled via
//! the host CLI flag `--maintenance-dir <PATH>`. Even when enabled, only an
//! authenticated reverse `wss://` control session whose endpoint URL and
//! `X-Zero-Source-Id` strictly match `<maintenance-dir>/binding.json` may
//! advertise `maintenance.notify.v1` or execute `maintenance.notify` /
//! `maintenance.status`.

pub(crate) mod frame;
pub(crate) mod handoff;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use zero_api::{
    ApiError, ApiErrorCode, ApiResult, AuthContext, CommandResponse, MaintenanceNotifyCommand,
    MaintenanceStatusQuery, Permission, QueryResponse, MAINTENANCE_REQUEST_TIMEOUT_SECS,
};
use zero_config::ControlConnectScheme;
use zero_platform_tokio::contract::CancellationToken;

use self::handoff::TransactionControl;

/// Process-immutable maintenance handoff authority configured exclusively from
/// the host CLI switch `--maintenance-dir`.
#[derive(Debug, Clone)]
pub struct MaintenanceAuthority {
    dir: PathBuf,
}

impl MaintenanceAuthority {
    pub fn new(dir: PathBuf) -> std::io::Result<Self> {
        let raw = dir.to_string_lossy();
        if raw.trim().is_empty() || raw.contains('\0') {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "`--maintenance-dir` must be a non-empty path without NUL bytes",
            ));
        }
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

/// Per-session authorization view bound to one connected reverse control link.
#[derive(Debug, Clone)]
pub(crate) struct SessionMaintenanceContext {
    authority: Option<Arc<MaintenanceAuthority>>,
    scheme: ControlConnectScheme,
    endpoint_url: String,
    source_id: Option<String>,
    bearer_authenticated: bool,
    auth: AuthContext,
}

impl SessionMaintenanceContext {
    pub(crate) fn new(
        authority: Option<Arc<MaintenanceAuthority>>,
        scheme: ControlConnectScheme,
        endpoint_url: String,
        source_id: Option<String>,
        bearer_authenticated: bool,
        mtls_authenticated: bool,
        configured_permissions: Option<&[Permission]>,
    ) -> Self {
        let session_authenticated = bearer_authenticated || mtls_authenticated;
        let permissions = match configured_permissions {
            Some(configured) => {
                let mut effective = Vec::with_capacity(configured.len());
                for perm in configured {
                    if *perm == Permission::Admin && !session_authenticated {
                        continue;
                    }
                    if !effective.contains(perm) {
                        effective.push(*perm);
                    }
                }
                effective
            }
            None if session_authenticated => vec![
                Permission::Read,
                Permission::Control,
                Permission::Config,
                Permission::Admin,
            ],
            None => vec![Permission::Read],
        };
        let auth = AuthContext {
            subject: source_id.clone(),
            permissions,
        };
        Self {
            authority,
            scheme,
            endpoint_url,
            source_id,
            bearer_authenticated,
            auth,
        }
    }

    /// Effective RBAC permissions granted to this reverse control session.
    pub(crate) fn session_auth(&self) -> &AuthContext {
        &self.auth
    }

    /// True when the host process started with `--maintenance-dir`.
    pub(crate) fn is_enabled(&self) -> bool {
        self.authority.is_some()
    }

    /// True ONLY when this connected reverse session is authorized to advertise
    /// `maintenance.notify.v1` in `result.capabilities.features`.
    pub(crate) fn is_session_authorized_for_capability(&self) -> bool {
        self.verify_session_access().is_ok()
    }

    /// Verify that maintenance is enabled and this connected reverse session is
    /// strictly authorized (Admin + verified wss:// + bearer auth + binding match).
    pub(crate) fn verify_session_access(&self) -> ApiResult<(&Path, &str, &str)> {
        let Some(authority) = self.authority.as_deref() else {
            return Err(ApiError::new(
                ApiErrorCode::FeatureDisabled,
                "maintenance capability is disabled",
            ));
        };
        if !self.auth.allows(Permission::Admin) || !self.bearer_authenticated {
            return Err(ApiError::new(
                ApiErrorCode::PermissionDenied,
                "maintenance operations require an authenticated Admin reverse control session",
            ));
        }
        if self.scheme != ControlConnectScheme::Wss {
            return Err(ApiError::new(
                ApiErrorCode::PermissionDenied,
                "maintenance operations require a verified wss:// reverse control session",
            ));
        }
        let Some(source_id) = self.source_id.as_deref().filter(|s| !s.trim().is_empty()) else {
            return Err(ApiError::new(
                ApiErrorCode::PermissionDenied,
                "maintenance operations require X-Zero-Source-Id matching binding.json",
            ));
        };

        handoff::verify_binding(authority.dir(), &self.endpoint_url, source_id)?;
        Ok((authority.dir(), &self.endpoint_url, source_id))
    }

    /// Execute `maintenance.notify` on a blocking thread with the frozen 10-second timeout
    /// and cooperative lock-wait cancellation on timeout or session disconnect.
    pub(crate) async fn execute_notify(
        &self,
        command: MaintenanceNotifyCommand,
        session_cancel: CancellationToken,
    ) -> ApiResult<CommandResponse> {
        let timeout = Duration::from_secs(MAINTENANCE_REQUEST_TIMEOUT_SECS);
        self.execute_notify_with_timeout(command, timeout, session_cancel)
            .await
    }

    pub(crate) async fn execute_notify_with_timeout(
        &self,
        command: MaintenanceNotifyCommand,
        timeout: Duration,
        session_cancel: CancellationToken,
    ) -> ApiResult<CommandResponse> {
        let (dir, url, source_id) = self.verify_session_access()?;
        let dir = dir.to_path_buf();
        let url = url.to_owned();
        let source_id = source_id.to_owned();

        let ack = run_blocking_with_timeout(timeout, session_cancel, move |control| {
            handoff::execute_notify(&dir, &url, &source_id, command, &control)
        })
        .await?;

        let result = serde_json::to_value(ack).map_err(|error| {
            ApiError::new(
                ApiErrorCode::Internal,
                format!("serialize maintenance notify ack: {error}"),
            )
        })?;
        Ok(CommandResponse {
            accepted: true,
            result: Some(result),
        })
    }

    /// Execute `maintenance.status` on a blocking thread with the frozen 10-second timeout
    /// and cooperative lock-wait cancellation on timeout or session disconnect.
    pub(crate) async fn execute_status(
        &self,
        query: MaintenanceStatusQuery,
        session_cancel: CancellationToken,
    ) -> ApiResult<QueryResponse> {
        let timeout = Duration::from_secs(MAINTENANCE_REQUEST_TIMEOUT_SECS);
        self.execute_status_with_timeout(query, timeout, session_cancel)
            .await
    }

    pub(crate) async fn execute_status_with_timeout(
        &self,
        query: MaintenanceStatusQuery,
        timeout: Duration,
        session_cancel: CancellationToken,
    ) -> ApiResult<QueryResponse> {
        let (dir, url, source_id) = self.verify_session_access()?;
        let dir = dir.to_path_buf();
        let url = url.to_owned();
        let source_id = source_id.to_owned();

        let snapshot = run_blocking_with_timeout(timeout, session_cancel, move |control| {
            handoff::execute_status(&dir, &url, &source_id, query, &control)
        })
        .await?;

        Ok(QueryResponse::MaintenanceStatus(snapshot))
    }
}

/// Ensures the blocking handoff worker observes cancellation immediately if the
/// owning future is dropped, timed out, or disconnected before commit.
struct DropCancelGuard(Arc<AtomicBool>);

impl Drop for DropCancelGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

async fn run_blocking_with_timeout<T, F>(
    timeout: Duration,
    session_cancel: CancellationToken,
    task: F,
) -> ApiResult<T>
where
    T: Send + 'static,
    F: FnOnce(TransactionControl) -> ApiResult<T> + Send + 'static,
{
    let cancelled = Arc::new(AtomicBool::new(false));
    let _drop_guard = DropCancelGuard(Arc::clone(&cancelled));
    let deadline = Instant::now() + timeout;
    let control = TransactionControl::new(deadline, Arc::clone(&cancelled));
    let join = tokio::task::spawn_blocking(move || task(control));

    tokio::select! {
        biased;
        _ = session_cancel.cancelled() => {
            cancelled.store(true, Ordering::Release);
            Err(ApiError::new(
                ApiErrorCode::Internal,
                "maintenance handoff cancelled by session disconnect",
            ))
        }
        timed = tokio::time::timeout(timeout, join) => match timed {
            Ok(Ok(result)) => result,
            Ok(Err(join_error)) => {
                cancelled.store(true, Ordering::Release);
                Err(ApiError::new(
                    ApiErrorCode::Internal,
                    format!("maintenance handoff worker failed: {join_error}"),
                ))
            }
            Err(_) => {
                cancelled.store(true, Ordering::Release);
                Err(ApiError::new(
                    ApiErrorCode::Internal,
                    "maintenance handoff timed out",
                ))
            }
        }
    }
}
