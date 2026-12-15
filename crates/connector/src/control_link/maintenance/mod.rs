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

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use zero_api::{
    ApiError, ApiErrorCode, ApiResult, CommandResponse, MaintenanceNotifyCommand,
    MaintenanceStatusQuery, QueryResponse, MAINTENANCE_REQUEST_TIMEOUT_SECS,
};
use zero_config::ControlConnectScheme;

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
    authenticated: bool,
}

impl SessionMaintenanceContext {
    pub(crate) fn new(
        authority: Option<Arc<MaintenanceAuthority>>,
        scheme: ControlConnectScheme,
        endpoint_url: String,
        source_id: Option<String>,
        authenticated: bool,
    ) -> Self {
        Self {
            authority,
            scheme,
            endpoint_url,
            source_id,
            authenticated,
        }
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
    /// strictly authorized against `<maintenance-dir>/binding.json`.
    pub(crate) fn verify_session_access(&self) -> ApiResult<(&Path, &str, &str)> {
        let Some(authority) = self.authority.as_deref() else {
            return Err(ApiError::new(
                ApiErrorCode::FeatureDisabled,
                "maintenance capability is disabled",
            ));
        };
        if self.scheme != ControlConnectScheme::Wss {
            return Err(ApiError::new(
                ApiErrorCode::PermissionDenied,
                "maintenance operations require a verified wss:// reverse control session",
            ));
        }
        if !self.authenticated {
            return Err(ApiError::new(
                ApiErrorCode::PermissionDenied,
                "maintenance operations require an authenticated reverse control session",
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

    /// Execute `maintenance.notify` on a blocking thread with the frozen 10-second timeout.
    pub(crate) async fn execute_notify(
        &self,
        command: MaintenanceNotifyCommand,
    ) -> ApiResult<CommandResponse> {
        let (dir, url, source_id) = self.verify_session_access()?;
        let dir = dir.to_path_buf();
        let url = url.to_owned();
        let source_id = source_id.to_owned();

        let timeout = Duration::from_secs(MAINTENANCE_REQUEST_TIMEOUT_SECS);
        let ack = run_blocking_with_timeout(timeout, move || {
            handoff::execute_notify(&dir, &url, &source_id, command)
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

    /// Execute `maintenance.status` on a blocking thread with the frozen 10-second timeout.
    pub(crate) async fn execute_status(
        &self,
        query: MaintenanceStatusQuery,
    ) -> ApiResult<QueryResponse> {
        let (dir, url, source_id) = self.verify_session_access()?;
        let dir = dir.to_path_buf();
        let url = url.to_owned();
        let source_id = source_id.to_owned();

        let timeout = Duration::from_secs(MAINTENANCE_REQUEST_TIMEOUT_SECS);
        let snapshot = run_blocking_with_timeout(timeout, move || {
            handoff::execute_status(&dir, &url, &source_id, query)
        })
        .await?;

        Ok(QueryResponse::MaintenanceStatus(snapshot))
    }
}

async fn run_blocking_with_timeout<T, F>(timeout: Duration, task: F) -> ApiResult<T>
where
    T: Send + 'static,
    F: FnOnce() -> ApiResult<T> + Send + 'static,
{
    match tokio::time::timeout(timeout, tokio::task::spawn_blocking(task)).await {
        Ok(Ok(result)) => result,
        Ok(Err(join_error)) => Err(ApiError::new(
            ApiErrorCode::Internal,
            format!("maintenance handoff worker failed: {join_error}"),
        )),
        Err(_) => Err(ApiError::new(
            ApiErrorCode::Internal,
            "maintenance handoff timed out",
        )),
    }
}
