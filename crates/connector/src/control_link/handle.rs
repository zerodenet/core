use std::io;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use zero_api::{CommandService, EventFilter, EventSource, QueryService};
use zero_config::{parse_control_connect_url, ControlConnectConfig};
use zero_platform_tokio::contract::CancellationToken;
use zero_runtime::configuration::ControlBudget;

use super::dial::{build_client_tls_config, ControlLinkDialer};
use super::dispatch::join_error_to_io;
use super::maintenance::MaintenanceAuthority;
use super::session::{run_supervisor, PreparedControlLinkSpec, SessionRuntime};
use super::status::{ControlLinkStatus, ControlLinkStatusTracker};
use super::transport::{ControlConnectMetadata, ControlLinkTransports};

/// Cold options passed when preparing a [`ControlLinkHandle`].
#[derive(Clone)]
pub struct ControlLinkOptions {
    pub core_instance_id: String,
    pub source_dir: Option<PathBuf>,
    pub maintenance_dir: Option<PathBuf>,
    pub transports: ControlLinkTransports,
}

impl ControlLinkOptions {
    pub fn new(core_instance_id: impl Into<String>, transports: ControlLinkTransports) -> Self {
        Self {
            core_instance_id: core_instance_id.into(),
            source_dir: None,
            maintenance_dir: None,
            transports,
        }
    }

    pub fn with_source_dir(mut self, source_dir: Option<PathBuf>) -> Self {
        self.source_dir = source_dir;
        self
    }

    /// Enable host-authorized `maintenance.notify.v1` handoff from the CLI
    /// `--maintenance-dir` startup flag. Immutable for the lifetime of the
    /// process and never configurable from runtime config or `config.apply`.
    pub fn with_maintenance_dir(mut self, maintenance_dir: Option<PathBuf>) -> Self {
        self.maintenance_dir = maintenance_dir;
        self
    }
}

/// Cold-validated reverse control-link configuration ready to apply without
/// failing during commit.
#[derive(Clone)]
pub struct PreparedControlLinkConfig {
    pub(crate) spec: Option<Arc<PreparedControlLinkSpec>>,
}

/// Owns the outbound reverse control-link supervisor task, cancellation token,
/// live reconfiguration channel, and real retirement state.
pub struct ControlLinkHandle {
    core_instance_id: String,
    transports: ControlLinkTransports,
    dialer: Arc<dyn ControlLinkDialer>,
    budget: Arc<ControlBudget>,
    maintenance: Option<Arc<MaintenanceAuthority>>,
    stop: CancellationToken,
    started: AtomicBool,
    retired: AtomicBool,
    spec_tx: watch::Sender<Option<Arc<PreparedControlLinkSpec>>>,
    spec_rx: Mutex<Option<watch::Receiver<Option<Arc<PreparedControlLinkSpec>>>>>,
    reconnect_tx: watch::Sender<u64>,
    reconnect_rx: Mutex<Option<watch::Receiver<u64>>>,
    task: tokio::sync::Mutex<Option<JoinHandle<io::Result<()>>>>,
    terminated: watch::Receiver<bool>,
    terminated_tx: watch::Sender<bool>,
    status: ControlLinkStatusTracker,
}

/// Cold-prepare a reverse control-link owner before spawning any background task.
///
/// Validates URLs, resolves bearer credentials from env, and loads TLS/mTLS
/// files up front so invalid material fails cleanly before startup.
pub fn prepare_control_link(
    initial: Option<&ControlConnectConfig>,
    options: ControlLinkOptions,
    dialer: Arc<dyn ControlLinkDialer>,
    budget: Arc<ControlBudget>,
) -> io::Result<Arc<ControlLinkHandle>> {
    let maintenance = match options.maintenance_dir {
        Some(dir) => Some(Arc::new(MaintenanceAuthority::new(dir)?)),
        None => None,
    };
    let prepared = prepare_spec(
        initial,
        &options.core_instance_id,
        options.source_dir.as_deref(),
        &options.transports,
    )?;
    let configured_endpoints = prepared.spec.as_ref().map_or(0, |s| s.endpoints.len());
    let (spec_tx, spec_rx) = watch::channel(prepared.spec);
    let (reconnect_tx, reconnect_rx) = watch::channel(0u64);
    let (terminated_tx, terminated) = watch::channel(false);
    Ok(Arc::new(ControlLinkHandle {
        core_instance_id: options.core_instance_id,
        transports: options.transports,
        dialer,
        budget,
        maintenance,
        stop: CancellationToken::new(),
        started: AtomicBool::new(false),
        retired: AtomicBool::new(false),
        spec_tx,
        spec_rx: Mutex::new(Some(spec_rx)),
        reconnect_tx,
        reconnect_rx: Mutex::new(Some(reconnect_rx)),
        task: tokio::sync::Mutex::new(None),
        terminated,
        terminated_tx,
        status: ControlLinkStatusTracker::new(configured_endpoints),
    }))
}

impl ControlLinkHandle {
    /// Start the supervised reverse control-link loop once.
    pub async fn start<H>(&self, handle: H) -> io::Result<()>
    where
        H: CommandService + QueryService + EventSource + Clone + Send + Sync + 'static,
    {
        if self.started.swap(true, Ordering::AcqRel) {
            return Err(io::Error::other("control-link owner already started"));
        }
        let spec_rx = self
            .spec_rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .ok_or_else(|| io::Error::other("control-link spec receiver missing"))?;
        let reconnect_rx = self
            .reconnect_rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .ok_or_else(|| io::Error::other("control-link reconnect receiver missing"))?;

        let runtime = SessionRuntime {
            spec_rx,
            reconnect_rx,
            transports: self.transports.clone(),
            dialer: self.dialer.clone(),
            budget: self.budget.clone(),
            maintenance: self.maintenance.clone(),
            stop: self.stop.clone(),
            status: self.status.clone(),
        };

        let terminated_tx = self.terminated_tx.clone();
        let join = tokio::spawn(async move {
            let result = run_supervisor(handle, runtime).await;
            let _ = terminated_tx.send(true);
            result
        });
        *self.task.lock().await = Some(join);
        Ok(())
    }

    /// Cold-validate a candidate `api.control.connect` configuration during
    /// `config.apply` preparation before mutating live runtime state.
    pub fn prepare_reconfigure(
        &self,
        candidate: Option<&ControlConnectConfig>,
        source_dir: Option<&Path>,
    ) -> io::Result<PreparedControlLinkConfig> {
        prepare_spec(
            candidate,
            &self.core_instance_id,
            source_dir,
            &self.transports,
        )
    }

    /// Commit a previously prepared configuration without blocking an in-flight
    /// `config.apply` command executing on this same link.
    pub fn apply_prepared(&self, prepared: PreparedControlLinkConfig) {
        self.status.record_reconfigure();
        let _ = self.spec_tx.send(prepared.spec);
    }

    /// Trigger an immediate reconnect cycle (waking backoff or cleanly draining
    /// and rotating the active connection, reloading TLS/mTLS files from disk).
    pub fn trigger_reconnect(&self) {
        self.reconnect_tx.send_modify(|gen| {
            *gen = gen.wrapping_add(1);
        });
    }

    /// Currently connected remote controller URL, if any.
    pub fn connected_url(&self) -> Option<String> {
        self.status.connected_url()
    }

    /// Structured live status snapshot for this outbound reverse control link.
    pub fn status(&self) -> ControlLinkStatus {
        self.status.snapshot()
    }

    /// True only after the supervisor and all in-flight session tasks have
    /// actually joined and released their transport/budget owners.
    pub fn retirement_complete(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }

    /// Wait until the supervisor terminates unexpectedly without locking the
    /// shutdown handle. Normal shutdown resolves via [`shutdown`](Self::shutdown).
    pub async fn wait_terminated(&self) -> io::Result<()> {
        let mut rx = self.terminated.clone();
        while !*rx.borrow_and_update() {
            if rx.changed().await.is_err() {
                break;
            }
        }
        if self.stop.is_cancelled() {
            return Ok(());
        }
        Err(io::Error::other(
            "control-link supervisor exited unexpectedly",
        ))
    }

    /// Cancel the supervisor, wait for real task and in-flight command join,
    /// and record retirement completion.
    pub async fn shutdown(&self) -> io::Result<()> {
        self.stop.cancel();
        let join = self.task.lock().await.take();
        let outcome = match join {
            Some(handle) => match handle.await {
                Ok(result) => result,
                Err(error) => Err(join_error_to_io(error)),
            },
            None => Ok(()),
        };
        self.status.mark_stopped();
        self.retired.store(true, Ordering::Release);
        outcome
    }
}

fn prepare_spec(
    config: Option<&ControlConnectConfig>,
    core_instance_id: &str,
    source_dir: Option<&Path>,
    transports: &ControlLinkTransports,
) -> io::Result<PreparedControlLinkConfig> {
    let Some(config) = config else {
        return Ok(PreparedControlLinkConfig { spec: None });
    };

    if config.urls.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "api.control.connect.urls must not be empty",
        ));
    }

    let mut endpoints = Vec::with_capacity(config.urls.len());
    let mut needs_ws_tls = false;
    let mut needs_grpc_tls = false;
    let mut any_supported = false;

    for raw in &config.urls {
        let endpoint = parse_control_connect_url(raw)
            .map_err(|reason| io::Error::new(io::ErrorKind::InvalidInput, reason))?;
        if transports.for_scheme(endpoint.scheme).is_some() {
            any_supported = true;
        }
        if endpoint.scheme.is_tls() {
            if endpoint.scheme.is_grpc() {
                needs_grpc_tls = true;
            } else {
                needs_ws_tls = true;
            }
        }
        endpoints.push(endpoint);
    }

    if !any_supported {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "none of the configured api.control.connect.urls schemes are compiled in this binary",
        ));
    }

    if config.connect_timeout_ms == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "api.control.connect.connect_timeout_ms must be greater than zero",
        ));
    }

    let auto_subscribe = match &config.auto_subscribe_events {
        Some(events) => {
            for event_type in events {
                if !zero_api::event_type::is_known(event_type) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("unknown auto_subscribe event type `{event_type}`"),
                    ));
                }
            }
            Some(EventFilter {
                event_types: events.clone(),
                ..EventFilter::default()
            })
        }
        None => None,
    };

    let bearer_token = resolve_bearer_token(config)?;
    let ws_tls_client = if needs_ws_tls {
        Some(build_client_tls_config(
            config.tls.as_ref(),
            source_dir,
            &[b"http/1.1"],
        )?)
    } else {
        None
    };
    let grpc_tls_client = if needs_grpc_tls {
        Some(build_client_tls_config(
            config.tls.as_ref(),
            source_dir,
            &[b"h2"],
        )?)
    } else {
        None
    };

    Ok(PreparedControlLinkConfig {
        spec: Some(Arc::new(PreparedControlLinkSpec {
            endpoints,
            metadata: ControlConnectMetadata {
                bearer_token,
                core_instance_id: core_instance_id.to_owned(),
                source_id: config.source_id.clone(),
                extra_headers: config.headers.clone(),
                heartbeat_interval: Duration::from_millis(config.heartbeat_interval_ms),
                heartbeat_timeout: Duration::from_millis(config.heartbeat_timeout_ms),
            },
            detour: config.detour.clone(),
            tls: config.tls.clone(),
            source_dir: source_dir.map(Path::to_path_buf),
            ws_tls_client,
            grpc_tls_client,
            connect_timeout: Duration::from_millis(config.connect_timeout_ms),
            heartbeat_interval: Duration::from_millis(config.heartbeat_interval_ms),
            heartbeat_timeout: Duration::from_millis(config.heartbeat_timeout_ms),
            reconnect_initial: Duration::from_millis(config.reconnect_initial_delay_ms),
            reconnect_max: Duration::from_millis(config.reconnect_max_delay_ms),
            auto_subscribe,
            announce_health_on_connect: config.announce_health_on_connect,
            permissions: config.permissions.clone(),
        })),
    })
}

fn resolve_bearer_token(config: &ControlConnectConfig) -> io::Result<Option<String>> {
    if let Some(key) = &config.api_key {
        return Ok(Some(key.clone()));
    }
    if let Some(env_name) = &config.api_key_env {
        let value = std::env::var(env_name).map_err(|_| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("api.control.connect.api_key_env `{env_name}` is not set"),
            )
        })?;
        if value.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("api.control.connect.api_key_env `{env_name}` is empty"),
            ));
        }
        return Ok(Some(value));
    }
    Ok(None)
}
