use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use zero_api::{CommandService, EventFilter, EventSource, QueryRequest, QueryService};
use zero_config::{ControlConnectEndpoint, ControlConnectTlsConfig};
use zero_platform_tokio::contract::CancellationToken;
use zero_runtime::configuration::{ControlBudget, ControlCharge};

use super::dial::{build_client_tls_config, ControlLinkDialer};
use super::dispatch::{
    classify_frame, encode_api_error, encode_ok, execute_command, execute_maintenance_notify,
    execute_maintenance_status, forward_subscription, DispatchOutcome, MaintenanceDispatchContext,
    OutboundMessage,
};
use super::maintenance::{MaintenanceAuthority, SessionMaintenanceContext};
use super::status::ControlLinkStatusTracker;
use super::transport::{
    ControlConnectMetadata, ControlLinkConnection, ControlLinkFrame, ControlLinkTransports,
};

const OUTBOUND_CHANNEL_CAPACITY: usize = 256;
const STABLE_SESSION_CAP: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub(crate) struct PreparedControlLinkSpec {
    pub(crate) endpoints: Vec<ControlConnectEndpoint>,
    pub(crate) metadata: ControlConnectMetadata,
    pub(crate) detour: Option<String>,
    pub(crate) tls: Option<ControlConnectTlsConfig>,
    pub(crate) source_dir: Option<PathBuf>,
    pub(crate) ws_tls_client: Option<Arc<rustls::ClientConfig>>,
    pub(crate) grpc_tls_client: Option<Arc<rustls::ClientConfig>>,
    pub(crate) connect_timeout: Duration,
    pub(crate) heartbeat_interval: Duration,
    pub(crate) heartbeat_timeout: Duration,
    pub(crate) reconnect_initial: Duration,
    pub(crate) reconnect_max: Duration,
    pub(crate) auto_subscribe: Option<EventFilter>,
    pub(crate) announce_health_on_connect: bool,
    pub(crate) permissions: Option<Vec<zero_api::Permission>>,
}

pub(crate) struct SessionRuntime {
    pub(crate) spec_rx: watch::Receiver<Option<Arc<PreparedControlLinkSpec>>>,
    pub(crate) reconnect_rx: watch::Receiver<u64>,
    pub(crate) transports: ControlLinkTransports,
    pub(crate) dialer: Arc<dyn ControlLinkDialer>,
    pub(crate) budget: Arc<ControlBudget>,
    pub(crate) maintenance: Option<Arc<MaintenanceAuthority>>,
    pub(crate) stop: CancellationToken,
    pub(crate) status: ControlLinkStatusTracker,
}

pub(crate) async fn run_supervisor<H>(handle: H, mut runtime: SessionRuntime) -> io::Result<()>
where
    H: CommandService + QueryService + EventSource + Clone + Send + Sync + 'static,
{
    let mut url_index: usize = 0;
    let mut backoff_ms: u64 = 0;
    let mut tls_refresh_needed = false;
    let mut last_ws_tls: Option<Arc<rustls::ClientConfig>> = None;
    let mut last_grpc_tls: Option<Arc<rustls::ClientConfig>> = None;

    loop {
        if runtime.stop.is_cancelled() {
            runtime.status.mark_stopped();
            return Ok(());
        }

        let spec_changed = runtime.spec_rx.has_changed().unwrap_or(false);
        let current_spec = runtime.spec_rx.borrow_and_update().clone();
        if spec_changed {
            last_ws_tls = None;
            last_grpc_tls = None;
            tls_refresh_needed = false;
            let _ = runtime.reconnect_rx.borrow_and_update();
        }
        let Some(spec) = current_spec else {
            runtime.status.set_disabled();
            tokio::select! {
                biased;
                _ = runtime.stop.cancelled() => {
                    runtime.status.mark_stopped();
                    return Ok(());
                }
                changed = runtime.spec_rx.changed() => {
                    if changed.is_err() {
                        runtime.status.mark_stopped();
                        return Ok(());
                    }
                    runtime.status.clear_for_reconfigure();
                    last_ws_tls = None;
                    last_grpc_tls = None;
                    tls_refresh_needed = false;
                    url_index = 0;
                    backoff_ms = 0;
                    continue;
                }
            }
        };

        let endpoint = &spec.endpoints[url_index % spec.endpoints.len()];
        let transport = match runtime.transports.for_scheme(endpoint.scheme) {
            Some(transport) => transport,
            None => {
                tracing::warn!(
                    url = %endpoint.raw_url,
                    scheme = endpoint.scheme.as_str(),
                    "no control-link transport compiled for endpoint scheme; skipping"
                );
                url_index = url_index.wrapping_add(1);
                backoff_ms = next_backoff_ms(&spec, backoff_ms, url_index);
                runtime.status.mark_connect_failed(
                    format!("unsupported scheme: {}", endpoint.scheme.as_str()),
                    backoff_ms,
                );
                match wait_backoff(&mut runtime, backoff_ms).await {
                    BackoffWake::Reconfigured => {
                        runtime.status.clear_for_reconfigure();
                        last_ws_tls = None;
                        last_grpc_tls = None;
                        tls_refresh_needed = false;
                        url_index = 0;
                        backoff_ms = 0;
                    }
                    BackoffWake::ReconnectRequested => {
                        tls_refresh_needed = true;
                        backoff_ms = 0;
                    }
                    BackoffWake::TimedOut => {}
                }
                continue;
            }
        };

        runtime
            .status
            .mark_connecting(spec.endpoints.len(), endpoint.scheme.as_str());

        let tls_client = if endpoint.scheme.is_tls() {
            let is_grpc = endpoint.scheme.is_grpc();
            let slot = if is_grpc {
                &mut last_grpc_tls
            } else {
                &mut last_ws_tls
            };
            if slot.is_none() {
                *slot = if is_grpc {
                    spec.grpc_tls_client.clone()
                } else {
                    spec.ws_tls_client.clone()
                };
            }
            if tls_refresh_needed && spec.tls.is_some() {
                match refresh_client_tls(spec.tls.clone(), spec.source_dir.clone(), is_grpc).await {
                    Ok(refreshed) => *slot = Some(refreshed),
                    Err(error) => {
                        tracing::warn!(
                            %error,
                            "control-link TLS reload failed; retaining previous client TLS config"
                        );
                    }
                }
            }
            slot.clone()
        } else {
            None
        };

        let _ = runtime.reconnect_rx.borrow_and_update();

        let connect_result = tokio::select! {
            biased;
            _ = runtime.stop.cancelled() => {
                runtime.status.mark_stopped();
                return Ok(());
            }
            changed = runtime.spec_rx.changed() => {
                if changed.is_err() {
                    runtime.status.mark_stopped();
                    return Ok(());
                }
                runtime.status.clear_for_reconfigure();
                last_ws_tls = None;
                last_grpc_tls = None;
                tls_refresh_needed = false;
                url_index = 0;
                backoff_ms = 0;
                continue;
            }
            connected = tokio::time::timeout(
                spec.connect_timeout,
                transport.connect(
                    endpoint,
                    &spec.metadata,
                    spec.detour.as_deref(),
                    spec.tls.as_ref(),
                    tls_client,
                    &runtime.dialer,
                ),
            ) => connected,
        };

        match connect_result {
            Ok(Ok(connection)) => {
                let conn_permit = match runtime.budget.reserve(ControlCharge::Connection) {
                    Ok(permit) => permit,
                    Err(error) => {
                        tracing::warn!(
                            url = %endpoint.raw_url,
                            error = %error,
                            "control-link connection rejected by control budget"
                        );
                        let mut writer = connection.writer;
                        let _ = writer.close().await;
                        tls_refresh_needed = true;
                        backoff_ms = next_backoff_ms(&spec, backoff_ms, url_index);
                        runtime.status.mark_connect_failed(
                            format!("control budget rejected connection: {error}"),
                            backoff_ms,
                        );
                        match wait_backoff(&mut runtime, backoff_ms).await {
                            BackoffWake::Reconfigured => {
                                runtime.status.clear_for_reconfigure();
                                last_ws_tls = None;
                                last_grpc_tls = None;
                                tls_refresh_needed = false;
                                url_index = 0;
                                backoff_ms = 0;
                            }
                            BackoffWake::ReconnectRequested => {
                                backoff_ms = 0;
                            }
                            BackoffWake::TimedOut => {}
                        }
                        continue;
                    }
                };

                tracing::info!(
                    url = %endpoint.raw_url,
                    scheme = endpoint.scheme.as_str(),
                    detour = ?spec.detour,
                    "outbound control-link connected"
                );
                runtime
                    .status
                    .mark_connected(endpoint.raw_url.clone(), endpoint.scheme.as_str());
                let connected_at = tokio::time::Instant::now();

                let bearer_authenticated = spec
                    .metadata
                    .bearer_token
                    .as_deref()
                    .is_some_and(|token| !token.trim().is_empty());
                let mtls_authenticated = endpoint.scheme.is_tls()
                    && spec.tls.as_ref().is_some_and(|tls| {
                        tls.client_cert_path.is_some() && tls.client_key_path.is_some()
                    });
                let maintenance_ctx = SessionMaintenanceContext::new(
                    runtime.maintenance.clone(),
                    endpoint.scheme,
                    endpoint.raw_url.clone(),
                    spec.metadata.source_id.clone(),
                    bearer_authenticated,
                    mtls_authenticated,
                    spec.permissions.as_deref(),
                );

                let session_outcome = run_connected_session(
                    &handle,
                    connection,
                    &spec,
                    &maintenance_ctx,
                    &mut runtime.spec_rx,
                    &mut runtime.reconnect_rx,
                    &runtime.budget,
                    &runtime.stop,
                    &runtime.status,
                )
                .await;

                drop(conn_permit);

                match session_outcome {
                    SessionExit::Stopped => {
                        runtime.status.mark_stopped();
                        return Ok(());
                    }
                    SessionExit::Reconfigured => {
                        runtime.status.clear_for_reconfigure();
                        last_ws_tls = None;
                        last_grpc_tls = None;
                        tls_refresh_needed = false;
                        url_index = 0;
                        backoff_ms = 0;
                    }
                    SessionExit::ReconnectRequested => {
                        tracing::info!(
                            url = %endpoint.raw_url,
                            "outbound control-link rotating on explicit reconnect trigger"
                        );
                        runtime.status.clear_for_reconfigure();
                        tls_refresh_needed = true;
                        backoff_ms = 0;
                    }
                    SessionExit::Disconnected(reason) => {
                        tracing::warn!(
                            url = %endpoint.raw_url,
                            reason = %reason,
                            "outbound control-link disconnected; rotating endpoint"
                        );
                        tls_refresh_needed = true;
                        url_index = url_index.wrapping_add(1);
                        let stable_floor = spec.reconnect_initial.min(STABLE_SESSION_CAP);
                        if connected_at.elapsed() >= stable_floor {
                            backoff_ms = 0;
                        }
                        backoff_ms = next_backoff_ms(&spec, backoff_ms, url_index);
                        runtime.status.mark_disconnected(reason, Some(backoff_ms));
                        match wait_backoff(&mut runtime, backoff_ms).await {
                            BackoffWake::Reconfigured => {
                                runtime.status.clear_for_reconfigure();
                                last_ws_tls = None;
                                last_grpc_tls = None;
                                tls_refresh_needed = false;
                                url_index = 0;
                                backoff_ms = 0;
                            }
                            BackoffWake::ReconnectRequested => {
                                backoff_ms = 0;
                            }
                            BackoffWake::TimedOut => {}
                        }
                    }
                }
            }
            Ok(Err(error)) => {
                tracing::warn!(
                    url = %endpoint.raw_url,
                    error = %error,
                    "outbound control-link connect failed"
                );
                tls_refresh_needed = true;
                url_index = url_index.wrapping_add(1);
                backoff_ms = next_backoff_ms(&spec, backoff_ms, url_index);
                runtime
                    .status
                    .mark_connect_failed(format!("connect failed: {error}"), backoff_ms);
                match wait_backoff(&mut runtime, backoff_ms).await {
                    BackoffWake::Reconfigured => {
                        runtime.status.clear_for_reconfigure();
                        last_ws_tls = None;
                        last_grpc_tls = None;
                        tls_refresh_needed = false;
                        url_index = 0;
                        backoff_ms = 0;
                    }
                    BackoffWake::ReconnectRequested => {
                        backoff_ms = 0;
                    }
                    BackoffWake::TimedOut => {}
                }
            }
            Err(_) => {
                tracing::warn!(
                    url = %endpoint.raw_url,
                    "outbound control-link connect timed out"
                );
                tls_refresh_needed = true;
                url_index = url_index.wrapping_add(1);
                backoff_ms = next_backoff_ms(&spec, backoff_ms, url_index);
                runtime
                    .status
                    .mark_connect_failed("connect timed out".to_owned(), backoff_ms);
                match wait_backoff(&mut runtime, backoff_ms).await {
                    BackoffWake::Reconfigured => {
                        runtime.status.clear_for_reconfigure();
                        last_ws_tls = None;
                        last_grpc_tls = None;
                        tls_refresh_needed = false;
                        url_index = 0;
                        backoff_ms = 0;
                    }
                    BackoffWake::ReconnectRequested => {
                        backoff_ms = 0;
                    }
                    BackoffWake::TimedOut => {}
                }
            }
        }
    }
}

enum SessionExit {
    Stopped,
    Reconfigured,
    ReconnectRequested,
    Disconnected(String),
}

enum DrainTarget {
    Reconfigured,
    ReconnectRequested,
}

#[allow(clippy::too_many_arguments)]
async fn run_connected_session<H>(
    handle: &H,
    connection: ControlLinkConnection,
    spec: &PreparedControlLinkSpec,
    maintenance_ctx: &SessionMaintenanceContext,
    spec_rx: &mut watch::Receiver<Option<Arc<PreparedControlLinkSpec>>>,
    reconnect_rx: &mut watch::Receiver<u64>,
    budget: &Arc<ControlBudget>,
    stop: &CancellationToken,
    status: &ControlLinkStatusTracker,
) -> SessionExit
where
    H: CommandService + QueryService + EventSource + Clone + Send + Sync + 'static,
{
    let ControlLinkConnection {
        mut writer,
        mut reader,
        transport_keepalive,
    } = connection;

    let (out_tx, mut out_rx) = mpsc::channel::<OutboundMessage>(OUTBOUND_CHANNEL_CAPACITY);
    let mut commands: JoinSet<()> = JoinSet::new();
    let session_cancel = CancellationToken::new();
    let mut sub_stop: Option<CancellationToken> = None;
    let mut sub_task: Option<tokio::task::JoinHandle<()>> = None;

    if spec.announce_health_on_connect
        && maintenance_ctx
            .session_auth()
            .allows(zero_api::Permission::Read)
    {
        let msg = match handle.query(QueryRequest::Health(Default::default())) {
            Ok(result) => encode_ok(None, result, budget),
            Err(error) => encode_api_error(None, &error, budget),
        };
        let _ = out_tx.try_send(msg);
    }

    if let Some(filter) = spec.auto_subscribe.as_ref().filter(|_| {
        maintenance_ctx
            .session_auth()
            .allows(zero_api::Permission::Read)
    }) {
        match budget.reserve(ControlCharge::Subscription) {
            Ok(subscription_permit) => match handle.subscribe(filter.clone()) {
                Ok(stream) => {
                    let cancel = CancellationToken::new();
                    sub_stop = Some(cancel.clone());
                    status.set_active_subscription(true);
                    sub_task = Some(tokio::spawn(forward_subscription(
                        stream,
                        budget.clone(),
                        out_tx.clone(),
                        cancel,
                        subscription_permit,
                        status.clone(),
                    )));
                }
                Err(error) => {
                    drop(subscription_permit);
                    tracing::warn!(%error, "control-link auto_subscribe failed");
                }
            },
            Err(error) => {
                tracing::warn!(%error, "control-link auto_subscribe rejected by control budget");
            }
        }
    }

    let mut heartbeat_tick = tokio::time::interval(spec.heartbeat_interval);
    heartbeat_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat_tick.tick().await;
    let mut awaiting_pong_since: Option<tokio::time::Instant> = None;

    let mut drain_target: Option<DrainTarget> = None;

    let exit_reason = loop {
        if let Some(target) = &drain_target {
            if commands.is_empty() && out_rx.is_empty() {
                break match target {
                    DrainTarget::Reconfigured => SessionExit::Reconfigured,
                    DrainTarget::ReconnectRequested => SessionExit::ReconnectRequested,
                };
            }
        }

        let pong_deadline = awaiting_pong_since.map(|since| since + spec.heartbeat_timeout);

        tokio::select! {
            biased;
            _ = stop.cancelled() => {
                break SessionExit::Stopped;
            }
            changed = spec_rx.changed(), if drain_target.is_none() => {
                if changed.is_err() {
                    break SessionExit::Stopped;
                }
                // Stop accepting new inbound requests and drain any in-flight
                // command (such as the `config.apply` that triggered this
                // reconfigure) so its response is flushed before rotating.
                drain_target = Some(DrainTarget::Reconfigured);
                if let Some(cancel) = sub_stop.take() {
                    cancel.cancel();
                }
            }
            changed = reconnect_rx.changed(), if drain_target.is_none() => {
                if changed.is_ok() {
                    let _ = reconnect_rx.borrow_and_update();
                    drain_target = Some(DrainTarget::ReconnectRequested);
                    if let Some(cancel) = sub_stop.take() {
                        cancel.cancel();
                    }
                }
            }
            Some(msg) = out_rx.recv() => {
                let send_result = writer.send_text(msg.payload).await;
                drop(msg._budget);
                if let Err(error) = send_result {
                    break SessionExit::Disconnected(format!("write failed: {error}"));
                }
            }
            Some(_) = commands.join_next(), if !commands.is_empty() => {}
            frame = reader.next_frame(), if drain_target.is_none() => {
                match frame {
                    Ok(ControlLinkFrame::Text(raw)) => {
                        awaiting_pong_since = None;
                        match classify_frame(&raw, handle, budget, maintenance_ctx) {
                            DispatchOutcome::Immediate(msg) => {
                                if out_tx.try_send(msg).is_err() {
                                    break SessionExit::Disconnected(
                                        "outbound control queue saturated".to_owned(),
                                    );
                                }
                            }
                            DispatchOutcome::Query(msg) => {
                                status.record_query();
                                if out_tx.try_send(msg).is_err() {
                                    break SessionExit::Disconnected(
                                        "outbound control queue saturated".to_owned(),
                                    );
                                }
                            }
                            DispatchOutcome::SpawnCommand {
                                id,
                                command,
                                request_permit,
                                command_permit,
                            } => {
                                status.record_command();
                                let cmd_handle = handle.clone();
                                let cmd_budget = budget.clone();
                                let cmd_tx = out_tx.clone();
                                commands.spawn(execute_command(
                                    cmd_handle,
                                    id,
                                    *command,
                                    cmd_budget,
                                    cmd_tx,
                                    request_permit,
                                    command_permit,
                                ));
                            }
                            DispatchOutcome::SpawnMaintenanceNotify {
                                id,
                                command,
                                request_permit,
                                command_permit,
                            } => {
                                status.record_command();
                                let ctx = MaintenanceDispatchContext {
                                    maintenance: maintenance_ctx.clone(),
                                    budget: budget.clone(),
                                    outbound: out_tx.clone(),
                                    session_cancel: session_cancel.clone(),
                                    _request_permit: request_permit,
                                    _command_permit: command_permit,
                                };
                                commands.spawn(execute_maintenance_notify(ctx, id, command));
                            }
                            DispatchOutcome::SpawnMaintenanceStatus {
                                id,
                                query,
                                request_permit,
                                command_permit,
                            } => {
                                status.record_query();
                                let ctx = MaintenanceDispatchContext {
                                    maintenance: maintenance_ctx.clone(),
                                    budget: budget.clone(),
                                    outbound: out_tx.clone(),
                                    session_cancel: session_cancel.clone(),
                                    _request_permit: request_permit,
                                    _command_permit: command_permit,
                                };
                                commands.spawn(execute_maintenance_status(ctx, id, query));
                            }
                            DispatchOutcome::Subscribe {
                                id,
                                filter,
                                subscription_permit,
                            } => {
                                if let Some(prev_cancel) = sub_stop.take() {
                                    prev_cancel.cancel();
                                }
                                if let Some(prev_task) = sub_task.take() {
                                    let _ = prev_task.await;
                                }
                                let stream = match handle.subscribe(filter) {
                                    Ok(stream) => stream,
                                    Err(error) => {
                                        drop(subscription_permit);
                                        let err_msg = encode_api_error(id, &error, budget);
                                        if out_tx.try_send(err_msg).is_err() {
                                            break SessionExit::Disconnected(
                                                "outbound control queue saturated".to_owned(),
                                            );
                                        }
                                        continue;
                                    }
                                };
                                let ack = encode_ok(
                                    id,
                                    serde_json::json!({ "subscribed": true }),
                                    budget,
                                );
                                if out_tx.try_send(ack).is_err() {
                                    break SessionExit::Disconnected(
                                        "outbound control queue saturated".to_owned(),
                                    );
                                }
                                let cancel = CancellationToken::new();
                                sub_stop = Some(cancel.clone());
                                status.set_active_subscription(true);
                                sub_task = Some(tokio::spawn(forward_subscription(
                                    stream,
                                    budget.clone(),
                                    out_tx.clone(),
                                    cancel,
                                    subscription_permit,
                                    status.clone(),
                                )));
                            }
                        }
                    }
                    Ok(ControlLinkFrame::Ping(payload)) => {
                        awaiting_pong_since = None;
                        if let Err(error) = writer.send_pong(payload).await {
                            break SessionExit::Disconnected(format!("pong failed: {error}"));
                        }
                    }
                    Ok(ControlLinkFrame::Pong(_)) => {
                        awaiting_pong_since = None;
                    }
                    Ok(ControlLinkFrame::Closed) => {
                        break SessionExit::Disconnected("peer closed connection".to_owned());
                    }
                    Err(error) => {
                        break SessionExit::Disconnected(format!("read failed: {error}"));
                    }
                }
            }
            _ = heartbeat_tick.tick(), if drain_target.is_none() && !transport_keepalive => {
                if awaiting_pong_since.is_none() {
                    if let Err(error) = writer.send_ping(b"zero".to_vec()).await {
                        break SessionExit::Disconnected(format!("ping failed: {error}"));
                    }
                    awaiting_pong_since = Some(tokio::time::Instant::now());
                }
            }
            _ = async {
                match pong_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            }, if pong_deadline.is_some() && drain_target.is_none() => {
                break SessionExit::Disconnected("heartbeat timeout".to_owned());
            }
        }
    };

    if matches!(
        exit_reason,
        SessionExit::Stopped | SessionExit::Disconnected(_)
    ) {
        session_cancel.cancel();
    }
    if let Some(cancel) = sub_stop.take() {
        cancel.cancel();
    }
    if let Some(task) = sub_task.take() {
        let _ = task.await;
    }
    status.set_active_subscription(false);
    drop(out_tx);
    while commands.join_next().await.is_some() {}
    while let Some(msg) = out_rx.recv().await {
        if matches!(
            exit_reason,
            SessionExit::Reconfigured | SessionExit::ReconnectRequested
        ) {
            let _ = writer.send_text(msg.payload).await;
        }
        drop(msg._budget);
    }
    let _ = writer.close().await;

    exit_reason
}

async fn refresh_client_tls(
    tls: Option<ControlConnectTlsConfig>,
    source_dir: Option<PathBuf>,
    is_grpc: bool,
) -> io::Result<Arc<rustls::ClientConfig>> {
    let alpn: &'static [&'static [u8]] = if is_grpc { &[b"h2"] } else { &[b"http/1.1"] };
    tokio::task::spawn_blocking(move || {
        build_client_tls_config(tls.as_ref(), source_dir.as_deref(), alpn)
    })
    .await
    .map_err(|error| io::Error::other(format!("control-link TLS reload task failed: {error}")))?
}

enum BackoffWake {
    Reconfigured,
    ReconnectRequested,
    TimedOut,
}

/// Compute exponential backoff with bounded [75%, 100%] jitter to prevent
/// synchronized fleet reconnect storms while keeping worst-case delay bounded.
fn next_backoff_ms(spec: &PreparedControlLinkSpec, previous_ms: u64, attempt_salt: usize) -> u64 {
    let min_ms = (spec.reconnect_initial.as_millis() as u64).max(1);
    let max_ms = (spec.reconnect_max.as_millis() as u64).max(min_ms);
    let base = if previous_ms == 0 {
        min_ms
    } else {
        previous_ms.saturating_mul(2).clamp(min_ms, max_ms)
    };
    let span = base / 4;
    if span == 0 {
        return base;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos() as u64);
    let mut hash = nanos ^ (attempt_salt as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for byte in spec.metadata.core_instance_id.as_bytes() {
        hash = hash.wrapping_mul(0x100_0000_01b3) ^ u64::from(*byte);
    }
    let jittered = (base - span) + (hash % (span + 1));
    jittered.clamp(min_ms, max_ms)
}

/// Sleep for `delay_ms`, waking early on stop, reconfigure, or reconnect trigger.
async fn wait_backoff(runtime: &mut SessionRuntime, delay_ms: u64) -> BackoffWake {
    tokio::select! {
        biased;
        _ = runtime.stop.cancelled() => BackoffWake::TimedOut,
        changed = runtime.spec_rx.changed() => {
            if changed.is_ok() {
                BackoffWake::Reconfigured
            } else {
                BackoffWake::TimedOut
            }
        }
        changed = runtime.reconnect_rx.changed() => {
            if changed.is_ok() {
                let _ = runtime.reconnect_rx.borrow_and_update();
                BackoffWake::ReconnectRequested
            } else {
                BackoffWake::TimedOut
            }
        }
        _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => BackoffWake::TimedOut,
    }
}
