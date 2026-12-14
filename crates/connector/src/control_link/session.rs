use std::io;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use zero_api::{CommandService, EventSource, QueryService};
use zero_config::{ControlConnectEndpoint, ControlConnectTlsConfig};
use zero_platform_tokio::contract::CancellationToken;
use zero_runtime::configuration::{ControlBudget, ControlCharge};

use super::dial::ControlLinkDialer;
use super::dispatch::{
    classify_frame, encode_api_error, encode_ok, execute_command, forward_subscription,
    DispatchOutcome, OutboundMessage,
};
use super::status::ControlLinkStatusTracker;
use super::transport::{
    ControlConnectMetadata, ControlLinkConnection, ControlLinkFrame, ControlLinkTransports,
};

const OUTBOUND_CHANNEL_CAPACITY: usize = 256;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone)]
pub(crate) struct PreparedControlLinkSpec {
    pub(crate) endpoints: Vec<ControlConnectEndpoint>,
    pub(crate) metadata: ControlConnectMetadata,
    pub(crate) detour: Option<String>,
    pub(crate) tls: Option<ControlConnectTlsConfig>,
    pub(crate) ws_tls_client: Option<Arc<rustls::ClientConfig>>,
    pub(crate) grpc_tls_client: Option<Arc<rustls::ClientConfig>>,
    pub(crate) heartbeat_interval: Duration,
    pub(crate) heartbeat_timeout: Duration,
    pub(crate) reconnect_initial: Duration,
    pub(crate) reconnect_max: Duration,
}

pub(crate) struct SessionRuntime {
    pub(crate) spec_rx: watch::Receiver<Option<Arc<PreparedControlLinkSpec>>>,
    pub(crate) transports: ControlLinkTransports,
    pub(crate) dialer: Arc<dyn ControlLinkDialer>,
    pub(crate) budget: Arc<ControlBudget>,
    pub(crate) stop: CancellationToken,
    pub(crate) status: ControlLinkStatusTracker,
}

pub(crate) async fn run_supervisor<H>(handle: H, mut runtime: SessionRuntime) -> io::Result<()>
where
    H: CommandService + QueryService + EventSource + Clone + Send + Sync + 'static,
{
    let mut url_index: usize = 0;
    let mut backoff_ms: u64 = 0;

    loop {
        if runtime.stop.is_cancelled() {
            runtime.status.mark_stopped();
            return Ok(());
        }

        let current_spec = runtime.spec_rx.borrow_and_update().clone();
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
                if wait_backoff(&mut runtime, backoff_ms).await {
                    runtime.status.clear_for_reconfigure();
                    url_index = 0;
                    backoff_ms = 0;
                }
                continue;
            }
        };

        runtime
            .status
            .mark_connecting(spec.endpoints.len(), endpoint.scheme.as_str());

        let tls_client = if endpoint.scheme.is_tls() {
            if endpoint.scheme.is_grpc() {
                spec.grpc_tls_client.clone()
            } else {
                spec.ws_tls_client.clone()
            }
        } else {
            None
        };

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
                url_index = 0;
                backoff_ms = 0;
                continue;
            }
            connected = tokio::time::timeout(
                CONNECT_TIMEOUT,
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
                        backoff_ms = next_backoff_ms(&spec, backoff_ms, url_index);
                        runtime.status.mark_connect_failed(
                            format!("control budget rejected connection: {error}"),
                            backoff_ms,
                        );
                        if wait_backoff(&mut runtime, backoff_ms).await {
                            runtime.status.clear_for_reconfigure();
                            url_index = 0;
                            backoff_ms = 0;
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
                backoff_ms = 0;

                let session_outcome = run_connected_session(
                    &handle,
                    connection,
                    &spec,
                    &mut runtime.spec_rx,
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
                        url_index = 0;
                        backoff_ms = 0;
                    }
                    SessionExit::Disconnected(reason) => {
                        tracing::warn!(
                            url = %endpoint.raw_url,
                            reason = %reason,
                            "outbound control-link disconnected; rotating endpoint"
                        );
                        url_index = url_index.wrapping_add(1);
                        backoff_ms = next_backoff_ms(&spec, backoff_ms, url_index);
                        runtime.status.mark_disconnected(reason, Some(backoff_ms));
                        if wait_backoff(&mut runtime, backoff_ms).await {
                            runtime.status.clear_for_reconfigure();
                            url_index = 0;
                            backoff_ms = 0;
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
                url_index = url_index.wrapping_add(1);
                backoff_ms = next_backoff_ms(&spec, backoff_ms, url_index);
                runtime
                    .status
                    .mark_connect_failed(format!("connect failed: {error}"), backoff_ms);
                if wait_backoff(&mut runtime, backoff_ms).await {
                    runtime.status.clear_for_reconfigure();
                    url_index = 0;
                    backoff_ms = 0;
                }
            }
            Err(_) => {
                tracing::warn!(
                    url = %endpoint.raw_url,
                    "outbound control-link connect timed out"
                );
                url_index = url_index.wrapping_add(1);
                backoff_ms = next_backoff_ms(&spec, backoff_ms, url_index);
                runtime
                    .status
                    .mark_connect_failed("connect timed out".to_owned(), backoff_ms);
                if wait_backoff(&mut runtime, backoff_ms).await {
                    runtime.status.clear_for_reconfigure();
                    url_index = 0;
                    backoff_ms = 0;
                }
            }
        }
    }
}

enum SessionExit {
    Stopped,
    Reconfigured,
    Disconnected(String),
}

async fn run_connected_session<H>(
    handle: &H,
    connection: ControlLinkConnection,
    spec: &PreparedControlLinkSpec,
    spec_rx: &mut watch::Receiver<Option<Arc<PreparedControlLinkSpec>>>,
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
    let mut sub_stop: Option<CancellationToken> = None;
    let mut sub_task: Option<tokio::task::JoinHandle<()>> = None;

    let mut heartbeat_tick = tokio::time::interval(spec.heartbeat_interval);
    heartbeat_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat_tick.tick().await;
    let mut awaiting_pong_since: Option<tokio::time::Instant> = None;

    let mut reconfig_draining = false;

    let exit_reason = loop {
        if reconfig_draining && commands.is_empty() && out_rx.is_empty() {
            break SessionExit::Reconfigured;
        }

        let pong_deadline = awaiting_pong_since.map(|since| since + spec.heartbeat_timeout);

        tokio::select! {
            biased;
            _ = stop.cancelled() => {
                break SessionExit::Stopped;
            }
            changed = spec_rx.changed(), if !reconfig_draining => {
                if changed.is_err() {
                    break SessionExit::Stopped;
                }
                // Stop accepting new inbound requests and drain any in-flight
                // command (such as the `config.apply` that triggered this
                // reconfigure) so its response is flushed before rotating.
                reconfig_draining = true;
                if let Some(cancel) = sub_stop.take() {
                    cancel.cancel();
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
            frame = reader.next_frame(), if !reconfig_draining => {
                match frame {
                    Ok(ControlLinkFrame::Text(raw)) => {
                        awaiting_pong_since = None;
                        match classify_frame(&raw, handle, budget) {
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
                                    command,
                                    cmd_budget,
                                    cmd_tx,
                                    request_permit,
                                    command_permit,
                                ));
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
            _ = heartbeat_tick.tick(), if !reconfig_draining && !transport_keepalive => {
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
            }, if pong_deadline.is_some() && !reconfig_draining => {
                break SessionExit::Disconnected("heartbeat timeout".to_owned());
            }
        }
    };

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
        if matches!(exit_reason, SessionExit::Reconfigured) {
            let _ = writer.send_text(msg.payload).await;
        }
        drop(msg._budget);
    }
    let _ = writer.close().await;

    exit_reason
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

/// Sleep for `delay_ms`, returning `true` if the target spec was reconfigured.
async fn wait_backoff(runtime: &mut SessionRuntime, delay_ms: u64) -> bool {
    tokio::select! {
        biased;
        _ = runtime.stop.cancelled() => false,
        changed = runtime.spec_rx.changed() => changed.is_ok(),
        _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => false,
    }
}
