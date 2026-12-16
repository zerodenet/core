use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use zero_api::{
    ApiError, ApiErrorCode, ApiResponse, CommandRequest, CommandService, ControlRequest,
    EventFilter, EventSource, EventStream, EventStreamReceive, MaintenanceNotifyCommand,
    MaintenanceStatusQuery, QueryRequest, QueryResponse, QueryService,
    MAINTENANCE_NOTIFY_CAPABILITY,
};
use zero_runtime::configuration::{ControlBudget, ControlBudgetPermit, ControlCharge};

use super::maintenance::frame::{classify_maintenance_frame, MaintenanceFrameClassification};
use super::maintenance::SessionMaintenanceContext;
use super::status::ControlLinkStatusTracker;

/// Outbound frame queued for the active connection writer.
pub(crate) struct OutboundMessage {
    pub(crate) payload: String,
    pub(crate) _budget: Option<ControlBudgetPermit>,
}

/// Result of classifying one inbound JSON request frame.
pub(crate) enum DispatchOutcome {
    /// Immediate response ready to enqueue (e.g. ping, parse/budget error).
    Immediate(OutboundMessage),
    /// Completed query response ready to enqueue.
    Query(OutboundMessage),
    /// Async command ready to spawn into the session's bounded command set.
    SpawnCommand {
        id: Option<serde_json::Value>,
        command: Box<CommandRequest>,
        request_permit: ControlBudgetPermit,
        command_permit: ControlBudgetPermit,
    },
    /// Async `maintenance.notify` command authorized for this reverse WSS session.
    SpawnMaintenanceNotify {
        id: Option<serde_json::Value>,
        command: MaintenanceNotifyCommand,
        request_permit: ControlBudgetPermit,
        command_permit: ControlBudgetPermit,
    },
    /// Async `maintenance.status` query authorized for this reverse WSS session.
    SpawnMaintenanceStatus {
        id: Option<serde_json::Value>,
        query: MaintenanceStatusQuery,
        request_permit: ControlBudgetPermit,
        command_permit: ControlBudgetPermit,
    },
    /// Subscribe request validated; caller installs the live event forwarder.
    Subscribe {
        id: Option<serde_json::Value>,
        filter: EventFilter,
        subscription_permit: ControlBudgetPermit,
    },
}

pub(crate) fn classify_frame<H>(
    raw: &str,
    handle: &H,
    budget: &Arc<ControlBudget>,
    maintenance: &SessionMaintenanceContext,
) -> DispatchOutcome
where
    H: CommandService + QueryService + EventSource,
{
    let request_permit = match budget.reserve(ControlCharge::RequestBytes(raw.len())) {
        Ok(permit) => permit,
        Err(error) => {
            return DispatchOutcome::Immediate(encode_error(
                None,
                "resource_exhausted",
                format!("control request byte budget exceeded: {error}"),
                budget,
            ));
        }
    };

    match classify_maintenance_frame(raw, maintenance) {
        MaintenanceFrameClassification::NotMaintenance => {}
        MaintenanceFrameClassification::Error { id, error } => {
            drop(request_permit);
            return DispatchOutcome::Immediate(encode_api_error(id, &error, budget));
        }
        MaintenanceFrameClassification::Notify { id, command } => {
            let command_permit = match budget.reserve(ControlCharge::PendingCommand) {
                Ok(permit) => permit,
                Err(error) => {
                    drop(request_permit);
                    return DispatchOutcome::Immediate(encode_error(
                        Some(id),
                        "resource_exhausted",
                        format!("control command concurrency budget exceeded: {error}"),
                        budget,
                    ));
                }
            };
            return DispatchOutcome::SpawnMaintenanceNotify {
                id: Some(id),
                command,
                request_permit,
                command_permit,
            };
        }
        MaintenanceFrameClassification::Status { id, query } => {
            let command_permit = match budget.reserve(ControlCharge::PendingCommand) {
                Ok(permit) => permit,
                Err(error) => {
                    drop(request_permit);
                    return DispatchOutcome::Immediate(encode_error(
                        Some(id),
                        "resource_exhausted",
                        format!("control command concurrency budget exceeded: {error}"),
                        budget,
                    ));
                }
            };
            return DispatchOutcome::SpawnMaintenanceStatus {
                id: Some(id),
                query,
                request_permit,
                command_permit,
            };
        }
    }

    let request: ControlRequest = match serde_json::from_str(raw) {
        Ok(request) => request,
        Err(error) => {
            let id = extract_id_lenient(raw);
            drop(request_permit);
            return DispatchOutcome::Immediate(encode_error(
                id,
                "invalid_argument",
                format!("invalid control request frame: {error}"),
                budget,
            ));
        }
    };

    match request {
        ControlRequest::Ping { id } => {
            drop(request_permit);
            DispatchOutcome::Immediate(encode_ok(id, "pong", budget))
        }
        ControlRequest::Query { id, request } => {
            let required = request.required_permission();
            if !maintenance.session_auth().allows(required) {
                drop(request_permit);
                let error = ApiError::permission_denied(required);
                return DispatchOutcome::Immediate(encode_api_error(id, &error, budget));
            }
            let is_capabilities = matches!(request, QueryRequest::Capabilities(_));
            let response = match handle.query(request) {
                Ok(QueryResponse::Capabilities(mut capabilities)) if is_capabilities => {
                    capabilities.permissions = maintenance.session_auth().permissions.clone();
                    capabilities
                        .features
                        .retain(|feature| feature != MAINTENANCE_NOTIFY_CAPABILITY);
                    if maintenance.is_session_authorized_for_capability() {
                        capabilities
                            .features
                            .push(MAINTENANCE_NOTIFY_CAPABILITY.to_owned());
                        capabilities.features.sort_unstable();
                        capabilities.features.dedup();
                    }
                    encode_ok(id, QueryResponse::Capabilities(capabilities), budget)
                }
                Ok(result) => encode_ok(id, result, budget),
                Err(error) => encode_api_error(id, &error, budget),
            };
            drop(request_permit);
            DispatchOutcome::Query(response)
        }
        ControlRequest::Command { id, method, params } => {
            let command_value = serde_json::json!({
                "method": method,
                "params": params,
            });
            let command: CommandRequest = match serde_json::from_value(command_value) {
                Ok(command) => command,
                Err(error) => {
                    drop(request_permit);
                    return DispatchOutcome::Immediate(encode_error(
                        id,
                        "invalid_argument",
                        format!("invalid command payload: {error}"),
                        budget,
                    ));
                }
            };
            let required = command.required_permission();
            if !maintenance.session_auth().allows(required) {
                drop(request_permit);
                let error = ApiError::permission_denied(required);
                return DispatchOutcome::Immediate(encode_api_error(id, &error, budget));
            }
            let command_permit = match budget.reserve(ControlCharge::PendingCommand) {
                Ok(permit) => permit,
                Err(error) => {
                    drop(request_permit);
                    return DispatchOutcome::Immediate(encode_error(
                        id,
                        "resource_exhausted",
                        format!("control command concurrency budget exceeded: {error}"),
                        budget,
                    ));
                }
            };
            DispatchOutcome::SpawnCommand {
                id,
                command: Box::new(command),
                request_permit,
                command_permit,
            }
        }
        ControlRequest::Subscribe { id, events } => {
            if !maintenance
                .session_auth()
                .allows(zero_api::Permission::Read)
            {
                drop(request_permit);
                let error = ApiError::permission_denied(zero_api::Permission::Read);
                return DispatchOutcome::Immediate(encode_api_error(id, &error, budget));
            }
            let filter = match parse_event_filter(events) {
                Ok(filter) => filter,
                Err(error) => {
                    drop(request_permit);
                    return DispatchOutcome::Immediate(encode_api_error(id, &error, budget));
                }
            };
            let subscription_permit = match budget.reserve(ControlCharge::Subscription) {
                Ok(permit) => permit,
                Err(error) => {
                    drop(request_permit);
                    return DispatchOutcome::Immediate(encode_error(
                        id,
                        "resource_exhausted",
                        format!("control subscription budget exceeded: {error}"),
                        budget,
                    ));
                }
            };
            drop(request_permit);
            DispatchOutcome::Subscribe {
                id,
                filter,
                subscription_permit,
            }
        }
    }
}

pub(crate) async fn execute_command<H>(
    handle: H,
    id: Option<serde_json::Value>,
    command: CommandRequest,
    budget: Arc<ControlBudget>,
    outbound: mpsc::Sender<OutboundMessage>,
    _request_permit: ControlBudgetPermit,
    _command_permit: ControlBudgetPermit,
) where
    H: CommandService + Send + Sync + 'static,
{
    let message = match handle.execute_acknowledged(command).await {
        Ok(response) => encode_ok(id, response, &budget),
        Err(error) => encode_api_error(id, &error, &budget),
    };
    let _ = outbound.send(message).await;
}

pub(crate) struct MaintenanceDispatchContext {
    pub(crate) maintenance: SessionMaintenanceContext,
    pub(crate) budget: Arc<ControlBudget>,
    pub(crate) outbound: mpsc::Sender<OutboundMessage>,
    pub(crate) session_cancel: zero_platform_tokio::contract::CancellationToken,
    pub(crate) _request_permit: ControlBudgetPermit,
    pub(crate) _command_permit: ControlBudgetPermit,
}

pub(crate) async fn execute_maintenance_notify(
    ctx: MaintenanceDispatchContext,
    id: Option<serde_json::Value>,
    command: MaintenanceNotifyCommand,
) {
    let message = match ctx
        .maintenance
        .execute_notify(command, ctx.session_cancel)
        .await
    {
        Ok(response) => encode_ok(id, response, &ctx.budget),
        Err(error) => encode_api_error(id, &error, &ctx.budget),
    };
    let _ = ctx.outbound.send(message).await;
}

pub(crate) async fn execute_maintenance_status(
    ctx: MaintenanceDispatchContext,
    id: Option<serde_json::Value>,
    query: MaintenanceStatusQuery,
) {
    let message = match ctx
        .maintenance
        .execute_status(query, ctx.session_cancel)
        .await
    {
        Ok(response) => encode_ok(id, response, &ctx.budget),
        Err(error) => encode_api_error(id, &error, &ctx.budget),
    };
    let _ = ctx.outbound.send(message).await;
}

pub(crate) async fn forward_subscription<S>(
    stream: S,
    budget: Arc<ControlBudget>,
    outbound: mpsc::Sender<OutboundMessage>,
    stop: zero_platform_tokio::contract::CancellationToken,
    _subscription_permit: ControlBudgetPermit,
    status: ControlLinkStatusTracker,
) where
    S: EventStream + 'static,
{
    let (bridge_tx, mut bridge_rx) = mpsc::channel(64);
    let stop_reader = stop.clone();
    let reader_task = tokio::task::spawn_blocking(move || loop {
        if stop_reader.is_cancelled() {
            break;
        }
        match stream.recv_timeout(Duration::from_millis(50)) {
            EventStreamReceive::Event(event) => {
                if bridge_tx.blocking_send(*event).is_err() {
                    break;
                }
            }
            EventStreamReceive::Timeout => continue,
            EventStreamReceive::Closed => break,
        }
    });

    loop {
        let next = tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            received = bridge_rx.recv() => received,
        };
        let Some(event) = next else {
            break;
        };
        let Ok(payload) = serde_json::to_string(&event) else {
            continue;
        };
        let permit = match budget.reserve(ControlCharge::QueuedEventBytes(payload.len())) {
            Ok(permit) => Some(permit),
            Err(_) => continue,
        };
        if outbound
            .send(OutboundMessage {
                payload,
                _budget: permit,
            })
            .await
            .is_err()
        {
            break;
        }
        status.record_event_forwarded();
    }

    stop.cancel();
    drop(bridge_rx);
    let _ = reader_task.await;
}

pub(crate) fn encode_ok<T: serde::Serialize>(
    id: Option<serde_json::Value>,
    result: T,
    budget: &Arc<ControlBudget>,
) -> OutboundMessage {
    let response = ApiResponse::ok_with_id(id, result);
    encode_response(&response, budget)
}

pub(crate) fn encode_api_error(
    id: Option<serde_json::Value>,
    error: &ApiError,
    budget: &Arc<ControlBudget>,
) -> OutboundMessage {
    let response = ApiResponse::<()>::from_api_error(error).with_id(id);
    encode_response(&response, budget)
}

pub(crate) fn encode_error(
    id: Option<serde_json::Value>,
    code: &str,
    message: String,
    budget: &Arc<ControlBudget>,
) -> OutboundMessage {
    let response = ApiResponse::error_msg(code, message).with_id(id);
    encode_response(&response, budget)
}

fn encode_response<T: serde::Serialize>(
    response: &ApiResponse<T>,
    budget: &Arc<ControlBudget>,
) -> OutboundMessage {
    let payload = serde_json::to_string(response).unwrap_or_else(|error| {
        serde_json::to_string(&ApiResponse::error_msg(
            "internal",
            format!("serialize control response: {error}"),
        ))
        .unwrap_or_else(|_| {
            r#"{"api_id":"zero.api.v2","ok":false,"error":{"code":"internal","message":"serialize failed"}}"#
                .to_owned()
        })
    });
    match budget.reserve(ControlCharge::ResponseBytes(payload.len())) {
        Ok(permit) => OutboundMessage {
            payload,
            _budget: Some(permit),
        },
        Err(_) => {
            let fallback = serde_json::to_string(&ApiResponse::error_msg(
                "resource_exhausted",
                "control response byte budget exceeded",
            ))
            .unwrap_or_else(|_| r#"{"ok":false}"#.to_owned());
            OutboundMessage {
                payload: fallback,
                _budget: None,
            }
        }
    }
}

fn parse_event_filter(events: Option<Vec<String>>) -> Result<EventFilter, ApiError> {
    let Some(types) = events else {
        return Ok(EventFilter::default());
    };
    for event_type in &types {
        if !zero_api::event_type::is_known(event_type) {
            return Err(ApiError::new(
                ApiErrorCode::InvalidArgument,
                format!("unknown event type `{event_type}`"),
            ));
        }
    }
    Ok(EventFilter {
        event_types: types,
        ..EventFilter::default()
    })
}

fn extract_id_lenient(raw: &str) -> Option<serde_json::Value> {
    serde_json::from_str::<serde_json::Value>(raw)
        .ok()
        .and_then(|value| value.get("id").cloned())
}

pub(crate) fn join_error_to_io(error: tokio::task::JoinError) -> io::Error {
    io::Error::other(format!("control-link task failed: {error}"))
}
