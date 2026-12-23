//! Structured diagnostic context for inbound listener operations.
//!
//! Preserves original operation phase, `ChannelError` classification,
//! `std::io::ErrorKind`, and OS error code without capturing user traffic data.

use std::error::Error;
use std::fmt;
use std::sync::Arc;

use zero_engine::EngineError;
use zero_platform_tokio::contract::{ChannelError, DeliveryState, Impact, Reason, Stage};

/// Fixed, low-cardinality operational phase of an inbound listener task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InboundOperation {
    Accept,
    RegisterTask,
    ReclaimConnection,
    ListenerExit,
}

impl InboundOperation {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::RegisterTask => "register_task",
            Self::ReclaimConnection => "reclaim_connection",
            Self::ListenerExit => "listener_exit",
        }
    }
}

/// Preserves the exact original `ChannelError` alongside the concrete listener
/// operation that failed, without flattening `stage`/`reason`/`impact` or
/// leaking payload data.
#[derive(Debug)]
pub(crate) struct InboundOperationError {
    operation: InboundOperation,
    source: ChannelError,
}

impl InboundOperationError {
    pub(crate) fn new(operation: InboundOperation, source: ChannelError) -> Self {
        Self { operation, source }
    }

    pub(crate) const fn operation(&self) -> InboundOperation {
        self.operation
    }

    pub(crate) const fn channel_error(&self) -> &ChannelError {
        &self.source
    }
}

impl fmt::Display for InboundOperationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "inbound {} failed: {}",
            self.operation.as_str(),
            self.source
        )
    }
}

impl Error for InboundOperationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.source)
    }
}

/// Extracted structured diagnostics from an inbound failure error chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FailureDiagnostics {
    pub(crate) operation: InboundOperation,
    pub(crate) stage: Stage,
    pub(crate) reason: Reason,
    pub(crate) impact: Impact,
    pub(crate) delivery: DeliveryState,
    pub(crate) io_kind: Option<std::io::ErrorKind>,
    pub(crate) os_error: Option<i32>,
    pub(crate) cause_chain: String,
}

impl FailureDiagnostics {
    pub(crate) fn stage_str(&self) -> &'static str {
        match self.stage {
            Stage::Validate => "validate",
            Stage::Prepare => "prepare",
            Stage::Dial => "dial",
            Stage::Handshake => "handshake",
            Stage::Send => "send",
            Stage::Receive => "receive",
            Stage::Close => "close",
            Stage::Persist => "persist",
            Stage::Recover => "recover",
        }
    }

    pub(crate) fn reason_str(&self) -> &'static str {
        match self.reason {
            Reason::Unsupported => "unsupported",
            Reason::InvalidConfig => "invalid_config",
            Reason::Capacity => "capacity",
            Reason::Timeout => "timeout",
            Reason::Cancelled => "cancelled",
            Reason::Revoked => "revoked",
            Reason::Io => "io",
            Reason::Protocol => "protocol",
            Reason::StalePlan => "stale_plan",
            Reason::Internal => "internal",
        }
    }

    pub(crate) fn impact_str(&self) -> &'static str {
        match self.impact {
            Impact::Datagram => "datagram",
            Impact::Packet => "packet",
            Impact::Session => "session",
            Impact::Component => "component",
            Impact::Host => "host",
        }
    }

    pub(crate) fn io_kind_str(&self) -> Option<String> {
        self.io_kind.map(|kind| format!("{kind:?}"))
    }
}

/// Walk the error chain (bounded to 64 hops) to extract the deepest original
/// `InboundOperation`, `ChannelError` classification, `io::ErrorKind`, and OS
/// error code. Any `Impact::Host` anywhere in the chain always dominates so
/// host-level faults are never demoted.
pub(crate) fn extract_failure_diagnostics(
    root: &(dyn Error + 'static),
    default_operation: InboundOperation,
) -> FailureDiagnostics {
    let mut operation: Option<InboundOperation> = None;
    let mut primary_channel: Option<(Stage, Reason, Impact, DeliveryState)> = None;
    let mut has_host_impact = false;
    let mut io_kind: Option<std::io::ErrorKind> = None;
    let mut os_error: Option<i32> = None;
    let mut is_unexpected_task_exit = false;
    let mut parts = Vec::new();

    let mut current: Option<&(dyn Error + 'static)> = Some(root);
    let mut depth = 0usize;
    while let Some(err) = current {
        if depth >= 64 {
            parts.push("...".to_owned());
            break;
        }
        if parts.len() < 16 {
            let text = err.to_string();
            if !text.is_empty() && parts.last().map(String::as_str) != Some(text.as_str()) {
                parts.push(text);
            }
        } else if parts.len() == 16 {
            parts.push("...".to_owned());
        }

        if let Some(op_err) = err.downcast_ref::<InboundOperationError>() {
            operation = Some(op_err.operation());
            let ch = op_err.channel_error();
            if ch.impact == Impact::Host {
                has_host_impact = true;
            }
            primary_channel = Some((ch.stage, ch.reason, ch.impact, ch.delivery));
        } else if let Some(ch) = err.downcast_ref::<ChannelError>() {
            if ch.impact == Impact::Host {
                has_host_impact = true;
            }
            primary_channel = Some((ch.stage, ch.reason, ch.impact, ch.delivery));
        } else if let Some(engine_err) = err.downcast_ref::<EngineError>() {
            match engine_err {
                EngineError::InboundTaskExited => {
                    is_unexpected_task_exit = true;
                }
                EngineError::Io(io) => {
                    record_io(io, &mut io_kind, &mut os_error);
                    current = io.get_ref().map(|inner| inner as &(dyn Error + 'static));
                    depth += 1;
                    continue;
                }
                _ => {}
            }
        } else if let Some(io) = err.downcast_ref::<Arc<std::io::Error>>() {
            record_io(io, &mut io_kind, &mut os_error);
            current = io.get_ref().map(|inner| inner as &(dyn Error + 'static));
            depth += 1;
            continue;
        } else if let Some(io) = err.downcast_ref::<std::io::Error>() {
            record_io(io, &mut io_kind, &mut os_error);
            if let Some(inner) = io.get_ref() {
                current = Some(inner);
                depth += 1;
                continue;
            }
        }

        current = err.source();
        depth += 1;
    }

    let fallback = if is_unexpected_task_exit {
        (
            Stage::Close,
            Reason::Internal,
            Impact::Component,
            DeliveryState::Unknown,
        )
    } else {
        (
            Stage::Close,
            Reason::Io,
            Impact::Component,
            DeliveryState::Unknown,
        )
    };
    let (stage, reason, mut impact, delivery) = primary_channel.unwrap_or(fallback);
    if has_host_impact {
        impact = Impact::Host;
    }

    let resolved_operation = operation.unwrap_or(match stage {
        Stage::Receive => InboundOperation::Accept,
        Stage::Prepare => InboundOperation::RegisterTask,
        _ => default_operation,
    });

    let raw_chain = parts.join(" -> ");
    let cause_chain = zero_api::sanitize_diagnostic_summary(&raw_chain);

    FailureDiagnostics {
        operation: resolved_operation,
        stage,
        reason,
        impact,
        delivery,
        io_kind,
        os_error,
        cause_chain,
    }
}

fn record_io(
    io: &std::io::Error,
    io_kind: &mut Option<std::io::ErrorKind>,
    os_error: &mut Option<i32>,
) {
    if let Some(code) = io.raw_os_error() {
        *os_error = Some(code);
    }
    if io.kind() != std::io::ErrorKind::Other || io_kind.is_none() {
        *io_kind = Some(io.kind());
    }
}
