use std::fmt;

use zero_core::Error as CoreError;
use zero_engine::EngineError;

/// Coarse, sanitized phase of a failed probe. The set is closed so a reported
/// stage can never carry a peer address, hostname, credential or raw text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProbeFailureStage {
    ResolveNode,
    ConnectSocket,
    Protocol,
    Http,
    Protect,
}

impl ProbeFailureStage {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::ResolveNode => "resolve_node",
            Self::ConnectSocket => "connect_socket",
            Self::Protocol => "protocol",
            Self::Http => "http",
            Self::Protect => "protect",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ProbeFailureDiagnostics {
    failure_stage: Option<ProbeFailureStage>,
    dial_operation: Option<&'static str>,
    dial_io_kind: Option<&'static str>,
}

impl ProbeFailureDiagnostics {
    pub(crate) fn failure_stage_str(self) -> Option<&'static str> {
        self.failure_stage.map(ProbeFailureStage::as_str)
    }

    pub(crate) fn dial_operation(self) -> Option<&'static str> {
        self.dial_operation
    }

    pub(crate) fn dial_io_kind(self) -> Option<&'static str> {
        self.dial_io_kind
    }
}

#[derive(Clone, Debug)]
pub(crate) struct OutboundProbeError {
    code: &'static str,
    message: String,
    source: Option<std::sync::Arc<EngineError>>,
    diagnostics: ProbeFailureDiagnostics,
}

impl OutboundProbeError {
    pub(super) fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            source: None,
            diagnostics: ProbeFailureDiagnostics::default(),
        }
    }

    /// A failure in the HTTP exchange itself, after the tunnel was established.
    pub(super) fn from_http_exchange(error: std::io::Error) -> Self {
        let kind = error.kind();
        let engine_error = EngineError::Io(error);
        let code = match &engine_error {
            EngineError::Io(io) => wrapped_io_code(io).unwrap_or("probe_io_failed"),
            _ => "probe_io_failed",
        };
        Self {
            code,
            message: normalize_engine_error(&engine_error),
            source: Some(std::sync::Arc::new(engine_error)),
            diagnostics: ProbeFailureDiagnostics {
                failure_stage: Some(ProbeFailureStage::Http),
                dial_operation: None,
                dial_io_kind: Some(io_error_kind_token(kind)),
            },
        }
    }

    /// The deadline elapsed while the accepted call was in its HTTP phase.
    pub(super) fn http_timeout(timeout_ms: u128) -> Self {
        Self {
            code: "probe_timeout",
            message: format!("outbound latency probe timed out after {timeout_ms} ms"),
            source: None,
            diagnostics: ProbeFailureDiagnostics {
                failure_stage: Some(ProbeFailureStage::Http),
                dial_operation: None,
                dial_io_kind: Some("timed_out"),
            },
        }
    }

    pub(crate) fn code(&self) -> &'static str {
        self.code
    }

    pub(crate) fn message(&self) -> &str {
        &self.message
    }

    pub(crate) fn diagnostics(&self) -> ProbeFailureDiagnostics {
        self.diagnostics
    }

    pub(crate) fn lacked_local_admission_capacity(&self) -> bool {
        use zero_platform_tokio::contract::{DeliveryState, Reason, Stage};

        self.source
            .as_deref()
            .and_then(|source| crate::transport::channel_failure(source))
            .is_some_and(|failure| {
                failure.stage == Stage::Prepare
                    && failure.reason == Reason::Capacity
                    && failure.delivery == DeliveryState::NotSubmitted
                    && failure.cleanup_failure_receipt().is_none()
            })
    }

    /// Failures before the probe can reach the selected outbound do not
    /// provide evidence about that outbound's health.
    pub(crate) fn is_environmental_failure(&self) -> bool {
        use crate::transport::{failure_origin, TransportFailureOrigin};

        // Native admission errors (in particular local Capacity exhaustion)
        // retain their typed origin through the probe/engine/io wrappers. They
        // must be as inconclusive as local DNS/TUN failures, not overwrite a
        // previously measured member as unhealthy merely because a slot or
        // its close receipt is still occupied. Keep the wire error unchanged.
        if let Some(origin) = self
            .source
            .as_ref()
            .and_then(|source| failure_origin(source.as_ref()))
        {
            // An explicit origin also rules out misleading legacy DNS/TUN
            // words in a remote or client diagnostic. Only unattributed
            // failures fall back to the historical text normalization below.
            return matches!(
                origin,
                TransportFailureOrigin::LocalNetwork | TransportFailureOrigin::NameResolution
            );
        }

        let message = self.message.to_ascii_lowercase();
        message.contains("tun physical egress is unavailable")
            || message.contains("tun_ipv4_egress_unavailable")
            || message.contains("tun_ipv6_egress_unavailable")
            || message.contains("failed to resolve upstream target")
            || message.contains("failed to resolve proxy node")
            || message.contains("dns backend")
            || message.contains("tun route") && message.contains("unavailable")
    }

    pub(super) fn from_engine(error: EngineError) -> Self {
        // Establishment metadata wraps the original typed failure in io::Error.
        // Classify its source while retaining the enriched message below.
        let original = crate::transport::establishment::establishment_failure(&error)
            .and_then(std::error::Error::source)
            .and_then(|source| source.downcast_ref::<EngineError>())
            .unwrap_or(&error);
        let code = match original {
            EngineError::Io(error) => wrapped_io_code(error).unwrap_or("probe_io_failed"),
            EngineError::Core(CoreError::Unsupported(_))
            | EngineError::CompiledFeatureDisabled { .. } => "unsupported_target",
            EngineError::Core(CoreError::Route(_))
            | EngineError::MissingRouteTarget { .. }
            | EngineError::SelectorGroupNotFound { .. }
            | EngineError::SelectorTargetNotFound { .. } => "target_resolution_failed",
            EngineError::Core(CoreError::Config(_)) | EngineError::Config(_) => "invalid_probe",
            EngineError::Core(CoreError::Protocol(_)) => "probe_protocol_failed",
            EngineError::Core(CoreError::Io(_)) => "connection_failed",
            EngineError::UnhealthyOutbound { .. } => "outbound_unhealthy",
            _ => "probe_failed",
        };
        let diagnostics = classify_engine_error(&error);
        Self {
            code,
            message: normalize_engine_error(&error),
            source: Some(std::sync::Arc::new(error)),
            diagnostics,
        }
    }
}

/// Classify a failed engine call using only typed fields that already survived
/// the transport/runtime wrappers. Text normalization below is a fallback for
/// legacy unattributed errors, never the primary decision.
fn classify_engine_error(error: &EngineError) -> ProbeFailureDiagnostics {
    use std::io;
    use zero_platform_tokio::contract::{Reason, Stage};

    let stage =
        crate::transport::establishment::establishment_failure(error).map(|failure| failure.stage);
    let dial_operation = stage.and_then(sanitize_dial_operation);
    let mut saw_protocol = false;
    let mut saw_dial_channel = false;
    let mut saw_handshake_channel = false;
    let mut first_non_other_io_kind = None;
    let mut saw_any_io_other = false;

    let mut cursor: &(dyn std::error::Error + 'static) = error;
    for _ in 0..64 {
        if matches!(
            cursor.downcast_ref::<EngineError>(),
            Some(EngineError::Core(CoreError::Protocol(_)))
        ) || matches!(
            cursor.downcast_ref::<CoreError>(),
            Some(CoreError::Protocol(_))
        ) {
            saw_protocol = true;
        }
        if let Some(channel) = cursor.downcast_ref::<zero_platform_tokio::contract::ChannelError>()
        {
            match channel.stage {
                Stage::Dial => saw_dial_channel = true,
                Stage::Handshake => saw_handshake_channel = true,
                _ => {}
            }
            if channel.reason == Reason::Protocol {
                saw_protocol = true;
            }
        }
        if let Some(io_error) = cursor.downcast_ref::<io::Error>() {
            if io_error.kind() == io::ErrorKind::Other {
                saw_any_io_other = true;
            } else if first_non_other_io_kind.is_none() {
                first_non_other_io_kind = Some(io_error.kind());
            }
        }
        let Some(next) = next_error_source(cursor) else {
            break;
        };
        cursor = next;
    }

    let failure_stage =
        if stage == Some("protect_socket") || dial_operation == Some("protect_socket") {
            Some(ProbeFailureStage::Protect)
        } else if matches!(
            stage,
            Some("resolve_node" | "resolve_direct_target" | "resolve_target")
        ) || crate::transport::failure_origin(error)
            == Some(crate::transport::TransportFailureOrigin::NameResolution)
        {
            Some(ProbeFailureStage::ResolveNode)
        } else if dial_operation.is_some_and(is_connect_socket_operation) || saw_dial_channel {
            Some(ProbeFailureStage::ConnectSocket)
        } else if saw_protocol || saw_handshake_channel || stage.is_some_and(is_protocol_stage) {
            Some(ProbeFailureStage::Protocol)
        } else {
            None
        };

    let dial_io_kind = if failure_stage.is_some() || dial_operation.is_some() {
        first_non_other_io_kind
            .or_else(|| saw_any_io_other.then_some(io::ErrorKind::Other))
            .map(io_error_kind_token)
    } else {
        None
    };

    ProbeFailureDiagnostics {
        failure_stage,
        dial_operation,
        dial_io_kind,
    }
}

/// Step into the container types that wrap probe failures without losing the
/// original source (EngineError/RuntimeError/Arc/io).
fn next_error_source<'a>(
    cursor: &'a (dyn std::error::Error + 'static),
) -> Option<&'a (dyn std::error::Error + 'static)> {
    use std::error::Error as _;

    if let Some(EngineError::Io(inner)) = cursor.downcast_ref::<EngineError>() {
        return Some(inner);
    }
    if let Some(EngineError::Core(inner)) = cursor.downcast_ref::<EngineError>() {
        return Some(inner);
    }
    if let Some(zero_transport::RuntimeError::Io(inner)) =
        cursor.downcast_ref::<zero_transport::RuntimeError>()
    {
        return Some(inner);
    }
    if let Some(zero_transport::RuntimeError::Core(inner)) =
        cursor.downcast_ref::<zero_transport::RuntimeError>()
    {
        return Some(inner);
    }
    if let Some(inner) = cursor.downcast_ref::<std::sync::Arc<EngineError>>() {
        return Some(inner.as_ref());
    }
    if let Some(inner) =
        cursor.downcast_ref::<std::sync::Arc<zero_platform_tokio::contract::ChannelError>>()
    {
        return Some(inner.as_ref());
    }
    if let Some(inner) = cursor.downcast_ref::<std::sync::Arc<std::io::Error>>() {
        return Some(inner.as_ref());
    }
    if let Some(io_error) = cursor.downcast_ref::<std::io::Error>() {
        return io_error
            .get_ref()
            .map(|inner| inner as &(dyn std::error::Error + 'static))
            .or_else(|| io_error.source());
    }
    cursor.source()
}

fn sanitize_dial_operation(operation: &'static str) -> Option<&'static str> {
    match operation {
        "resolve_node" => Some("resolve_node"),
        "resolve_direct_target" | "resolve_target" => Some("resolve_direct_target"),
        "select_egress" => Some("select_egress"),
        "validate_dial_policy" => Some("validate_dial_policy"),
        "create_socket" => Some("create_socket"),
        "protect_socket" => Some("protect_socket"),
        "bind_source" => Some("bind_source"),
        "bind_interface" => Some("bind_interface"),
        "connect_socket" => Some("connect_socket"),
        "configure_socket" => Some("configure_socket"),
        "connect_timeout" => Some("connect_timeout"),
        "target_capacity" => Some("target_capacity"),
        _ => None,
    }
}

fn is_connect_socket_operation(operation: &str) -> bool {
    matches!(
        operation,
        "select_egress"
            | "validate_dial_policy"
            | "create_socket"
            | "bind_source"
            | "bind_interface"
            | "connect_socket"
            | "configure_socket"
            | "connect_timeout"
            | "target_capacity"
    )
}

/// Legacy protocol connect stages and component-phase stages share one token.
fn is_protocol_stage(stage: &str) -> bool {
    matches!(
        stage,
        "protocol_handshake"
            | "connect_component"
            | "data_plane_route"
            | "relay_prepare"
            | "relay_last"
    ) || stage.starts_with("connect_upstream_")
}

fn io_error_kind_token(kind: std::io::ErrorKind) -> &'static str {
    use std::io::ErrorKind;
    match kind {
        ErrorKind::ConnectionRefused => "connection_refused",
        ErrorKind::ConnectionReset => "connection_reset",
        ErrorKind::ConnectionAborted => "connection_aborted",
        ErrorKind::NotConnected => "not_connected",
        ErrorKind::AddrInUse => "addr_in_use",
        ErrorKind::AddrNotAvailable => "addr_not_available",
        ErrorKind::BrokenPipe => "broken_pipe",
        ErrorKind::WouldBlock => "would_block",
        ErrorKind::InvalidInput => "invalid_input",
        ErrorKind::InvalidData => "invalid_data",
        ErrorKind::TimedOut => "timed_out",
        ErrorKind::Interrupted => "interrupted",
        ErrorKind::Unsupported => "unsupported",
        ErrorKind::UnexpectedEof => "unexpected_eof",
        ErrorKind::PermissionDenied => "permission_denied",
        ErrorKind::NotFound => "not_found",
        ErrorKind::AlreadyExists => "already_exists",
        ErrorKind::HostUnreachable => "host_unreachable",
        ErrorKind::NetworkUnreachable => "network_unreachable",
        ErrorKind::NetworkDown => "network_down",
        _ => "other",
    }
}

fn wrapped_io_code(mut source: &(dyn std::error::Error + 'static)) -> Option<&'static str> {
    // Standard providers retain native errors underneath ChannelError and
    // io::Error::other. Inspect those originals without replacing the public
    // enriched failure or manufacturing an OS error from diagnostic metadata.
    for _ in 0..64 {
        if let Some(EngineError::Io(io)) = source.downcast_ref::<EngineError>() {
            source = io;
            continue;
        }
        if matches!(
            source.downcast_ref::<EngineError>(),
            Some(EngineError::Core(CoreError::Io(_)))
        ) || matches!(source.downcast_ref::<CoreError>(), Some(CoreError::Io(_)))
        {
            return Some("connection_failed");
        }
        if let Some(io) = source.downcast_ref::<std::io::Error>() {
            match io.kind() {
                std::io::ErrorKind::TimedOut => return Some("probe_timeout"),
                std::io::ErrorKind::UnexpectedEof => return Some("empty_response"),
                std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::NotConnected => return Some("connection_failed"),
                _ => {}
            }
            if let Some(inner) = io.get_ref() {
                source = inner;
                continue;
            }
        }
        source = source.source()?;
    }
    None
}

#[cfg(test)]
mod tests;

impl fmt::Display for OutboundProbeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl PartialEq for OutboundProbeError {
    fn eq(&self, other: &Self) -> bool {
        self.code == other.code && self.message == other.message
    }
}
impl Eq for OutboundProbeError {}
impl std::error::Error for OutboundProbeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_ref().map(|source| source.as_ref() as _)
    }
}
impl OutboundProbeError {
    pub(super) fn with_cleanup(mut self, cleanup: std::sync::Arc<std::io::Error>) -> Self {
        // Keep both independent original causes; existing wire code/message stay
        // the first operation's values, not an ownership fault's string alone.
        let work = self.source.take();
        self.source = Some(std::sync::Arc::new(EngineError::Io(std::io::Error::other(
            ProbeCleanupSources { work, cleanup },
        ))));
        self
    }
    pub(super) fn from_probe_failure(source: zero_platform_tokio::contract::ChannelError) -> Self {
        use std::error::Error;
        let ownership = source
            .source()
            .and_then(|source| source.downcast_ref::<zero_runtime::ProbeOwnershipFailure>())
            .cloned();
        let kind = if source.reason == zero_platform_tokio::contract::Reason::Timeout {
            std::io::ErrorKind::TimedOut
        } else {
            std::io::ErrorKind::Other
        };
        let error = Self::from_engine(std::io::Error::new(kind, source).into());
        if let Some(ownership) = ownership {
            let original = error.source.as_ref().unwrap().clone();
            let source = std::sync::Arc::new(std::io::Error::new(kind, original));
            // No caller context leaves this fault with its actual Critical
            // Probe task/Slot monitor; a real Work receiver keeps the same Arc.
            if let Ok(received) = zero_runtime::ApplyObservation::retain_cleanup_failure(
                zero_runtime::CommandCleanupKind::Probe,
                source,
            ) {
                // The same original is already strongly retained by this real
                // request record before delivery is acknowledged to ProbeOwner.
                let _ = ownership.acknowledge(&received);
            }
        }
        error
    }
}

#[derive(Clone)]
pub(crate) struct OutboundProbeRequest {
    pub(crate) url: String,
    pub(super) destination: zero_core::request::Destination,
    pub(super) request: String,
}

impl OutboundProbeRequest {
    pub(crate) fn parse(url: &str) -> Result<Self, OutboundProbeError> {
        let rest = url.strip_prefix("http://").ok_or_else(|| {
            OutboundProbeError::new(
                "invalid_probe_url",
                "outbound probe currently only supports `http://` URLs",
            )
        })?;
        let (authority, path) = match rest.split_once('/') {
            Some((authority, suffix)) => (authority, format!("/{suffix}")),
            None => (rest, "/".to_owned()),
        };
        if authority.trim().is_empty() {
            return Err(OutboundProbeError::new(
                "invalid_probe_url",
                "outbound probe URL requires a host",
            ));
        }

        let (host, port) = parse_authority(authority)?;
        let host_header = if port == 80 {
            authority.to_owned()
        } else if authority.contains(':') && !authority.starts_with('[') {
            format!("{host}:{port}")
        } else {
            authority.to_owned()
        };
        let request =
            format!("HEAD {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n");
        Ok(Self {
            url: url.to_owned(),
            destination: crate::inventory::service::endpoint(&host, port),
            request,
        })
    }
}

fn normalize_engine_error(error: &EngineError) -> String {
    let message = error.to_string();
    message
        .strip_prefix("io error: ")
        .unwrap_or(message.as_str())
        .to_owned()
}

fn parse_authority(authority: &str) -> Result<(String, u16), OutboundProbeError> {
    let invalid_port =
        || OutboundProbeError::new("invalid_probe_url", "invalid port in outbound probe URL");
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, port_part) = rest.split_once(']').ok_or_else(|| {
            OutboundProbeError::new(
                "invalid_probe_url",
                "invalid bracketed host in outbound probe URL",
            )
        })?;
        let port = match port_part.strip_prefix(':') {
            Some(port) => port.parse::<u16>().map_err(|_| invalid_port())?,
            None if port_part.is_empty() => 80,
            _ => {
                return Err(OutboundProbeError::new(
                    "invalid_probe_url",
                    "invalid authority in outbound probe URL",
                ))
            }
        };
        return Ok((host.to_owned(), port));
    }

    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            Ok((host.to_owned(), port.parse().map_err(|_| invalid_port())?))
        }
        _ => Ok((authority.to_owned(), 80)),
    }
}

#[derive(Debug)]
struct ProbeCleanupSources {
    work: Option<std::sync::Arc<EngineError>>,
    cleanup: std::sync::Arc<std::io::Error>,
}
impl fmt::Display for ProbeCleanupSources {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(work) = &self.work {
            write!(f, "{work}; ")?;
        }
        fmt::Display::fmt(&self.cleanup, f)
    }
}
impl std::error::Error for ProbeCleanupSources {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.work
            .as_ref()
            .map(|e| e.as_ref() as _)
            .or(Some(self.cleanup.as_ref() as _))
    }
}
