use std::fmt;

use zero_core::Error as CoreError;
use zero_engine::EngineError;

#[derive(Clone, Debug)]
pub(crate) struct OutboundProbeError {
    code: &'static str,
    message: String,
    source: Option<std::sync::Arc<EngineError>>,
}

impl OutboundProbeError {
    pub(super) fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            source: None,
        }
    }

    pub(crate) fn code(&self) -> &'static str {
        self.code
    }

    pub(crate) fn message(&self) -> &str {
        &self.message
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
        if self.code == "probe_unavailable" || self.message == "probe admission timed out" {
            return true;
        }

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
        Self {
            code,
            message: normalize_engine_error(&error),
            source: Some(std::sync::Arc::new(error)),
        }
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
