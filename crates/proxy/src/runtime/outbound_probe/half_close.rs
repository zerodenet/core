//! Two-step TCP half-close post-EOF response diagnostic over a single pinned
//! concrete outbound member.
//!
//! ## Wire Protocol (`zero-tcp-half-close/v1`)
//!
//! - **Step 1 (Control connection, write half stays open)**:
//!   - Client sends: `ZERO-HALF-CLOSE/1 CONTROL <nonce>\n` (no `shutdown()`).
//!   - Controlled endpoint immediately replies without waiting for EOF:
//!     `ZERO-HALF-CLOSE/1 CONTROL_ACK <nonce>\n`.
//! - **Step 2 (Half-close connection, EOF-delimited request on same member)**:
//!   - Client sends line 1: `ZERO-HALF-CLOSE/1 HALF_CLOSE <nonce>\n` and flushes.
//!   - Client enforces a pre-FIN early-response guard window (`30–200 ms`): any
//!     bytes received before the client sends `COMMIT` and closes its write half
//!     are immediately rejected as `early_response`.
//!   - Client sends line 2 with a fresh unpredictable token:
//!     `COMMIT <commit_nonce>\n`, flushes, and immediately calls `shutdown()`
//!     (write half-close FIN) while keeping the read half open.
//!   - Compliant controlled endpoint drains the EOF-delimited stream until
//!     `read() == 0` (EOF confirmed) and **only after observing EOF** emits the
//!     dedicated post-EOF receipt:
//!     `ZERO-HALF-CLOSE/1 EOF_ACK <nonce> <commit_nonce> rx_bytes=<total_bytes> eof_confirmed=true\n`
//!     and closes its write half.
//!   - Ordinary `OK` replies, buffered line-1 replies released after client FIN,
//!     missing/false `eof_confirmed`, wrong `rx_bytes`, or mismatched tokens are
//!     all rejected.
//!
//! ## Controlled-Endpoint Trust Boundary
//!
//! Because TCP FIN carries no cryptographic payload secret, the diagnostic
//! trusts the deployer-configured controlled endpoint
//! (`runtime.tcp_half_close_probe_target`) to honor the protocol rule of only
//! generating `EOF_ACK ... eof_confirmed=true` after observing `read() == 0`.
//! The client enforces:
//!
//! - only the deployer-configured target and fixed synthetic requests are used;
//! - no premature bytes arrive before `COMMIT` + `shutdown()`;
//! - full receipt verification (`EOF_ACK`, `<nonce>`, post-guard `<commit_nonce>`,
//!   exact `rx_bytes`, and `eof_confirmed=true`).
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout_at;
use zero_core::{Network, ProtocolType, Session};
use zero_engine::{DiagnosticSingleOutboundError, EngineError, ResolvedOutbound};
use zero_platform_tokio::contract::CancellationToken;

use super::{OutboundProbeError, OutboundProbeRuntime, ProbeOriginal};
use crate::transport::extract_tcp_stream;

pub(crate) const TCP_HALF_CLOSE_PROTOCOL: &str = "zero-tcp-half-close/v1";
const WIRE_PREFIX: &str = "ZERO-HALF-CLOSE/1";
const MAX_RESPONSE_BYTES: usize = 256;
const MIN_EARLY_RESPONSE_GUARD_MS: u64 = 30;
const MAX_EARLY_RESPONSE_GUARD_MS: u64 = 200;

static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TcpHalfCloseProbeTarget {
    pub(crate) display: String,
    pub(crate) destination: zero_core::request::Destination,
}

impl TcpHalfCloseProbeTarget {
    pub(crate) fn parse(raw: &str) -> Result<Self, OutboundProbeError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(OutboundProbeError::new(
                "invalid_probe_target",
                "configured TCP half-close probe target must not be empty",
            ));
        }
        if trimmed.chars().any(char::is_whitespace) {
            return Err(OutboundProbeError::new(
                "invalid_probe_target",
                "configured TCP half-close probe target must not contain whitespace",
            ));
        }
        let authority = if let Some(rest) = trimmed.strip_prefix("tcp://") {
            rest
        } else if trimmed.contains("://") {
            return Err(OutboundProbeError::new(
                "invalid_probe_target",
                "TCP half-close probe target only supports `host:port`, `[ipv6]:port`, or `tcp://host:port`",
            ));
        } else {
            trimmed
        };
        if authority.contains('/')
            || authority.contains('?')
            || authority.contains('#')
            || authority.contains('@')
        {
            return Err(OutboundProbeError::new(
                "invalid_probe_target",
                "TCP half-close probe target must only specify a TCP host and port",
            ));
        }
        let (host, port_str) = if let Some(rest) = authority.strip_prefix('[') {
            let (host, suffix) = rest.split_once(']').ok_or_else(|| {
                OutboundProbeError::new(
                    "invalid_probe_target",
                    "invalid bracketed IPv6 host in TCP half-close probe target",
                )
            })?;
            let port_str = suffix.strip_prefix(':').ok_or_else(|| {
                OutboundProbeError::new(
                    "invalid_probe_target",
                    "TCP half-close probe target requires an explicit `:port`",
                )
            })?;
            (host, port_str)
        } else {
            authority.rsplit_once(':').ok_or_else(|| {
                OutboundProbeError::new(
                    "invalid_probe_target",
                    "TCP half-close probe target requires an explicit `host:port`",
                )
            })?
        };
        if host.is_empty() || (!authority.starts_with('[') && host.contains(':')) {
            return Err(OutboundProbeError::new(
                "invalid_probe_target",
                "invalid host in TCP half-close probe target",
            ));
        }
        let port: u16 = port_str.parse().map_err(|_| {
            OutboundProbeError::new(
                "invalid_probe_target",
                "invalid port in TCP half-close probe target",
            )
        })?;
        if port == 0 {
            return Err(OutboundProbeError::new(
                "invalid_probe_target",
                "TCP half-close probe target port must be between 1 and 65535",
            ));
        }
        let display = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        Ok(Self {
            display,
            destination: crate::inventory::service::endpoint(host, port),
        })
    }
}

#[derive(Clone, Debug)]
pub(crate) struct StepOutcome {
    pub(crate) status: &'static str,
    pub(crate) latency_ms: Option<u64>,
    pub(crate) bytes_sent: u64,
    pub(crate) bytes_received: u64,
    pub(crate) stage: Option<&'static str>,
    pub(crate) error_code: Option<&'static str>,
    pub(crate) reason: Option<String>,
}

impl StepOutcome {
    pub(crate) fn skipped() -> Self {
        Self {
            status: "skipped",
            latency_ms: None,
            bytes_sent: 0,
            bytes_received: 0,
            stage: None,
            error_code: None,
            reason: None,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct HalfCloseStepOutcome {
    pub(crate) status: &'static str,
    pub(crate) latency_ms: Option<u64>,
    pub(crate) bytes_sent: u64,
    pub(crate) bytes_received: u64,
    pub(crate) early_response_detected: bool,
    pub(crate) eof_before_response: bool,
    pub(crate) timed_out: bool,
    pub(crate) stage: Option<&'static str>,
    pub(crate) error_code: Option<&'static str>,
    pub(crate) reason: Option<String>,
}

impl HalfCloseStepOutcome {
    pub(crate) fn skipped() -> Self {
        Self {
            status: "skipped",
            latency_ms: None,
            bytes_sent: 0,
            bytes_received: 0,
            early_response_detected: false,
            eof_before_response: false,
            timed_out: false,
            stage: None,
            error_code: None,
            reason: None,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct TcpHalfCloseProbeReport {
    pub(crate) actual_outbound_tag: Option<String>,
    pub(crate) probe_target: Option<String>,
    pub(crate) verdict: &'static str,
    pub(crate) terminal_status: &'static str,
    pub(crate) failure_stage: Option<&'static str>,
    pub(crate) error_code: Option<&'static str>,
    pub(crate) reason: Option<String>,
    pub(crate) control: StepOutcome,
    pub(crate) half_close: HalfCloseStepOutcome,
}

impl TcpHalfCloseProbeReport {
    pub(crate) fn inconclusive(
        actual_outbound_tag: Option<String>,
        probe_target: Option<String>,
        failure_stage: &'static str,
        error_code: &'static str,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            actual_outbound_tag,
            probe_target,
            verdict: "inconclusive",
            terminal_status: "inconclusive",
            failure_stage: Some(failure_stage),
            error_code: Some(error_code),
            reason: Some(reason.into()),
            control: StepOutcome::skipped(),
            half_close: HalfCloseStepOutcome::skipped(),
        }
    }
}

impl OutboundProbeRuntime {
    pub(crate) async fn probe_tcp_half_close(
        &self,
        target_tag: &str,
        stop: Option<&CancellationToken>,
    ) -> TcpHalfCloseProbeReport {
        if stop.is_some_and(CancellationToken::is_cancelled) {
            return TcpHalfCloseProbeReport::inconclusive(
                None,
                None,
                "cancelled",
                "probe_cancelled",
                "diagnostic caller cancelled",
            );
        }

        let snapshot = self.services.snapshot();
        let Some(raw_target) = snapshot
            .config()
            .runtime
            .tcp_half_close_probe_target
            .as_deref()
        else {
            return TcpHalfCloseProbeReport::inconclusive(
                None,
                None,
                "configuration",
                "target_not_configured",
                "runtime.tcp_half_close_probe_target is not configured",
            );
        };

        let target = match TcpHalfCloseProbeTarget::parse(raw_target) {
            Ok(target) => target,
            Err(error) => {
                return TcpHalfCloseProbeReport::inconclusive(
                    None,
                    Some(raw_target.to_owned()),
                    "configuration",
                    error.code(),
                    error.message(),
                );
            }
        };

        let Some(target_id) = snapshot.plan().target_id(target_tag) else {
            return TcpHalfCloseProbeReport::inconclusive(
                None,
                Some(target.display),
                "target_resolution",
                "target_not_found",
                format!("outbound probe target `{target_tag}` was not found"),
            );
        };

        // Resolve strictly read-only without advancing any load-balance cursor
        // or mutating group selection state (including across nested groups).
        let (pinned_outbound, plan_guard) = match self
            .services
            .engine()
            .resolve_diagnostic_single_outbound_in_snapshot(snapshot, target_id)
        {
            Ok(resolved) => resolved,
            Err(DiagnosticSingleOutboundError::RelayUnsupported) => {
                return TcpHalfCloseProbeReport::inconclusive(
                    None,
                    Some(target.display),
                    "target_resolution",
                    "unsupported_target",
                    "relay chain cannot be used as a TCP half-close diagnostic target",
                );
            }
            Err(DiagnosticSingleOutboundError::LoadBalanceUnsupported) => {
                return TcpHalfCloseProbeReport::inconclusive(
                    None,
                    Some(target.display),
                    "target_resolution",
                    "unsupported_target",
                    "load-balance group has no single fixed member; specify a concrete outbound member tag",
                );
            }
            Err(DiagnosticSingleOutboundError::NotFound) => {
                return TcpHalfCloseProbeReport::inconclusive(
                    None,
                    Some(target.display),
                    "target_resolution",
                    "target_not_found",
                    format!("outbound probe target `{target_tag}` was not found"),
                );
            }
            Err(
                DiagnosticSingleOutboundError::Cycle
                | DiagnosticSingleOutboundError::EmptyGroup
                | DiagnosticSingleOutboundError::EndpointUnadmitted,
            ) => {
                return TcpHalfCloseProbeReport::inconclusive(
                    None,
                    Some(target.display),
                    "target_resolution",
                    "target_resolution_failed",
                    format!("failed to resolve outbound probe target `{target_tag}`"),
                );
            }
        };

        let actual_outbound_tag = pinned_outbound
            .single_outbound_tag(snapshot.config())
            .unwrap_or_else(|| target_tag.to_owned());
        if pinned_outbound.is_single_block() {
            return TcpHalfCloseProbeReport::inconclusive(
                Some(actual_outbound_tag),
                Some(target.display),
                "target_resolution",
                "unsupported_target",
                "block outbound cannot carry TCP half-close diagnostic traffic",
            );
        }

        let reserve = zero_runtime::reserve_probe();
        tokio::pin!(reserve);
        let credit = match stop {
            Some(stop) => tokio::select! {
                biased;
                _ = stop.cancelled() => {
                    return TcpHalfCloseProbeReport::inconclusive(
                        Some(actual_outbound_tag),
                        Some(target.display),
                        "cancelled",
                        "probe_cancelled",
                        "diagnostic caller cancelled",
                    );
                }
                credit = &mut reserve => credit,
            },
            None => reserve.await,
        };
        let credit = match credit {
            Ok(credit) => credit,
            Err(source) => {
                return TcpHalfCloseProbeReport::inconclusive(
                    Some(actual_outbound_tag),
                    Some(target.display),
                    "capability",
                    "probe_unavailable",
                    source.to_string(),
                );
            }
        };

        let deadline_info = self.probe_deadline();
        let timeout_ms = deadline_info.timeout_ms;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
        let original = Arc::new(ProbeOriginal::default());
        let accepted = original.clone();
        let host = self.services.protocols().runtime_host();
        let resource_config = snapshot.resource_config().clone();
        let pinned_services = self.services.clone();
        let pinned_actual_tag = actual_outbound_tag.clone();
        let pinned_target = target.clone();
        let work = host.run_probe(
            &resource_config,
            None,
            credit,
            zero_core::request::ServicePurpose::DiagnosticProbe,
            deadline,
            move |call| async move {
                let _keep_plan_alive = plan_guard;
                accepted.install(call.clone());
                drop(accepted);
                if let Err(source) = call.check_open() {
                    let error = OutboundProbeError::from_engine(io::Error::other(source).into());
                    return TcpHalfCloseProbeReport::inconclusive(
                        Some(pinned_actual_tag),
                        Some(pinned_target.display),
                        "capability",
                        error.code(),
                        error.message(),
                    );
                }
                execute_two_step_half_close(
                    pinned_services,
                    pinned_outbound,
                    pinned_actual_tag,
                    pinned_target,
                    timeout_ms,
                    call,
                )
                .await
            },
        );
        tokio::pin!(work);
        let cancelled = match stop {
            Some(stop) => tokio::select! {
                biased;
                _ = stop.cancelled() => {
                    original.cancel();
                    // Keep awaiting host cleanup so sockets and probe slots are
                    // fully released before returning to the caller.
                    let _ = work.await;
                    true
                }
                report = &mut work => {
                    return match report {
                        Ok(report) => report,
                        Err(channel_err) => {
                            let error = OutboundProbeError::from_probe_failure(channel_err);
                            TcpHalfCloseProbeReport::inconclusive(
                                Some(actual_outbound_tag),
                                Some(target.display),
                                "capability",
                                error.code(),
                                error.message(),
                            )
                        }
                    };
                }
            },
            None => match work.await {
                Ok(report) => return report,
                Err(channel_err) => {
                    let error = OutboundProbeError::from_probe_failure(channel_err);
                    return TcpHalfCloseProbeReport::inconclusive(
                        Some(actual_outbound_tag),
                        Some(target.display),
                        "capability",
                        error.code(),
                        error.message(),
                    );
                }
            },
        };
        if cancelled {
            return TcpHalfCloseProbeReport::inconclusive(
                Some(actual_outbound_tag),
                Some(target.display),
                "cancelled",
                "probe_cancelled",
                "diagnostic caller cancelled",
            );
        }
        unreachable!("handled all non-cancelled paths above")
    }
}

async fn execute_two_step_half_close(
    services: crate::protocol_registry::TcpRuntimeServices,
    pinned_outbound: ResolvedOutbound<'static>,
    actual_outbound_tag: String,
    target: TcpHalfCloseProbeTarget,
    timeout_ms: u64,
    call: zero_runtime::ProbeCall,
) -> TcpHalfCloseProbeReport {
    let deadline = call.deadline();

    // ── Step 1: Ordinary control request (keep write half open) ──────────
    let control_nonce = next_nonce(&actual_outbound_tag);
    let control_request = format!("{WIRE_PREFIX} CONTROL {control_nonce}\n");
    let expected_control_response = format!("{WIRE_PREFIX} CONTROL_ACK {control_nonce}\n");
    let control_started = Instant::now();

    let mut control_socket = match open_pinned_stream(
        services.clone(),
        pinned_outbound.clone(),
        &target.destination,
        call.clone(),
        deadline,
        timeout_ms,
    )
    .await
    {
        Ok(socket) => socket,
        Err(error) => {
            return control_failure(
                actual_outbound_tag,
                target.display,
                control_started.elapsed().as_millis() as u64,
                0,
                0,
                "control_connect",
                error.code(),
                format!("control request failed to connect: {}", error.message()),
            );
        }
    };

    let control_sent = control_request.len() as u64;
    if let Err(error) = write_and_flush(
        &mut control_socket,
        control_request.as_bytes(),
        deadline,
        timeout_ms,
    )
    .await
    {
        drop(control_socket);
        return control_failure(
            actual_outbound_tag,
            target.display,
            control_started.elapsed().as_millis() as u64,
            0,
            0,
            "control_write",
            error.code(),
            format!("control request write failed: {}", error.message()),
        );
    }

    let control_read = read_framed_line(&mut control_socket, deadline, timeout_ms).await;
    // Always release connection #1 before opening connection #2.
    drop(control_socket);

    let (control_latency_ms, control_bytes_received) = match control_read {
        LineRead::Complete(bytes) => {
            let latency_ms = control_started.elapsed().as_millis() as u64;
            let received = bytes.len() as u64;
            if bytes.as_slice() != expected_control_response.as_bytes() {
                return control_failure(
                    actual_outbound_tag,
                    target.display,
                    latency_ms,
                    control_sent,
                    received,
                    "control_read",
                    "invalid_response",
                    "control response did not match the expected CONTROL_ACK token and format",
                );
            }
            (latency_ms, received)
        }
        LineRead::EmptyEof => {
            return control_failure(
                actual_outbound_tag,
                target.display,
                control_started.elapsed().as_millis() as u64,
                control_sent,
                0,
                "control_read",
                "premature_eof",
                "control request received EOF without a response",
            );
        }
        LineRead::TruncatedEof(bytes) => {
            return control_failure(
                actual_outbound_tag,
                target.display,
                control_started.elapsed().as_millis() as u64,
                control_sent,
                bytes.len() as u64,
                "control_read",
                "truncated_response",
                "control request received EOF before a complete response line",
            );
        }
        LineRead::Oversized(bytes) => {
            return control_failure(
                actual_outbound_tag,
                target.display,
                control_started.elapsed().as_millis() as u64,
                control_sent,
                bytes.len() as u64,
                "control_read",
                "invalid_response",
                "control response exceeded fixed synthetic response size limit",
            );
        }
        LineRead::Timeout(bytes_received) => {
            return control_failure(
                actual_outbound_tag,
                target.display,
                control_started.elapsed().as_millis() as u64,
                control_sent,
                bytes_received,
                "control_read",
                "probe_timeout",
                format!("control request timed out after {timeout_ms} ms"),
            );
        }
        LineRead::Io {
            bytes_received,
            error,
        } => {
            let probe_err = OutboundProbeError::from_engine(EngineError::from(error));
            return control_failure(
                actual_outbound_tag,
                target.display,
                control_started.elapsed().as_millis() as u64,
                control_sent,
                bytes_received,
                "control_read",
                probe_err.code(),
                format!("control request read failed: {}", probe_err.message()),
            );
        }
    };

    let control_step = StepOutcome {
        status: "passed",
        latency_ms: Some(control_latency_ms),
        bytes_sent: control_sent,
        bytes_received: control_bytes_received,
        stage: None,
        error_code: None,
        reason: None,
    };

    // ── Step 2: Half-close request on a fresh connection via the same member ─
    let half_close_nonce = next_nonce(&actual_outbound_tag);
    let half_close_head = format!("{WIRE_PREFIX} HALF_CLOSE {half_close_nonce}\n");
    let half_close_started = Instant::now();

    let mut half_close_socket = match open_pinned_stream(
        services,
        pinned_outbound,
        &target.destination,
        call,
        deadline,
        timeout_ms,
    )
    .await
    {
        Ok(socket) => socket,
        Err(error) => {
            let timed_out = error.code() == "probe_timeout";
            let reason = format!(
                "control request succeeded, but the second connection failed to establish: {}",
                error.message()
            );
            return TcpHalfCloseProbeReport {
                actual_outbound_tag: Some(actual_outbound_tag),
                probe_target: Some(target.display),
                verdict: "inconclusive",
                terminal_status: "inconclusive",
                failure_stage: Some("half_close_connect"),
                error_code: Some(error.code()),
                reason: Some(reason.clone()),
                control: control_step,
                half_close: HalfCloseStepOutcome {
                    status: "failed",
                    latency_ms: Some(half_close_started.elapsed().as_millis() as u64),
                    bytes_sent: 0,
                    bytes_received: 0,
                    early_response_detected: false,
                    eof_before_response: false,
                    timed_out,
                    stage: Some("half_close_connect"),
                    error_code: Some(error.code()),
                    reason: Some(reason),
                },
            };
        }
    };

    let head_sent = half_close_head.len() as u64;
    if let Err(error) = write_and_flush(
        &mut half_close_socket,
        half_close_head.as_bytes(),
        deadline,
        timeout_ms,
    )
    .await
    {
        drop(half_close_socket);
        let timed_out = error.code() == "probe_timeout";
        let reason = format!(
            "control request succeeded, but writing the half-close request failed: {}",
            error.message()
        );
        return TcpHalfCloseProbeReport {
            actual_outbound_tag: Some(actual_outbound_tag),
            probe_target: Some(target.display),
            verdict: "inconclusive",
            terminal_status: "inconclusive",
            failure_stage: Some("half_close_write"),
            error_code: Some(error.code()),
            reason: Some(reason.clone()),
            control: control_step,
            half_close: HalfCloseStepOutcome {
                status: "failed",
                latency_ms: Some(half_close_started.elapsed().as_millis() as u64),
                bytes_sent: 0,
                bytes_received: 0,
                early_response_detected: false,
                eof_before_response: false,
                timed_out,
                stage: Some("half_close_write"),
                error_code: Some(error.code()),
                reason: Some(reason),
            },
        };
    }

    // Guard window before COMMIT + FIN: any bytes received now prove the remote
    // side responded prematurely without waiting for EOF.
    let guard_ms = control_latency_ms
        .saturating_mul(2)
        .clamp(MIN_EARLY_RESPONSE_GUARD_MS, MAX_EARLY_RESPONSE_GUARD_MS);
    let now = tokio::time::Instant::now();
    let guard_deadline = (now + Duration::from_millis(guard_ms)).min(deadline);
    let mut early_buf = [0_u8; MAX_RESPONSE_BYTES];
    if guard_deadline > now {
        match timeout_at(guard_deadline, half_close_socket.read(&mut early_buf)).await {
            Ok(Ok(n)) if n > 0 => {
                drop(half_close_socket);
                let reason = "received response bytes before client write half-close; post-EOF delivery was not verified".to_owned();
                return TcpHalfCloseProbeReport {
                    actual_outbound_tag: Some(actual_outbound_tag),
                    probe_target: Some(target.display),
                    verdict: "failed",
                    terminal_status: "failed",
                    failure_stage: Some("half_close_before_fin"),
                    error_code: Some("early_response"),
                    reason: Some(reason.clone()),
                    control: control_step,
                    half_close: HalfCloseStepOutcome {
                        status: "failed",
                        latency_ms: Some(half_close_started.elapsed().as_millis() as u64),
                        bytes_sent: head_sent,
                        bytes_received: n as u64,
                        early_response_detected: true,
                        eof_before_response: false,
                        timed_out: false,
                        stage: Some("half_close_before_fin"),
                        error_code: Some("early_response"),
                        reason: Some(reason),
                    },
                };
            }
            Ok(Ok(_)) => {
                drop(half_close_socket);
                let reason =
                    "control request succeeded, but path returned EOF before client write half-close"
                        .to_owned();
                return TcpHalfCloseProbeReport {
                    actual_outbound_tag: Some(actual_outbound_tag),
                    probe_target: Some(target.display),
                    verdict: "failed",
                    terminal_status: "failed",
                    failure_stage: Some("half_close_before_fin"),
                    error_code: Some("premature_eof"),
                    reason: Some(reason.clone()),
                    control: control_step,
                    half_close: HalfCloseStepOutcome {
                        status: "failed",
                        latency_ms: Some(half_close_started.elapsed().as_millis() as u64),
                        bytes_sent: head_sent,
                        bytes_received: 0,
                        early_response_detected: false,
                        eof_before_response: true,
                        timed_out: false,
                        stage: Some("half_close_before_fin"),
                        error_code: Some("premature_eof"),
                        reason: Some(reason),
                    },
                };
            }
            Ok(Err(error)) if is_unexpected_eof_error(&error) => {
                drop(half_close_socket);
                let reason =
                    "control request succeeded, but path returned EOF before client write half-close"
                        .to_owned();
                return TcpHalfCloseProbeReport {
                    actual_outbound_tag: Some(actual_outbound_tag),
                    probe_target: Some(target.display),
                    verdict: "failed",
                    terminal_status: "failed",
                    failure_stage: Some("half_close_before_fin"),
                    error_code: Some("premature_eof"),
                    reason: Some(reason.clone()),
                    control: control_step,
                    half_close: HalfCloseStepOutcome {
                        status: "failed",
                        latency_ms: Some(half_close_started.elapsed().as_millis() as u64),
                        bytes_sent: head_sent,
                        bytes_received: 0,
                        early_response_detected: false,
                        eof_before_response: true,
                        timed_out: false,
                        stage: Some("half_close_before_fin"),
                        error_code: Some("premature_eof"),
                        reason: Some(reason),
                    },
                };
            }
            Ok(Err(error)) => {
                drop(half_close_socket);
                let probe_err = OutboundProbeError::from_engine(EngineError::from(error));
                let reason = format!(
                    "control request succeeded, but connection errored before client write half-close: {}",
                    probe_err.message()
                );
                return TcpHalfCloseProbeReport {
                    actual_outbound_tag: Some(actual_outbound_tag),
                    probe_target: Some(target.display),
                    verdict: "failed",
                    terminal_status: "failed",
                    failure_stage: Some("half_close_before_fin"),
                    error_code: Some(probe_err.code()),
                    reason: Some(reason.clone()),
                    control: control_step,
                    half_close: HalfCloseStepOutcome {
                        status: "failed",
                        latency_ms: Some(half_close_started.elapsed().as_millis() as u64),
                        bytes_sent: head_sent,
                        bytes_received: 0,
                        early_response_detected: false,
                        eof_before_response: false,
                        timed_out: false,
                        stage: Some("half_close_before_fin"),
                        error_code: Some(probe_err.code()),
                        reason: Some(reason),
                    },
                };
            }
            Err(_) => {
                // Expected: compliant target waits for EOF before emitting EOF_ACK.
            }
        }
    }

    // Send a fresh post-guard COMMIT token right before write half-close so a
    // reply pre-generated after line 1 and buffered by an intermediary cannot
    // match the final EOF_ACK receipt.
    let commit_nonce = next_nonce(&actual_outbound_tag);
    let commit_line = format!("COMMIT {commit_nonce}\n");
    let half_close_sent = head_sent + commit_line.len() as u64;
    let expected_half_close_response = format!(
        "{WIRE_PREFIX} EOF_ACK {half_close_nonce} {commit_nonce} rx_bytes={half_close_sent} eof_confirmed=true\n"
    );

    if let Err(error) = write_and_flush(
        &mut half_close_socket,
        commit_line.as_bytes(),
        deadline,
        timeout_ms,
    )
    .await
    {
        drop(half_close_socket);
        let timed_out = error.code() == "probe_timeout";
        let reason = format!(
            "control request succeeded, but writing the half-close commit line failed: {}",
            error.message()
        );
        return TcpHalfCloseProbeReport {
            actual_outbound_tag: Some(actual_outbound_tag),
            probe_target: Some(target.display),
            verdict: "failed",
            terminal_status: "failed",
            failure_stage: Some("half_close_write"),
            error_code: Some(error.code()),
            reason: Some(reason.clone()),
            control: control_step,
            half_close: HalfCloseStepOutcome {
                status: "failed",
                latency_ms: Some(half_close_started.elapsed().as_millis() as u64),
                bytes_sent: head_sent,
                bytes_received: 0,
                early_response_detected: false,
                eof_before_response: false,
                timed_out,
                stage: Some("half_close_write"),
                error_code: Some(error.code()),
                reason: Some(reason),
            },
        };
    }

    // Half-close write direction only, keeping the read direction open.
    match timeout_at(deadline, half_close_socket.shutdown()).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            drop(half_close_socket);
            let probe_err = OutboundProbeError::from_engine(EngineError::from(error));
            let reason = format!(
                "control request succeeded, but write half-close failed: {}",
                probe_err.message()
            );
            return TcpHalfCloseProbeReport {
                actual_outbound_tag: Some(actual_outbound_tag),
                probe_target: Some(target.display),
                verdict: "failed",
                terminal_status: "failed",
                failure_stage: Some("half_close_shutdown"),
                error_code: Some(probe_err.code()),
                reason: Some(reason.clone()),
                control: control_step,
                half_close: HalfCloseStepOutcome {
                    status: "failed",
                    latency_ms: Some(half_close_started.elapsed().as_millis() as u64),
                    bytes_sent: half_close_sent,
                    bytes_received: 0,
                    early_response_detected: false,
                    eof_before_response: false,
                    timed_out: false,
                    stage: Some("half_close_shutdown"),
                    error_code: Some(probe_err.code()),
                    reason: Some(reason),
                },
            };
        }
        Err(_) => {
            drop(half_close_socket);
            let reason = format!(
                "control request succeeded, but write half-close timed out after {timeout_ms} ms"
            );
            return TcpHalfCloseProbeReport {
                actual_outbound_tag: Some(actual_outbound_tag),
                probe_target: Some(target.display),
                verdict: "failed",
                terminal_status: "failed",
                failure_stage: Some("half_close_shutdown"),
                error_code: Some("probe_timeout"),
                reason: Some(reason.clone()),
                control: control_step,
                half_close: HalfCloseStepOutcome {
                    status: "failed",
                    latency_ms: Some(half_close_started.elapsed().as_millis() as u64),
                    bytes_sent: half_close_sent,
                    bytes_received: 0,
                    early_response_detected: false,
                    eof_before_response: false,
                    timed_out: true,
                    stage: Some("half_close_shutdown"),
                    error_code: Some("probe_timeout"),
                    reason: Some(reason),
                },
            };
        }
    }

    let post_eof_started = Instant::now();
    let half_close_read = read_framed_line(&mut half_close_socket, deadline, timeout_ms).await;
    drop(half_close_socket);

    match half_close_read {
        LineRead::Complete(bytes) => {
            let latency_ms = post_eof_started.elapsed().as_millis() as u64;
            let received = bytes.len() as u64;
            if bytes.as_slice() == expected_half_close_response.as_bytes() {
                TcpHalfCloseProbeReport {
                    actual_outbound_tag: Some(actual_outbound_tag),
                    probe_target: Some(target.display),
                    verdict: "passed",
                    terminal_status: "succeeded",
                    failure_stage: None,
                    error_code: None,
                    reason: None,
                    control: control_step,
                    half_close: HalfCloseStepOutcome {
                        status: "passed",
                        latency_ms: Some(latency_ms),
                        bytes_sent: half_close_sent,
                        bytes_received: received,
                        early_response_detected: false,
                        eof_before_response: false,
                        timed_out: false,
                        stage: None,
                        error_code: None,
                        reason: None,
                    },
                }
            } else {
                let reason = "control request succeeded, but post-EOF response did not match the required EOF_ACK receipt (nonce, commit token, rx_bytes, and eof_confirmed=true)".to_owned();
                TcpHalfCloseProbeReport {
                    actual_outbound_tag: Some(actual_outbound_tag),
                    probe_target: Some(target.display),
                    verdict: "failed",
                    terminal_status: "failed",
                    failure_stage: Some("half_close_read"),
                    error_code: Some("invalid_response"),
                    reason: Some(reason.clone()),
                    control: control_step,
                    half_close: HalfCloseStepOutcome {
                        status: "failed",
                        latency_ms: Some(latency_ms),
                        bytes_sent: half_close_sent,
                        bytes_received: received,
                        early_response_detected: false,
                        eof_before_response: false,
                        timed_out: false,
                        stage: Some("half_close_read"),
                        error_code: Some("invalid_response"),
                        reason: Some(reason),
                    },
                }
            }
        }
        LineRead::EmptyEof => {
            let reason = "control request succeeded, but path returned EOF after client write half-close without a response".to_owned();
            TcpHalfCloseProbeReport {
                actual_outbound_tag: Some(actual_outbound_tag),
                probe_target: Some(target.display),
                verdict: "failed",
                terminal_status: "failed",
                failure_stage: Some("half_close_read"),
                error_code: Some("premature_eof"),
                reason: Some(reason.clone()),
                control: control_step,
                half_close: HalfCloseStepOutcome {
                    status: "failed",
                    latency_ms: Some(post_eof_started.elapsed().as_millis() as u64),
                    bytes_sent: half_close_sent,
                    bytes_received: 0,
                    early_response_detected: false,
                    eof_before_response: true,
                    timed_out: false,
                    stage: Some("half_close_read"),
                    error_code: Some("premature_eof"),
                    reason: Some(reason),
                },
            }
        }
        LineRead::TruncatedEof(bytes) => {
            let reason = "control request succeeded, but path returned EOF after client write half-close before delivering the complete response".to_owned();
            TcpHalfCloseProbeReport {
                actual_outbound_tag: Some(actual_outbound_tag),
                probe_target: Some(target.display),
                verdict: "failed",
                terminal_status: "failed",
                failure_stage: Some("half_close_read"),
                error_code: Some("truncated_response"),
                reason: Some(reason.clone()),
                control: control_step,
                half_close: HalfCloseStepOutcome {
                    status: "failed",
                    latency_ms: Some(post_eof_started.elapsed().as_millis() as u64),
                    bytes_sent: half_close_sent,
                    bytes_received: bytes.len() as u64,
                    early_response_detected: false,
                    eof_before_response: true,
                    timed_out: false,
                    stage: Some("half_close_read"),
                    error_code: Some("truncated_response"),
                    reason: Some(reason),
                },
            }
        }
        LineRead::Oversized(bytes) => {
            let reason = "control request succeeded, but post-EOF response exceeded fixed synthetic response size limit".to_owned();
            TcpHalfCloseProbeReport {
                actual_outbound_tag: Some(actual_outbound_tag),
                probe_target: Some(target.display),
                verdict: "failed",
                terminal_status: "failed",
                failure_stage: Some("half_close_read"),
                error_code: Some("invalid_response"),
                reason: Some(reason.clone()),
                control: control_step,
                half_close: HalfCloseStepOutcome {
                    status: "failed",
                    latency_ms: Some(post_eof_started.elapsed().as_millis() as u64),
                    bytes_sent: half_close_sent,
                    bytes_received: bytes.len() as u64,
                    early_response_detected: false,
                    eof_before_response: false,
                    timed_out: false,
                    stage: Some("half_close_read"),
                    error_code: Some("invalid_response"),
                    reason: Some(reason),
                },
            }
        }
        LineRead::Timeout(bytes_received) => {
            let reason = format!(
                "control request succeeded, but path timed out after {timeout_ms} ms waiting for a post-EOF response"
            );
            TcpHalfCloseProbeReport {
                actual_outbound_tag: Some(actual_outbound_tag),
                probe_target: Some(target.display),
                verdict: "failed",
                terminal_status: "failed",
                failure_stage: Some("half_close_read"),
                error_code: Some("probe_timeout"),
                reason: Some(reason.clone()),
                control: control_step,
                half_close: HalfCloseStepOutcome {
                    status: "failed",
                    latency_ms: Some(post_eof_started.elapsed().as_millis() as u64),
                    bytes_sent: half_close_sent,
                    bytes_received,
                    early_response_detected: false,
                    eof_before_response: false,
                    timed_out: true,
                    stage: Some("half_close_read"),
                    error_code: Some("probe_timeout"),
                    reason: Some(reason),
                },
            }
        }
        LineRead::Io {
            bytes_received,
            error,
        } => {
            let probe_err = OutboundProbeError::from_engine(EngineError::from(error));
            let reason = format!(
                "control request succeeded, but reading the post-EOF response failed: {}",
                probe_err.message()
            );
            TcpHalfCloseProbeReport {
                actual_outbound_tag: Some(actual_outbound_tag),
                probe_target: Some(target.display),
                verdict: "failed",
                terminal_status: "failed",
                failure_stage: Some("half_close_read"),
                error_code: Some(probe_err.code()),
                reason: Some(reason.clone()),
                control: control_step,
                half_close: HalfCloseStepOutcome {
                    status: "failed",
                    latency_ms: Some(post_eof_started.elapsed().as_millis() as u64),
                    bytes_sent: half_close_sent,
                    bytes_received,
                    early_response_detected: false,
                    eof_before_response: false,
                    timed_out: false,
                    stage: Some("half_close_read"),
                    error_code: Some(probe_err.code()),
                    reason: Some(reason),
                },
            }
        }
    }
}

async fn open_pinned_stream(
    services: crate::protocol_registry::TcpRuntimeServices,
    pinned_outbound: ResolvedOutbound<'static>,
    destination: &zero_core::request::Destination,
    call: zero_runtime::ProbeCall,
    deadline: tokio::time::Instant,
    timeout_ms: u64,
) -> Result<zero_platform_tokio::contract::stream::BoxStream, OutboundProbeError> {
    let session = Session::new(
        0,
        destination.address.clone(),
        destination.port,
        Network::Tcp,
        ProtocolType::UNKNOWN,
    );
    match timeout_at(deadline, async {
        let outbound = crate::runtime::tcp_dispatch::dispatch_tcp_outbound(
            services.with_service_invocation(crate::component::direct_bridge::ServiceInvocation {
                deadline,
                caller: Some(call),
                purpose: zero_core::request::ServicePurpose::DiagnosticProbe,
            }),
            &session,
            pinned_outbound,
            zero_engine::RouteMode::Auto,
            crate::runtime::tcp_dispatch::TcpDispatchIntent::DiagnosticProbe,
        )
        .await
        .map_err(|failure| failure.error)?;
        let stream = extract_tcp_stream(outbound)?;
        Ok::<_, EngineError>(stream.upstream)
    })
    .await
    {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(error)) => Err(OutboundProbeError::from_engine(error)),
        Err(_) => Err(OutboundProbeError::new(
            "probe_timeout",
            format!("TCP half-close diagnostic timed out after {timeout_ms} ms"),
        )),
    }
}

async fn write_and_flush(
    socket: &mut (impl tokio::io::AsyncWrite + Unpin),
    payload: &[u8],
    deadline: tokio::time::Instant,
    timeout_ms: u64,
) -> Result<(), OutboundProbeError> {
    match timeout_at(deadline, async {
        socket.write_all(payload).await?;
        socket.flush().await
    })
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(OutboundProbeError::from_engine(EngineError::from(error))),
        Err(_) => Err(OutboundProbeError::new(
            "probe_timeout",
            format!("TCP half-close diagnostic timed out after {timeout_ms} ms"),
        )),
    }
}

enum LineRead {
    Complete(Vec<u8>),
    EmptyEof,
    TruncatedEof(Vec<u8>),
    Oversized(Vec<u8>),
    Timeout(u64),
    Io {
        bytes_received: u64,
        error: io::Error,
    },
}

async fn read_framed_line(
    socket: &mut (impl tokio::io::AsyncRead + Unpin),
    deadline: tokio::time::Instant,
    _timeout_ms: u64,
) -> LineRead {
    let mut received = Vec::with_capacity(MAX_RESPONSE_BYTES);
    let mut chunk = [0_u8; MAX_RESPONSE_BYTES];
    loop {
        let remaining = MAX_RESPONSE_BYTES.saturating_sub(received.len());
        if remaining == 0 {
            return LineRead::Oversized(received);
        }
        match timeout_at(deadline, socket.read(&mut chunk[..remaining])).await {
            Ok(Ok(0)) => {
                return if received.is_empty() {
                    LineRead::EmptyEof
                } else {
                    LineRead::TruncatedEof(received)
                };
            }
            Ok(Ok(n)) => {
                received.extend_from_slice(&chunk[..n]);
                if received.contains(&b'\n') {
                    return LineRead::Complete(received);
                }
            }
            Ok(Err(error)) if is_unexpected_eof_error(&error) => {
                return if received.is_empty() {
                    LineRead::EmptyEof
                } else {
                    LineRead::TruncatedEof(received)
                };
            }
            Ok(Err(error)) => {
                return LineRead::Io {
                    bytes_received: received.len() as u64,
                    error,
                };
            }
            Err(_) => {
                return LineRead::Timeout(received.len() as u64);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn control_failure(
    actual_outbound_tag: String,
    probe_target: String,
    latency_ms: u64,
    bytes_sent: u64,
    bytes_received: u64,
    stage: &'static str,
    error_code: &'static str,
    reason: impl Into<String>,
) -> TcpHalfCloseProbeReport {
    let reason = reason.into();
    TcpHalfCloseProbeReport {
        actual_outbound_tag: Some(actual_outbound_tag),
        probe_target: Some(probe_target),
        verdict: "inconclusive",
        terminal_status: "inconclusive",
        failure_stage: Some(stage),
        error_code: Some(error_code),
        reason: Some(reason.clone()),
        control: StepOutcome {
            status: "failed",
            latency_ms: Some(latency_ms),
            bytes_sent,
            bytes_received,
            stage: Some(stage),
            error_code: Some(error_code),
            reason: Some(reason),
        },
        half_close: HalfCloseStepOutcome::skipped(),
    }
}

fn is_unexpected_eof_error(error: &io::Error) -> bool {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        return true;
    }
    let mut source: Option<&(dyn std::error::Error + 'static)> =
        error.get_ref().map(|inner| inner as _);
    for _ in 0..32 {
        let Some(current) = source else {
            break;
        };
        if let Some(io_err) = current.downcast_ref::<io::Error>() {
            if io_err.kind() == io::ErrorKind::UnexpectedEof {
                return true;
            }
            if let Some(inner) = io_err.get_ref() {
                source = Some(inner);
                continue;
            }
        }
        source = current.source();
    }
    false
}

fn next_nonce(tag: &str) -> String {
    let seq = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let hi = RandomState::new().hash_one((seq, nanos, tag, 0xA5A5_u16));
    let lo = RandomState::new().hash_one((seq.wrapping_add(1), nanos, tag, 0x5A5A_u16));
    format!("{hi:016x}{lo:016x}")
}
