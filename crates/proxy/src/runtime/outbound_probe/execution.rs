//! Accepted diagnostic work on the actual host's original Direct Scope.
use super::*;
use crate::transport::extract_tcp_stream;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout_at;
use zero_core::{Network, ProtocolType, Session};
use zero_engine::EngineError;
impl OutboundProbeRuntime {
    pub(super) async fn run_accepted_probe(
        &self,
        target_id: TargetId,
        request: OutboundProbeRequest,
        intent: crate::runtime::tcp_dispatch::TcpDispatchIntent,
        credit: zero_runtime::ProbeAdmission,
        original: Arc<ProbeOriginal>,
        deadline_cap: Option<tokio::time::Instant>,
    ) -> Result<u64, OutboundProbeError> {
        if original.cancelled.load(Ordering::Acquire) {
            return Err(cancelled_probe());
        }
        let Some((resolved, _plan)) = self.resolve_target_id(target_id) else {
            return Err(OutboundProbeError::new(
                "target_resolution_failed",
                "failed to resolve outbound probe target",
            ));
        };
        if matches!(resolved, ResolvedOutbound::Relay { .. }) {
            return Err(OutboundProbeError::new(
                "unsupported_target",
                "relay chain cannot be used as an outbound latency probe target",
            ));
        }
        let runtime = self.clone();
        let host = self.services.protocols().runtime_host();
        let config = self.services.snapshot().resource_config().clone();
        let now = tokio::time::Instant::now();
        let deadline = now + Duration::from_millis(self.probe_deadline().timeout_ms);
        let deadline = deadline_cap.map_or(deadline, |cap| cap.min(deadline));
        if deadline <= now {
            return Err(OutboundProbeError::new(
                "probe_timeout",
                "probe deadline elapsed",
            ));
        }
        let purpose = if intent == crate::runtime::tcp_dispatch::TcpDispatchIntent::PolicyProbe {
            zero_core::request::ServicePurpose::HealthProbe
        } else {
            zero_core::request::ServicePurpose::DiagnosticProbe
        };
        host.run_probe(
            &config,
            None,
            credit,
            purpose,
            deadline,
            move |call| async move {
                original.install(call.clone());
                // The original task must not retain the publication that now
                // observes that same task's Entry across its actual IO await.
                drop(original);
                call.check_open().map_err(|source| {
                    OutboundProbeError::from_engine(std::io::Error::other(source).into())
                })?;
                runtime
                    .probe_resolved_outbound(resolved, &request, intent, call)
                    .await
            },
        )
        .await
        .map_err(OutboundProbeError::from_probe_failure)?
    }

    async fn probe_resolved_outbound(
        &self,
        resolved: ResolvedOutbound<'static>,
        request: &OutboundProbeRequest,
        intent: crate::runtime::tcp_dispatch::TcpDispatchIntent,
        call: zero_runtime::ProbeCall,
    ) -> Result<u64, OutboundProbeError> {
        if matches!(resolved, ResolvedOutbound::Relay { .. }) {
            return Err(OutboundProbeError::new(
                "unsupported_target",
                "relay chain cannot be used as an outbound latency probe target",
            ));
        }

        let services = self.services.with_current_snapshot();
        let timeout_ms = self.probe_deadline().timeout_ms;
        match timeout_at(call.deadline(), async {
            let started_at = Instant::now();
            let session = Session::new(
                0,
                request.destination.address.clone(),
                request.destination.port,
                Network::Tcp,
                ProtocolType::UNKNOWN,
            );
            let outbound = crate::runtime::tcp_dispatch::dispatch_tcp_outbound(
                services.clone().with_service_invocation(
                    crate::component::direct_bridge::ServiceInvocation {
                        deadline: call.deadline(),
                        caller: Some(call),
                        purpose: if intent
                            == crate::runtime::tcp_dispatch::TcpDispatchIntent::PolicyProbe
                        {
                            zero_core::request::ServicePurpose::HealthProbe
                        } else {
                            zero_core::request::ServicePurpose::DiagnosticProbe
                        },
                    },
                ),
                &session,
                resolved,
                zero_engine::RouteMode::Auto,
                intent,
            )
            .await
            .map_err(|failure| failure.error)?;
            let result = extract_tcp_stream(outbound)?;
            let mut socket = result.upstream;
            socket
                .write_all(request.request.as_bytes())
                .await
                .map_err(EngineError::from)?;
            socket.flush().await.map_err(EngineError::from)?;

            let latency_ms = read_http_probe_response(&mut socket, started_at).await?;
            if intent == crate::runtime::tcp_dispatch::TcpDispatchIntent::PolicyProbe
                && !result.is_direct
            {
                self.services.engine().record_outbound_success_in_snapshot(
                    self.services.snapshot(),
                    &result.outbound_tag,
                );
            }
            Ok(latency_ms)
        })
        .await
        {
            Ok(result) => result.map_err(OutboundProbeError::from_engine),
            Err(_) => Err(OutboundProbeError::new(
                "probe_timeout",
                format!("outbound latency probe timed out after {timeout_ms} ms"),
            )),
        }
    }
}

async fn read_http_probe_response(
    socket: &mut (impl tokio::io::AsyncRead + Unpin),
    started_at: Instant,
) -> std::io::Result<u64> {
    use std::io::{Error, ErrorKind};

    let mut line = [0_u8; 1024];
    let mut used = socket.read(&mut line).await?;
    if used == 0 {
        return Err(Error::new(
            ErrorKind::UnexpectedEof,
            "outbound probe target closed without an HTTP response",
        ));
    }
    let latency_ms = started_at.elapsed().as_millis() as u64;
    let mut checked = 0;
    if line[0] == b'H' {
        loop {
            if let Some(end) = line[checked..used].iter().position(|&byte| byte == b'\n') {
                if is_http_status_line(&line[..checked + end + 1]) {
                    return Ok(latency_ms);
                }
                break;
            }
            if used == line.len() {
                break;
            }
            checked = used;
            let read = socket.read(&mut line[used..]).await?;
            if read == 0 {
                break;
            }
            used += read;
        }
    }
    Err(Error::new(
        ErrorKind::InvalidData,
        "outbound probe target did not return a valid HTTP status line",
    ))
}

fn is_http_status_line(line: &[u8]) -> bool {
    let Some(status) = line.strip_suffix(b"\r\n").and_then(|line| {
        line.strip_prefix(b"HTTP/1.1 ")
            .or_else(|| line.strip_prefix(b"HTTP/1.0 "))
    }) else {
        return false;
    };
    matches!(status, [b'1'..=b'5', b'0'..=b'9', b'0'..=b'9'])
        || matches!(status, [b'1'..=b'5', b'0'..=b'9', b'0'..=b'9', b' ', ..])
}
