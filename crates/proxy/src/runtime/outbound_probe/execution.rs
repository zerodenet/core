//! Accepted diagnostic work on the actual host's original Direct Scope.
use super::*;
use crate::transport::extract_tcp_stream;
use std::time::{Duration, Instant};
use tokio::time::timeout_at;
use zero_core::{Network, ProtocolType, Session};
impl OutboundProbeRuntime {
    pub(super) async fn run_accepted_probe(
        &self,
        target_id: TargetId,
        request: OutboundProbeRequest,
        intent: crate::runtime::tcp_dispatch::TcpDispatchIntent,
        credit: zero_runtime::ProbeAdmission,
        original: Arc<ProbeOriginal>,
        deadline_cap: Option<tokio::time::Instant>,
    ) -> Result<ProbeMeasurement, OutboundProbeError> {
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
        let timeout_ms = deadline.duration_since(now).as_millis();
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
                    .probe_resolved_outbound(resolved, &request, intent, call, timeout_ms)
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
        timeout_ms: u128,
    ) -> Result<ProbeMeasurement, OutboundProbeError> {
        if matches!(resolved, ResolvedOutbound::Relay { .. }) {
            return Err(OutboundProbeError::new(
                "unsupported_target",
                "relay chain cannot be used as an outbound latency probe target",
            ));
        }

        let services = self.services.with_current_snapshot();
        // Copy the accepted call's deadline before its publication moves into
        // the invocation; the HTTP phase still races that same deadline.
        let deadline = call.deadline();
        // Opt-in timing semantics. The default keeps the historical single
        // end-to-end measurement and its exact deadline cost.
        let mode = services.snapshot().config().runtime.latency_test_mode;
        let in_http_phase = AtomicBool::new(false);
        let outcome = timeout_at(deadline, async {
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
                        deadline,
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
            .map_err(|failure| OutboundProbeError::from_engine(failure.error))?;
            let result = extract_tcp_stream(outbound).map_err(OutboundProbeError::from_engine)?;
            let mut socket = result.upstream;
            // Everything up to here resolved the node and completed the actual
            // carrier/protocol handshake on the accepted call.
            let transport_setup_ms = started_at.elapsed().as_millis() as u64;
            in_http_phase.store(true, Ordering::Release);
            let (cold_latency_ms, unified_latency_ms) =
                http::exchange(&mut socket, request, mode, started_at, deadline)
                    .await
                    .map_err(OutboundProbeError::from_http_exchange)?;
            if intent == crate::runtime::tcp_dispatch::TcpDispatchIntent::PolicyProbe
                && !result.is_direct
            {
                self.services.engine().record_outbound_success_in_snapshot(
                    self.services.snapshot(),
                    &result.outbound_tag,
                );
            }
            Ok(ProbeMeasurement {
                admission_wait_ms: 0,
                transport_setup_ms,
                cold_latency_ms,
                unified_latency_ms,
            })
        })
        .await;
        match outcome {
            Ok(result) => result,
            // The deadline is the same for both phases; report the phase that
            // was actually pending so the sanitized failure stage stays true.
            Err(_) => {
                if in_http_phase.load(Ordering::Acquire) {
                    Err(OutboundProbeError::http_timeout(timeout_ms))
                } else {
                    Err(OutboundProbeError::new(
                        "probe_timeout",
                        format!("outbound latency probe timed out after {timeout_ms} ms"),
                    ))
                }
            }
        }
    }
}
