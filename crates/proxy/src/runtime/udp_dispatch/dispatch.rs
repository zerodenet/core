use std::time::Instant;

use zero_core::{Network, Session};
use zero_engine::{EngineError, SessionOutcome};

use super::model::UdpFlowCancellation;
use super::{FlowStartResult, UdpDispatch};
use crate::logging::{log_session_failed, log_session_finished, session_failure_observation};
use crate::runtime::passive_relay_health::classify_relay_outcome;
use crate::runtime::pipe::UdpPipeInput;
use crate::runtime::udp_flow::rate_limit::UdpFlowRateLimiters;
use crate::runtime::udp_flow::sessions::PreparedUdpSession;
use crate::runtime::udp_flow::sessions::UdpFlowKey;

impl UdpDispatch {
    /// Dispatch a UDP packet: route, select outbound, send.
    ///
    /// If a flow already exists for `(target, port, client_session_id)`, forwards
    /// the payload. Otherwise creates a new session, routes through the engine,
    /// and dispatches to the resolved outbound.
    pub(crate) async fn dispatch(&mut self, input: UdpPipeInput<'_>) -> Result<u64, EngineError> {
        if let Some(flow) = self.flows.snapshot_borrowed(
            &input.target,
            input.port,
            input.client_session_id,
            input.peer_identity.as_deref(),
        ) {
            let stale_direct = flow.outbound.direct_policy().is_some_and(|policy| {
                !self
                    .runtime
                    .services()
                    .network()
                    .direct_policy_is_current(policy)
            });
            if stale_direct {
                // Re-route the same datagram after a policy reload. Keep other
                // tags' flow/socket mappings, and do not impose failure backoff.
                let error = EngineError::Io(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "direct UDP dial policy changed; rebuilding flow",
                ));
                self.fail_flow(&flow, Instant::now(), "udp_direct_policy_changed", &error);
                self.flow_start_backoff.clear(&flow.key);
            } else {
                self.forward_existing(&flow, input.payload).await?;
                return Ok(flow.session.id);
            }
        }

        let key = UdpFlowKey::new_with_metadata(
            &input.target,
            input.port,
            input.client_session_id,
            input.domain_memory.as_ref().map(|memory| &memory.source),
        )?
        .with_peer(input.peer_identity.clone());

        if let Some(retry_after) = self.flow_start_backoff.retry_after(&key, Instant::now()) {
            return Err(EngineError::AdmissionDenied {
                reason: format!(
                    "UDP flow is cooling down after an outbound failure; retry in {} ms",
                    retry_after.as_millis()
                ),
            });
        }
        // A new flow includes routing, DNS and all outbound preparation states.
        // Keep that state off the enclosing receive loop's stack; established
        // packets continue through the allocation-free forward path above.
        let result = Box::pin(self.start_new_routed_flow(input, key.clone())).await;
        match result {
            Ok(session_id) => {
                self.flow_start_backoff.clear(&key);
                Ok(session_id)
            }
            Err(error) => {
                if !crate::runtime::udp_flow::result::packet_rejected_before_submission(&error) {
                    self.flow_start_backoff.record_failure(key, Instant::now());
                }
                Err(error)
            }
        }
    }

    async fn start_new_routed_flow(
        &mut self,
        mut input: UdpPipeInput<'_>,
        ingress_key: UdpFlowKey,
    ) -> Result<u64, EngineError> {
        let runtime = self.runtime.with_current_snapshot();
        #[cfg(feature = "raw-ip-runtime")]
        let tun_remote = runtime.tun_remote(&input);
        let mut session = PreparedUdpSession::new(
            Session::new(0, input.target, input.port, Network::Udp, input.protocol),
            input.domain_memory.take(),
        )?;
        #[cfg(feature = "raw-ip-runtime")]
        if cfg!(target_os = "android") {
            session.android_tun_remote = tun_remote;
        }
        session.inbound_peer_identity = input.peer_identity.clone();
        session.route_target = input.route_target;
        session.skip_fake_ip_restore = input.skip_fake_ip_restore;
        session.original_target = input.sniffed_original_target;
        if session.original_target.is_some() {
            session.target_host_source = input.sniffed_host_source;
        }
        if input.sniffed_host_source == Some(zero_core::TargetHostSource::QuicSni) {
            session.sniffed_sni(true)?;
            session.sniffed_protocol = Some("quic");
        }
        session.transparent_target = input.transparent_target;
        if let Some(original_target) = input.transparent_original_target {
            session.transparent_original(original_target)?;
            session.target_host_source = input.transparent_host_source;
            if input.transparent_host_source == Some(zero_core::TargetHostSource::QuicSni) {
                session.sniffed_sni(false)?;
                session.sniffed_protocol = Some("quic");
            }
        }
        if let Some(auth) = input.auth {
            session.apply_auth(auth.clone());
        }
        if let Some(source_addr) = input.source_addr {
            session.source_ip = Some(match source_addr.ip() {
                std::net::IpAddr::V4(ip) => zero_core::Address::Ipv4(ip.octets()),
                std::net::IpAddr::V6(ip) => zero_core::Address::Ipv6(ip.octets()),
            });
            session.source_port = Some(source_addr.port());
        }
        let started_at = Instant::now();
        let target_resolution = runtime.resolve_fake_ip_target(&mut session).await;
        let admission = runtime
            .prepare_udp_session_with_cached_process(
                &mut session,
                &self.inbound_tag,
                &mut self.source_process,
            )
            .await?;
        let mut session_handle = runtime.track_session(session.id);
        let runtime = runtime.with_admission(&session, admission)?;
        let execution = runtime
            .runtime_services()
            .datagram_execution(&self.inbound_tag, &session)?;
        session.retain_invocation(&execution)?;
        if let Err(error) = target_resolution {
            crate::runtime::target::finish_target_recovery_failure(
                &mut session_handle,
                &session,
                started_at,
                &error,
            );
            return Err(error);
        }
        let rate_limiters = UdpFlowRateLimiters::new(runtime.traffic_rate_limiters(&session));
        let cancellation_rate_limiters = rate_limiters.clone();
        let cancel_tx = self.cancel_tx.clone();
        let cancelled_session_id = session.id;
        let close_association = session
            .auth
            .as_ref()
            .is_some_and(|auth| auth.principal_key.is_some());
        session_handle.register_cancellation(move || {
            cancellation_rate_limiters.cancel();
            let _ = cancel_tx.send(UdpFlowCancellation::new(
                cancelled_session_id,
                close_association,
            ));
        });
        if !rate_limiters.throttle_upload(input.payload.len()).await {
            let reason = session_handle
                .cancellation_reason()
                .unwrap_or_else(|| "cancelled".to_owned());
            let _ =
                session_handle.finish_with_reason(SessionOutcome::Cancelled, Some(reason.clone()));
            return Err(EngineError::Io(std::io::Error::other(format!(
                "UDP flow cancelled while upload was rate limited: {reason}"
            ))));
        }
        runtime
            .services()
            .record_session_inbound_rx(session.id, input.payload.len() as u64);

        let trace = runtime.route_trace(&session).await;
        let action = trace.decision;
        let (resolved, passive_relay_selections) = match runtime.resolve_outbound(&action, &session)
        {
            Ok(resolved) => resolved,
            Err(error) => {
                let record = session_handle.finish_with_failure(
                    "upstream_error",
                    session_failure_observation("resolve_outbound", &error, None),
                );
                log_session_failed(
                    &session,
                    record.as_ref(),
                    "resolve_outbound",
                    started_at.elapsed(),
                    &error,
                    None,
                );
                return Err(error);
            }
        };
        runtime.log_session_accepted(&session, &action);

        if let Some(association_id) = input.client_session_id {
            self.direct_socket
                .isolate_association(session.id, association_id);
        }
        match runtime
            .start_udp_resolved_outbound(self, &session, resolved, input.payload, trace.route_mode)
            .await
        {
            Ok(FlowStartResult::Flow { outbound, tx_bytes }) => {
                if outbound.direct_target_addr().is_none() {
                    self.direct_socket.retire_session(session.id);
                }
                let session_id = session.id;
                session.outbound_tag = Some(outbound.tag().to_owned());
                let remote = outbound.observed_remote();
                runtime.set_session_outbound(&session, remote.as_ref());
                self.flows.insert(
                    ingress_key,
                    session.into_stored(),
                    session_handle,
                    *outbound,
                    passive_relay_selections.clone(),
                    rate_limiters,
                );
                runtime
                    .services()
                    .record_session_outbound_tx(session_id, tx_bytes);
                Ok(session_id)
            }
            Ok(FlowStartResult::Blocked { tag }) => {
                self.direct_socket.retire_session(session.id);
                session.outbound_tag = Some(tag);
                runtime.set_session_outbound(&session, None);
                if let Some(record) = session_handle.finish(SessionOutcome::Blocked) {
                    log_session_finished(&record, None);
                }
                Ok(session.id)
            }
            Err(failure) => {
                self.direct_socket.retire_session(session.id);
                let stage = failure.stage;
                let upstream = failure
                    .upstream
                    .as_ref()
                    .map(|(server, port)| (server.as_str(), *port));
                let record = session_handle.finish_with_failure(
                    "upstream_error",
                    session_failure_observation(stage, &failure.error, upstream),
                );
                log_session_failed(
                    &session,
                    record.as_ref(),
                    stage,
                    started_at.elapsed(),
                    &failure.error,
                    upstream,
                );
                if let Some(record) = record.as_ref() {
                    runtime.record_passive_relay_outcome(
                        &passive_relay_selections,
                        &session,
                        classify_relay_outcome(record, Some(&failure.error)),
                    );
                }
                Err(failure.error)
            }
        }
    }
}

#[cfg(test)]
mod tests;
