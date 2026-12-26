use std::time::Instant;

use zero_core::Session;
use zero_engine::{EngineError, SessionOutcome};

use super::super::contract::{InboundProtocol, TcpRelayActivity};
use super::super::runtime::TcpIngressRuntime;
use super::result::{
    finish_blocked, finish_relay_failure, finish_relay_idle_timeout, finish_relay_success,
    finish_route_or_establish_failure,
};
use crate::runtime::pipe::{KernelPipe, TcpPipe, TcpPipeInput};
use crate::transport::is_block_error;

#[cfg(any(test, feature = "raw-ip-runtime"))]
pub(crate) async fn serve_inbound<P: InboundProtocol>(
    runtime: &TcpIngressRuntime,
    session: Session,
    client: P::ClientStream,
    protocol: &P,
) -> Result<(), EngineError> {
    serve_with_identity(runtime, session, client, protocol, None).await
}

pub(crate) async fn serve_with_identity<P: InboundProtocol>(
    runtime: &TcpIngressRuntime,
    session: Session,
    client: P::ClientStream,
    protocol: &P,
    identity: Option<&zero_engine::SessionIdentity>,
) -> Result<(), EngineError> {
    // One allocation per accepted flow keeps the complete route/establish/relay
    // state out of every enclosing protocol listener and receive-loop future.
    Box::pin(serve_with_identity_inner(
        runtime, session, client, protocol, identity,
    ))
    .await
}

async fn serve_with_identity_inner<P: InboundProtocol>(
    runtime: &TcpIngressRuntime,
    session: Session,
    client: P::ClientStream,
    protocol: &P,
    identity: Option<&zero_engine::SessionIdentity>,
) -> Result<(), EngineError> {
    let mut session = session;
    let mut client = client;
    let started_at = Instant::now();

    let target_resolution = runtime.resolve_fake_ip_target(&mut session).await;
    if target_resolution.is_ok() {
        runtime.apply_url_rewrite(&mut session);
    }
    runtime.apply_kernel_rate_limits(&mut session);
    let admission = match runtime
        .prepare_session_with_ticket(&mut session, identity)
        .await
    {
        Ok(admission) => admission,
        Err(error) => {
            // The request was parsed, but did not reach upstream selection.
            // Report the rejection on the wire and retain the admission error.
            let _ = protocol.send_upstream_failure(&mut client).await;
            return Err(error);
        }
    };
    let traffic_rate_limiters = runtime.traffic_rate_limiters(&session);

    let mut handle = runtime.track_session(session.id);
    if let Err(error) = target_resolution {
        let _ = protocol.send_upstream_failure(&mut client).await;
        crate::runtime::target::finish_target_recovery_failure(
            &mut handle,
            &session,
            started_at,
            &error,
        );
        return Err(error);
    }
    let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel();
    handle.register_cancellation(move || {
        let _ = cancel_tx.send(());
    });
    let demand = crate::component::business_demand::AdmittedBusinessDemand::new(
        runtime.runtime_services().engine(),
        zero_core::component::SessionId(session.id),
        admission,
    )?;
    let mut pipe = TcpPipe::new(runtime);
    let dispatch_result = tokio::select! {
        // A requested cancellation wins over a simultaneously ready I/O error.
        biased;
        _ = &mut cancel_rx => {
            let reason = handle.cancellation_reason().unwrap_or_else(|| "cancelled".to_owned());
            let _ = handle.finish_with_reason(SessionOutcome::Cancelled, Some(reason));
            return Ok(());
        }
        result = pipe.dispatch(TcpPipeInput { session: &mut session, admitted: Some(demand) }) => result,
    };

    match dispatch_result {
        Ok(result) => {
            runtime.log_session_accepted(&session, &result.route_action);

            session.outbound_tag = Some(result.outbound_tag.clone());
            runtime.set_session_outbound(
                &session,
                result.upstream_endpoint.as_ref(),
                result.relay_chain.clone(),
                result.network,
            );

            let outcome = if result.is_direct {
                SessionOutcome::DirectRelayed
            } else {
                SessionOutcome::ChainedRelayed
            };
            let upstream_endpoint = result.upstream_endpoint;
            let passive_relay_selections = result.passive_relay_selections;

            if let Err(error) = protocol.send_ok(&mut client).await {
                let error = EngineError::Io(crate::transport::attributed_error(
                    crate::transport::TransportFailureOrigin::Client,
                    "client acceptance response failed",
                    std::io::Error::other(error),
                ));
                if let Some(record) = finish_relay_failure(
                    &mut handle,
                    &session,
                    started_at,
                    &error,
                    upstream_endpoint.as_ref(),
                ) {
                    runtime.record_completed_relay(
                        &passive_relay_selections,
                        &session,
                        &record,
                        Some(&error),
                    );
                }
                return Err(error);
            }

            let idle_timeout = runtime.idle_timeout();
            let activity = TcpRelayActivity::new();
            let relay_result = tokio::select! {
                // A requested cancellation wins over a simultaneously ready I/O error.
                biased;
                _ = &mut cancel_rx => {
                    let reason = handle.cancellation_reason().unwrap_or_else(|| "cancelled".to_owned());
                    let _ = handle.finish_with_reason(SessionOutcome::Cancelled, Some(reason));
                    return Ok(());
                }
                result = protocol.relay(
                    client,
                    result.upstream,
                    runtime.runtime_services(),
                    session.id,
                    traffic_rate_limiters,
                    activity.clone(),
                ) => Some(result),
                _ = activity.wait_for_idle(idle_timeout) => None,
            };

            match relay_result {
                Some(Ok(())) => {
                    if let Some(record) =
                        finish_relay_success(&mut handle, outcome, upstream_endpoint.as_ref())
                    {
                        runtime.record_completed_relay(
                            &passive_relay_selections,
                            &session,
                            &record,
                            None,
                        );
                    }
                    Ok(())
                }
                Some(Err(error)) => {
                    if let Some(record) = finish_relay_failure(
                        &mut handle,
                        &session,
                        started_at,
                        &error,
                        upstream_endpoint.as_ref(),
                    ) {
                        runtime.record_completed_relay(
                            &passive_relay_selections,
                            &session,
                            &record,
                            Some(&error),
                        );
                    }
                    Err(error)
                }
                None => {
                    if let Some(record) =
                        finish_relay_idle_timeout(&mut handle, outcome, upstream_endpoint.as_ref())
                    {
                        runtime.record_completed_relay(
                            &passive_relay_selections,
                            &session,
                            &record,
                            None,
                        );
                    }
                    Ok(())
                }
            }
        }
        Err(error) if is_block_error(&error) => {
            let _ = protocol.send_blocked(&mut client).await;
            finish_blocked(&mut handle);
            Ok(())
        }
        Err(error) => {
            let _ = protocol.send_upstream_failure(&mut client).await;
            finish_route_or_establish_failure(&mut handle, &session, started_at, &error);
            Err(error)
        }
    }
}
