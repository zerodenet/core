use std::io;

use crate::runtime::tcp_ingress::TcpIngressRuntime;
use crate::transport::{extract_tcp_stream, TcpRouteResult};
use zero_core::Session;
use zero_engine::{EngineError, PassiveRelayOutcome};

use crate::runtime::passive_relay_health::classify_outbound_establishment_failure;

/// Execute the unified routing and outbound establishment pipeline.
///
/// Caller MUST call `prepare_session` before this to assign a session ID.
pub(crate) async fn dispatch_tcp(
    runtime: &TcpIngressRuntime,
    session: &mut Session,
    admitted: Option<crate::component::business_demand::AdmittedBusinessDemand>,
) -> Result<TcpRouteResult, EngineError> {
    let trace = runtime.route_trace(session).await;
    let action = trace.decision;
    let mut retained = Vec::new();
    let (resolved, passive_relay_selections) =
        runtime.resolve_outbound(&action, session, |selection, tag| {
            retained.push((tag.to_owned(), selection.clone()));
        })?;
    let business_admitted = admitted.is_some();
    let services = match admitted {
        Some(demand) => runtime
            .runtime_services()
            .with_admitted_business_identity(session, demand)?,
        None => runtime.runtime_services(),
    };
    // Bind this request's original admission and actual Source caller.
    // Concurrent MUX requests retain their own accepted child caller.
    let services = if business_admitted {
        services.with_accepted_caller(runtime.accepted_caller())?
    } else {
        services
    };
    #[cfg(feature = "raw-ip-runtime")]
    let services = services.with_caller_native(runtime.caller_native())?;
    let outbound = match super::dispatch_tcp_outbound(
        services,
        session,
        resolved,
        trace.route_mode,
        super::TcpDispatchIntent::Traffic,
    )
    .await
    {
        Ok(outbound) => outbound,
        Err(failure) => {
            let health_outcome =
                classify_outbound_establishment_failure(&failure.error, failure.network.as_deref());
            let context = crate::transport::establishment::establishment_failure(&failure.error);
            if let Some(context) = context {
                session.outbound_tag = context.tag.clone();
                runtime.set_session_outbound(session, context.endpoint.as_ref(), Vec::new(), None);
            }
            if let Some(network) = failure.network {
                runtime.record_session_network(session.id, *network);
            }
            runtime.record_passive_relay_outcome(
                &passive_relay_selections,
                session,
                health_outcome,
            );
            // A later outer fallback may own the final error. Keep its
            // attribution intact, as well as local admission and DNS errors.
            if health_outcome == PassiveRelayOutcome::Failure {
                if let Some((_, selection)) = retained
                    .into_iter()
                    .find(|(tag, _)| context.and_then(|failure| failure.tag.as_ref()) == Some(tag))
                {
                    return Err(EngineError::UrlTestRetainedDialFailed {
                        group: selection.policy_tag,
                        member: selection.member_tag,
                        source: Box::new(failure.error),
                    });
                }
            }
            return Err(EngineError::Io(io::Error::other(failure.error)));
        }
    };
    let mut result = extract_tcp_stream(outbound)?;
    result.route_action = action;
    result.passive_relay_selections = passive_relay_selections;
    Ok(result)
}
