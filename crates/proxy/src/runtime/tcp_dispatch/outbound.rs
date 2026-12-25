use std::future::Future;
use std::sync::{Arc, Mutex};

use zero_core::Session;
use zero_engine::{ResolvedOutbound, RouteMode};

use crate::inventory::PreparedTcpOutbound;
use crate::protocol_registry::TcpRuntimeServices;
use crate::runtime::handle::detour::record_non_fallback_detour_failure;
use crate::runtime::handle::OutboundTcpConnectError;
use crate::transport::{EstablishedTcpOutbound, TcpOutboundFailure};

use super::{candidate::dispatch_prepared_tcp_candidate, TcpDispatchIntent};

pub(crate) type NonFallbackFailureSlot = Arc<Mutex<Option<OutboundTcpConnectError>>>;

pub(crate) fn dispatch_tcp_outbound<'a>(
    services: TcpRuntimeServices,
    session: &'a Session,
    resolved: ResolvedOutbound<'static>,
    mode: RouteMode,
    intent: TcpDispatchIntent,
) -> impl Future<Output = Result<EstablishedTcpOutbound, TcpOutboundFailure>> + 'a {
    dispatch_tcp_outbound_with_recorder(services, session, resolved, mode, intent, None)
}

pub(crate) async fn dispatch_tcp_outbound_with_recorder(
    services: TcpRuntimeServices,
    session: &Session,
    resolved: ResolvedOutbound<'static>,
    mode: RouteMode,
    intent: TcpDispatchIntent,
    non_fallback_failure: Option<NonFallbackFailureSlot>,
) -> Result<EstablishedTcpOutbound, TcpOutboundFailure> {
    let services = if intent == TcpDispatchIntent::Traffic {
        services
            .with_business_identity(session)
            .map_err(|error| TcpOutboundFailure {
                stage: "request_identity",
                error,
                upstream_endpoint: None,
                network: None,
            })?
    } else {
        services
    };
    let prepared = services.prepare_tcp_outbound(&resolved, mode)?;
    let operation = Box::pin(execute_prepared_tcp_outbound(
        services.execution(),
        session,
        prepared,
        intent,
        non_fallback_failure,
    ));
    services
        .protocols()
        .drive_component_supervision(operation)
        .await
}

async fn execute_prepared_tcp_outbound(
    services: crate::protocol_registry::TcpExecutionServices,
    session: &Session,
    prepared: PreparedTcpOutbound,
    intent: TcpDispatchIntent,
    non_fallback_failure: Option<NonFallbackFailureSlot>,
) -> Result<EstablishedTcpOutbound, TcpOutboundFailure> {
    match prepared {
        PreparedTcpOutbound::NativeRelay(prepared) => {
            crate::component::stream_bridge::connect_relay(
                &services,
                session,
                prepared,
                intent == TcpDispatchIntent::Traffic,
            )
            .await
        }
        PreparedTcpOutbound::Single(prepared) => {
            dispatch_prepared_tcp_candidate(services, session, prepared, intent).await
        }
        PreparedTcpOutbound::Fallback(candidates) => {
            let mut last_failure = None;

            for prepared in candidates {
                match dispatch_prepared_tcp_candidate(services.clone(), session, prepared, intent)
                    .await
                {
                    Ok(outbound) => return Ok(outbound),
                    Err(failure) => {
                        if let Some(slot) = non_fallback_failure.as_ref() {
                            record_non_fallback_detour_failure(slot, &failure);
                        }
                        if crate::transport::channel_failure(&failure.error)
                            .is_some_and(|error| !error.retry_permitted())
                        {
                            return Err(failure);
                        }
                        last_failure = Some(failure);
                    }
                }
            }

            Err(last_failure
                .expect("validated fallback groups always have at least one prepared candidate"))
        }
    }
}
