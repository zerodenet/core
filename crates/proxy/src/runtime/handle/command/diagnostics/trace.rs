use super::*;
pub(in crate::runtime::handle::command) fn execute_diagnostics_trace_route(
    handle: &ProxyHandle,
    cmd: &zero_api::DiagnosticsTraceRouteCommand,
) -> zero_api::ApiResult<zero_api::CommandResponse> {
    with_current_runtime("no tokio runtime available for trace_route command", |rt| {
        rt.block_on(trace(handle.clone(), cmd.clone()))
    })
}
pub(super) fn trace(
    handle: ProxyHandle,
    cmd: zero_api::DiagnosticsTraceRouteCommand,
) -> zero_platform_tokio::contract::BoxFuture<'static, zero_api::ApiResult<zero_api::CommandResponse>>
{
    Box::pin(async move {
        let parsed = zero_engine::ParsedTraceRoute::parse(&cmd).map_err(|message| {
            zero_api::ApiError::new(zero_api::ApiErrorCode::InvalidArgument, message)
        })?;
        let proxy = handle.proxy.clone();
        let actual = proxy.clone();
        proxy
            .with_diagnostic_service(async move {
                let proxy = actual;
                let services = proxy.tcp_runtime_services();
                let trace = resolution::settled(
                    &proxy.resolver,
                    route_trace_for_parsed(&services, &parsed),
                )
                .await
                .map_err(|source| {
                    zero_api::ApiError::new(zero_api::ApiErrorCode::Internal, source.to_string())
                })?;

                Ok(zero_api::CommandResponse {
                    accepted: true,
                    result: Some(parsed.format_response(trace)),
                })
            })
            .await
            .map_err(|source| {
                zero_api::ApiError::new(zero_api::ApiErrorCode::Internal, source.to_string())
            })?
    })
}
