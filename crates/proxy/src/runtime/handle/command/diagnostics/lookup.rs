use super::*;

pub(in crate::runtime::handle::command) fn execute_diagnostics_dns_lookup(
    handle: &ProxyHandle,
    cmd: &zero_api::DiagnosticsDnsLookupCommand,
) -> zero_api::ApiResult<zero_api::CommandResponse> {
    with_current_runtime("no tokio runtime available for dns_lookup command", |rt| {
        rt.block_on(lookup(handle.clone(), cmd.clone()))
    })
}

fn map_record_type(
    record_type: Option<zero_api::DnsLookupRecordType>,
) -> Option<zero_dns::DnsLookupRecordType> {
    record_type.map(|kind| match kind {
        zero_api::DnsLookupRecordType::A => zero_dns::DnsLookupRecordType::A,
        zero_api::DnsLookupRecordType::Aaaa => zero_dns::DnsLookupRecordType::Aaaa,
        zero_api::DnsLookupRecordType::Both => zero_dns::DnsLookupRecordType::Both,
    })
}

pub(super) fn lookup(
    handle: ProxyHandle,
    cmd: zero_api::DiagnosticsDnsLookupCommand,
) -> zero_platform_tokio::contract::BoxFuture<'static, zero_api::ApiResult<zero_api::CommandResponse>>
{
    Box::pin(async move {
        let proxy = handle.proxy.clone();
        let hostname = cmd.hostname.clone();
        let record_type = map_record_type(cmd.record_type);

        let actual = proxy.clone();
        proxy
            .with_diagnostic_service(async move {
                let proxy = actual;
                let trace = resolution::settled(
                    &proxy.resolver,
                    proxy
                        .resolver
                        .resolve_traced(&hostname, DnsQueryRole::Default, record_type),
                )
                .await
                .and_then(|result| result)
                .map_err(|error| {
                    let code = if error.kind() == std::io::ErrorKind::InvalidInput {
                        zero_api::ApiErrorCode::InvalidArgument
                    } else {
                        zero_api::ApiErrorCode::Internal
                    };
                    zero_api::ApiError::new(
                        code,
                        format!("failed to resolve `{hostname}`: {error}"),
                    )
                })?;

                let addresses = trace
                    .resolved_addresses
                    .into_iter()
                    .map(ip_address_string)
                    .collect::<Vec<_>>();
                let count = addresses.len();
                let terminal_status = if trace.error.is_none() {
                    "succeeded"
                } else {
                    "failed"
                };
                let attempts = trace
                    .attempts
                    .into_iter()
                    .map(|attempt| {
                        serde_json::json!({
                            "role": attempt.role.as_str(),
                            "record_type": attempt.query_type,
                            "server_tag": attempt.server_tag,
                            "transport": attempt.transport,
                            "server_endpoints": attempt.server_endpoints,
                            "outbound": attempt.outbound,
                            "success": attempt.success,
                            "failure_reason": attempt.failure_reason,
                        })
                    })
                    .collect::<Vec<_>>();
                Ok(zero_api::CommandResponse {
                    accepted: true,
                    result: Some(serde_json::json!({
                        "hostname": trace.hostname,
                        "query_role": trace.query_role.as_str(),
                        "record_type": trace.record_type.map(zero_dns::DnsLookupRecordType::as_str),
                        "terminal_status": terminal_status,
                        "resolved_addresses": addresses,
                        "count": count,
                        "cache_hit": trace.cache_hit,
                        "selection_source": trace.selection_source.as_str(),
                        "matched_dispatch_index": trace.matched_dispatch_index,
                        "selected_server": trace.selected_server,
                        "effective_outbound": trace.effective_outbound,
                        "fallback_used": trace.fallback_used,
                        "attempts": attempts,
                        "error_code": trace.error_code,
                        "error": trace.error,
                    })),
                })
            })
            .await
            .map_err(|source| {
                zero_api::ApiError::new(zero_api::ApiErrorCode::Internal, source.to_string())
            })?
    })
}
