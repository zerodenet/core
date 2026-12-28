//! Existing acknowledged command dispatch and response wire format.
use super::*;
pub(super) fn background(command: &CommandRequest) -> bool {
    matches!(
        command,
        CommandRequest::DiagnosticsProbeOutbound(_)
            | CommandRequest::DiagnosticsProbeTcpHalfClose(_)
            | CommandRequest::DiagnosticsProbeTarget(_)
            | CommandRequest::DiagnosticsDnsLookup(_)
            | CommandRequest::DiagnosticsDnsCache(_)
            | CommandRequest::DiagnosticsFakeipLookup(_)
            | CommandRequest::DiagnosticsTraceRoute(_)
            | CommandRequest::PolicyProbe(_)
            | CommandRequest::ProbesRun(_)
            | CommandRequest::ProbesSnapshot(_)
            | CommandRequest::EndpointDiagnose(_)
            | CommandRequest::ConfigValidate(_)
    )
}

pub(super) fn command_can_run_concurrently(command: &CommandRequest) -> bool {
    matches!(
        command,
        CommandRequest::DiagnosticsProbeOutbound(_)
            | CommandRequest::DiagnosticsProbeTcpHalfClose(_)
            | CommandRequest::ProbesRun(_)
            | CommandRequest::ProbesSnapshot(_)
            | CommandRequest::ProbesCancel(_)
    )
}

pub(super) fn execute_ipc_command(
    command_handle: ProxyHandle,
    command: CommandRequest,
) -> zero_platform_tokio::contract::BoxFuture<'static, zero_api::ApiResult<zero_api::CommandResponse>>
{
    // This same admitted command owns one bounded future, like the existing
    // CommandService entry. Do not propagate its complete probe/cleanup layout
    // into every generic connection writer and TaskLocal wrapper.
    Box::pin(async move {
        let command = match command {
            CommandRequest::DiagnosticsProbeOutbound(command) => {
                return command_handle
                    .execute_diagnostics_probe_outbound_command(command)
                    .await;
            }
            CommandRequest::DiagnosticsProbeTcpHalfClose(command) => {
                return command_handle
                    .execute_diagnostics_probe_tcp_half_close_command(command)
                    .await;
            }
            command => command,
        };
        // The service owns coordination and blocking execution. In particular,
        // endpoint controls and stats.reset must share config.apply's executor.
        command_handle.execute_acknowledged(command).await
    })
}

pub(super) async fn write_command_after_ack<W: tokio::io::AsyncWrite + Unpin>(
    writer: Arc<TokioMutex<BufWriter<W>>>,
    id: Option<serde_json::Value>,
    result: zero_api::ApiResult<zero_api::CommandResponse>,
    budget: &Arc<ControlBudget>,
    stop: &CancellationToken,
) -> io::Result<()> {
    // The result is known even when the original caller has gone away.
    timing::result(result.as_ref().is_ok_and(|reply| reply.accepted));
    // This helper receives the final operation result, never its pending future.
    match result {
        Ok(response) => {
            let response = ApiResponse::ok_with_id(id, response);
            frames::write_response_until(&writer, &response, budget, stop).await
        }
        Err(error) => {
            let response = super::super::owner::BorrowedErrorResponse::new(id.as_ref(), &error);
            frames::write_response_until(&writer, &response, budget, stop).await
        }
    }
}

#[cfg(test)]
pub(super) async fn write_command_result<W>(
    writer: Arc<TokioMutex<BufWriter<W>>>,
    id: Option<serde_json::Value>,
    result: zero_api::ApiResult<zero_api::CommandResponse>,
) -> io::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let budget = ControlBudget::new(ControlBudgetLimits::from_runtime(
        &zero_config::RuntimeOptionsConfig::default(),
    ));
    write_command_after_ack(writer, id, result, &budget, &CancellationToken::new()).await
}
