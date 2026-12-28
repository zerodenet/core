use super::*;
use crate::runtime::outbound_probe::TCP_HALF_CLOSE_PROTOCOL;

pub(in crate::runtime::handle::command) fn execute_diagnostics_probe_tcp_half_close(
    handle: &ProxyHandle,
    cmd: &zero_api::command::DiagnosticsProbeTcpHalfCloseCommand,
) -> zero_api::ApiResult<zero_api::CommandResponse> {
    let handle = handle.clone();
    let cmd = cmd.clone();
    with_current_runtime(
        "no tokio runtime available for probe_tcp_half_close command",
        |rt| rt.block_on(handle.execute_diagnostics_probe_tcp_half_close_command(cmd)),
    )
}

impl ProxyHandle {
    pub(super) async fn execute_started_tcp_half_close_probe(
        &self,
        cmd: zero_api::command::DiagnosticsProbeTcpHalfCloseCommand,
        stop: Option<zero_platform_tokio::contract::CancellationToken>,
    ) -> zero_api::ApiResult<zero_api::CommandResponse> {
        let proxy = self.proxy.clone();
        let target_tag = cmd.target_tag.clone();
        let snapshot = proxy.engine().runtime_snapshot();
        let core_instance_id = proxy.engine().core_instance_id().to_owned();
        let operation_id = proxy.engine().operation_id(cmd.operation_id.as_deref());
        let services = proxy.tcp_runtime_services_for_snapshot(snapshot);
        let probe_runtime = OutboundProbeRuntime::new(services);
        let deadline = probe_runtime.probe_deadline();
        let timeout_ms = deadline.timeout_ms;
        let dns_budget_ms = deadline.dns_budget_ms;
        let transport_budget_ms = deadline.transport_budget_ms;
        let deadline_capped = deadline.capped;

        let started_at_unix_ms = unix_timestamp_ms();
        let started = std::time::Instant::now();
        info!(
            source = "core",
            method = "diagnostics.probe_tcp_half_close",
            operation_kind = "diagnostic_tcp_half_close",
            phase = "started",
            operation_id,
            core_instance_id,
            target_tag,
            started_at_unix_ms,
            timeout_ms,
            dns_budget_ms,
            transport_budget_ms,
            deadline_capped,
            "TCP half-close diagnostic probe started"
        );

        let report = probe_runtime
            .probe_tcp_half_close(&target_tag, stop.as_ref())
            .await;

        let completed_at_unix_ms = unix_timestamp_ms();
        let duration_ms = started.elapsed().as_millis() as u64;
        info!(
            source = "core",
            method = "diagnostics.probe_tcp_half_close",
            operation_kind = "diagnostic_tcp_half_close",
            phase = "completed",
            operation_id,
            core_instance_id,
            target_tag,
            actual_outbound_tag = report.actual_outbound_tag.as_deref().unwrap_or(""),
            probe_target = report.probe_target.as_deref().unwrap_or(""),
            verdict = report.verdict,
            terminal_status = report.terminal_status,
            failure_stage = report.failure_stage.unwrap_or(""),
            error_code = report.error_code.unwrap_or(""),
            affects_policy_selection = false,
            affects_outbound_health = false,
            bypasses_outbound_health_quarantine = true,
            started_at_unix_ms,
            completed_at_unix_ms,
            duration_ms,
            timeout_ms,
            dns_budget_ms,
            transport_budget_ms,
            deadline_capped,
            "TCP half-close diagnostic probe completed"
        );

        Ok(zero_api::CommandResponse {
            accepted: true,
            result: Some(serde_json::json!({
                "operation_id": operation_id,
                "core_instance_id": core_instance_id,
                "operation_kind": "diagnostic_tcp_half_close",
                "protocol": TCP_HALF_CLOSE_PROTOCOL,
                "target_tag": target_tag,
                "actual_outbound_tag": report.actual_outbound_tag,
                "probe_target": report.probe_target,
                "verdict": report.verdict,
                "terminal_status": report.terminal_status,
                "failure_stage": report.failure_stage,
                "error_code": report.error_code,
                "reason": report.reason,
                "control": {
                    "status": report.control.status,
                    "latency_ms": report.control.latency_ms,
                    "bytes_sent": report.control.bytes_sent,
                    "bytes_received": report.control.bytes_received,
                    "stage": report.control.stage,
                    "error_code": report.control.error_code,
                    "reason": report.control.reason,
                },
                "half_close": {
                    "status": report.half_close.status,
                    "latency_ms": report.half_close.latency_ms,
                    "bytes_sent": report.half_close.bytes_sent,
                    "bytes_received": report.half_close.bytes_received,
                    "early_response_detected": report.half_close.early_response_detected,
                    "eof_before_response": report.half_close.eof_before_response,
                    "timed_out": report.half_close.timed_out,
                    "stage": report.half_close.stage,
                    "error_code": report.half_close.error_code,
                    "reason": report.half_close.reason,
                },
                "affects_policy_selection": false,
                "affects_outbound_health": false,
                "bypasses_outbound_health_quarantine": true,
                "timeout_ms": timeout_ms,
                "dns_budget_ms": dns_budget_ms,
                "transport_budget_ms": transport_budget_ms,
                "deadline_capped": deadline_capped,
                "started_at_unix_ms": started_at_unix_ms,
                "completed_at_unix_ms": completed_at_unix_ms,
                "duration_ms": duration_ms,
            })),
        })
    }
}
