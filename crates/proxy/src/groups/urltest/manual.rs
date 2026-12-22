use super::UrlTestRuntime;
use crate::runtime::{outbound_probe::OutboundProbeRequest, tcp_dispatch::TcpDispatchIntent};
use std::{collections::HashSet, time::Duration};
use zero_api::{command::ProbeRun, ApiError, ApiErrorCode, ApiResult, CommandResponse};
use zero_engine::shared_probe::ProbeTask;
use zero_platform_tokio::contract::CancellationToken;

impl UrlTestRuntime {
    pub(crate) async fn run_shared(&self, cmd: ProbeRun) -> ApiResult<CommandResponse> {
        let invalid = |s| ApiError::new(ApiErrorCode::InvalidArgument, s);
        let engine = self.services.engine();
        let snapshot = self.services.snapshot();
        let egress = self.services.upstream().egress_control();
        let network = egress.generation();
        let url = cmd
            .url
            .as_deref()
            .unwrap_or_else(|| snapshot.config().runtime.effective_latency_test_url());
        if cmd.target_tags.is_empty()
            || cmd.target_tags.len() > 1024
            || url.len() > 4096
            || url.chars().any(char::is_control)
            || cmd
                .timeout_ms
                .is_some_and(|ms| !(1..=600_000).contains(&ms))
        {
            return Err(invalid("invalid target count, timeout or probe URL"));
        }
        let probe =
            OutboundProbeRequest::parse(url).map_err(|_| invalid("invalid HTTP probe URL"))?;
        let mut seen = HashSet::new();
        let mut paths = Vec::new();
        for tag in &cmd.target_tags {
            let path = snapshot
                .plan()
                .target_id(tag)
                .and_then(|id| snapshot.probe_path(id))
                .ok_or_else(|| invalid("unknown probe target"))?;
            if seen.insert(path.target) {
                paths.push(path);
            }
        }
        let id = engine.operation_id(cmd.operation_id.as_deref());
        let stop = CancellationToken::new();
        let cancel = stop.clone();
        let mut batch = engine
            .begin_probes(
                snapshot,
                network,
                url,
                ProbeTask {
                    id,
                    source: if paths.len() == 1 { "single" } else { "batch" },
                    total: paths.len(),
                    cancel: Some(Box::new(move || {
                        cancel.cancel();
                    })),
                },
            )
            .map_err(invalid)?;
        batch.include_missing_current(&mut paths);
        let caller = zero_runtime::ApplyObservation::caller_stop().unwrap_or_default();
        let timeout = tokio::time::sleep(Duration::from_millis(cmd.timeout_ms.unwrap_or(600_000)));
        let status = {
            let work = self.measure_members(
                &paths,
                &probe,
                TcpDispatchIntent::SharedProbe,
                &stop,
                &mut batch,
            );
            tokio::pin!(work);
            let reason = tokio::select! {biased;
                _=stop.cancelled()=>"cancelled",
                _=caller.cancelled()=>"cancelled",
                _=timeout=>"timed_out",
                results=&mut work=>if results.len()==paths.len() {"completed"}else{"superseded"},
            };
            if matches!(reason, "cancelled" | "timed_out") {
                stop.cancel();
                // The caller no longer contributes measurements. Keep polling
                // the original owner through its close receipt.
                work.await;
            }
            reason
        };
        if network != egress.generation()
            || !engine.runtime_snapshot().same_committed_baseline(snapshot)
        {
            batch.discard();
            return Err(invalid("probe generation changed"));
        }
        let mut data = batch
            .finish(status, None)
            .ok_or_else(|| invalid("probe generation changed"))?;
        data["core_instance_id"] = serde_json::json!(engine.core_instance_id());
        data["network_generation"] = serde_json::json!(network);
        Ok(CommandResponse {
            accepted: true,
            result: Some(data),
        })
    }
}
