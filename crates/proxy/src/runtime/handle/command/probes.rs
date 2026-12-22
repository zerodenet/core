use super::super::ProxyHandle;
use zero_api::{
    command::{ProbeRun, ProbeSnapshot},
    ApiError, ApiErrorCode, ApiResult, CommandResponse,
};

impl ProxyHandle {
    pub(super) async fn run_probes(&self, cmd: ProbeRun) -> ApiResult<CommandResponse> {
        let runtime = crate::groups::UrlTestRuntime::new(self.proxy.tcp_runtime_services());
        self.proxy
            .with_diagnostic_service(async move { runtime.run_shared(cmd).await })
            .await
            .map_err(|e| ApiError::new(ApiErrorCode::Internal, e.to_string()))?
    }

    pub(super) fn probe_snapshot(&self, request: &ProbeSnapshot) -> ApiResult<CommandResponse> {
        if request.target_tags.len() > if request.history { 32 } else { 1024 } {
            return Err(ApiError::new(
                ApiErrorCode::InvalidArgument,
                "too many snapshot targets",
            ));
        }
        let engine = self.proxy.engine();
        let snapshot = engine.runtime_snapshot();
        let url = request
            .url
            .as_deref()
            .unwrap_or_else(|| snapshot.config().runtime.effective_latency_test_url());
        let data = engine.probe_snapshot(
            &snapshot,
            self.proxy.egress_interface.generation(),
            url,
            request,
        );
        Ok(CommandResponse {
            accepted: true,
            result: Some(data),
        })
    }
}
