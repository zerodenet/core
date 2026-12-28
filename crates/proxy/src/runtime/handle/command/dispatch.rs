use super::super::ProxyHandle;
use super::diagnostics::{
    execute_diagnostics_dns_cache, execute_diagnostics_dns_lookup,
    execute_diagnostics_fakeip_lookup, execute_diagnostics_probe_outbound,
    execute_diagnostics_probe_target, execute_diagnostics_probe_tcp_half_close,
    execute_diagnostics_trace_route, execute_endpoint_diagnose,
};
use super::fake_ip::execute_fake_ip_clear;
use super::tun::{execute_tun_recover, execute_tun_start, execute_tun_stop};

impl zero_api::CommandService for ProxyHandle {
    fn execute(
        &self,
        command: zero_api::CommandRequest,
    ) -> zero_api::ApiResult<zero_api::CommandResponse> {
        match &command {
            command if super::endpoint::is_endpoint_command(command) => {
                Err(zero_api::ApiError::new(
                    zero_api::ApiErrorCode::Unsupported,
                    "endpoint control requires execute_acknowledged",
                ))
            }
            zero_api::CommandRequest::ConfigApply(_)
            | zero_api::CommandRequest::ConfigApplyRuntime(_) => Err(zero_api::ApiError::new(
                zero_api::ApiErrorCode::Internal,
                "proxy configuration replacement requires execute_acknowledged",
            )),
            zero_api::CommandRequest::ConfigValidate(cmd) => {
                let raw = super::input::serialize(&cmd.config, &self.proxy.host.control_budget())?;
                self.proxy
                    .engine
                    .validate_configuration_document(raw.as_ref())
            }
            zero_api::CommandRequest::TunStart(cmd) => execute_tun_start(self, cmd),
            zero_api::CommandRequest::TunStop(_) => execute_tun_stop(self),
            zero_api::CommandRequest::TunRecover(_) => execute_tun_recover(self),
            zero_api::CommandRequest::ProbesSnapshot(cmd) => self.probe_snapshot(cmd),
            zero_api::CommandRequest::ProbesCancel(cmd) => Ok(zero_api::CommandResponse {
                accepted: self.proxy.engine().cancel_probes(&cmd.operation_id),
                result: None,
            }),
            zero_api::CommandRequest::ProbesRun(cmd) => {
                super::runtime::with_current_runtime("probe command requires runtime", |rt| {
                    rt.block_on(self.run_probes(cmd.clone()))
                })
            }
            zero_api::CommandRequest::DiagnosticsProbeOutbound(cmd) => {
                execute_diagnostics_probe_outbound(self, cmd)
            }
            zero_api::CommandRequest::DiagnosticsProbeTcpHalfClose(cmd) => {
                execute_diagnostics_probe_tcp_half_close(self, cmd)
            }
            zero_api::CommandRequest::DiagnosticsProbeTarget(cmd) => {
                execute_diagnostics_probe_target(self, cmd)
            }
            zero_api::CommandRequest::DiagnosticsDnsLookup(cmd) => {
                execute_diagnostics_dns_lookup(self, cmd)
            }
            zero_api::CommandRequest::DiagnosticsDnsCache(cmd) => {
                execute_diagnostics_dns_cache(self, cmd)
            }
            zero_api::CommandRequest::DiagnosticsFakeipLookup(cmd) => {
                execute_diagnostics_fakeip_lookup(self, cmd)
            }
            zero_api::CommandRequest::FakeIpClear(cmd) => execute_fake_ip_clear(self, cmd),
            zero_api::CommandRequest::DiagnosticsTraceRoute(cmd) => {
                execute_diagnostics_trace_route(self, cmd)
            }
            zero_api::CommandRequest::EndpointDiagnose(cmd) => execute_endpoint_diagnose(self, cmd),
            zero_api::CommandRequest::MaintenanceNotify(_) => Err(zero_api::ApiError::new(
                zero_api::ApiErrorCode::PermissionDenied,
                "maintenance.notify requires an authorized reverse WSS control session",
            )),
            _ => self.inner.execute(command),
        }
    }

    fn execute_acknowledged(
        &self,
        command: zero_api::CommandRequest,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = zero_api::ApiResult<zero_api::CommandResponse>>
                + Send
                + '_,
        >,
    > {
        Box::pin(async move {
            if let zero_api::CommandRequest::PacketRouteClose(request) = &command {
                return super::packet_route::close(self.clone(), request.clone()).await;
            }
            if let zero_api::CommandRequest::StatsReset(_) = &command {
                let _guard = self.proxy.host.apply_lock().lock().await;
                return self.inner.execute(command);
            }
            if super::endpoint::is_endpoint_command(&command) {
                // Once staged, complete or roll back even when the requesting
                // HTTP/IPC connection drops its acknowledgement future.
                let handle = self.clone();
                return self
                    .proxy
                    .host
                    .apply()
                    .run(self.proxy.host.apply_lock().clone(), async move {
                        Ok(handle.execute_endpoint(command).await)
                    })
                    .await
                    .map_err(|error| {
                        zero_api::ApiError::new(
                            zero_api::ApiErrorCode::Internal,
                            format!("endpoint control task failed: {error}"),
                        )
                    })?;
            }
            if let zero_api::CommandRequest::ConfigApply(request)
            | zero_api::CommandRequest::ConfigApplyRuntime(request) = &command
            {
                let persist = matches!(&command, zero_api::CommandRequest::ConfigApply(_));
                let raw = match super::input::serialize(
                    &request.config,
                    &self.proxy.host.control_budget(),
                ) {
                    Ok(raw) => raw,
                    Err(error) => {
                        self.record_prepare_rejection(&error.message);
                        return Err(error);
                    }
                };
                let source_dir = self.proxy.engine.config().source_dir.clone().or_else(|| {
                    self.proxy
                        .engine
                        .config_path()
                        .and_then(|path| path.parent().map(std::path::Path::to_path_buf))
                });
                let config = match zero_config::RuntimeConfig::parse_with_source_dir(
                    raw.as_ref(),
                    source_dir,
                )
                .map_err(zero_engine::config_error_to_api)
                {
                    Ok(config) => config,
                    Err(error) => {
                        self.record_prepare_rejection(&error.message);
                        return Err(error);
                    }
                };
                // The actual parsed candidate owns its fields. This temporary
                // canonical document is no longer borrowed by any parser.
                drop(raw);
                if let Some(reconciler) = &self.config_reconciler {
                    if let Err(error) =
                        reconciler.validate(self.proxy.engine.config().as_ref(), &config)
                    {
                        self.record_prepare_rejection(&error);
                        return Err(zero_api::ApiError::new(
                            zero_api::ApiErrorCode::InvalidArgument,
                            error,
                        ));
                    }
                }
                let reconciled = self
                    .apply_config_transaction_and_wait(
                        config,
                        std::time::Duration::from_secs(15),
                        persist,
                    )
                    .await
                    .map_err(classify_config_apply_error)?;
                return Ok(zero_api::CommandResponse {
                    accepted: true,
                    result: Some(serde_json::json!({
                        "applied": true,
                        "persistence": if persist { "source_file" } else { "runtime_only" },
                        "reconciled": true,
                        "core_instance_id": self.proxy.engine.core_instance_id(),
                        "application_components": reconciled.components,
                    })),
                });
            }

            let current =
                zero_runtime::ApplyObservation::current_frontend(&self.proxy.host.control_budget());
            super::embedded::execute(self.clone(), command, current).await
        })
    }
}

fn classify_config_apply_error(message: String) -> zero_api::ApiError {
    let lower = message.to_ascii_lowercase();
    let field_path = if lower.contains("geoip") {
        Some("route.geoip_database".to_owned())
    } else if lower.contains("rule set") || lower.contains("rule_set") {
        Some("rule_sets".to_owned())
    } else if lower.contains("dns") || lower.contains("fake-ip") || lower.contains("fake_ip") {
        Some("runtime.dns".to_owned())
    } else if lower.contains("endpoint") {
        Some("endpoints".to_owned())
    } else if lower.contains("route") {
        Some("route".to_owned())
    } else if lower.contains("runtime.") || lower.contains("quota") {
        Some("runtime".to_owned())
    } else {
        None
    };
    let code = if lower.contains("is not compiled") || lower.contains("feature is not enabled") {
        zero_api::ApiErrorCode::FeatureDisabled
    } else if lower.contains("failed to read rule set")
        || lower.contains("invalid rule set")
        || lower.contains("invalid geoip")
        || lower.contains("failed to read geoip")
        || lower.contains("invalid dns")
        || lower.contains("invalid runtime")
        || lower.contains("invalid outbound")
        || lower.contains("invalid inbound")
        || lower.contains("cannot change during live reload")
        || lower.contains("cannot satisfy")
        || lower.contains("duplicate listen endpoint")
    {
        zero_api::ApiErrorCode::InvalidArgument
    } else {
        zero_api::ApiErrorCode::Internal
    };
    let mut error = zero_api::ApiError::new(code, message);
    error.field_path = field_path;
    error
}
