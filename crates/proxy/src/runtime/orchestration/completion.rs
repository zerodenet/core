//! One completion path for normal shutdown and task/startup failures.
use std::time::Duration;

use zero_api::{EndpointDirections, EndpointGetQuery, EndpointRuntimeState};
use zero_engine::EngineError;

use super::state::OrchestrationState;
use crate::runtime::Proxy;

impl OrchestrationState {
    pub(super) async fn finish(
        &mut self,
        proxy: &Proxy,
        mut result: Result<(), EngineError>,
    ) -> Result<(), EngineError> {
        let mut cleanup_errors = Vec::new();
        #[cfg(feature = "raw-ip-runtime")]
        proxy.set_device_reconciliation_active(false);
        proxy.host.embedded_commands().begin_shutdown();
        // URLTest continuations are owned by this orchestrator, not by the
        // async clock. Fence triggers and return waiters before the first
        // shutdown await. Their originals are still observed by the Host.
        self.stop_urltest_schedules();
        // No component/Engine resource may close while its original sampling
        // worker still reads it. The cold Proxy retains this exact Scope even
        // when a shutdown waiter is cancelled.
        if let Err(error) = proxy.statistics.shutdown().await {
            cleanup_errors.push(format!("statistics worker shutdown failed: {error}"));
            if result.is_ok() {
                result = Err(EngineError::Io(error));
            }
        }
        // Error/startup paths reach this method without the normal drain arm.
        // Stop admission, retain and join the accepted transaction while its
        // real reconciliation/rollback notifications can still be serviced.
        if let Err(error) = self.drain_configuration(proxy).await {
            cleanup_errors.push(error.to_string());
            if result.is_ok() {
                result = Err(error);
            }
        }
        let command_owner = proxy.host.embedded_commands().clone();
        if let Err(error) = proxy
            .protocols
            .drive_component_supervision(
                command_owner.shutdown(tokio::time::Instant::now() + Duration::from_secs(5)),
            )
            .await
        {
            cleanup_errors.push(format!("embedded command cleanup failed: {error}"));
            if result.is_ok() {
                result = Err(EngineError::Io(std::io::Error::other(error)));
            }
        }
        proxy.host.control_budget().close_admission();
        if let Err(error) = proxy
            .host
            .control_budget()
            .retire_candidate_after_shutdown()
            .await
        {
            cleanup_errors.push(format!(
                "original control candidate retirement failed: {error}"
            ));
            if result.is_ok() {
                result = Err(EngineError::Io(error));
            }
        }
        self.publish_stopping();
        #[cfg(feature = "raw-ip-runtime")]
        {
            self.draining_device_borrowers = true;
            self.orchestration_ready.send_replace(false);
            proxy.inbound_owners.close_bind_admission();
            if let Err(source) = proxy
                .host
                .components()
                .shutdown_device_borrowers(tokio::time::Instant::now() + Duration::from_secs(5))
                .await
            {
                let error = std::io::Error::other(source);
                tracing::warn!(%error, "device shutdown is waiting for its original borrowers");
                cleanup_errors.push(format!("device borrower shutdown failed: {error}"));
                if result.is_ok() {
                    result = Err(error.into());
                }
            } else {
                self.draining_device_borrowers = false;
            }
        }
        self.propagate_shutdown();
        if let Err(error) = proxy.stop_tun_if_running().await {
            cleanup_errors.push(format!("TUN shutdown failed: {error}"));
            if result.is_ok() {
                result = Err(error);
            }
        }
        let bindings = self.applied_snapshot.config().endpoint_bindings();
        let directions = EndpointDirections {
            inbound: true,
            outbound: true,
        };
        for binding in &bindings {
            let _ = self.engine.cancel_endpoint_flows(binding, directions);
            let _ = self
                .engine
                .begin_close_endpoint_packet_routes(binding, directions);
        }
        // Signal first, then drain all owners within one bounded grace period.
        let drained = tokio::time::timeout(Duration::from_secs(5), async {
            let service_result = self.services.shutdown().await;
            while let Some(task) = self.listeners.join_next().await {
                super::lifecycle::handle_listener_result(
                    Some(task),
                    true,
                    &mut self.expected_listener_exits,
                )?;
            }
            while let Some(task) = self.urltests.join_next().await {
                task.map_err(|error| EngineError::Io(std::io::Error::other(error)))??;
            }
            service_result
        })
        .await;
        let cleanup_error = match drained {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(error),
            Err(_) => Some(
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "orchestration task shutdown timed out",
                )
                .into(),
            ),
        };
        if let Some(error) = cleanup_error {
            cleanup_errors.push(error.to_string());
            if result.is_ok() {
                result = Err(error);
            }
        }
        // Keep the original observer handles on timeout/cancellation. They
        // remain the live consumer of the actual persistent listener Scope;
        // dropping this state returns their same JoinSet to the registry.
        self.urltests.clear();
        self.urltest_runtime.clear_probe_triggers();
        if let Err(error) = self.services.shutdown().await {
            cleanup_errors.push(format!("Service Scope shutdown failed: {error}"));
            if result.is_ok() {
                result = Err(error);
            }
        }
        if let Err(error) = proxy
            .inbound_owners
            .shutdown_all_reported(
                tokio::time::Instant::now() + Duration::from_secs(5),
                |tag, terminal| {
                    self.inbound_runtime_factory
                        .publish_inbound_terminal(tag, terminal);
                    Ok(())
                },
            )
            .await
        {
            cleanup_errors.push(format!("inbound owner shutdown failed: {error}"));
            if result.is_ok() {
                result = Err(error);
            }
        }
        // Accepted configuration compensation and its consumers have drained.
        // Confirm the actual DNS query/wire workers before retiring components;
        // outlive Provider::finish_query's 5s inline cleanup budget so a faulted
        // worker's finalizer completes before component Scope shutdown ACKs it.
        if let Err(error) = proxy
            .resolver
            .shutdown_queries(tokio::time::Instant::now() + Duration::from_secs(7))
            .await
        {
            cleanup_errors.push(format!("DNS query worker shutdown failed: {error}"));
            if result.is_ok() {
                result = Err(EngineError::Io(error));
            }
        }
        // This interface confirms only the actual DoH pools/drivers/users.
        // Other transports require their own precise owner receipts.
        if let Err(error) = proxy
            .resolver
            .shutdown_doh_pools(tokio::time::Instant::now() + Duration::from_secs(5))
            .await
        {
            cleanup_errors.push(format!("DoH pool shutdown failed: {error}"));
            if result.is_ok() {
                result = Err(EngineError::Io(error));
            }
        }
        if let Err(error) = proxy
            .resolver
            .shutdown_doq_endpoints(tokio::time::Instant::now() + Duration::from_secs(5))
            .await
        {
            cleanup_errors.push(format!("DoQ endpoint shutdown failed: {error}"));
            if result.is_ok() {
                result = Err(EngineError::Io(error));
            }
        }
        // Source/component owners still retain their actual background
        // Datagram views. Let those original producers return the views and
        // drive their own retained controller before the final global drain.
        #[cfg(feature = "raw-ip-runtime")]
        if self.draining_device_borrowers {
            // Stopping Sources may have released a borrower that could not
            // progress earlier. Retry the same receipt, without erasing the
            // original failure or stopping a donor on a timeout.
            let retry_end = tokio::time::Instant::now() + Duration::from_secs(1);
            if proxy
                .host
                .components()
                .shutdown_device_borrowers(retry_end)
                .await
                .is_ok()
            {
                self.draining_device_borrowers = false;
                self.outbound_devices.request_device_shutdown();
            }
        }
        let end = tokio::time::Instant::now() + Duration::from_secs(5);
        #[cfg(feature = "raw-ip-runtime")]
        let components = if self.draining_device_borrowers {
            proxy
                .protocols
                .shutdown_components_preserving_devices(end)
                .await
        } else {
            proxy.protocols.shutdown_components(end).await
        };
        #[cfg(not(feature = "raw-ip-runtime"))]
        let components = proxy.protocols.shutdown_components(end).await;
        if let Err(error) = components {
            cleanup_errors.push(format!("component shutdown failed: {error}"));
            if result.is_ok() {
                result = Err(error);
            }
        }
        // All real session users above have returned before freezing the sole
        // quota writer. Embedded Proxy::run/spawn uses this same exit path.
        if let Err(error) = proxy.engine.shutdown_principal_quota_state_async().await {
            cleanup_errors.push(format!("quota writer shutdown failed: {error}"));
            if !proxy.engine.principal_quota_retirement_complete() {
                proxy
                    .engine
                    .configuration_source_owner()
                    .retain_quota_cleanup();
            }
            if result.is_ok() {
                result = Err(EngineError::Io(error));
            }
        }
        self.listener_stops.clear();
        self.active_inbounds.clear();
        #[cfg(feature = "raw-ip-runtime")]
        if !self.draining_device_borrowers {
            let completion = tokio::time::timeout(
                Duration::from_secs(5),
                self.outbound_devices.close_devices(),
            )
            .await;
            if !matches!(completion, Ok(Ok(()))) {
                let message = match completion {
                    Ok(Err(error)) => format!("outbound device shutdown failed: {error}"),
                    _ => "outbound device shutdown was not confirmed".to_owned(),
                };
                cleanup_errors.push(message.clone());
                if result.is_ok() {
                    result = Err(EngineError::Io(std::io::Error::other(message)));
                }
            }
        }
        // All original producers above have now had their close phase. Consume
        // the same global controllers' real reports; failed or retained views
        // still make shutdown fail and keep their original ownership.
        match proxy
            .retired_datagrams
            .wait_closed(tokio::time::Instant::now() + Duration::from_secs(5))
            .await
        {
            Ok(report) if report.is_complete() && report.failed_tasks.is_empty() => {}
            Ok(mut report) => {
                if let Some(failure) = report.failed_tasks.pop() {
                    cleanup_errors.push(format!(
                        "datagram retirement task failed: {}",
                        failure.error
                    ));
                    if result.is_ok() {
                        result = Err(EngineError::Io(std::io::Error::other(failure.error)));
                    }
                    // The persistent owner retains any unfinished controllers.
                }
                let message = format!(
                    "datagram retirement remains unconfirmed: {:?}",
                    report.unfinished
                );
                cleanup_errors.push(message.clone());
                if result.is_ok() {
                    result = Err(std::io::Error::new(std::io::ErrorKind::TimedOut, message).into());
                }
            }
            Err(error) => {
                cleanup_errors.push(format!("datagram retirement failed: {error}"));
                if result.is_ok() {
                    result = Err(EngineError::Io(std::io::Error::other(error)));
                }
            }
        }
        // TUN, ingress and outbound-device owners have received stop and been
        // joined above. Their real route receipts can now complete without an
        // apply-lock/device dependency cycle.
        if let Err(message) = proxy
            .packet_close_owner
            .shutdown(tokio::time::Instant::now() + Duration::from_secs(5))
            .await
        {
            cleanup_errors.push(message.clone());
            if result.is_ok() {
                result = Err(std::io::Error::other(message).into());
            }
        }
        let mut failure = result.as_ref().err().map(ToString::to_string);
        if !cleanup_errors.is_empty() {
            tracing::warn!(errors = ?cleanup_errors, reason = "orchestration_cleanup_error", "orchestration cleanup encountered errors");
            if let Some(message) = &mut failure {
                message.push_str(&format!("; cleanup: {}", cleanup_errors.join("; ")));
            }
        }
        self.publish_terminal(failure.as_deref());
        self.finished = true;
        result
    }

    fn publish_stopping(&self) {
        for binding in self.applied_snapshot.config().endpoint_bindings() {
            let query = EndpointGetQuery {
                endpoint_id: binding.endpoint_id,
            };
            if let Ok(mut endpoint) = self
                .engine
                .endpoint_snapshot_in(&self.applied_snapshot, &query)
            {
                if matches!(
                    endpoint.state,
                    EndpointRuntimeState::Running | EndpointRuntimeState::Starting
                ) {
                    endpoint.state = EndpointRuntimeState::Stopping;
                    self.engine.record_endpoint_runtime_state(&endpoint);
                }
            }
        }
    }

    fn publish_terminal(&self, failure: Option<&str>) {
        let current = self.engine.runtime_snapshot();
        let mut seen = std::collections::HashSet::new();
        for snapshot in [&current, &self.applied_snapshot] {
            for binding in snapshot.config().endpoint_bindings() {
                if !seen.insert(binding.endpoint_id.clone()) {
                    continue;
                }
                let query = EndpointGetQuery {
                    endpoint_id: binding.endpoint_id,
                };
                if let Ok(mut endpoint) = self.engine.endpoint_snapshot_in(snapshot, &query) {
                    if failure.is_some() && endpoint.state == EndpointRuntimeState::Failed {
                        continue;
                    }
                    let affected = matches!(
                        endpoint.state,
                        EndpointRuntimeState::Running
                            | EndpointRuntimeState::Starting
                            | EndpointRuntimeState::Stopping
                    );
                    if let Some(message) = failure.filter(|_| affected) {
                        self.engine.record_endpoint_runtime_error(
                            &endpoint.endpoint_id,
                            message,
                            true,
                        );
                    } else {
                        endpoint.state = EndpointRuntimeState::Stopped;
                        self.engine.record_endpoint_runtime_state(&endpoint);
                    }
                }
            }
        }
    }
}

impl Drop for OrchestrationState {
    fn drop(&mut self) {
        // Panic/cancellation cannot await cleanup. Report failed, never a
        // confirmed stopped state; normal completion disarms this guard.
        if !self.finished {
            self.publish_terminal(Some(
                "orchestration interrupted before shutdown confirmation",
            ));
            self.propagate_shutdown();
        }
    }
}
