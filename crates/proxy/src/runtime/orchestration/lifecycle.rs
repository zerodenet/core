use std::future::Future;
use std::io;

use tracing::{error, info};
use zero_engine::EngineError;

use super::logging::log_stopped;
use super::state::OrchestrationState;
use crate::runtime::Proxy;

pub(in crate::runtime) async fn run_until<F>(proxy: &Proxy, shutdown: F) -> Result<(), EngineError>
where
    F: Future<Output = ()> + Send,
{
    run_owned_until(proxy, Box::pin(shutdown)).await
}

// Compile the concrete orchestration graph in its owning crate. Downstream
// generic shutdown futures carry only this erased operation, rather than the
// layout of every reload/recovery phase through their own public async ABI.
fn run_owned_until<'a>(
    proxy: &'a Proxy,
    shutdown: zero_platform_tokio::contract::BoxFuture<'a, ()>,
) -> zero_platform_tokio::contract::BoxFuture<'a, Result<(), EngineError>> {
    Box::pin(async move {
        proxy
            .statistics
            .drive(Box::pin(
                proxy.protocols.drive_component_supervision(Box::pin(
                    proxy.inbound_services.drive(Box::pin(
                        proxy
                            .retired_datagrams
                            .drive(Box::pin(run_supervised_until(proxy, shutdown))),
                    )),
                )),
            ))
            .await
    })
}

async fn run_supervised_until<F>(proxy: &Proxy, shutdown: F) -> Result<(), EngineError>
where
    F: Future<Output = ()> + Send,
{
    // An empty configuration is a valid management-only runtime. Keep the
    // reload/shutdown loop alive so a controller can install its first inbound
    // through the same reconciled configuration transaction used on reload.
    let mut state = OrchestrationState::assemble(proxy)?;
    tokio::pin!(shutdown);
    let preparing = state.preparing_inbounds.clone();
    let (startup, stopped) = {
        let startup = Box::pin(state.start(proxy));
        tokio::pin!(startup);
        tokio::select! { biased;
            _ = &mut shutdown => {
                proxy.host.apply().begin_shutdown();
                proxy.protocols.stop_component_admission();
                preparing.begin_shutdown();
                // Preserve the same borrowed state and every temporary owner.
                // Stop is a request; only its original cleanup path can ACK.
                (startup.await, true)
            }
            result = &mut startup => (result, false),
        }
    };
    #[cfg(test)]
    if let Err(error) = &startup {
        eprintln!("actual orchestration startup failure before original cleanup: {error:?}");
    }
    if stopped || startup.is_err() {
        let result = match startup {
            Err(error)
                if !stopped || !crate::runtime::inbound_owners::preparation_stopped(&error) =>
            {
                Err(error)
            }
            _ => Ok(()),
        };
        return Box::pin(state.finish(proxy, result)).await;
    }
    if let Err(error) = proxy.statistics.start(proxy.engine.clone()).await {
        return Box::pin(state.finish(proxy, Err(error.into()))).await;
    }
    let result = Box::pin(run_loop(proxy, &mut state, shutdown)).await;
    let result = Box::pin(state.finish(proxy, result)).await;
    log_stopped(proxy);
    result
}

pub(super) async fn run_loop<F>(
    proxy: &Proxy,
    state: &mut OrchestrationState,
    shutdown: F,
) -> Result<(), EngineError>
where
    F: Future<Output = ()> + Send,
{
    tokio::pin!(shutdown);
    loop {
        #[cfg(feature = "raw-ip-runtime")]
        let network_change = super::network_change::wait(
            proxy.host.apply_lock(),
            &mut state.egress_updates,
            state.device_generation,
            state.device_retry_at,
        );
        #[cfg(not(feature = "raw-ip-runtime"))]
        let network_change = std::future::pending::<tokio::sync::OwnedMutexGuard<()>>();
        let inbound_recovery_wait = super::inbound_recovery::wait(
            proxy.host.apply_lock(),
            state.inbound_recovery.next_deadline(),
        );

        tokio::select! {
            failure = proxy.statistics.observe_failure() => {
                return Err(failure.into());
            }
            failure = proxy.protocols.component_failure() => {
                super::supervision::component_failure(proxy, failure)?;
            }
            failure = proxy.inbound_owners.observe_listener_failure() => {
                if let super::supervision::SourceFailureDisposition::Isolated {
                    instance,
                    tag: Some(tag),
                    auto_recover: true,
                } = super::supervision::listener_failure(proxy, failure)?
                {
                    state.inbound_recovery.enqueue(proxy, tag, instance);
                }
            }
            _ = &mut shutdown => {
                info!(
                    core_instance_id = proxy.core_instance_id(),
                    reason = "shutdown_signal",
                    "proxy orchestration shutdown requested"
                );
                state.inbound_recovery.clear_all();
                state.preparing_inbounds.begin_shutdown();
                return state.drain_configuration(proxy).await;
            }
            recovery_guard = inbound_recovery_wait => {
                let _recovery_guard = recovery_guard;
                let preparing = state.preparing_inbounds.clone();
                let mut recovery_error = None;
                let stopped = {
                    let recovery = Box::pin(state.reconcile_isolated_inbounds(proxy));
                    tokio::pin!(recovery);
                    tokio::select! { biased;
                        _ = &mut shutdown => {
                            proxy.host.apply().begin_shutdown();
                            proxy.protocols.stop_component_admission();
                            preparing.begin_shutdown();
                            let _ = recovery.await;
                            true
                        }
                        result = &mut recovery => {
                            if let Err(error) = result {
                                recovery_error = Some(error);
                            }
                            false
                        }
                    }
                };
                if stopped {
                    state.inbound_recovery.clear_all();
                    return state.drain_configuration(proxy).await;
                }
                if let Some(error) = recovery_error {
                    return Err(error);
                }
            }
            Ok(()) = state.reload_changes.changed() => {
                info!(
                    core_instance_id = proxy.core_instance_id(),
                    reason = "config_reload",
                    "proxy orchestration reload requested"
                );
                let preparing = state.preparing_inbounds.clone();
                let stopped = {
                    let reconciliation = state.reconcile_reload(proxy);
                    tokio::pin!(reconciliation);
                    tokio::select! { biased;
                        _ = &mut shutdown => {
                            proxy.host.apply().begin_shutdown();
                            proxy.protocols.stop_component_admission();
                            preparing.begin_shutdown();
                            // Drive this exact compensation, including its
                            // original DNS token and closed-owner receipts.
                            reconciliation.await;
                            true
                        }
                        _ = &mut reconciliation => false,
                    }
                };
                if stopped { return state.drain_configuration(proxy).await; }
            }
            failure = proxy.packet_close_owner.observe_failure() => {
                return Err(io::Error::other(failure).into());
            }
            failure = proxy.host.apply().observe_failure() => {
                return Err(io::Error::other(failure).into());
            }
            network_guard = network_change => {
                let _network_guard = network_guard;
                #[cfg(feature = "raw-ip-runtime")]
                {
                    let preparing = state.preparing_inbounds.clone();
                    let stopped = {
                    let reconciliation = Box::pin(state.reconcile_outbound_network(proxy));
                    tokio::pin!(reconciliation);
                    tokio::select! { biased;
                        _ = &mut shutdown => {
                            proxy.host.apply().begin_shutdown();
                            proxy.protocols.stop_component_admission();
                            preparing.begin_shutdown();
                            reconciliation.await;
                            true
                        }
                        _ = &mut reconciliation => false,
                    }
                    };
                    if stopped { return state.drain_configuration(proxy).await; }
                }
            }
            result = state.listeners.join_next_running() => {
                if let Err(listener_error) = handle_listener_result(
                    result,
                    false,
                    &mut state.expected_listener_exits,
                ) {
                    let diag =
                        crate::runtime::inbound_operation::diagnostics::extract_failure_diagnostics(
                            &listener_error,
                            crate::runtime::inbound_operation::diagnostics::InboundOperation::ListenerExit,
                        );
                    error!(
                        core_instance_id = proxy.core_instance_id(),
                        expected_listener_exits = state.expected_listener_exits,
                        active_listener_tasks = state.listeners.len(),
                        operation = diag.operation.as_str(),
                        stage = ?diag.stage,
                        reason = "listener_task_exit",
                        io_kind = ?diag.io_kind,
                        os_error = diag.os_error,
                        cause_chain = %diag.cause_chain,
                        "proxy orchestration observed unexpected inbound listener termination"
                    );
                    if let super::supervision::SourceFailureDisposition::Isolated {
                        instance,
                        tag: Some(tag),
                        auto_recover: true,
                    } = super::supervision::listener_failure(proxy, listener_error)?
                    {
                        state.inbound_recovery.enqueue(proxy, tag, instance);
                    }
                }
            }
            result = state.urltests.join_next(), if !state.urltests.is_empty() => {
                if let Err(urltest_error) = handle_urltest_result(result, false) {
                    let sanitized =
                        zero_api::sanitize_diagnostic_summary(&urltest_error.to_string());
                    error!(
                        core_instance_id = proxy.core_instance_id(),
                        active_listener_tasks = state.listeners.len(),
                        active_urltest_tasks = state.urltests.len(),
                        reason = "urltest_task_exit",
                        error = %sanitized,
                        "proxy orchestration observed unexpected urltest termination"
                    );
                    return Err(urltest_error);
                }
            }
            result = state.services.join_next(), if !state.services.is_empty() => {
                match result {
                    Some(Ok(Err(error))) => return Err(error),
                    Some(Err(error)) => return Err(io::Error::other(error).into()),
                    _ => return Err(io::Error::other("background ingress service exited unexpectedly").into()),
                }
            }
            failure = state.configured_tun_failures.recv() => {
                super::supervision::configured_tun_failure(proxy, failure)?;
            }
        }
    }
}

pub(super) fn handle_listener_result(
    result: Option<Result<Result<(), EngineError>, tokio::task::JoinError>>,
    shutting_down: bool,
    expected_exits: &mut usize,
) -> Result<(), EngineError> {
    match result {
        Some(Ok(Ok(()))) if shutting_down => Ok(()),
        Some(Ok(Ok(()))) if *expected_exits > 0 => {
            *expected_exits -= 1;
            Ok(())
        }
        Some(Ok(Ok(()))) => Err(EngineError::InboundTaskExited),
        Some(Ok(Err(error))) if crate::runtime::inbound_owners::consume_reported_error(&error) => {
            Ok(())
        }
        Some(Ok(Err(error))) => Err(error),
        Some(Err(error)) => Err(io::Error::other(error).into()),
        None if shutting_down => Ok(()),
        None => Err(EngineError::InboundTaskExited),
    }
}

pub(super) fn handle_urltest_result(
    result: Option<crate::runtime::urltest_schedule::Outcome>,
    shutting_down: bool,
) -> Result<(), EngineError> {
    match result {
        Some(Ok(Ok(()))) if shutting_down => Ok(()),
        Some(Ok(Ok(()))) => Err(EngineError::UrlTestTaskExited),
        Some(Ok(Err(error))) => Err(error),
        Some(Err(error)) => Err(io::Error::other(error).into()),
        None if shutting_down => Ok(()),
        None => Err(EngineError::UrlTestTaskExited),
    }
}

#[cfg(test)]
#[path = "tests/stack.rs"]
mod stack_tests;
