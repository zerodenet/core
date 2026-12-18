//! Actual application/proxy prepare, compensation and commit ordering.
use super::*;
use crate::runtime::ProxyReloadFailure;
use zero_api::ConfigRollbackStatus;

impl ProxyHandle {
    pub(super) async fn apply_config_after_control_prepared(
        &self,
        candidate: RuntimeConfig,
        previous: Arc<zero_engine::EngineRuntimeSnapshot>,
        timeout: Duration,
        persist: bool,
        wire: Option<&wire_budget::WireCandidate>,
    ) -> Result<Option<ConfigReconcileResult>, ProxyReloadFailure> {
        let application_prepared = if let Some(reconciler) = &self.config_reconciler {
            match reconciler
                .prepare_carrier_budget(previous.config(), Arc::new(candidate.clone()))
                .await
            {
                Ok(prepared) => prepared,
                Err(error) => {
                    if let Some(wire) = wire {
                        wire.rollback();
                    }
                    return Err(self
                        .restore_carrier_budget_application(
                            previous.clone(),
                            Arc::new(candidate.clone()),
                            timeout,
                            false,
                            error,
                            "prepare",
                        )
                        .await);
                }
            }
        } else {
            None
        };
        let prepared = match self
            .apply_proxy_config_under_guard(candidate.clone(), timeout, None, false, wire)
            .await
        {
            Ok(prepared) => prepared,
            Err(failure) if application_prepared.is_some() => {
                if let Some(wire) = wire {
                    wire.rollback();
                }
                return Err(self
                    .restore_carrier_budget_application(
                        previous.clone(),
                        Arc::new(candidate.clone()),
                        timeout,
                        true,
                        failure.message,
                        failure.stage,
                    )
                    .await);
            }
            Err(failure) => {
                if let Some(wire) = wire {
                    wire.rollback();
                }
                return Err(failure);
            }
        };

        let Some(reconciler) = &self.config_reconciler else {
            if let Err(error) = self
                .commit_configuration(prepared.clone(), timeout, persist, wire)
                .await
            {
                if let Some(wire) = wire {
                    wire.rollback();
                }
                if prepared.configuration_publication().is_committed() {
                    return Err(ProxyReloadFailure::new(
                        error,
                        "reconcile",
                        ConfigRollbackStatus::Unconfirmed,
                    ));
                }
                let recovery = self
                    .confirm_source_compensation(&prepared)
                    .map_err(|recovery| {
                        ProxyReloadFailure::rollback_unconfirmed(format!("{error}; {recovery}"))
                    })?;
                let rollback = self.rollback_proxy_dns_under_guard(recovery, timeout).await;
                let mut message = error;
                return Err(match rollback {
                    Ok(()) => {
                        message.push_str("; restored last-known-good configuration");
                        ProxyReloadFailure::new(
                            message,
                            "reconcile",
                            ConfigRollbackStatus::Restored,
                        )
                        .with_full_rollback_confirmed()
                    }
                    Err(rollback_failure) => {
                        message.push_str(&format!(
                            "; proxy rollback failed: {}",
                            rollback_failure.message
                        ));
                        let status = match rollback_failure.rollback_status {
                            ConfigRollbackStatus::Unconfirmed => ConfigRollbackStatus::Unconfirmed,
                            _ => ConfigRollbackStatus::Failed,
                        };
                        ProxyReloadFailure::new(message, "rollback", status)
                    }
                });
            }
            return Ok(Some(ConfigReconcileResult::default()));
        };
        let candidate = Arc::new(candidate);
        let application = match application_prepared {
            Some(prepared) => Ok(prepared),
            None => reconciler.reconcile(candidate.clone()).await,
        };
        match application {
            Ok(result) => {
                if let Err(error) = self
                    .commit_configuration(prepared.clone(), timeout, persist, wire)
                    .await
                {
                    if let Some(wire) = wire {
                        wire.rollback();
                    }
                    let recovery = self
                        .retire_application_for_recovery(
                            reconciler.as_ref(),
                            &prepared,
                            candidate.clone(),
                            &error,
                        )
                        .await?;
                    let proxy_rollback = self
                        .rollback_proxy_dns_under_guard(recovery.clone(), timeout)
                        .await;
                    let app_rollback = if proxy_rollback.is_ok() {
                        match reconciler.reconcile(recovery.config().clone()).await {
                            Ok(result) => reconciler
                                .committed(recovery.config().clone())
                                .await
                                .map(|_| result),
                            Err(error) => Err(error),
                        }
                    } else {
                        Err("application rollback skipped because proxy rollback failed".to_owned())
                    };
                    return Err(combine_rollback_failure(
                        error,
                        proxy_rollback,
                        app_rollback,
                    ));
                }
                if let Err(error) = reconciler.committed(candidate.clone()).await {
                    return Err(ProxyReloadFailure::new(
                        format!(
                            "configuration committed; application finalization failed: {error}; query current state"
                        ),
                        "reconcile",
                        ConfigRollbackStatus::Unconfirmed,
                    ));
                }
                Ok(Some(result))
            }
            Err(apply_error) => {
                if let Some(wire) = wire {
                    wire.rollback();
                }
                let base_message =
                    format!("application service reconciliation failed: {apply_error}");
                let recovery = self
                    .retire_application_for_recovery(
                        reconciler.as_ref(),
                        &prepared,
                        candidate.clone(),
                        &base_message,
                    )
                    .await?;
                let proxy_rollback = self
                    .rollback_proxy_dns_under_guard(recovery.clone(), timeout)
                    .await;
                let app_rollback = if proxy_rollback.is_ok() {
                    match reconciler.reconcile(recovery.config().clone()).await {
                        Ok(result) => reconciler
                            .committed(recovery.config().clone())
                            .await
                            .map(|_| result),
                        Err(error) => Err(error),
                    }
                } else {
                    Err("application rollback skipped because proxy rollback failed".to_owned())
                };
                Err(combine_rollback_failure(
                    base_message,
                    proxy_rollback,
                    app_rollback,
                ))
            }
        }
    }
}

fn combine_rollback_failure<T>(
    mut message: String,
    proxy_rollback: Result<(), ProxyReloadFailure>,
    app_rollback: Result<T, String>,
) -> ProxyReloadFailure {
    let mut proxy_unconfirmed = false;
    let mut failed = false;
    if let Err(error) = proxy_rollback {
        if error.rollback_status == ConfigRollbackStatus::Unconfirmed {
            proxy_unconfirmed = true;
        } else {
            failed = true;
        }
        message.push_str(&format!("; proxy rollback failed: {}", error.message));
    }
    if let Err(error) = app_rollback {
        failed = true;
        message.push_str(&format!("; application rollback failed: {error}"));
    } else if !failed && !proxy_unconfirmed {
        message.push_str("; restored last-known-good configuration");
    }
    if !failed && !proxy_unconfirmed {
        ProxyReloadFailure::new(message, "reconcile", ConfigRollbackStatus::Restored)
            .with_full_rollback_confirmed()
    } else if proxy_unconfirmed && !failed {
        ProxyReloadFailure::rollback_unconfirmed(message)
    } else {
        ProxyReloadFailure::rollback_failed(message)
    }
}
