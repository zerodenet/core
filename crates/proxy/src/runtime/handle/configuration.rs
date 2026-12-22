use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use zero_config::RuntimeConfig;

use super::ProxyHandle;
use crate::runtime::ProxyReloadFailure;
use zero_api::{ConfigApplyHealthSnapshot, ConfigRollbackStatus};
mod carrier_budget;
mod control_budget;
mod operation;
mod publication;
pub(in crate::runtime) mod wire_budget;

/// Application-owned services that must follow a full runtime configuration.
///
/// The proxy owns listener/data-plane reconciliation. The binary application
/// may attach one implementation for process-level services such as event
/// dispatchers and flow hooks.
#[async_trait]
pub trait ConfigApplyReconciler: Send + Sync {
    /// Reject changes that cannot be made safely before the proxy configuration
    /// or its source file is modified.
    fn validate(&self, current: &RuntimeConfig, candidate: &RuntimeConfig) -> Result<(), String>;

    /// Reconcile application services to exactly `target`.
    ///
    /// A failed attempt may leave application services stopped. The caller
    /// restores the previous proxy configuration and invokes this method again
    /// with the previous target before returning the failure.
    async fn reconcile(&self, target: Arc<RuntimeConfig>) -> Result<ConfigReconcileResult, String>;

    /// Application event networking shares the actual Host carrier and task totals.
    /// An owner of those originals may stop its old generation and prepare its
    /// target paused before the proxy installs either changed total. Returning Some
    /// means normal reconciliation is already prepared, never activated. The
    /// default owns no such originals and retains the usual reconcile order.
    async fn prepare_carrier_budget(
        &self,
        _current: &RuntimeConfig,
        _target: Arc<RuntimeConfig>,
    ) -> Result<Option<ConfigReconcileResult>, String> {
        Ok(None)
    }

    /// Confirm retirement of the actual failed/uncommitted application attempt
    /// before Proxy/DNS dependencies can be reconstructed. A lost caller,
    /// cancellation or task exit alone is not an original native-close receipt.
    async fn retire_candidate(&self, _target: Arc<RuntimeConfig>) -> Result<(), String> {
        Err("application candidate cleanup remains unconfirmed".to_owned())
    }

    /// Finalize only the already Ready application attempt after the actual
    /// host commit. Failure reports a committed operation and cannot roll back
    /// its published configuration snapshot.
    async fn committed(&self, _target: Arc<RuntimeConfig>) -> Result<(), String> {
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigReconcileResult {
    pub components: Vec<String>,
}

impl ProxyHandle {
    pub fn with_config_apply_reconciler(
        mut self,
        reconciler: Arc<dyn ConfigApplyReconciler>,
    ) -> Self {
        self.config_reconciler = Some(reconciler);
        self
    }

    pub(super) async fn apply_config_transaction_and_wait(
        &self,
        candidate: RuntimeConfig,
        timeout: Duration,
        persist: bool,
    ) -> Result<ConfigReconcileResult, String> {
        self.apply_config_transaction_and_wait_if_current(candidate, None, timeout, persist)
            .await
            .map(|result| result.expect("unconditional config apply must produce a result"))
    }

    pub(super) async fn apply_config_transaction_and_wait_if_current(
        &self,
        candidate: RuntimeConfig,
        expected_current: Option<&RuntimeConfig>,
        timeout: Duration,
        persist: bool,
    ) -> Result<Option<ConfigReconcileResult>, String> {
        self.apply_config_transaction_with_impact(
            candidate,
            expected_current.cloned(),
            timeout,
            persist,
            vec![],
            vec![],
        )
        .await
    }

    pub(super) fn cleanup_waits(&self) -> Vec<zero_api::CleanupWait> {
        let mut waits = Vec::with_capacity(3);
        if let Some((id, elapsed, confirmed)) =
            self.proxy.host.components().component_cleanup_wait()
        {
            waits.push(zero_api::CleanupWait {
                source: "component".into(),
                component: id.map(|i| i.component.0),
                generation: id.map(|i| i.generation.0),
                stage: if id.is_some() {
                    "stop_old"
                } else {
                    "terminal_publication"
                }
                .into(),
                elapsed_ms: Some(elapsed.as_millis() as u64),
                confirmed,
            });
        }
        if let Some(wait) = self.proxy.inbound_owners.cleanup_wait() {
            waits.push(wait);
        }
        if let Some((serial, elapsed, committed)) =
            self.proxy.host.control_budget().candidate_wait()
        {
            waits.push(zero_api::CleanupWait {
                source: "control_candidate".into(),
                component: None,
                generation: Some(serial),
                stage: if committed {
                    "publication"
                } else {
                    "settlement"
                }
                .into(),
                elapsed_ms: Some(elapsed.as_millis() as u64),
                confirmed: usize::from(committed),
            });
        }
        waits
    }

    pub(super) fn cleanup_status(
        &self,
        waits: Vec<zero_api::CleanupWait>,
        last: Option<&ConfigApplyHealthSnapshot>,
        impairment: Option<zero_engine::ConfigRollbackImpairment>,
    ) -> (Vec<zero_api::CleanupWait>, bool, Option<bool>) {
        let pending = !waits.is_empty()
            || impairment == Some(zero_engine::ConfigRollbackImpairment::Unconfirmed);
        let retryable = last.map(|_| {
            !pending
                && impairment.is_none()
                && !self.proxy.host.apply().is_closing()
                && self.proxy.host.apply_lock().try_lock().is_ok()
        });
        (waits, pending, retryable)
    }

    pub(super) fn has_raw_pending_cleanup(&self) -> bool {
        self.proxy.protocols.has_pending_component_cleanup()
            || self.proxy.inbound_owners.has_pending_cleanup()
            || self
                .proxy
                .host
                .control_budget()
                .retained_candidate()
                .is_some()
    }

    pub(super) fn record_config_apply_success(&self) {
        let retryable = !self.has_raw_pending_cleanup() && !self.proxy.host.apply().is_closing();
        self.proxy.engine.record_config_apply_outcome(
            ConfigApplyHealthSnapshot {
                succeeded: true,
                stage: Some("complete".to_owned()),
                retryable,
                rollback_status: None,
                error: None,
                recorded_at_unix_ms: unix_now_ms(),
            },
            zero_engine::ConfigRollbackImpairmentUpdate::Clear,
        );
    }

    pub(super) fn record_config_apply_failure(&self, failure: &ProxyReloadFailure) {
        let raw_pending_cleanup = self.has_raw_pending_cleanup();
        let closing = self.proxy.host.apply().is_closing();
        let (effective_rollback, effective_stage, impairment_update) = match failure.rollback_status
        {
            // A cold prepare rejection (`NotNeeded`) did not mutate runtime
            // resources; it must keep its own `prepare` / `not_needed` status
            // while strictly preserving any pre-existing live rollback fault.
            ConfigRollbackStatus::NotNeeded => (
                ConfigRollbackStatus::NotNeeded,
                failure.stage,
                zero_engine::ConfigRollbackImpairmentUpdate::Preserve,
            ),
            ConfigRollbackStatus::Restored => {
                if raw_pending_cleanup {
                    (
                        ConfigRollbackStatus::Unconfirmed,
                        "rollback",
                        zero_engine::ConfigRollbackImpairmentUpdate::Preserve,
                    )
                } else {
                    let update = if failure.full_rollback_confirmed {
                        zero_engine::ConfigRollbackImpairmentUpdate::Clear
                    } else {
                        zero_engine::ConfigRollbackImpairmentUpdate::Preserve
                    };
                    (ConfigRollbackStatus::Restored, failure.stage, update)
                }
            }
            ConfigRollbackStatus::Failed => (
                ConfigRollbackStatus::Failed,
                "rollback",
                zero_engine::ConfigRollbackImpairmentUpdate::Set(
                    zero_engine::ConfigRollbackImpairment::Failed,
                ),
            ),
            ConfigRollbackStatus::Unconfirmed => {
                let stage = if failure.stage == "prepare" {
                    "rollback"
                } else {
                    failure.stage
                };
                let update = match failure.runtime_impairment {
                    Some(impairment) => {
                        zero_engine::ConfigRollbackImpairmentUpdate::Set(impairment)
                    }
                    None => zero_engine::ConfigRollbackImpairmentUpdate::Preserve,
                };
                (ConfigRollbackStatus::Unconfirmed, stage, update)
            }
            ConfigRollbackStatus::Unknown => (
                ConfigRollbackStatus::Unknown,
                failure.stage,
                zero_engine::ConfigRollbackImpairmentUpdate::Preserve,
            ),
        };
        let can_retry_without_impairment = matches!(
            effective_rollback,
            ConfigRollbackStatus::NotNeeded | ConfigRollbackStatus::Restored
        ) && !raw_pending_cleanup
            && !closing;
        let summary = zero_api::sanitize_diagnostic_summary(&failure.message);
        self.proxy.engine.record_config_apply_outcome(
            ConfigApplyHealthSnapshot {
                succeeded: false,
                stage: Some(effective_stage.to_owned()),
                retryable: can_retry_without_impairment,
                rollback_status: Some(effective_rollback),
                error: Some(summary),
                recorded_at_unix_ms: unix_now_ms(),
            },
            impairment_update,
        );
    }

    /// Record a prepare-stage rejection detected before entering the serialized
    /// apply guard (e.g. JSON parse or pre-validation failure). Only updates
    /// `last_config_apply` when no other apply transaction currently holds the
    /// serialization lock so in-flight transactions are never overwritten.
    pub(super) fn record_prepare_rejection(&self, message: &str) {
        if let Ok(_guard) = self.proxy.host.apply_lock().try_lock() {
            self.record_config_apply_failure(&ProxyReloadFailure::prepare_not_needed(message));
        }
    }

    pub(super) async fn apply_config_transaction_with_impact(
        &self,
        mut candidate: RuntimeConfig,
        expected_current: Option<RuntimeConfig>,
        timeout: Duration,
        persist: bool,
        disabled_principals: Vec<String>,
        changed_principals: Vec<String>,
    ) -> Result<Option<ConfigReconcileResult>, String> {
        // Typed callers may supply an unprojected canonical resource. The
        // acknowledgement and application services must see the same candidate
        // that Engine will publish, not its pre-materialization shape.
        if let Err(error) = candidate.materialize_endpoints() {
            let message = error.to_string();
            self.record_prepare_rejection(&message);
            return Err(message);
        }
        let handle = self.clone();
        // The actual retained ApplyOwner accepts one boxed operation. Keep
        // its transaction state out of every control caller's future layout.
        let work: zero_platform_tokio::contract::BoxFuture<
            'static,
            Result<Option<ConfigReconcileResult>, String>,
        > = Box::pin(async move {
            match Box::pin(handle.apply_config_under_owned_guard(
                candidate,
                expected_current.as_ref(),
                timeout,
                persist,
            ))
            .await
            {
                Ok(Some((reconciled, mut impact))) => {
                    impact.merge_explicit(&disabled_principals, &changed_principals);
                    handle.enforce_principal_impact(
                        &impact.disabled_principals,
                        &impact.changed_principals,
                    );
                    handle.record_config_apply_success();
                    Ok(Some(reconciled))
                }
                Ok(None) => Ok(None),
                Err(failure) => {
                    handle.record_config_apply_failure(&failure);
                    Err(failure.message)
                }
            }
        });
        let operation = self
            .proxy
            .host
            .apply()
            .run(self.proxy.host.apply_lock().clone(), work);
        // This bounds only the caller's wait. ApplyOwner retains accepted work
        // and its original ACK through actual commit or confirmed compensation.
        // Caller timeout must NOT fabricate a terminal `last_config_apply`.
        tokio::time::timeout(timeout, operation)
            .await
            .map_err(|_| {
                "configuration wait timed out; accepted work remains owned; query current state"
                    .to_owned()
            })?
    }

    async fn apply_config_under_owned_guard(
        &self,
        candidate: RuntimeConfig,
        expected_current: Option<&RuntimeConfig>,
        timeout: Duration,
        persist: bool,
    ) -> Result<
        Option<(
            ConfigReconcileResult,
            zero_config::PrincipalAuthorizationImpact,
        )>,
        ProxyReloadFailure,
    > {
        let previous = self.proxy.engine.runtime_snapshot();
        if expected_current.is_some_and(|expected| expected != previous.config().as_ref()) {
            return Ok(None);
        }
        self.proxy
            .protocols
            .validate_runtime_candidate(&candidate)
            .map_err(|error| ProxyReloadFailure::prepare_not_needed(error.to_string()))?;
        self.proxy
            .engine
            .configuration_source()
            .ensure_available()
            .map_err(|error| ProxyReloadFailure::prepare_not_needed(error.to_string()))?;
        if let Some(reconciler) = &self.config_reconciler {
            reconciler
                .validate(previous.config().as_ref(), &candidate)
                .map_err(ProxyReloadFailure::prepare_not_needed)?;
        }

        if self.proxy.host.apply().is_closing() {
            return Err(ProxyReloadFailure::prepare_not_needed(
                "proxy stopped before accepting configuration changes",
            ));
        }

        let derived_impact = zero_config::diff_principal_authorization_impact(
            previous.config().as_ref(),
            &candidate,
        );

        let wire = self
            .prepare_wire_transition(&candidate)
            .map_err(ProxyReloadFailure::prepare_not_needed)?;
        let control = self.prepare_control_transition(&candidate, timeout).await?;
        let result = Box::pin(self.apply_config_after_control_prepared(
            candidate,
            previous,
            timeout,
            persist,
            wire.as_ref(),
        ))
        .await;
        self.finish_control_transition(control, result)
            .map(|reconciled| reconciled.map(|result| (result, derived_impact)))
    }

    pub(super) async fn retire_application_for_recovery(
        &self,
        reconciler: &dyn ConfigApplyReconciler,
        prepared: &Arc<zero_engine::EngineRuntimeSnapshot>,
        target: Arc<RuntimeConfig>,
        original: &str,
    ) -> Result<Arc<zero_engine::EngineRuntimeSnapshot>, ProxyReloadFailure> {
        if prepared.configuration_publication().is_committed() {
            let finalization = reconciler.committed(target).await;
            return Err(ProxyReloadFailure::new(
                format!(
                    "{original}; configuration was already committed; query current state{}",
                    finalization
                        .err()
                        .map(|error| format!("; application finalization failed: {error}"))
                        .unwrap_or_default()
                ),
                "reconcile",
                ConfigRollbackStatus::Unconfirmed,
            ));
        }
        // Drive both retained obligations, but reconstruct no dependencies
        // unless every actual application and source outcome is confirmed.
        let application = reconciler.retire_candidate(target).await;
        let source = self.confirm_source_compensation(prepared);
        match (application, source) {
            (Ok(()), Ok(snapshot)) => Ok(snapshot),
            (application, source) => Err(ProxyReloadFailure::rollback_unconfirmed(format!(
                "{original}; application cleanup: {}; source cleanup: {}; proxy recovery was not started",
                application.err().unwrap_or_else(|| "confirmed".to_owned()),
                source.err().unwrap_or_else(|| "confirmed".to_owned())
            ))),
        }
    }

    pub(super) fn confirm_source_compensation(
        &self,
        candidate: &Arc<zero_engine::EngineRuntimeSnapshot>,
    ) -> Result<Arc<zero_engine::EngineRuntimeSnapshot>, String> {
        if candidate.configuration_publication().is_committed() {
            return Err("configuration was already committed; query current state; resource rollback was not attempted".to_owned());
        }
        self.proxy
            .engine
            .configuration_source()
            .rollback_pending()
            .map_err(|error| {
                format!(
                    "source recovery remains unconfirmed: {error}; resource recovery is blocked"
                )
            })?;
        Ok(self.proxy.engine.runtime_snapshot())
    }

    pub(super) async fn retire_prepared_dns(
        &self,
        timeout: Duration,
    ) -> Result<zero_dns::DnsReloadResources, String> {
        let token = self
            .proxy
            .resolver
            .prepared_reload_resources()
            .map_err(|error| format!("DNS resource candidate is unavailable: {error}"))?;
        self.proxy
            .resolver
            .retire_reload_resources(&token, tokio::time::Instant::now() + timeout)
            .await
            .map_err(|error| format!("DNS resource retirement remains unconfirmed: {error}"))?;
        Ok(token)
    }

    async fn rollback_proxy_dns_under_guard(
        &self,
        previous: Arc<zero_engine::EngineRuntimeSnapshot>,
        timeout: Duration,
    ) -> Result<(), ProxyReloadFailure> {
        self.proxy.resolver.discard_prepared_reload();
        let result = self
            .apply_proxy_config_under_guard(
                (**previous.config()).clone(),
                timeout,
                Some(previous.clone()),
                true,
                None,
            )
            .await;
        result?;
        // Retirement may have closed the previous persistent backend before a
        // later commit failed. Recovery must confirm and publish the exact new
        // old-config candidate; discarding it cannot revive a closed pool.
        let token = self
            .retire_prepared_dns(timeout)
            .await
            .map_err(ProxyReloadFailure::rollback_unconfirmed)?;
        let component_config = previous.resource_config().clone();
        self.proxy
            .protocols
            .scan_components(&component_config, tokio::time::Instant::now() + timeout)
            .await
            .map_err(|error| ProxyReloadFailure::rollback_unconfirmed(error.to_string()))?;
        self.proxy
            .host
            .apply()
            .compensate(|| {
                self.proxy
                    .protocols
                    .commit_components(&component_config, || {
                        self.proxy
                            .resolver
                            .commit_reload_resources(&token)
                            .map_err(|error| format!("DNS recovery commit failed: {error}"))
                    })?;
                self.proxy
                    .inbound_owners
                    .finish_recovery_transition(&component_config);
                Ok(())
            })
            .map_err(ProxyReloadFailure::rollback_failed)?;
        #[cfg(feature = "raw-ip-runtime")]
        self.proxy
            .protocols
            .finish_device_publication(&component_config)
            .await
            .map_err(|error| ProxyReloadFailure::rollback_unconfirmed(error.to_string()))?;
        self.proxy.publish_endpoint_facts(&previous);
        Ok(())
    }
}

fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[cfg(test)]
mod tests;
