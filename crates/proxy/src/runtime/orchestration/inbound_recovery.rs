//! Bounded, per-inbound automatic recovery after an isolated listener task exit.
//!
//! Strictly enforces `StopOld`-before-`BuildNew`:
//! - Never rebuilds until the faulted owner's tasks, accepted references, and
//!   native listener handles have produced confirmed physical close receipts.
//! - Rebuilds only the isolated inbound from the current active configuration,
//!   leaving sibling healthy listeners and active connections untouched.
//! - Never revives an inbound after shutdown, disable, removal, or generation
//!   supersession by a config reload.
//! - Escalates any latent `Impact::Host` fault discovered in the closed terminal
//!   instead of rebuilding.
//! - Applies exponential backoff with a finite circuit-breaker limit.

use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{watch, Mutex, OwnedMutexGuard};
use tokio::time::Instant;
use tracing::{error, info, warn};
use zero_api::{InboundListenerRecoveryPhase, InboundListenerRecoverySnapshot};
use zero_config::RuntimeConfig;
use zero_core::component::ComponentInstanceId;
use zero_engine::EngineError;

use super::state::OrchestrationState;
use crate::runtime::inbound_owners::InboundTerminal;
use crate::runtime::route_runtime::InboundListenerRuntimeFactory;
use crate::runtime::{listeners, Proxy};

const DEFAULT_INITIAL_RETRY_DELAY_MS: u64 = 200;
const DEFAULT_MAX_RETRY_DELAY_MS: u64 = 30_000;
const DEFAULT_MAX_RECOVERY_ATTEMPTS: u32 = 8;
const DEFAULT_STABLE_UPTIME_MS: u64 = 60_000;
const CONFIRM_SHUTDOWN_BUDGET: Duration = Duration::from_secs(5);
const RECOVERY_BIND_ATTEMPTS: usize = 2;

#[cfg(test)]
static TEST_INITIAL_RETRY_DELAY_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(DEFAULT_INITIAL_RETRY_DELAY_MS);
#[cfg(test)]
static TEST_MAX_RETRY_DELAY_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(DEFAULT_MAX_RETRY_DELAY_MS);
#[cfg(test)]
static TEST_MAX_RECOVERY_ATTEMPTS: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(DEFAULT_MAX_RECOVERY_ATTEMPTS);
#[cfg(test)]
static TEST_STABLE_UPTIME_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(DEFAULT_STABLE_UPTIME_MS);

fn initial_retry_delay() -> Duration {
    #[cfg(test)]
    let ms = TEST_INITIAL_RETRY_DELAY_MS.load(std::sync::atomic::Ordering::Acquire);
    #[cfg(not(test))]
    let ms = DEFAULT_INITIAL_RETRY_DELAY_MS;
    Duration::from_millis(ms.max(1))
}

fn max_retry_delay() -> Duration {
    #[cfg(test)]
    let ms = TEST_MAX_RETRY_DELAY_MS.load(std::sync::atomic::Ordering::Acquire);
    #[cfg(not(test))]
    let ms = DEFAULT_MAX_RETRY_DELAY_MS;
    Duration::from_millis(ms.max(1))
}

fn max_recovery_attempts() -> u32 {
    #[cfg(test)]
    let attempts = TEST_MAX_RECOVERY_ATTEMPTS.load(std::sync::atomic::Ordering::Acquire);
    #[cfg(not(test))]
    let attempts = DEFAULT_MAX_RECOVERY_ATTEMPTS;
    attempts.max(1)
}

fn stable_uptime() -> Duration {
    #[cfg(test)]
    let ms = TEST_STABLE_UPTIME_MS.load(std::sync::atomic::Ordering::Acquire);
    #[cfg(not(test))]
    let ms = DEFAULT_STABLE_UPTIME_MS;
    Duration::from_millis(ms.max(1))
}

#[cfg(test)]
pub(crate) struct InboundRecoveryPolicyGuard {
    prev_initial_ms: u64,
    prev_max_ms: u64,
    prev_max_attempts: u32,
    prev_stable_ms: u64,
}

#[cfg(test)]
impl Drop for InboundRecoveryPolicyGuard {
    fn drop(&mut self) {
        TEST_INITIAL_RETRY_DELAY_MS
            .store(self.prev_initial_ms, std::sync::atomic::Ordering::Release);
        TEST_MAX_RETRY_DELAY_MS.store(self.prev_max_ms, std::sync::atomic::Ordering::Release);
        TEST_MAX_RECOVERY_ATTEMPTS
            .store(self.prev_max_attempts, std::sync::atomic::Ordering::Release);
        TEST_STABLE_UPTIME_MS.store(self.prev_stable_ms, std::sync::atomic::Ordering::Release);
    }
}

#[cfg(test)]
pub(crate) fn override_recovery_policy_for_test(
    initial: Duration,
    max: Duration,
    max_attempts: u32,
) -> InboundRecoveryPolicyGuard {
    override_recovery_policy_with_stability_for_test(
        initial,
        max,
        max_attempts,
        Duration::from_millis(DEFAULT_STABLE_UPTIME_MS),
    )
}

#[cfg(test)]
pub(crate) fn override_recovery_policy_with_stability_for_test(
    initial: Duration,
    max: Duration,
    max_attempts: u32,
    stable: Duration,
) -> InboundRecoveryPolicyGuard {
    let prev_initial_ms = TEST_INITIAL_RETRY_DELAY_MS.swap(
        (initial.as_millis() as u64).max(1),
        std::sync::atomic::Ordering::AcqRel,
    );
    let prev_max_ms = TEST_MAX_RETRY_DELAY_MS.swap(
        (max.as_millis() as u64).max(1),
        std::sync::atomic::Ordering::AcqRel,
    );
    let prev_max_attempts =
        TEST_MAX_RECOVERY_ATTEMPTS.swap(max_attempts.max(1), std::sync::atomic::Ordering::AcqRel);
    let prev_stable_ms = TEST_STABLE_UPTIME_MS.swap(
        (stable.as_millis() as u64).max(1),
        std::sync::atomic::Ordering::AcqRel,
    );
    InboundRecoveryPolicyGuard {
        prev_initial_ms,
        prev_max_ms,
        prev_max_attempts,
        prev_stable_ms,
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Debug, Clone)]
struct PendingInboundRecovery {
    failed_instance: ComponentInstanceId,
    attempts: u32,
    max_attempts: u32,
    next_retry_at: Instant,
    next_delay: Duration,
    circuit_open: bool,
    retire_only_circuit_open: bool,
    last_error: Option<String>,
}

#[derive(Debug, Clone)]
struct InboundFlapState {
    // Only a replacement created by this recovery chain inherits its budget.
    recovered_instance: ComponentInstanceId,
    recovered_at: Instant,
    consecutive_attempts: u32,
    next_delay: Duration,
}

#[derive(Debug, Default)]
pub(super) struct InboundAutoRecovery {
    pending: BTreeMap<String, PendingInboundRecovery>,
    flap_history: BTreeMap<String, InboundFlapState>,
}

impl InboundAutoRecovery {
    pub(super) fn schedule(
        &mut self,
        proxy: &Proxy,
        disposition: super::supervision::SourceFailureDisposition,
    ) {
        if let super::supervision::SourceFailureDisposition::Isolated {
            instance,
            tag: Some(tag),
            auto_recover: true,
        } = disposition
        {
            self.enqueue(proxy, tag, instance);
        }
    }

    pub(super) fn enqueue(
        &mut self,
        proxy: &Proxy,
        tag: String,
        failed_instance: ComponentInstanceId,
    ) {
        if !proxy.inbound_owners.owner(&tag).is_some_and(|owner| {
            owner.identity() == failed_instance && !owner.is_externally_isolated()
        }) {
            return;
        }
        if let Some(existing) = self.pending.get(&tag) {
            if existing.failed_instance == failed_instance {
                return;
            }
        }
        let now = Instant::now();
        let max_attempts = max_recovery_attempts();
        let initial_delay = initial_retry_delay();
        let max_delay = max_retry_delay();
        let stable_window = stable_uptime();
        let recovery_count = proxy.inbound_owners.recovery_count(&tag);

        let active_flap = self.flap_history.get(&tag).and_then(|flap| {
            (flap.recovered_instance == failed_instance
                && now.saturating_duration_since(flap.recovered_at) < stable_window)
                .then_some(flap.clone())
        });
        if active_flap.is_none() {
            self.flap_history.remove(&tag);
        }

        if let Some(flap) = active_flap {
            if flap.consecutive_attempts >= max_attempts {
                let reason =
                    "repeated rapid listener exits across generations exceeded circuit-breaker budget"
                        .to_owned();
                let has_live_owner = proxy.inbound_owners.owner(&tag).is_some();
                let entry = PendingInboundRecovery {
                    failed_instance,
                    attempts: flap.consecutive_attempts,
                    max_attempts,
                    next_retry_at: now,
                    next_delay: flap.next_delay,
                    circuit_open: !has_live_owner,
                    retire_only_circuit_open: true,
                    last_error: Some(reason.clone()),
                };
                let phase = if has_live_owner {
                    InboundListenerRecoveryPhase::ClosingOld
                } else {
                    InboundListenerRecoveryPhase::CircuitOpen
                };
                proxy.inbound_owners.record_listener_recovery(
                    &tag,
                    Some(InboundListenerRecoverySnapshot {
                        phase,
                        attempts: flap.consecutive_attempts,
                        max_attempts,
                        recovery_count,
                        next_retry_at_unix_ms: None,
                        recovered_at_unix_ms: None,
                        last_error: Some(reason.clone()),
                    }),
                );
                if !has_live_owner {
                    error!(
                        core_instance_id = proxy.core_instance_id(),
                        inbound_tag = %tag,
                        failed_instance = ?failed_instance,
                        attempts = flap.consecutive_attempts,
                        max_attempts,
                        recovery_count,
                        error = %reason,
                        "inbound automatic recovery circuit breaker opened after rapid cross-generation exits"
                    );
                }
                self.pending.insert(tag, entry);
                return;
            }

            let delay = flap.next_delay.min(max_delay);
            let next_retry_at = now + delay;
            let next_delay = (delay * 2).min(max_delay);
            let next_retry_at_unix_ms = now_unix_ms().saturating_add(delay.as_millis() as u64);
            let entry = PendingInboundRecovery {
                failed_instance,
                attempts: flap.consecutive_attempts,
                max_attempts,
                next_retry_at,
                next_delay,
                circuit_open: false,
                retire_only_circuit_open: false,
                last_error: None,
            };
            proxy.inbound_owners.record_listener_recovery(
                &tag,
                Some(InboundListenerRecoverySnapshot {
                    phase: InboundListenerRecoveryPhase::Scheduled,
                    attempts: flap.consecutive_attempts,
                    max_attempts,
                    recovery_count,
                    next_retry_at_unix_ms: Some(next_retry_at_unix_ms),
                    recovered_at_unix_ms: None,
                    last_error: None,
                }),
            );
            warn!(
                core_instance_id = proxy.core_instance_id(),
                inbound_tag = %tag,
                failed_instance = ?failed_instance,
                attempts = flap.consecutive_attempts,
                max_attempts,
                retry_delay_ms = delay.as_millis() as u64,
                "inbound exited again within stability window; applying cross-generation backoff"
            );
            self.pending.insert(tag, entry);
            return;
        }

        let entry = PendingInboundRecovery {
            failed_instance,
            attempts: 0,
            max_attempts,
            next_retry_at: now,
            next_delay: initial_delay,
            circuit_open: false,
            retire_only_circuit_open: false,
            last_error: None,
        };
        proxy.inbound_owners.record_listener_recovery(
            &tag,
            Some(InboundListenerRecoverySnapshot {
                phase: InboundListenerRecoveryPhase::Scheduled,
                attempts: 0,
                max_attempts,
                recovery_count,
                next_retry_at_unix_ms: Some(now_unix_ms()),
                recovered_at_unix_ms: None,
                last_error: None,
            }),
        );
        self.pending.insert(tag, entry);
    }

    fn record_recovered(
        &mut self,
        tag: &str,
        recovered_instance: ComponentInstanceId,
        used_attempts: u32,
        next_delay: Duration,
    ) {
        self.flap_history.insert(
            tag.to_owned(),
            InboundFlapState {
                recovered_instance,
                recovered_at: Instant::now(),
                consecutive_attempts: used_attempts,
                next_delay: next_delay.min(max_retry_delay()),
            },
        );
    }

    pub(super) fn next_deadline(&self) -> Option<Instant> {
        self.pending
            .values()
            .filter(|entry| !entry.circuit_open)
            .map(|entry| entry.next_retry_at)
            .min()
    }

    pub(super) fn due_tags(&self, now: Instant) -> Vec<String> {
        self.pending
            .iter()
            .filter(|(_, entry)| !entry.circuit_open && entry.next_retry_at <= now)
            .map(|(tag, _)| tag.clone())
            .collect()
    }

    pub(super) fn clear_all(&mut self) {
        self.pending.clear();
        self.flap_history.clear();
    }

    /// Reconcile queued auto-recovery entries against a newly applied
    /// configuration snapshot so removed, disabled, or replaced listeners never
    /// attempt stale resurrection.
    pub(super) fn reconcile_with_config(
        &mut self,
        proxy: &Proxy,
        config: &RuntimeConfig,
        runtime_factory: &InboundListenerRuntimeFactory,
    ) {
        let admission = runtime_factory.endpoint_admission();
        let mut drop_tags = Vec::new();
        for (tag, entry) in &self.pending {
            let configured_enabled = config.inbounds.iter().any(|inbound| inbound.tag == *tag)
                && admission.listener_enabled(tag);
            if !configured_enabled {
                drop_tags.push((tag.clone(), true));
                continue;
            }
            if let Some(owner) = proxy.inbound_owners.owner(tag) {
                if owner.identity() != entry.failed_instance || owner.is_externally_isolated() {
                    drop_tags.push((tag.clone(), false));
                }
            }
        }
        for (tag, clear_health) in drop_tags {
            self.pending.remove(&tag);
            self.flap_history.remove(&tag);
            if clear_health {
                proxy.inbound_owners.clear_listener_health_state(&tag);
            } else {
                // Config reload already replaced this listener with a fresh live generation.
                proxy.inbound_owners.record_listener_recovery(&tag, None);
            }
        }
        self.flap_history.retain(|tag, _| {
            config.inbounds.iter().any(|inbound| inbound.tag == *tag)
                && admission.listener_enabled(tag)
        });
        proxy.inbound_owners.prune_listener_health_states(config);
    }
}

pub(super) async fn wait(
    serial: &Arc<Mutex<()>>,
    next_deadline: Option<Instant>,
) -> OwnedMutexGuard<()> {
    let Some(deadline) = next_deadline else {
        std::future::pending::<()>().await;
        unreachable!()
    };
    tokio::time::sleep_until(deadline).await;
    // Share the configuration apply gate so recovery never races reload/shutdown.
    serial.clone().lock_owned().await
}

fn terminal_has_host_fault(terminal: &InboundTerminal) -> Option<EngineError> {
    if let Some(failure) = terminal.failure() {
        if !zero_runtime::component::catalog::supervision::safely_component_scoped(&failure) {
            return Some(
                std::io::Error::other(crate::component::instance::retained(failure)).into(),
            );
        }
    }
    for task in terminal.task_failures() {
        if task.class == zero_platform_tokio::contract::scope::TaskClass::Critical
            && !zero_runtime::component::catalog::supervision::safely_component_scoped(&task.source)
        {
            return Some(
                std::io::Error::other(crate::component::instance::retained(task.source.clone()))
                    .into(),
            );
        }
    }
    for failure in terminal.native_bound_failures() {
        if !zero_runtime::component::catalog::supervision::safely_component_scoped(failure) {
            return Some(
                std::io::Error::other(crate::component::instance::retained(failure.clone())).into(),
            );
        }
    }
    None
}

impl OrchestrationState {
    pub(super) async fn reconcile_isolated_inbounds(
        &mut self,
        proxy: &Proxy,
    ) -> Result<(), EngineError> {
        if proxy.host.apply().is_closing() || *self.shutdown_rx.borrow() {
            self.inbound_recovery.clear_all();
            return Ok(());
        }
        if !self
            .applied_snapshot
            .configuration_publication()
            .is_committed()
        {
            return Ok(());
        }
        let due = self.inbound_recovery.due_tags(Instant::now());
        for tag in due {
            if proxy.host.apply().is_closing() || *self.shutdown_rx.borrow() {
                self.inbound_recovery.clear_all();
                return Ok(());
            }
            self.recover_single_inbound(proxy, &tag).await?;
        }
        Ok(())
    }

    async fn recover_single_inbound(
        &mut self,
        proxy: &Proxy,
        tag: &str,
    ) -> Result<(), EngineError> {
        let Some(entry) = self.inbound_recovery.pending.get(tag).cloned() else {
            return Ok(());
        };
        let active_config = self.applied_snapshot.resource_config().clone();
        let configured = active_config
            .inbounds
            .iter()
            .find(|inbound| inbound.tag == tag)
            .cloned();
        let enabled = configured.is_some()
            && self
                .inbound_runtime_factory
                .endpoint_admission()
                .listener_enabled(tag);

        let owner = proxy.inbound_owners.owner(tag);
        if let Some(current) = &owner {
            if current.identity() != entry.failed_instance || current.is_externally_isolated() {
                self.inbound_recovery.pending.remove(tag);
                self.inbound_recovery.flap_history.remove(tag);
                proxy.inbound_owners.record_listener_recovery(tag, None);
                info!(inbound_tag = %tag, failed_instance = ?entry.failed_instance,
                    live_instance = ?current.identity(),
                    reason = if current.is_externally_isolated() { "external_isolation" } else { "inbound_superseded" },
                    "cancelled automatic inbound recovery");
                return Ok(());
            }
        }

        // Step 1: If removed or disabled, never resurrect; only retire a still-present faulted owner cleanly.
        if !enabled {
            if owner.is_some() {
                if let Err(error) = self.retire_faulted_owner(proxy, tag, None).await {
                    if !zero_runtime::component::catalog::supervision::safe_component_source(&error)
                    {
                        return Err(error);
                    }
                    self.record_recovery_retry(proxy, tag, error.to_string());
                    return Ok(());
                }
            }
            self.inbound_recovery.pending.remove(tag);
            self.inbound_recovery.flap_history.remove(tag);
            proxy.inbound_owners.clear_listener_health_state(tag);
            info!(
                core_instance_id = proxy.core_instance_id(),
                inbound_tag = %tag,
                failed_instance = ?entry.failed_instance,
                reason = "inbound_removed_or_disabled",
                "skipped automatic inbound recovery because listener is no longer enabled"
            );
            return Ok(());
        }

        let inbound = configured.expect("checked configured inbound");

        // Step 2: Recheck the exact generation under the apply gate.
        if let Some(owner) = owner {
            // Old owner is still present: strictly confirm physical close receipts before rebuild.
            self.publish_recovery_phase(
                proxy,
                tag,
                InboundListenerRecoveryPhase::ClosingOld,
                entry.attempts,
                entry.max_attempts,
                None,
                entry.last_error.clone(),
            );
            if let Err(error) = self.retire_faulted_owner(proxy, tag, Some(&inbound)).await {
                if !zero_runtime::component::catalog::supervision::safe_component_source(&error) {
                    return Err(error);
                }
                self.record_recovery_retry(proxy, tag, error.to_string());
                return Ok(());
            }
            if owner.is_externally_isolated() {
                self.inbound_recovery.pending.remove(tag);
                self.inbound_recovery.flap_history.remove(tag);
                proxy.inbound_owners.record_listener_recovery(tag, None);
                return Ok(());
            }
        }

        // Recheck shutdown/enablement after awaiting old owner close receipts.
        if proxy.host.apply().is_closing() || *self.shutdown_rx.borrow() {
            self.inbound_recovery.clear_all();
            return Ok(());
        }
        if proxy.inbound_owners.owner(tag).is_some() {
            self.record_recovery_retry(
                proxy,
                tag,
                "previous inbound owner still present after shutdown confirmation".to_owned(),
            );
            return Ok(());
        }

        if entry.retire_only_circuit_open {
            if let Some(pending) = self.inbound_recovery.pending.get_mut(tag) {
                pending.circuit_open = true;
            }
            let recovery_count = proxy.inbound_owners.recovery_count(tag);
            proxy.inbound_owners.record_listener_recovery(
                tag,
                Some(InboundListenerRecoverySnapshot {
                    phase: InboundListenerRecoveryPhase::CircuitOpen,
                    attempts: entry.attempts,
                    max_attempts: entry.max_attempts,
                    recovery_count,
                    next_retry_at_unix_ms: None,
                    recovered_at_unix_ms: None,
                    last_error: entry.last_error.clone(),
                }),
            );
            self.publish_endpoint_facts(proxy);
            error!(
                core_instance_id = proxy.core_instance_id(),
                inbound_tag = %tag,
                failed_instance = ?entry.failed_instance,
                attempts = entry.attempts,
                max_attempts = entry.max_attempts,
                recovery_count,
                error = entry
                    .last_error
                    .as_deref()
                    .unwrap_or("rapid cross-generation exits exceeded circuit-breaker budget"),
                "inbound automatic recovery circuit breaker opened after retiring faulted generation"
            );
            return Ok(());
        }

        // Step 3: Rebuild only this isolated inbound from the current effective configuration.
        self.publish_recovery_phase(
            proxy,
            tag,
            InboundListenerRecoveryPhase::Rebuilding,
            entry.attempts,
            entry.max_attempts,
            None,
            entry.last_error.clone(),
        );
        let runtime_factory = match self.inbound_runtime_factory.with_prepared_components() {
            Ok(factory) => factory.without_preparing(),
            Err(_) => self.inbound_runtime_factory.clone().without_preparing(),
        };

        let rebuild_result = self
            .rebuild_single_inbound(proxy, &runtime_factory, &active_config, &inbound)
            .await;

        match rebuild_result {
            Ok(new_instance) => {
                let used_attempts = entry.attempts.saturating_add(1);
                self.inbound_recovery.pending.remove(tag);
                self.inbound_recovery.record_recovered(
                    tag,
                    new_instance,
                    used_attempts,
                    entry.next_delay,
                );
                let recovery_count = proxy.inbound_owners.recovery_count(tag).saturating_add(1);
                proxy.inbound_owners.record_listener_recovery(
                    tag,
                    Some(InboundListenerRecoverySnapshot {
                        phase: InboundListenerRecoveryPhase::Recovered,
                        attempts: used_attempts,
                        max_attempts: entry.max_attempts,
                        recovery_count,
                        next_retry_at_unix_ms: None,
                        recovered_at_unix_ms: Some(now_unix_ms()),
                        last_error: None,
                    }),
                );
                self.publish_endpoint_facts(proxy);
                info!(
                    core_instance_id = proxy.core_instance_id(),
                    inbound_tag = %tag,
                    protocol = inbound.protocol.protocol_name(),
                    transport = inbound.transport_label(),
                    listen_address = %inbound.listen.address,
                    listen_port = inbound.listen.port,
                    failed_instance = ?entry.failed_instance,
                    recovered_instance = ?new_instance,
                    attempts = used_attempts,
                    recovery_count,
                    "automatically recovered isolated inbound listener"
                );
                Ok(())
            }
            Err(error) => {
                if !zero_runtime::component::catalog::supervision::safe_component_source(&error) {
                    return Err(error);
                }
                // Clean up any partial candidate owner or bind reservation left by the failed rebuild,
                // without ever swallowing a latent Host fault surfaced during close confirmation.
                let mut host_fault: Option<EngineError> = None;
                let reserve_retire = proxy
                    .inbound_owners
                    .retire_bind_reservations_reported(
                        Instant::now() + CONFIRM_SHUTDOWN_BUDGET,
                        |failed_tag, terminal| {
                            runtime_factory.publish_inbound_terminal(failed_tag, terminal);
                            if host_fault.is_none() {
                                host_fault = terminal_has_host_fault(terminal);
                            }
                            Ok(())
                        },
                    )
                    .await;
                if let Err(cleanup_err) = reserve_retire {
                    if !zero_runtime::component::catalog::supervision::safe_component_source(
                        &cleanup_err,
                    ) {
                        host_fault.get_or_insert(cleanup_err);
                    }
                }
                if proxy.inbound_owners.owner(tag).is_some() {
                    if let Err(retire_err) = self.retire_faulted_owner(proxy, tag, None).await {
                        if !zero_runtime::component::catalog::supervision::safe_component_source(
                            &retire_err,
                        ) {
                            host_fault.get_or_insert(retire_err);
                        }
                    }
                }
                if let Some(fatal) = host_fault {
                    return Err(fatal);
                }
                self.record_recovery_retry(proxy, tag, error.to_string());
                Ok(())
            }
        }
    }

    async fn retire_faulted_owner(
        &mut self,
        proxy: &Proxy,
        tag: &str,
        retain_for_config: Option<&zero_config::InboundConfig>,
    ) -> Result<(), EngineError> {
        if let Some(cfg) = retain_for_config {
            let _ = proxy.inbound_owners.retain_recovery(tag, cfg);
        }
        if let Some(shutdown) = self.listener_stops.get(tag) {
            shutdown.send_replace(true);
        }
        if let Some(owner) = proxy.inbound_owners.owner(tag) {
            owner.task_access().request_stop();
        }
        let Some(receipt) = proxy
            .inbound_owners
            .confirm_shutdown(tag, Instant::now() + CONFIRM_SHUTDOWN_BUDGET)
            .await?
        else {
            return Ok(());
        };
        if let Some(host_fault) = terminal_has_host_fault(receipt.terminal()) {
            return Err(host_fault);
        }
        self.listener_stops.remove(tag);
        self.active_inbounds.remove(tag);
        if receipt.terminal().joined_tasks() > 0 && receipt.terminal().failure().is_none() {
            self.expected_listener_exits = self.expected_listener_exits.saturating_add(1);
        }
        proxy.inbound_owners.release_closed(receipt, |terminal| {
            self.inbound_runtime_factory
                .publish_inbound_terminal(tag, terminal);
            Ok(())
        })?;
        Ok(())
    }

    async fn rebuild_single_inbound(
        &mut self,
        proxy: &Proxy,
        runtime_factory: &InboundListenerRuntimeFactory,
        config: &Arc<RuntimeConfig>,
        inbound: &zero_config::InboundConfig,
    ) -> Result<ComponentInstanceId, EngineError> {
        let prepared = proxy
            .inbound_owners
            .prepare_recovery_bind_in_config(inbound.clone(), config, false)?
            .or(proxy.protocols.prepare_inbound_bind_in_config(
                runtime_factory.listener_config(inbound),
                config,
            )?);
        let (shutdown_tx, _) = watch::channel(false);
        let bound = listeners::bind_prepared_listener(
            &proxy.protocols,
            runtime_factory,
            self.source_dir.as_deref(),
            inbound,
            shutdown_tx.clone(),
            NonZeroUsize::new(RECOVERY_BIND_ATTEMPTS).unwrap(),
            prepared,
        )
        .await?;
        let owner = listeners::spawn_inbound_listener(
            &proxy.protocols,
            self.source_dir.as_deref(),
            runtime_factory,
            inbound,
            bound,
            shutdown_tx.clone(),
            &mut self.listeners,
        )?;
        self.listener_stops.insert(inbound.tag.clone(), shutdown_tx);
        self.active_inbounds
            .insert(inbound.tag.clone(), inbound.clone());
        owner.wait_ready().await?;
        Ok(owner.identity())
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_recovery_phase(
        &self,
        proxy: &Proxy,
        tag: &str,
        phase: InboundListenerRecoveryPhase,
        attempts: u32,
        max_attempts: u32,
        next_retry_at_unix_ms: Option<u64>,
        last_error: Option<String>,
    ) {
        let recovery_count = proxy.inbound_owners.recovery_count(tag);
        proxy.inbound_owners.record_listener_recovery(
            tag,
            Some(InboundListenerRecoverySnapshot {
                phase,
                attempts,
                max_attempts,
                recovery_count,
                next_retry_at_unix_ms,
                recovered_at_unix_ms: None,
                last_error,
            }),
        );
    }

    fn record_recovery_retry(&mut self, proxy: &Proxy, tag: &str, raw_error: String) {
        let sanitized = zero_api::sanitize_diagnostic_summary(&raw_error);
        let Some(entry) = self.inbound_recovery.pending.get_mut(tag) else {
            return;
        };
        entry.attempts = entry.attempts.saturating_add(1);
        entry.last_error = Some(sanitized.clone());
        let recovery_count = proxy.inbound_owners.recovery_count(tag);
        if entry.attempts >= entry.max_attempts {
            entry.circuit_open = true;
            proxy.inbound_owners.record_listener_recovery(
                tag,
                Some(InboundListenerRecoverySnapshot {
                    phase: InboundListenerRecoveryPhase::CircuitOpen,
                    attempts: entry.attempts,
                    max_attempts: entry.max_attempts,
                    recovery_count,
                    next_retry_at_unix_ms: None,
                    recovered_at_unix_ms: None,
                    last_error: Some(sanitized.clone()),
                }),
            );
            error!(
                core_instance_id = proxy.core_instance_id(),
                inbound_tag = %tag,
                failed_instance = ?entry.failed_instance,
                attempts = entry.attempts,
                max_attempts = entry.max_attempts,
                error = %sanitized,
                "inbound automatic recovery circuit breaker opened after repeated failures"
            );
        } else {
            let delay = entry.next_delay;
            entry.next_retry_at = Instant::now() + delay;
            entry.next_delay = (delay * 2).min(max_retry_delay());
            let next_retry_at_unix_ms = now_unix_ms().saturating_add(delay.as_millis() as u64);
            proxy.inbound_owners.record_listener_recovery(
                tag,
                Some(InboundListenerRecoverySnapshot {
                    phase: InboundListenerRecoveryPhase::Scheduled,
                    attempts: entry.attempts,
                    max_attempts: entry.max_attempts,
                    recovery_count,
                    next_retry_at_unix_ms: Some(next_retry_at_unix_ms),
                    recovered_at_unix_ms: None,
                    last_error: Some(sanitized.clone()),
                }),
            );
            warn!(
                core_instance_id = proxy.core_instance_id(),
                inbound_tag = %tag,
                failed_instance = ?entry.failed_instance,
                attempts = entry.attempts,
                max_attempts = entry.max_attempts,
                retry_delay_ms = delay.as_millis() as u64,
                error = %sanitized,
                "inbound automatic recovery attempt failed; scheduled bounded backoff retry"
            );
        }
    }
}
