//! Freeze actual device scalars only after paying their original row storage.
use super::*;
use crate::adapters::devices::HealthRow;
use serde::ser::{SerializeMap, SerializeStruct};
use std::{io, sync::Arc};
use zero_api::{
    ConfigApplyHealthSnapshot, ControlLinkStatus, InboundListenerHealthSnapshot,
    MetadataBudgetHealthSnapshot,
};
use zero_engine::ConfigRollbackImpairment;
use zero_runtime::configuration::ControlBudgetPermit;

mod rows;
use rows::{control_link_workspace_bytes, Rows};

pub(in crate::runtime::handle) fn metadata_budget_health(
    proxy: &crate::Proxy,
) -> MetadataBudgetHealthSnapshot {
    let snap = proxy
        .protocols
        .runtime_host()
        .original_budgets()
        .packet
        .driver_metadata_view()
        .snapshot();
    let occupied_allocations = snap.occupied.allocations();
    let limit_allocations = snap.limit.allocations();
    let occupied_bytes = snap.occupied.bytes();
    let limit_bytes = snap.limit.bytes();
    let exhausted = (limit_allocations > 0 && occupied_allocations >= limit_allocations)
        || (limit_bytes > 0 && occupied_bytes >= limit_bytes);
    MetadataBudgetHealthSnapshot {
        occupied_allocations,
        limit_allocations,
        occupied_bytes,
        limit_bytes,
        exhausted,
    }
}

pub(in crate::runtime::handle) struct RuntimeHealthEvaluation {
    pub(in crate::runtime::handle) healthy: bool,
    pub(in crate::runtime::handle) forwarding_ready: bool,
    pub(in crate::runtime::handle) degraded_reasons: Vec<String>,
}

/// Evaluate current runtime health and forwarding readiness strictly from live
/// runtime facts (`metadata_budget`, `inbound_listeners`, isolated components/
/// inbounds, `pending_cleanup`, and active `rollback_impairment`). Historical
/// `last_config_apply` records (including subsequent rejected `not_needed`
/// attempts) MUST NEVER clear an active `rollback_impairment` or poison a
/// healthy runtime.
pub(in crate::runtime::handle) fn evaluate_runtime_health(
    metadata_budget: &MetadataBudgetHealthSnapshot,
    inbound_listeners: &[InboundListenerHealthSnapshot],
    isolated_components: usize,
    isolated_inbounds: usize,
    pending_cleanup: bool,
    rollback_impairment: Option<ConfigRollbackImpairment>,
) -> RuntimeHealthEvaluation {
    let mut reasons = Vec::new();
    let mut rollback_impaired = false;
    let missing_inbounds = inbound_listeners.iter().filter(|l| l.missing).count();
    if metadata_budget.exhausted {
        reasons.push("metadata_budget_exhausted".to_owned());
    }
    if isolated_components > 0 {
        reasons.push(format!("isolated_components:{isolated_components}"));
    }
    if isolated_inbounds > 0 {
        reasons.push(format!("isolated_inbounds:{isolated_inbounds}"));
    }
    if missing_inbounds > 0 {
        reasons.push(format!("missing_inbounds:{missing_inbounds}"));
    }
    if pending_cleanup {
        reasons.push("pending_resource_cleanup".to_owned());
    }
    match rollback_impairment {
        Some(ConfigRollbackImpairment::Failed) => {
            rollback_impaired = true;
            reasons.push("config_rollback_failed".to_owned());
        }
        Some(ConfigRollbackImpairment::Unconfirmed) => {
            rollback_impaired = true;
            reasons.push("config_rollback_unconfirmed".to_owned());
        }
        None => {}
    }
    let mut any_capacity_waiting = false;
    for listener in inbound_listeners {
        if listener.capacity_waiting {
            any_capacity_waiting = true;
            reasons.push(format!("inbound_capacity_waiting:{}", listener.tag));
        }
    }
    let healthy = reasons.is_empty();
    let unavailable_inbounds = inbound_listeners
        .iter()
        .filter(|l| l.isolated || l.missing)
        .count()
        .max(isolated_inbounds.saturating_add(missing_inbounds));
    let all_inbounds_unavailable =
        unavailable_inbounds > 0 && unavailable_inbounds >= inbound_listeners.len();
    let forwarding_ready = !metadata_budget.exhausted
        && !rollback_impaired
        && !any_capacity_waiting
        && !all_inbounds_unavailable;
    RuntimeHealthEvaluation {
        healthy,
        forwarding_ready,
        degraded_reasons: reasons,
    }
}

fn config_apply_workspace_bytes(apply: &ConfigApplyHealthSnapshot) -> usize {
    std::mem::size_of::<ConfigApplyHealthSnapshot>()
        + apply.stage.as_ref().map_or(0, String::len)
        + apply.error.as_ref().map_or(0, String::len)
}

fn inbound_listener_dynamic_bytes(listener: &InboundListenerHealthSnapshot) -> usize {
    let mut bytes = listener.tag.len()
        + listener.protocol.as_ref().map_or(0, String::len)
        + listener.transport.as_ref().map_or(0, String::len)
        + listener.listen_address.as_ref().map_or(0, String::len);
    if let Some(ref failure) = listener.last_failure {
        bytes = bytes
            .saturating_add(failure.operation.len())
            .saturating_add(failure.stage.len())
            .saturating_add(failure.reason.len())
            .saturating_add(failure.impact.len())
            .saturating_add(failure.io_kind.as_ref().map_or(0, String::len))
            .saturating_add(failure.summary.len());
    }
    if let Some(ref recovery) = listener.recovery {
        bytes = bytes.saturating_add(recovery.last_error.as_ref().map_or(0, String::len));
    }
    bytes
}

pub struct ProxyHealthQuery<'a> {
    engine: &'a zero_engine::Engine,
    snapshot: Arc<zero_engine::EngineRuntimeSnapshot>,
    metadata_budget: MetadataBudgetHealthSnapshot,
    inbound_listeners: Vec<InboundListenerHealthSnapshot>,
    isolated_components: usize,
    isolated_inbounds: usize,
    missing_inbounds: usize,
    pending_cleanup: bool,
    cleanup_waits: Vec<zero_api::CleanupWait>,
    config_retryable_now: Option<bool>,
    last_config_apply: Option<ConfigApplyHealthSnapshot>,
    degraded_reasons: Vec<String>,
    healthy: bool,
    forwarding_ready: bool,
    rows: Vec<HealthRow>,
    control_link: Option<ControlLinkStatus>,
}
impl std::fmt::Debug for ProxyHealthQuery<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyHealthQuery").finish_non_exhaustive()
    }
}

pub struct ProxyDiagnosticsQuery<'a> {
    resources: zero_api::resource_usage::ResourceUsage,
    _engine: &'a zero_engine::Engine,
    stats: zero_api::StatsSnapshot,
    metadata_budget: MetadataBudgetHealthSnapshot,
    inbound_listeners: Vec<InboundListenerHealthSnapshot>,
    isolated_components: usize,
    isolated_inbounds: usize,
    missing_inbounds: usize,
    pending_cleanup: bool,
    cleanup_waits: Vec<zero_api::CleanupWait>,
    config_retryable_now: Option<bool>,
    last_config_apply: Option<ConfigApplyHealthSnapshot>,
    degraded_reasons: Vec<String>,
    healthy: bool,
    forwarding_ready: bool,
}
impl std::fmt::Debug for ProxyDiagnosticsQuery<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyDiagnosticsQuery")
            .finish_non_exhaustive()
    }
}

impl ProxyHandle {
    fn control_cleanup_waits(
        &self,
        workspace: &mut ControlBudgetPermit,
    ) -> io::Result<Vec<zero_api::CleanupWait>> {
        // Freeze an empty observation without charging healthy queries. If
        // pending, prepay up to one row per owner class and its fixed labels
        // before collecting any strings, even if an owner settles meanwhile.
        if !self.has_raw_pending_cleanup() {
            return Ok(Vec::new());
        }
        workspace.grow(3 * (std::mem::size_of::<zero_api::CleanupWait>() + 48))?;
        Ok(self.cleanup_waits())
    }

    pub fn control_health_query(
        &self,
        workspace: &mut ControlBudgetPermit,
    ) -> io::Result<ProxyHealthQuery<'_>> {
        let engine = self.proxy.engine();
        let snapshot = engine.runtime_snapshot();
        let admission = zero_engine::EndpointAdmission::from_snapshot(&snapshot);
        let orchestration_ready = *self.proxy.orchestration_ready.borrow();
        #[cfg(feature = "raw-ip-runtime")]
        let count = self
            .proxy
            .protocols
            .device_health_row_count(snapshot.config())?;
        #[cfg(not(feature = "raw-ip-runtime"))]
        let count: usize = 0;
        let listener_count = self
            .proxy
            .inbound_owners
            .listener_health_count_for_config(snapshot.config(), &admission);
        let row_bytes = count
            .checked_mul(std::mem::size_of::<HealthRow>())
            .ok_or_else(|| io::Error::other("device health workspace size overflow"))?;
        let listener_bytes = listener_count
            .checked_mul(std::mem::size_of::<InboundListenerHealthSnapshot>())
            .ok_or_else(|| io::Error::other("listener health workspace size overflow"))?;
        let total_bytes = row_bytes
            .checked_add(listener_bytes)
            .ok_or_else(|| io::Error::other("health workspace size overflow"))?;
        workspace.grow(total_bytes)?;
        let mut rows = Vec::new();
        rows.try_reserve_exact(count).map_err(io::Error::other)?;
        #[cfg(feature = "raw-ip-runtime")]
        self.proxy
            .protocols
            .fill_device_health_rows(snapshot.config(), &mut rows);
        let mut inbound_listeners = Vec::new();
        inbound_listeners
            .try_reserve_exact(listener_count)
            .map_err(io::Error::other)?;
        self.proxy.inbound_owners.fill_listener_health_for_config(
            snapshot.config(),
            &admission,
            orchestration_ready,
            &mut inbound_listeners,
        );
        let listener_dynamic_bytes: usize = inbound_listeners
            .iter()
            .map(inbound_listener_dynamic_bytes)
            .sum();
        if listener_dynamic_bytes > 0 {
            workspace.grow(listener_dynamic_bytes)?;
        }
        let metadata_budget = metadata_budget_health(&self.proxy);
        let isolated_components = self.proxy.protocols.faulted_component_instances().len();
        let isolated_inbounds = self.proxy.inbound_owners.faulted_count();
        let missing_inbounds = inbound_listeners.iter().filter(|l| l.missing).count();
        let (last_config_apply, rollback_impairment) = engine.config_apply_runtime_state();
        let (cleanup_waits, pending_cleanup, config_retryable_now) = self.cleanup_status(
            self.control_cleanup_waits(workspace)?,
            last_config_apply.as_ref(),
            rollback_impairment,
        );
        if let Some(ref apply) = last_config_apply {
            workspace.grow(config_apply_workspace_bytes(apply))?;
        }
        let evaluation = evaluate_runtime_health(
            &metadata_budget,
            &inbound_listeners,
            isolated_components,
            isolated_inbounds,
            pending_cleanup,
            rollback_impairment,
        );
        if !evaluation.degraded_reasons.is_empty() {
            let reason_bytes: usize = evaluation
                .degraded_reasons
                .iter()
                .map(|r| std::mem::size_of::<String>() + r.len())
                .sum();
            workspace.grow(reason_bytes)?;
        }
        let control_link = engine.control_link_status();
        if let Some(ref link) = control_link {
            workspace.grow(control_link_workspace_bytes(link))?;
        }
        Ok(ProxyHealthQuery {
            engine,
            snapshot,
            metadata_budget,
            inbound_listeners,
            isolated_components,
            isolated_inbounds,
            missing_inbounds,
            pending_cleanup,
            cleanup_waits,
            config_retryable_now,
            last_config_apply,
            degraded_reasons: evaluation.degraded_reasons,
            healthy: evaluation.healthy,
            forwarding_ready: evaluation.forwarding_ready,
            rows,
            control_link,
        })
    }

    pub fn control_diagnostics_query(
        &self,
        workspace: &mut ControlBudgetPermit,
    ) -> io::Result<ProxyDiagnosticsQuery<'_>> {
        let engine = self.proxy.engine();
        let snapshot = engine.runtime_snapshot();
        let admission = zero_engine::EndpointAdmission::from_snapshot(&snapshot);
        let orchestration_ready = *self.proxy.orchestration_ready.borrow();
        let listener_count = self
            .proxy
            .inbound_owners
            .listener_health_count_for_config(snapshot.config(), &admission);
        let listener_bytes = listener_count
            .checked_mul(std::mem::size_of::<InboundListenerHealthSnapshot>())
            .ok_or_else(|| io::Error::other("diagnostics listener workspace size overflow"))?;
        workspace.grow(listener_bytes)?;
        let mut inbound_listeners = Vec::new();
        inbound_listeners
            .try_reserve_exact(listener_count)
            .map_err(io::Error::other)?;
        self.proxy.inbound_owners.fill_listener_health_for_config(
            snapshot.config(),
            &admission,
            orchestration_ready,
            &mut inbound_listeners,
        );
        let listener_dynamic_bytes: usize = inbound_listeners
            .iter()
            .map(inbound_listener_dynamic_bytes)
            .sum();
        if listener_dynamic_bytes > 0 {
            workspace.grow(listener_dynamic_bytes)?;
        }
        let metadata_budget = metadata_budget_health(&self.proxy);
        let isolated_components = self.proxy.protocols.faulted_component_instances().len();
        let isolated_inbounds = self.proxy.inbound_owners.faulted_count();
        let missing_inbounds = inbound_listeners.iter().filter(|l| l.missing).count();
        let (last_config_apply, rollback_impairment) = engine.config_apply_runtime_state();
        let (cleanup_waits, pending_cleanup, config_retryable_now) = self.cleanup_status(
            self.control_cleanup_waits(workspace)?,
            last_config_apply.as_ref(),
            rollback_impairment,
        );
        if let Some(ref apply) = last_config_apply {
            workspace.grow(config_apply_workspace_bytes(apply))?;
        }
        let evaluation = evaluate_runtime_health(
            &metadata_budget,
            &inbound_listeners,
            isolated_components,
            isolated_inbounds,
            pending_cleanup,
            rollback_impairment,
        );
        if !evaluation.degraded_reasons.is_empty() {
            let reason_bytes: usize = evaluation
                .degraded_reasons
                .iter()
                .map(|r| std::mem::size_of::<String>() + r.len())
                .sum();
            workspace.grow(reason_bytes)?;
        }
        let stats = engine.stats_snapshot();
        Ok(ProxyDiagnosticsQuery {
            resources: super::super::resource_usage::snapshot(&self.proxy, Some(workspace))?,
            _engine: engine,
            stats,
            metadata_budget,
            inbound_listeners,
            isolated_components,
            isolated_inbounds,
            missing_inbounds,
            pending_cleanup,
            cleanup_waits,
            config_retryable_now,
            last_config_apply,
            degraded_reasons: evaluation.degraded_reasons,
            healthy: evaluation.healthy,
            forwarding_ready: evaluation.forwarding_ready,
        })
    }
}
impl ProxyHealthQuery<'_> {
    pub fn body(&self) -> impl Serialize + '_ {
        Body(self)
    }
}
impl Serialize for ProxyHealthQuery<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut out = s.serialize_map(Some(1))?;
        out.serialize_entry("health", &Body(self))?;
        out.end()
    }
}
impl ProxyDiagnosticsQuery<'_> {
    pub fn body(&self) -> impl Serialize + '_ {
        DiagnosticsBody(self)
    }
}
impl Serialize for ProxyDiagnosticsQuery<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut out = s.serialize_map(Some(1))?;
        out.serialize_entry("diagnostics", &DiagnosticsBody(self))?;
        out.end()
    }
}
struct Body<'a>(&'a ProxyHealthQuery<'a>);
impl Serialize for Body<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let view = self.0;
        let binary_sha256 = view.engine.binary_sha256();
        let field_count = 9
            + usize::from(zero_api::KERNEL_GIT_COMMIT.is_some())
            + usize::from(binary_sha256.is_some())
            + usize::from(!view.degraded_reasons.is_empty())
            + usize::from(view.isolated_components > 0)
            + usize::from(view.isolated_inbounds > 0)
            + usize::from(view.missing_inbounds > 0)
            + usize::from(view.pending_cleanup)
            + usize::from(!view.cleanup_waits.is_empty())
            + usize::from(view.config_retryable_now.is_some())
            + usize::from(view.last_config_apply.is_some())
            + usize::from(!view.inbound_listeners.is_empty())
            + usize::from(!view.rows.is_empty())
            + usize::from(view.control_link.is_some());
        let mut out = s.serialize_struct("HealthSnapshot", field_count)?;
        out.serialize_field("engine_build_id", env!("CARGO_PKG_VERSION"))?;
        if let Some(git_commit) = zero_api::KERNEL_GIT_COMMIT {
            out.serialize_field("git_commit", git_commit)?;
        }
        if let Some(sha256) = binary_sha256 {
            out.serialize_field("binary_sha256", sha256)?;
        }
        out.serialize_field("target", zero_api::KERNEL_TARGET)?;
        out.serialize_field("core_instance_id", view.engine.core_instance_id())?;
        out.serialize_field("config_generation", &view.engine.config_generation())?;
        out.serialize_field("started_at_unix_ms", &view.engine.started_at_unix_ms())?;
        out.serialize_field("healthy", &view.healthy)?;
        out.serialize_field("process_alive", &true)?;
        out.serialize_field("forwarding_ready", &view.forwarding_ready)?;
        if !view.degraded_reasons.is_empty() {
            out.serialize_field("degraded_reasons", &view.degraded_reasons)?;
        }
        if view.isolated_components > 0 {
            out.serialize_field("isolated_components", &view.isolated_components)?;
        }
        if view.isolated_inbounds > 0 {
            out.serialize_field("isolated_inbounds", &view.isolated_inbounds)?;
        }
        if view.missing_inbounds > 0 {
            out.serialize_field("missing_inbounds", &view.missing_inbounds)?;
        }
        if view.pending_cleanup {
            out.serialize_field("pending_cleanup", &view.pending_cleanup)?;
        }
        if !view.cleanup_waits.is_empty() {
            out.serialize_field("cleanup_waits", &view.cleanup_waits)?;
        }
        if let Some(retryable) = view.config_retryable_now {
            out.serialize_field("config_retryable_now", &retryable)?;
        }
        if let Some(apply) = &view.last_config_apply {
            out.serialize_field("last_config_apply", apply)?;
        }
        out.serialize_field("metadata_budget", &view.metadata_budget)?;
        if !view.inbound_listeners.is_empty() {
            out.serialize_field("inbound_listeners", &view.inbound_listeners)?;
        }
        if !view.rows.is_empty() {
            out.serialize_field("outbound_devices", &Rows(view))?;
        }
        if let Some(control_link) = &view.control_link {
            out.serialize_field("control_link", control_link)?;
        }
        out.end()
    }
}
struct DiagnosticsBody<'a>(&'a ProxyDiagnosticsQuery<'a>);
impl Serialize for DiagnosticsBody<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let view = self.0;
        let mut out = s.serialize_map(None)?;
        out.serialize_entry("healthy", &view.healthy)?;
        out.serialize_entry("process_alive", &true)?;
        out.serialize_entry("forwarding_ready", &view.forwarding_ready)?;
        if !view.degraded_reasons.is_empty() {
            out.serialize_entry("degraded_reasons", &view.degraded_reasons)?;
        }
        if view.isolated_components > 0 {
            out.serialize_entry("isolated_components", &view.isolated_components)?;
        }
        if view.isolated_inbounds > 0 {
            out.serialize_entry("isolated_inbounds", &view.isolated_inbounds)?;
        }
        if view.missing_inbounds > 0 {
            out.serialize_entry("missing_inbounds", &view.missing_inbounds)?;
        }
        if view.pending_cleanup {
            out.serialize_entry("pending_cleanup", &view.pending_cleanup)?;
        }
        if !view.cleanup_waits.is_empty() {
            out.serialize_entry("cleanup_waits", &view.cleanup_waits)?;
        }
        if let Some(retryable) = view.config_retryable_now {
            out.serialize_entry("config_retryable_now", &retryable)?;
        }
        if let Some(apply) = &view.last_config_apply {
            out.serialize_entry("last_config_apply", apply)?;
        }
        out.serialize_entry("active_sessions", &view.stats.active_sessions)?;
        out.serialize_entry("completed_sessions", &view.stats.completed_sessions)?;
        out.serialize_entry("failed_sessions", &view.stats.failed_sessions)?;
        out.serialize_entry("udp_upstream", &view.stats.udp_upstream)?;
        out.serialize_entry("resource_usage", &view.resources)?;
        out.serialize_entry("metadata_budget", &view.metadata_budget)?;
        if !view.inbound_listeners.is_empty() {
            out.serialize_entry("inbound_listeners", &view.inbound_listeners)?;
        }
        out.end()
    }
}
#[cfg(all(test, feature = "wireguard"))]
#[path = "tests/health.rs"]
mod tests;
