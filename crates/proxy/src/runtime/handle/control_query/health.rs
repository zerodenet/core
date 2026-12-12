//! Freeze actual device scalars only after paying their original row storage.
use super::*;
use crate::adapters::devices::HealthRow;
use serde::ser::{SerializeMap, SerializeSeq, SerializeStruct};
use std::{io, sync::Arc};
use zero_api::{InboundListenerHealthSnapshot, MetadataBudgetHealthSnapshot};
use zero_runtime::configuration::ControlBudgetPermit;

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

pub(in crate::runtime::handle) fn compute_degraded_reasons(
    metadata_budget: &MetadataBudgetHealthSnapshot,
    inbound_listeners: &[InboundListenerHealthSnapshot],
) -> Vec<String> {
    let mut reasons = Vec::new();
    if metadata_budget.exhausted {
        reasons.push("metadata_budget_exhausted".to_owned());
    }
    for listener in inbound_listeners {
        if listener.capacity_waiting {
            reasons.push(format!("inbound_capacity_waiting:{}", listener.tag));
        }
    }
    reasons
}

pub struct ProxyHealthQuery<'a> {
    engine: &'a zero_engine::Engine,
    snapshot: Arc<zero_engine::EngineRuntimeSnapshot>,
    metadata_budget: MetadataBudgetHealthSnapshot,
    inbound_listeners: Vec<InboundListenerHealthSnapshot>,
    degraded_reasons: Vec<String>,
    forwarding_ready: bool,
    rows: Vec<HealthRow>,
}
impl std::fmt::Debug for ProxyHealthQuery<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyHealthQuery").finish_non_exhaustive()
    }
}

pub struct ProxyDiagnosticsQuery<'a> {
    _engine: &'a zero_engine::Engine,
    stats: zero_api::StatsSnapshot,
    metadata_budget: MetadataBudgetHealthSnapshot,
    inbound_listeners: Vec<InboundListenerHealthSnapshot>,
    degraded_reasons: Vec<String>,
    forwarding_ready: bool,
}
impl std::fmt::Debug for ProxyDiagnosticsQuery<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyDiagnosticsQuery")
            .finish_non_exhaustive()
    }
}

impl ProxyHandle {
    pub fn control_health_query(
        &self,
        workspace: &mut ControlBudgetPermit,
    ) -> io::Result<ProxyHealthQuery<'_>> {
        let engine = self.proxy.engine();
        let snapshot = engine.runtime_snapshot();
        #[cfg(feature = "raw-ip-runtime")]
        let count = self
            .proxy
            .protocols
            .device_health_row_count(snapshot.config())?;
        #[cfg(not(feature = "raw-ip-runtime"))]
        let count: usize = 0;
        let listener_count = self.proxy.inbound_owners.listener_health_count();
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
        self.proxy
            .inbound_owners
            .fill_listener_health(&mut inbound_listeners);
        let metadata_budget = metadata_budget_health(&self.proxy);
        let degraded_reasons = compute_degraded_reasons(&metadata_budget, &inbound_listeners);
        if !degraded_reasons.is_empty() {
            let reason_bytes: usize = degraded_reasons
                .iter()
                .map(|r| std::mem::size_of::<String>() + r.len())
                .sum();
            workspace.grow(reason_bytes)?;
        }
        let forwarding_ready = degraded_reasons.is_empty();
        Ok(ProxyHealthQuery {
            engine,
            snapshot,
            metadata_budget,
            inbound_listeners,
            degraded_reasons,
            forwarding_ready,
            rows,
        })
    }

    pub fn control_diagnostics_query(
        &self,
        workspace: &mut ControlBudgetPermit,
    ) -> io::Result<ProxyDiagnosticsQuery<'_>> {
        let engine = self.proxy.engine();
        let listener_count = self.proxy.inbound_owners.listener_health_count();
        let listener_bytes = listener_count
            .checked_mul(std::mem::size_of::<InboundListenerHealthSnapshot>())
            .ok_or_else(|| io::Error::other("diagnostics listener workspace size overflow"))?;
        workspace.grow(listener_bytes)?;
        let mut inbound_listeners = Vec::new();
        inbound_listeners
            .try_reserve_exact(listener_count)
            .map_err(io::Error::other)?;
        self.proxy
            .inbound_owners
            .fill_listener_health(&mut inbound_listeners);
        let metadata_budget = metadata_budget_health(&self.proxy);
        let degraded_reasons = compute_degraded_reasons(&metadata_budget, &inbound_listeners);
        if !degraded_reasons.is_empty() {
            let reason_bytes: usize = degraded_reasons
                .iter()
                .map(|r| std::mem::size_of::<String>() + r.len())
                .sum();
            workspace.grow(reason_bytes)?;
        }
        let forwarding_ready = degraded_reasons.is_empty();
        let stats = engine.stats_snapshot();
        Ok(ProxyDiagnosticsQuery {
            _engine: engine,
            stats,
            metadata_budget,
            inbound_listeners,
            degraded_reasons,
            forwarding_ready,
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
        let field_count = 7
            + usize::from(!view.degraded_reasons.is_empty())
            + usize::from(!view.inbound_listeners.is_empty())
            + usize::from(!view.rows.is_empty());
        let mut out = s.serialize_struct("HealthSnapshot", field_count)?;
        out.serialize_field("engine_build_id", env!("CARGO_PKG_VERSION"))?;
        out.serialize_field("core_instance_id", view.engine.core_instance_id())?;
        out.serialize_field("started_at_unix_ms", &view.engine.started_at_unix_ms())?;
        out.serialize_field("healthy", &view.forwarding_ready)?;
        out.serialize_field("process_alive", &true)?;
        out.serialize_field("forwarding_ready", &view.forwarding_ready)?;
        if !view.degraded_reasons.is_empty() {
            out.serialize_field("degraded_reasons", &view.degraded_reasons)?;
        }
        out.serialize_field("metadata_budget", &view.metadata_budget)?;
        if !view.inbound_listeners.is_empty() {
            out.serialize_field("inbound_listeners", &view.inbound_listeners)?;
        }
        if !view.rows.is_empty() {
            out.serialize_field("outbound_devices", &Rows(view))?;
        }
        out.end()
    }
}
struct DiagnosticsBody<'a>(&'a ProxyDiagnosticsQuery<'a>);
impl Serialize for DiagnosticsBody<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let view = self.0;
        let mut out = s.serialize_map(None)?;
        out.serialize_entry("healthy", &view.forwarding_ready)?;
        out.serialize_entry("process_alive", &true)?;
        out.serialize_entry("forwarding_ready", &view.forwarding_ready)?;
        if !view.degraded_reasons.is_empty() {
            out.serialize_entry("degraded_reasons", &view.degraded_reasons)?;
        }
        out.serialize_entry("active_sessions", &view.stats.active_sessions)?;
        out.serialize_entry("completed_sessions", &view.stats.completed_sessions)?;
        out.serialize_entry("failed_sessions", &view.stats.failed_sessions)?;
        out.serialize_entry("udp_upstream", &view.stats.udp_upstream)?;
        out.serialize_entry("metadata_budget", &view.metadata_budget)?;
        if !view.inbound_listeners.is_empty() {
            out.serialize_entry("inbound_listeners", &view.inbound_listeners)?;
        }
        out.end()
    }
}
struct Rows<'a>(&'a ProxyHealthQuery<'a>);
impl Serialize for Rows<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut out = s.serialize_seq(Some(self.0.rows.len()))?;
        for row in &self.0.rows {
            out.serialize_element(&Row {
                tag: &self.0.snapshot.config().outbounds[row.outbound].tag,
                facts: &row.facts,
            })?;
        }
        out.end()
    }
}
struct Row<'a> {
    tag: &'a str,
    facts: &'a zero_api::OutboundDeviceHealthSnapshot,
}
impl Serialize for Row<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let facts = self.facts;
        let mut out = s.serialize_map(None)?;
        out.serialize_entry("tag", self.tag)?;
        out.serialize_entry("peer_index", &facts.peer_index)?;
        out.serialize_entry("state", &facts.state)?;
        if let Some(age) = facts.last_handshake_age_ms {
            out.serialize_entry("last_handshake_age_ms", &age)?;
        }
        if let Some(age) = facts.last_authenticated_packet_age_ms {
            out.serialize_entry("last_authenticated_packet_age_ms", &age)?;
        }
        out.serialize_entry(
            "endpoint_resolution_failed",
            &facts.endpoint_resolution_failed,
        )?;
        if let Some(diagnostics) = &facts.diagnostics {
            out.serialize_entry("diagnostics", diagnostics)?;
        }
        out.end()
    }
}
#[cfg(all(test, feature = "wireguard"))]
#[path = "tests/health.rs"]
mod tests;
