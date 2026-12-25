use zero_api::{EndpointListQuery, EventFilter, EventReplay, RawApiEvent};

use super::Engine;
use crate::{ActiveSession, CompletedSessionRecord};

impl Engine {
    pub(crate) fn control_snapshot_basis(&self) -> crate::observability::SnapshotBasis<'_> {
        self.event_log.flow_snapshot_basis()
    }
    pub(crate) fn traffic_query_roots(
        &self,
    ) -> (
        &crate::observability::traffic::TrafficRegistry,
        &crate::session::SessionRegistry,
    ) {
        (&self.traffic, &self.session_registry)
    }

    pub(crate) fn principal_policy_registry(&self) -> &crate::principal::PrincipalPolicyRegistry {
        &self.principal_policies
    }

    pub(crate) fn query_data_roots(
        &self,
    ) -> (
        &crate::session::SessionRegistry,
        &crate::session::CompletedSessionHistory,
        &crate::observability::EngineStats,
    ) {
        (
            &self.session_registry,
            &self.completed_sessions,
            &self.stats,
        )
    }

    pub(crate) fn prepare_event_subscriber(
        &self,
        filter: EventFilter,
    ) -> std::io::Result<crate::observability::PreparedSubscriber> {
        self.event_log.prepare_subscriber(filter)
    }

    pub(crate) fn emit_event(&self, event: RawApiEvent) {
        self.event_log.push_external(event);
    }

    pub(crate) fn device_load(
        &self,
    ) -> std::sync::MutexGuard<'_, Option<zero_api::DeviceLoadSnapshot>> {
        self.device_load.lock().expect("device load lock poisoned")
    }

    pub fn observe_device_load(&self, snapshot: zero_api::DeviceLoadSnapshot) {
        let event = zero_api::ApiEvent::new(
            "device-load",
            zero_api::event_type::DEVICE_LOAD_SAMPLED,
            snapshot.sampled_at_unix_ms,
            serde_json::to_value(&snapshot).expect("device load sample serialization"),
        );
        *self.device_load() = Some(snapshot);
        self.event_log.push_generated(event);
    }

    pub(crate) fn dns_query_history(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::VecDeque<zero_api::DnsQueryRecord>> {
        self.dns_queries.lock()
    }

    pub fn observe_dns_query(&self, record: zero_api::DnsQueryRecord) {
        let record = self.dns_queries.push(record);
        let event = zero_api::ApiEvent::new(
            format!("dns-{}", record.query_id),
            zero_api::event_type::DNS_QUERY_COMPLETED,
            record.occurred_at_unix_ms,
            serde_json::to_value(&record).expect("dns query record serialization"),
        );
        self.event_log.push_generated(event);
    }

    pub fn recent_dns_queries(
        &self,
        filter: &zero_api::DnsQueryFilter,
    ) -> Vec<zero_api::DnsQueryRecord> {
        self.dns_queries.query(filter)
    }

    pub fn stats_snapshot(&self) -> zero_api::StatsSnapshot {
        self.stats.snapshot()
    }

    pub fn active_sessions(&self) -> Vec<ActiveSession> {
        self.session_registry.snapshot()
    }

    pub fn principal_flows_snapshot(&self) -> zero_api::PrincipalFlowsSnapshot {
        let (session_registry_revision, principals) = self.session_registry.principal_snapshot();
        zero_api::PrincipalFlowsSnapshot {
            core_instance_id: self.core_instance_id().to_owned(),
            session_registry_revision,
            principals,
        }
    }

    pub fn principals_snapshot(&self) -> zero_api::PrincipalsSnapshot {
        let policy_states = self.principal_policies.all_states();
        let (session_registry_revision, principals) =
            self.session_registry.principals_snapshot(&policy_states);
        zero_api::PrincipalsSnapshot {
            core_instance_id: self.core_instance_id().to_owned(),
            session_registry_revision,
            principals,
        }
    }

    pub fn completed_sessions(&self) -> Vec<CompletedSessionRecord> {
        self.completed_sessions.snapshot()
    }

    pub fn events_snapshot(&self, filter: &EventFilter) -> Vec<RawApiEvent> {
        self.event_log.snapshot(filter)
    }

    pub fn events_since(&self, since: u64, limit: usize, filter: &EventFilter) -> EventReplay {
        self.event_log.events_since(since, limit, filter)
    }

    /// Prepaid original replay for concrete production control adapters. The
    /// existing owned EventSource API retains its independent library role.
    pub fn retained_event_replay(
        &self,
        since: u64,
        limit: usize,
        filter: &EventFilter,
        credit: zero_runtime::configuration::ControlBudgetPermit,
    ) -> std::io::Result<crate::RetainedReplay> {
        self.event_log.retained_replay(since, limit, filter, credit)
    }

    /// Synchronous borrowing of this Engine's original history. Consumers
    /// reserve their own custody before cloning an immutable event Arc.
    pub fn original_event_history(&self) -> crate::OriginalEventHistory<'_> {
        self.event_log.original_history()
    }

    pub fn latest_event_sequence(&self) -> u64 {
        self.event_log.latest_sequence()
    }

    pub fn push_stats_sampled(&self) {
        self.stats.sample_throughput();
        self.event_log.push_stats_sampled(&self.stats_snapshot());
        self.push_traffic_stats_sampled();
    }

    pub fn push_endpoint_stats_sampled_page(&self, offset: usize) -> usize {
        let page = self.endpoints_snapshot(&EndpointListQuery {
            offset,
            limit: Some(64),
        });
        self.event_log.push_endpoint_stats_sampled(&page.endpoints);
        page.next_offset.unwrap_or(0)
    }

    pub fn push_endpoint_stats_sampled(&self) {
        let snapshot = self.runtime_snapshot();
        let mut offset = 0;
        loop {
            let page = self.endpoints_snapshot_in(
                &snapshot,
                &EndpointListQuery {
                    offset,
                    limit: Some(64),
                },
            );
            if page.endpoints.is_empty() {
                break;
            }
            self.event_log.push_endpoint_stats_sampled(&page.endpoints);
            let Some(next) = page.next_offset else {
                break;
            };
            offset = next;
        }
    }

    pub fn push_engine_stopped(&self, reason: &str) {
        self.event_log.push_engine_stopped(reason);
    }

    pub fn update_sink_status(&self, mut status: Vec<zero_api::SinkStatus>) {
        for sink in &mut status {
            sink.last_error = sink
                .last_error
                .as_deref()
                .map(zero_api::sanitize_diagnostic_summary);
        }
        *self.sink_status.lock().expect("sink status lock poisoned") = status;
    }

    pub(crate) fn query_sink_status(&self) -> std::sync::MutexGuard<'_, Vec<zero_api::SinkStatus>> {
        self.sink_status.lock().expect("sink status lock poisoned")
    }
    pub fn sink_status_snapshot(&self) -> zero_api::SinkStatusSnapshot {
        let mut sinks = self
            .sink_status
            .lock()
            .expect("sink status lock poisoned")
            .clone();
        for sink in &mut sinks {
            sink.last_error = sink
                .last_error
                .as_deref()
                .map(zero_api::sanitize_diagnostic_summary);
        }
        zero_api::SinkStatusSnapshot { sinks }
    }

    pub fn set_control_link_status_provider(
        &self,
        provider: impl Fn() -> Option<zero_api::ControlLinkStatus> + Send + Sync + 'static,
    ) {
        *self
            .control_link_status
            .lock()
            .expect("control link status lock poisoned") = Some(super::ControlLinkStatusProvider(
            std::sync::Arc::new(provider),
        ));
    }

    pub fn clear_control_link_status_provider(&self) {
        *self
            .control_link_status
            .lock()
            .expect("control link status lock poisoned") = None;
    }

    pub fn control_link_status(&self) -> Option<zero_api::ControlLinkStatus> {
        let provider = self
            .control_link_status
            .lock()
            .expect("control link status lock poisoned")
            .clone();
        provider.and_then(|p| (p.0)()).map(|mut status| {
            status.last_error = status
                .last_error
                .map(|err| zero_api::sanitize_diagnostic_summary(&err));
            status
        })
    }
}

#[cfg(test)]
impl Engine {
    pub(crate) fn test_subscribe_events(
        &self,
        tx: std::sync::mpsc::SyncSender<crate::observability::QueuedEvent>,
        filter: EventFilter,
        slots: usize,
    ) -> std::io::Result<(
        crate::observability::SubscriberRegistration,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    )> {
        self.event_log.test_subscriber(tx, filter, slots)
    }
}
