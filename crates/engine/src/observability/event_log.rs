//! Engine event history, replay, subscription, and event projection.

mod budget;
mod original_history;
mod retained_replay;
pub use original_history::OriginalEventHistory;
pub use retained_replay::RetainedReplay;
#[cfg(test)]
#[path = "../../tests/event_identity/mod.rs"]
mod identity_tests;
pub(crate) use budget::{
    PreparedSubscriber, QueuedEvent, SubscriberLimits, SubscriberRegistration, SubscriberStorage,
};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc::SyncSender, mpsc::TrySendError, Arc, Mutex};

use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};
use zero_api::{
    event_type, ApiEvent, AuthInfo, EndpointRef, EventFilter, EventReplay, FlowConnectionAttempt,
    FlowEgressContext, FlowEventPayload, FlowFailureInfo, FlowNetworkContext, FlowNetworkInterface,
    FlowOutcome, FlowPath, FlowRecord, FlowRecordTiming, FlowResult, FlowRoute, FlowRouteLookup,
    FlowSocketBinding, FlowSource, FlowState, FlowTarget, FlowThroughput, FlowTiming,
    MatchedRuleInfo, Network as ApiNetwork, PassiveRelayHealthChangedPayload,
    PassiveRelayHealthState, PolicyDecision, PolicyProbeCompletedPayload, PolicySelectedPayload,
    PrincipalRevokedPayload, RawApiEvent, RouteDecision, TargetAddress, TrafficStats,
};
use zero_core::{Address, Network, ProtocolType, SessionAuth};

use crate::session::{ActiveSession, CompletedSessionRecord, PrincipalFlowObservation};

use super::SessionOutcome;

#[derive(Debug)]
pub struct EngineEventLog {
    capacity: AtomicUsize,
    subscriber_stats_limit: AtomicUsize,
    event_epoch: u128,
    core_instance_id: String,
    next_sequence: AtomicU64,
    next_identity: AtomicU64,
    inner: Mutex<budget::History>,
    subscribers: Arc<Mutex<budget::SubscriberRegistry>>,
}

impl Default for EngineEventLog {
    fn default() -> Self {
        Self::with_capacity(zero_config::DEFAULT_EVENT_LOG_CAPACITY)
    }
}

/// Weak handle for pushing live endpoint state-transition events into the
/// engine event log without retaining `Engine` or configuration snapshots.
#[derive(Debug, Clone, Default)]
pub struct EndpointTransitionReporter(Option<std::sync::Weak<EngineEventLog>>);

impl EndpointTransitionReporter {
    pub fn report(
        &self,
        endpoint_id: &str,
        state: zero_api::EndpointRuntimeState,
        health: zero_api::EndpointHealthState,
        reason: &str,
        detail: serde_json::Value,
    ) {
        if let Some(log) = self.0.as_ref().and_then(std::sync::Weak::upgrade) {
            log.push_endpoint_transition(endpoint_id, state, health, reason, detail);
        }
    }
}

impl EngineEventLog {
    pub(crate) fn has_readers(&self) -> bool {
        !self
            .subscribers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    }

    pub(crate) fn reader_activity(&self) -> tokio::sync::watch::Receiver<()> {
        self.subscribers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .activity
            .subscribe()
    }

    pub(crate) fn flow_snapshot_basis(&self) -> SnapshotBasis<'_> {
        SnapshotBasis {
            epoch: self.event_epoch,
            identity: self.next_identity.fetch_add(1, Ordering::Relaxed),
            watermark: self.latest_sequence(),
            occurred_at: unix_timestamp_ms(),
            core_instance_id: &self.core_instance_id,
        }
    }
    pub(crate) fn push_endpoint_state_changed(&self, fact: &crate::runtime::EndpointFact) {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let event = ApiEvent::new(
            format!(
                "endpoint-{}-{now_ms}-{:032x}",
                fact.endpoint_id,
                rand::random::<u128>()
            ),
            event_type::ENDPOINT_STATE_CHANGED,
            now_ms,
            json!({
                "endpoint_id": fact.endpoint_id,
                "state": fact.state,
                "generation": (fact.generation > 0).then_some(fact.generation),
                "enabled": fact.enabled,
                "started_at_unix_ms": fact.started_at_unix_ms,
                "last_error": fact.last_error,
                "recovery": fact.recovery,
            }),
        );
        self.push_generated(event);
    }

    pub(crate) fn push_endpoint_transition(
        &self,
        endpoint_id: &str,
        state: zero_api::EndpointRuntimeState,
        health: zero_api::EndpointHealthState,
        reason: &str,
        detail: serde_json::Value,
    ) {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let event = ApiEvent::new(
            format!(
                "endpoint-{endpoint_id}-{now_ms}-{:032x}",
                rand::random::<u128>()
            ),
            event_type::ENDPOINT_STATE_CHANGED,
            now_ms,
            json!({
                "endpoint_id": endpoint_id,
                "state": state,
                "health": health,
                "reason": reason,
                "detail": detail,
            }),
        );
        self.push_generated(event);
    }

    pub(crate) fn transition_reporter(self: &Arc<Self>) -> EndpointTransitionReporter {
        EndpointTransitionReporter(Some(Arc::downgrade(self)))
    }

    fn with_capacity(capacity: usize) -> Self {
        let event_epoch = rand::random();
        Self {
            capacity: AtomicUsize::new(capacity),
            subscriber_stats_limit: AtomicUsize::new(budget::SUBSCRIBER_STATS_BYTES),
            event_epoch,
            core_instance_id: format!("{event_epoch:032x}"),
            next_sequence: AtomicU64::new(1),
            next_identity: AtomicU64::new(1),
            inner: Mutex::new(budget::History::default()),
            subscribers: Arc::new(Mutex::new(Default::default())),
        }
    }

    pub fn shared(capacity: usize) -> Arc<Self> {
        Arc::new(Self::with_capacity(capacity))
    }

    pub(crate) fn core_instance_id(&self) -> &str {
        &self.core_instance_id
    }

    pub(crate) fn set_capacity(&self, capacity: usize) {
        let mut events = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        self.capacity.store(capacity, Ordering::Relaxed);
        events.trim(capacity);
    }

    pub fn push_engine_started(&self, build_id: &str) {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let payload = json!({
            "build_id": build_id,
            "started_at_unix_ms": now_ms,
        });
        let event = ApiEvent::new("engine-1", event_type::ENGINE_STARTED, now_ms, payload);
        self.push_generated(event);
    }

    pub fn push_engine_stopped(&self, reason: &str) {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let payload = json!({
            "stopped_at_unix_ms": now_ms,
            "reason": reason,
        });
        let event = ApiEvent::new(
            format!("engine-stop-{}", now_ms),
            event_type::ENGINE_STOPPED,
            now_ms,
            payload,
        );
        self.push_generated(event);
    }

    pub(crate) fn push_principal_revoked(
        &self,
        principal_key: &str,
        reason: &str,
        revoked_session_ids: &[u64],
        revoked_carrier_count: usize,
        block_reconnect: bool,
    ) {
        let now_ms = unix_timestamp_ms();
        let payload = PrincipalRevokedPayload {
            principal_key: principal_key.to_owned(),
            reason: reason.to_owned(),
            revoked_session_count: revoked_session_ids.len(),
            revoked_session_ids: revoked_session_ids.to_vec(),
            revoked_carrier_count,
            block_reconnect,
        };
        let payload = serde_json::to_value(payload)
            .expect("principal revoked event payload should be serializable");
        static REVOCATION_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let seq = REVOCATION_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut event = ApiEvent::new(
            format!("principal-revoked-{now_ms}-{seq}"),
            event_type::PRINCIPAL_REVOKED,
            now_ms,
            payload,
        );
        event.principal_key = Some(principal_key.to_owned());
        self.push_generated(event);
    }

    pub fn push_policy_selected(
        &self,
        policy_tag: &str,
        policy_kind: &str,
        selected: &str,
        previous: Option<&str>,
    ) {
        if let Some(activity) =
            self.push_policy_selected_deferred(policy_tag, policy_kind, selected, previous)
        {
            activity.send_replace(());
        }
    }

    pub(crate) fn push_policy_selected_deferred(
        &self,
        policy_tag: &str,
        policy_kind: &str,
        selected: &str,
        previous: Option<&str>,
    ) -> Option<tokio::sync::watch::Sender<()>> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let payload = PolicySelectedPayload {
            policy_tag: policy_tag.to_owned(),
            policy_kind: policy_kind.to_owned(),
            selected: selected.to_owned(),
            previous: previous.map(str::to_owned),
        };
        let payload = serde_json::to_value(payload)
            .expect("policy selected event payload should be serializable");
        let event = ApiEvent::new(
            format!("policy-select-{}-{}", policy_tag, now_ms),
            event_type::POLICY_SELECTED,
            now_ms,
            payload,
        );
        self.push_deferred(self.qualify_generated(event))
    }

    pub fn push_policy_probe_completed(
        &self,
        policy_tag: &str,
        payload: PolicyProbeCompletedPayload,
    ) {
        if let Some(activity) = self.push_policy_probe_completed_deferred(policy_tag, &payload) {
            activity.send_replace(());
        }
    }

    pub(crate) fn push_policy_probe_completed_deferred(
        &self,
        policy_tag: &str,
        payload: &PolicyProbeCompletedPayload,
    ) -> Option<tokio::sync::watch::Sender<()>> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let payload = serde_json::to_value(payload)
            .expect("policy probe completed event payload should be serializable");
        let event = ApiEvent::new(
            format!("probe-{}-{}", policy_tag, now_ms),
            event_type::POLICY_PROBE_COMPLETED,
            now_ms,
            payload,
        );
        self.push_deferred(self.qualify_generated(event))
    }

    pub fn push_passive_relay_health_changed(
        &self,
        policy_tag: &str,
        member_tag: &str,
        target: &Address,
        port: u16,
        state: PassiveRelayHealthState,
        quarantine_duration_ms: Option<u64>,
    ) {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let payload = PassiveRelayHealthChangedPayload {
            policy_tag: policy_tag.to_owned(),
            member_tag: member_tag.to_owned(),
            target: passive_health_target(target),
            port,
            state,
            quarantine_duration_ms,
        };
        let payload = serde_json::to_value(payload)
            .expect("passive relay health payload should be serializable");
        let event = ApiEvent::new(
            format!("passive-relay-health-{policy_tag}-{member_tag}-{now_ms}"),
            event_type::POLICY_PASSIVE_RELAY_HEALTH_CHANGED,
            now_ms,
            payload,
        );
        self.push_generated(event);
    }

    pub fn push_config_changed(&self) {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let payload = json!({
            "changed_at_unix_ms": now_ms,
        });
        let event = ApiEvent::new(
            format!("config-{}", now_ms),
            event_type::CONFIG_CHANGED,
            now_ms,
            payload,
        );
        self.push_generated(event);
    }

    pub fn push_warning(&self, code: &str, message: &str) {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let payload = json!({
            "code": code,
            "message": message,
        });
        let event = ApiEvent::new(
            format!("warn-{}", now_ms),
            event_type::ENGINE_WARNING,
            now_ms,
            payload,
        );
        self.push_generated(event);
    }

    pub fn push_stats_sampled(&self, stats: &zero_api::StatsSnapshot) {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let payload =
            serde_json::to_value(stats).expect("stats sampled payload should be serializable");
        let event = ApiEvent::new(
            format!("stats-{}", now_ms),
            event_type::STATS_SAMPLED,
            now_ms,
            payload,
        );
        self.push_generated(event);
    }

    /// A single bounded event carries one page of resource samples. Missing
    /// counters remain null and must not be interpreted as observed zero.
    pub(crate) fn push_endpoint_stats_sampled(&self, endpoints: &[zero_api::EndpointSnapshot]) {
        let Some(first) = endpoints.first() else {
            return;
        };
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let samples = endpoints
            .iter()
            .map(|endpoint| {
                json!({
                    "endpoint_id": endpoint.endpoint_id,
                    "generation": endpoint.generation,
                    "observed_at_unix_ms": endpoint.observed_at_unix_ms,
                    "counters": endpoint.counters,
                    "stats_epoch": endpoint.stats_epoch,
                    "epoch_started_at_unix_ms": endpoint.stats_epoch_started_at_unix_ms,
                })
            })
            .collect::<Vec<_>>();
        let event = ApiEvent::new(
            format!("endpoint-stats-{now_ms}-{}", first.endpoint_id),
            event_type::ENDPOINT_STATS_SAMPLED,
            now_ms,
            json!({ "samples": samples }),
        );
        self.push_generated(event);
    }

    pub fn push_flow_updated(&self, session: &ActiveSession) {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let traffic = traffic_stats_active(session);
        let payload = json!({
            "flow_id": session.id.to_string(),
            "network": match session.network {
                Network::Tcp => "tcp",
                Network::Udp => "udp",
            },
            "inbound_tag": session.inbound_tag,
            "outbound_tag": session.outbound_tag,
            "bytes_up": traffic.bytes_up,
            "bytes_down": traffic.bytes_down,
            "inbound_rx_bytes": session.inbound_rx_bytes,
            "inbound_tx_bytes": session.inbound_tx_bytes,
            "outbound_rx_bytes": session.outbound_rx_bytes,
            "outbound_tx_bytes": session.outbound_tx_bytes,
            "throughput_up_bps": session.throughput_up_bps,
            "throughput_down_bps": session.throughput_down_bps,
            "snapshot_at_unix_ms": now_ms,
            "record": active_flow_record(session, FlowState::Active, now_ms),
        });
        let event = ApiEvent::new(
            format!("{}:{}:{}", event_type::FLOW_UPDATED, session.id, now_ms),
            event_type::FLOW_UPDATED,
            now_ms,
            payload,
        );
        self.push_generated(event);
    }

    pub(crate) fn push_flow_started(
        &self,
        session: &ActiveSession,
        principal_observation: Option<&PrincipalFlowObservation>,
    ) {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let auth = session.auth.as_ref().map(auth_info);
        let principal_key = auth.as_ref().and_then(|a| a.principal_key.clone());

        let payload = FlowEventPayload {
            flow_id: session.id.to_string(),
            network: api_network(session.network),
            inbound: EndpointRef {
                tag: session.inbound_tag.clone().unwrap_or_default(),
                protocol: protocol_name(session.protocol).to_owned(),
            },
            auth,
            target: TargetAddress {
                host: address_host(&session.target),
                port: session.port,
            },
            route: RouteDecision {
                mode: session.mode.clone(),
                target: None,
            },
            policy: None::<PolicyDecision>,
            outbound: session.outbound_tag.as_ref().map(|tag| EndpointRef {
                tag: tag.clone(),
                protocol: "unknown".to_owned(),
            }),
            traffic: TrafficStats::default(),
            timing: FlowTiming {
                started_at_unix_ms: now_ms,
                ended_at_unix_ms: None,
                duration_ms: None,
            },
            outcome: FlowOutcome::DirectRelayed, // placeholder; overwritten at completion
            principal_active_flows: principal_observation.map(|item| item.active_flows),
            session_registry_revision: principal_observation
                .map(|item| item.session_registry_revision),
            observed_at_unix_ms: principal_observation.map(|item| item.observed_at_unix_ms),
            close_reason: None,
            record: Some(active_flow_record(session, FlowState::Opening, now_ms)),
        };

        let payload = serde_json::to_value(payload)
            .expect("flow started event payload should be serializable");
        let mut event = ApiEvent::new(
            format!("{}:{}:{}", event_type::FLOW_STARTED, session.id, now_ms,),
            event_type::FLOW_STARTED,
            now_ms,
            payload,
        );
        event.principal_key = principal_key;
        self.push_generated(event);
    }

    pub fn push_flow_routed(&self, session: &ActiveSession) {
        let now_ms = unix_timestamp_ms();
        let auth = session.auth.as_ref().map(auth_info);
        let principal_key = auth.as_ref().and_then(|item| item.principal_key.clone());
        let route_target = session
            .route
            .as_ref()
            .and_then(|route| route.target.clone());
        let outbound = session.outbound_tag.as_ref().map(|tag| EndpointRef {
            tag: tag.clone(),
            protocol: session
                .path
                .outbound_protocol
                .clone()
                .unwrap_or_else(|| "unknown".to_owned()),
        });
        let payload = FlowEventPayload {
            flow_id: session.id.to_string(),
            network: api_network(session.network),
            inbound: EndpointRef {
                tag: session.inbound_tag.clone().unwrap_or_default(),
                protocol: protocol_name(session.protocol).to_owned(),
            },
            auth,
            target: TargetAddress {
                host: address_host(&session.target),
                port: session.port,
            },
            route: RouteDecision {
                mode: session.mode.clone(),
                target: route_target,
            },
            policy: None::<PolicyDecision>,
            outbound,
            traffic: traffic_stats_active(session),
            timing: FlowTiming {
                started_at_unix_ms: session.started_at_unix_ms,
                ended_at_unix_ms: None,
                duration_ms: None,
            },
            outcome: FlowOutcome::DirectRelayed,
            principal_active_flows: None,
            session_registry_revision: None,
            observed_at_unix_ms: None,
            close_reason: None,
            record: Some(active_flow_record(session, FlowState::Active, now_ms)),
        };
        let payload =
            serde_json::to_value(payload).expect("flow routed event payload should serialize");
        let mut event = ApiEvent::new(
            format!(
                "{}:{}:{}",
                event_type::FLOW_ROUTED,
                session.id,
                session.revision
            ),
            event_type::FLOW_ROUTED,
            now_ms,
            payload,
        );
        event.principal_key = principal_key;
        self.push_generated(event);
    }

    pub(crate) fn prepare_flow_completed(
        &self,
        record: &CompletedSessionRecord,
        principal_observation: Option<&PrincipalFlowObservation>,
        outbound_protocol: impl FnOnce(&str) -> Option<&'static str>,
    ) -> RawApiEvent {
        self.qualify_generated(flow_completed_event(
            record,
            principal_observation,
            outbound_protocol,
        ))
    }

    pub(crate) fn push_prepared_generated(&self, event: RawApiEvent) {
        self.push(event);
    }

    pub fn snapshot(&self, filter: &EventFilter) -> Vec<RawApiEvent> {
        let events: Vec<_> = self
            .inner
            .lock()
            .expect("engine event log lock poisoned")
            .iter()
            .filter(|event| matches_filter(event, filter))
            .cloned()
            .collect();
        // The owned public contract is materialized after releasing history.
        events.into_iter().map(Arc::unwrap_or_clone).collect()
    }

    /// Return events with `sequence > since` that match the filter, along with
    /// the actual first sequence number available to this replay.
    ///
    /// If `actual_from > since + 1`, some events were evicted from the ring
    /// buffer and the consumer has a gap.  Used for SSE `Last-Event-ID` / `?since=` resumption.
    pub fn events_since(&self, since: u64, limit: usize, filter: &EventFilter) -> EventReplay {
        let requested_next = since.saturating_add(1);
        let retained = self.inner.lock().expect("engine event log lock poisoned");
        let retained_from = retained
            .front()
            .and_then(|event| event.sequence)
            .unwrap_or_else(|| {
                self.next_sequence
                    .load(Ordering::Relaxed)
                    .max(requested_next)
            });
        let has_gap = retained_from > requested_next;
        let events: Vec<_> = retained
            .iter()
            .filter(|event| {
                event.sequence.map(|s| s > since).unwrap_or(false) && matches_filter(event, filter)
            })
            .take(limit)
            .cloned()
            .collect();
        drop(retained);
        let events: Vec<_> = events.into_iter().map(Arc::unwrap_or_clone).collect();

        let replay_start = if has_gap {
            retained_from
        } else {
            requested_next
        };
        let actual_from = events
            .first()
            .and_then(|event| event.sequence)
            .unwrap_or(replay_start);

        EventReplay {
            core_instance_id: self.core_instance_id.clone(),
            requested_after: since,
            actual_from,
            has_gap,
            events,
        }
    }

    /// Highest sequence number currently in the log, or 0 if empty.
    pub fn latest_sequence(&self) -> u64 {
        self.inner
            .lock()
            .expect("engine event log lock poisoned")
            .back()
            .and_then(|e| e.sequence)
            .unwrap_or(0)
    }

    pub(crate) fn prepare_subscriber(
        &self,
        filter: EventFilter,
    ) -> std::io::Result<PreparedSubscriber> {
        PreparedSubscriber::prepare(&self.subscribers, filter)
    }

    pub(crate) fn push_external(&self, event: RawApiEvent) {
        self.push(event);
    }

    fn qualify_generated(&self, mut event: RawApiEvent) -> RawApiEvent {
        // Timestamps and projection-local identifiers can collide. Allocate
        // identity independently of publication sequence: prepared durable
        // facts and subscription snapshots must not create replay gaps.
        let identity = self.next_identity.fetch_add(1, Ordering::Relaxed);
        event.event_id = format!("{:032x}:{}:{identity}", self.event_epoch, event.event_id);
        self.qualify_metadata(&mut event);
        event
    }

    fn qualify_metadata(&self, event: &mut RawApiEvent) {
        event.core_instance_id = Some(self.core_instance_id.clone());
    }

    pub(crate) fn push_generated(&self, event: RawApiEvent) {
        self.push(self.qualify_generated(event));
    }

    fn push(&self, event: RawApiEvent) {
        if let Some(activity) = self.push_deferred(event) {
            activity.send_replace(());
        }
    }

    fn push_deferred(&self, mut event: RawApiEvent) -> Option<tokio::sync::watch::Sender<()>> {
        self.qualify_metadata(&mut event);
        let bytes = budget::size(&event);
        let mut events = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let sequence = self.next_sequence.fetch_add(1, Ordering::Relaxed);
        event.sequence = Some(sequence);
        let event = Arc::new(event);
        events.push(event.clone(), bytes, self.capacity.load(Ordering::Relaxed));
        // Preserve sequence order for live delivery as well as replay. All sends
        // are nonblocking; only observation/control producers take this lock.
        let changed = {
            let mut subscribers = self.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            subscribers
                .send(&event, bytes)
                .then(|| subscribers.activity.clone())
        };
        drop(events);
        changed
    }
}

pub(crate) struct SnapshotBasis<'a> {
    pub(crate) epoch: u128,
    pub(crate) identity: u64,
    pub(crate) watermark: u64,
    pub(crate) occurred_at: u64,
    pub(crate) core_instance_id: &'a str,
}

fn passive_health_target(target: &Address) -> String {
    match target {
        Address::Domain(domain) => domain.clone(),
        Address::Ipv4(octets) => std::net::Ipv4Addr::from(*octets).to_string(),
        Address::Ipv6(octets) => std::net::Ipv6Addr::from(*octets).to_string(),
    }
}

fn flow_completed_event(
    record: &CompletedSessionRecord,
    principal_observation: Option<&PrincipalFlowObservation>,
    outbound_protocol: impl FnOnce(&str) -> Option<&'static str>,
) -> RawApiEvent {
    let auth = record.auth.as_ref().map(|auth| AuthInfo {
        scheme: auth.scheme.clone(),
        principal_key: auth.principal_key.clone(),
        attributes: BTreeMap::new(),
    });
    let principal_key = auth.as_ref().and_then(|auth| auth.principal_key.clone());

    let payload = FlowEventPayload {
        flow_id: record.id.to_string(),
        network: api_network(record.network),
        inbound: EndpointRef {
            tag: record.inbound_tag.clone().unwrap_or_default(),
            protocol: protocol_name(record.protocol).to_owned(),
        },
        auth,
        target: TargetAddress {
            host: address_host(&record.target),
            port: record.port,
        },
        route: RouteDecision {
            mode: record.mode.clone(),
            target: None,
        },
        policy: None::<PolicyDecision>,
        outbound: record.outbound_tag.as_ref().map(|tag| EndpointRef {
            tag: tag.clone(),
            protocol: outbound_protocol(tag).unwrap_or("unknown").to_owned(),
        }),
        traffic: traffic_stats_completed(record),
        timing: FlowTiming {
            started_at_unix_ms: record.started_at_unix_ms,
            ended_at_unix_ms: Some(record.finished_at_unix_ms),
            duration_ms: Some(record.duration_ms),
        },
        outcome: api_outcome(record.outcome),
        principal_active_flows: principal_observation.map(|item| item.active_flows),
        session_registry_revision: principal_observation.map(|item| item.session_registry_revision),
        observed_at_unix_ms: principal_observation.map(|item| item.observed_at_unix_ms),
        close_reason: record.close_reason.clone(),
        record: Some(completed_flow_record(record)),
    };

    let payload =
        serde_json::to_value(payload).expect("flow completed event payload should be serializable");
    let mut event = ApiEvent::new(
        format!(
            "{}:{}:{}",
            event_type::FLOW_COMPLETED,
            record.id,
            record.finished_at_unix_ms
        ),
        event_type::FLOW_COMPLETED,
        record.finished_at_unix_ms,
        payload,
    );
    event.labels = BTreeMap::new();
    event.principal_key = principal_key;
    event
}

pub(crate) fn active_flow_record(
    session: &ActiveSession,
    state: FlowState,
    sampled_at_unix_ms: u64,
) -> FlowRecord {
    FlowRecord {
        flow_id: session.id.to_string(),
        revision: session.revision,
        state,
        network: api_network(session.network),
        inbound: EndpointRef {
            tag: session.inbound_tag.clone().unwrap_or_default(),
            protocol: protocol_name(session.protocol).to_owned(),
        },
        auth: session.auth.as_ref().map(auth_info),
        source: flow_source(
            session.source_ip.as_ref(),
            session.source_port,
            session.process_id,
            session.process_name.as_ref(),
            session.process_path.as_ref(),
        ),
        target: flow_target(
            &session.target,
            session.original_target.as_ref(),
            session.target_host_source,
            session.fake_ip_reverse_status,
            session.port,
            session.sni.as_ref(),
            &session.path,
        ),
        route: flow_route(session.route.as_ref(), &session.mode),
        path: flow_path(session.outbound_tag.as_ref(), &session.path),
        traffic: traffic_stats_active(session),
        throughput: FlowThroughput {
            upload_bps: session.throughput_up_bps,
            download_bps: session.throughput_down_bps,
            sampled_at_unix_ms,
        },
        timing: FlowRecordTiming {
            started_at_unix_ms: session.started_at_unix_ms,
            last_activity_at_unix_ms: session.last_activity_at_unix_ms,
            ended_at_unix_ms: None,
            duration_ms: None,
        },
        result: None,
    }
}

pub(crate) fn completed_flow_record(record: &CompletedSessionRecord) -> FlowRecord {
    FlowRecord {
        flow_id: record.id.to_string(),
        revision: record.revision,
        state: FlowState::Completed,
        network: api_network(record.network),
        inbound: EndpointRef {
            tag: record.inbound_tag.clone().unwrap_or_default(),
            protocol: protocol_name(record.protocol).to_owned(),
        },
        auth: record.auth.as_ref().map(auth_info),
        source: flow_source(
            record.source_ip.as_ref(),
            record.source_port,
            record.process_id,
            record.process_name.as_ref(),
            record.process_path.as_ref(),
        ),
        target: flow_target(
            &record.target,
            record.original_target.as_ref(),
            record.target_host_source,
            record.fake_ip_reverse_status,
            record.port,
            record.sni.as_ref(),
            &record.path,
        ),
        route: flow_route(record.route.as_ref(), &record.mode),
        path: flow_path(record.outbound_tag.as_ref(), &record.path),
        traffic: traffic_stats_completed(record),
        throughput: FlowThroughput {
            upload_bps: record.throughput_up_bps,
            download_bps: record.throughput_down_bps,
            sampled_at_unix_ms: record.finished_at_unix_ms,
        },
        timing: FlowRecordTiming {
            started_at_unix_ms: record.started_at_unix_ms,
            last_activity_at_unix_ms: record.last_activity_at_unix_ms,
            ended_at_unix_ms: Some(record.finished_at_unix_ms),
            duration_ms: Some(record.duration_ms),
        },
        result: Some(FlowResult {
            outcome: api_outcome(record.outcome),
            close_reason: record.close_reason.clone(),
            failure: record.failure.as_ref().map(|failure| FlowFailureInfo {
                stage: failure.stage.clone(),
                code: failure.code.clone(),
                message: failure.message.clone(),
                remote: failure.remote.as_ref().map(|remote| TargetAddress {
                    host: remote.host.clone(),
                    port: remote.port,
                }),
            }),
        }),
    }
}

fn auth_info(auth: &SessionAuth) -> AuthInfo {
    AuthInfo {
        scheme: auth.scheme.clone(),
        principal_key: auth.principal_key.clone(),
        attributes: BTreeMap::new(),
    }
}

fn flow_source(
    source_ip: Option<&Address>,
    source_port: Option<u16>,
    process_id: Option<u32>,
    process_name: Option<&String>,
    process_path: Option<&String>,
) -> Option<FlowSource> {
    if source_ip.is_none()
        && process_id.is_none()
        && process_name.is_none()
        && process_path.is_none()
    {
        return None;
    }
    Some(FlowSource {
        ip: source_ip.map(address_host).unwrap_or_default(),
        port: source_port,
        process_id,
        process_name: process_name.cloned(),
        process_path: process_path.cloned(),
    })
}

fn flow_target(
    target: &Address,
    original_target: Option<&Address>,
    host_source: Option<zero_core::TargetHostSource>,
    fake_ip_reverse_status: Option<zero_core::FakeIpReverseStatus>,
    port: u16,
    sni: Option<&String>,
    path: &crate::FlowPathObservation,
) -> FlowTarget {
    let resolved_ip = match target {
        Address::Domain(_) if path.outbound_protocol.as_deref() == Some("direct") => path
            .remote
            .as_ref()
            .filter(|remote| remote.host.parse::<std::net::IpAddr>().is_ok())
            .map(|remote| remote.host.clone()),
        Address::Domain(_) => None,
        Address::Ipv4(_) | Address::Ipv6(_) => Some(address_host(target)),
    };
    FlowTarget {
        host: address_host(target),
        port,
        original_ip: original_target.map(address_host),
        host_source: host_source.map(|source| source.as_str().to_owned()),
        fake_ip_reverse_status: fake_ip_reverse_status.map(|status| status.as_str().to_owned()),
        resolved_ip,
        sniffed_host: sni.cloned(),
    }
}

fn flow_route(route: Option<&crate::FlowRouteObservation>, fallback_mode: &str) -> FlowRoute {
    let Some(route) = route else {
        return FlowRoute {
            mode: fallback_mode.to_owned(),
            action: "pending".to_owned(),
            ..FlowRoute::default()
        };
    };
    FlowRoute {
        mode: route.mode.clone(),
        action: route.action.clone(),
        target: route.target.clone(),
        matched_rule: route.matched_rule.as_ref().map(|matched| MatchedRuleInfo {
            index: matched.index,
            condition: matched.condition.clone(),
        }),
        selection_chain: route.selection_chain.clone(),
    }
}

fn flow_path(outbound_tag: Option<&String>, path: &crate::FlowPathObservation) -> FlowPath {
    FlowPath {
        outbound: outbound_tag.map(|tag| EndpointRef {
            tag: tag.clone(),
            protocol: path
                .outbound_protocol
                .clone()
                .unwrap_or_else(|| "unknown".to_owned()),
        }),
        remote: path.remote.as_ref().map(|remote| TargetAddress {
            host: remote.host.clone(),
            port: remote.port,
        }),
        relay_chain: path
            .relay_chain
            .iter()
            .map(|(tag, protocol)| EndpointRef {
                tag: tag.clone(),
                protocol: protocol.clone(),
            })
            .collect(),
        network: path.network.as_ref().map(|network| FlowNetworkContext {
            local_address: network.local_address.as_ref().map(|local| TargetAddress {
                host: local.host.clone(),
                port: local.port,
            }),
            remote_address: network.remote_address.as_ref().map(|remote| TargetAddress {
                host: remote.host.clone(),
                port: remote.port,
            }),
            resolved_candidates: network
                .resolved_candidates
                .iter()
                .map(|candidate| TargetAddress {
                    host: candidate.host.clone(),
                    port: candidate.port,
                })
                .collect(),
            connection_attempts: network
                .connection_attempts
                .iter()
                .map(|attempt| FlowConnectionAttempt {
                    remote_address: TargetAddress {
                        host: attempt.remote_address.host.clone(),
                        port: attempt.remote_address.port,
                    },
                    local_address: attempt.local_address.as_ref().map(|local| TargetAddress {
                        host: local.host.clone(),
                        port: local.port,
                    }),
                    stage: attempt.stage.clone(),
                    outcome: attempt.outcome.clone(),
                    interface_bound: attempt.interface_bound,
                    error_kind: attempt.error_kind.clone(),
                    os_error: attempt.os_error,
                    error: attempt.error.clone(),
                })
                .collect(),
            address_family_policy: network.address_family_policy.clone(),
            address_family_fallback: network.address_family_fallback.as_ref().map(|fallback| {
                zero_api::FlowAddressFamilyFallback {
                    from: fallback.from.clone(),
                    to: fallback.to.clone(),
                    reason: fallback.reason.clone(),
                    trigger_egress_generation: fallback.trigger_egress_generation,
                    unavailable_reason: fallback.unavailable_reason.clone(),
                }
            }),
            selected_interface: network.selected_interface.as_ref().map(|interface| {
                FlowNetworkInterface {
                    name: interface.name.clone(),
                    index: interface.index,
                }
            }),
            egress: network.egress.as_ref().map(|egress| FlowEgressContext {
                generation: egress.generation,
                address_family: egress.address_family.clone(),
                tun_active: egress.tun_active,
                configured_interface: egress.configured_interface.as_ref().map(|interface| {
                    FlowNetworkInterface {
                        name: interface.name.clone(),
                        index: interface.index,
                    }
                }),
                unavailable_reason: egress.unavailable_reason.clone(),
            }),
            route_lookup: network.route_lookup.as_ref().map(|route| FlowRouteLookup {
                status: route.status.clone(),
                source_address: route.source_address.clone(),
                error: route.error.clone(),
            }),
            socket_binding: network
                .socket_binding
                .as_ref()
                .map(|binding| FlowSocketBinding {
                    mode: binding.mode.clone(),
                    reason: binding.reason.clone(),
                    interface_bound: binding.interface_bound,
                }),
            connect_stage: network.connect_stage.clone(),
        }),
    }
}

fn traffic_stats_active(session: &ActiveSession) -> TrafficStats {
    TrafficStats {
        bytes_up: session.inbound_rx_bytes.max(session.outbound_tx_bytes),
        bytes_down: session.outbound_rx_bytes.max(session.inbound_tx_bytes),
        inbound_rx_bytes: Some(session.inbound_rx_bytes),
        inbound_tx_bytes: Some(session.inbound_tx_bytes),
        outbound_rx_bytes: Some(session.outbound_rx_bytes),
        outbound_tx_bytes: Some(session.outbound_tx_bytes),
        packets_up: None,
        packets_down: None,
    }
}

fn traffic_stats_completed(record: &CompletedSessionRecord) -> TrafficStats {
    TrafficStats {
        bytes_up: record.inbound_rx_bytes.max(record.outbound_tx_bytes),
        bytes_down: record.outbound_rx_bytes.max(record.inbound_tx_bytes),
        inbound_rx_bytes: Some(record.inbound_rx_bytes),
        inbound_tx_bytes: Some(record.inbound_tx_bytes),
        outbound_rx_bytes: Some(record.outbound_rx_bytes),
        outbound_tx_bytes: Some(record.outbound_tx_bytes),
        packets_up: None,
        packets_down: None,
    }
}

fn unix_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn matches_filter(event: &RawApiEvent, filter: &EventFilter) -> bool {
    if !filter.event_types.is_empty()
        && !filter
            .event_types
            .iter()
            .any(|event_type| event_type == &event.event_type)
    {
        return false;
    }

    if !filter.principal_keys.is_empty() {
        let principal_key = event.principal_key.as_deref();
        if !filter
            .principal_keys
            .iter()
            .any(|expected| Some(expected.as_str()) == principal_key)
        {
            return false;
        }
    }

    if !filter.inbound_tags.is_empty() {
        let inbound_tag = payload_inbound_tag(&event.payload);
        if !filter
            .inbound_tags
            .iter()
            .any(|expected| Some(expected.as_str()) == inbound_tag)
        {
            return false;
        }
    }

    true
}

fn payload_inbound_tag(payload: &Value) -> Option<&str> {
    payload.get("inbound")?.get("tag")?.as_str()
}

fn api_network(network: Network) -> ApiNetwork {
    match network {
        Network::Tcp => ApiNetwork::Tcp,
        Network::Udp => ApiNetwork::Udp,
    }
}

fn api_outcome(outcome: SessionOutcome) -> FlowOutcome {
    match outcome {
        SessionOutcome::DirectRelayed => FlowOutcome::DirectRelayed,
        SessionOutcome::ChainedRelayed => FlowOutcome::ChainedRelayed,
        SessionOutcome::Blocked => FlowOutcome::Blocked,
        SessionOutcome::Failed => FlowOutcome::Failed,
        SessionOutcome::Cancelled => FlowOutcome::Cancelled,
    }
}

fn protocol_name(protocol: ProtocolType) -> &'static str {
    protocol.as_str()
}

fn address_host(address: &Address) -> String {
    match address {
        Address::Domain(domain) => domain.clone(),
        Address::Ipv4(addr) => format!("{}.{}.{}.{}", addr[0], addr[1], addr[2], addr[3]),
        Address::Ipv6(addr) => std::net::Ipv6Addr::from(*addr).to_string(),
    }
}
