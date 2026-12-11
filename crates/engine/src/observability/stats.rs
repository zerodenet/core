//! Engine-wide session, traffic, and upstream statistics.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zero_api::{OutboundTrafficStats, StatsSnapshot, UdpUpstreamStats};

mod query;
pub(crate) use query::{StatsQueryGuard, StatsQueryView};

#[derive(Debug)]
pub struct EngineStats {
    total_started: AtomicU64,
    active_sessions: AtomicU64,
    completed_sessions: AtomicU64,
    failed_sessions: AtomicU64,
    blocked_sessions: AtomicU64,
    direct_sessions: AtomicU64,
    chained_sessions: AtomicU64,
    udp_upstream_active_associations: AtomicU64,
    udp_upstream_created_associations: AtomicU64,
    udp_upstream_reused_associations: AtomicU64,
    udp_upstream_closed_associations: AtomicU64,
    udp_upstream_idle_timeouts: AtomicU64,
    udp_upstream_dropped_associations: AtomicU64,
    udp_upstream_failed_association_attempts: AtomicU64,
    udp_upstream_send_failures: AtomicU64,
    udp_upstream_recv_failures: AtomicU64,
    udp_upstream_packets_sent: AtomicU64,
    udp_upstream_packets_received: AtomicU64,
    pub(super) bytes_up: Arc<AtomicU64>,
    pub(super) bytes_down: Arc<AtomicU64>,
    upload_bps: AtomicU64,
    download_bps: AtomicU64,
    since_unix_ms: AtomicU64,
    throughput_baseline: Mutex<Option<(Instant, u64, u64)>>,
    per_outbound: Mutex<HashMap<String, PerOutboundStats>>,
    current_outbounds: Mutex<Option<BTreeSet<String>>>,
}

impl Default for EngineStats {
    fn default() -> Self {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(u64::MAX as u128) as u64;
        Self {
            total_started: AtomicU64::default(),
            active_sessions: AtomicU64::default(),
            completed_sessions: AtomicU64::default(),
            failed_sessions: AtomicU64::default(),
            blocked_sessions: AtomicU64::default(),
            direct_sessions: AtomicU64::default(),
            chained_sessions: AtomicU64::default(),
            udp_upstream_active_associations: AtomicU64::default(),
            udp_upstream_created_associations: AtomicU64::default(),
            udp_upstream_reused_associations: AtomicU64::default(),
            udp_upstream_closed_associations: AtomicU64::default(),
            udp_upstream_idle_timeouts: AtomicU64::default(),
            udp_upstream_dropped_associations: AtomicU64::default(),
            udp_upstream_failed_association_attempts: AtomicU64::default(),
            udp_upstream_send_failures: AtomicU64::default(),
            udp_upstream_recv_failures: AtomicU64::default(),
            udp_upstream_packets_sent: AtomicU64::default(),
            udp_upstream_packets_received: AtomicU64::default(),
            bytes_up: Arc::default(),
            bytes_down: Arc::default(),
            upload_bps: AtomicU64::default(),
            download_bps: AtomicU64::default(),
            since_unix_ms: AtomicU64::new(now_ms),
            throughput_baseline: Mutex::new(None),
            per_outbound: Mutex::new(HashMap::new()),
            current_outbounds: Mutex::new(None),
        }
    }
}

impl EngineStats {
    pub fn shared() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn live_counter_sources(&self) -> (Arc<AtomicU64>, Arc<AtomicU64>) {
        (self.bytes_up.clone(), self.bytes_down.clone())
    }

    pub(crate) fn reconcile_outbounds(&self, config: &zero_config::RuntimeConfig) {
        let mut current = self
            .current_outbounds
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tags = config
            .outbounds
            .iter()
            .map(|o| o.tag.clone())
            .chain(std::iter::once("direct".into()))
            .collect::<BTreeSet<_>>();
        self.per_outbound
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|tag, _| tags.contains(tag));
        *current = Some(tags);
    }

    /// Add user-direction bytes as soon as an active flow observes them.
    pub fn record_live_traffic(&self, bytes_up: u64, bytes_down: u64) {
        self.bytes_up.fetch_add(bytes_up, Ordering::Relaxed);
        self.bytes_down.fetch_add(bytes_down, Ordering::Relaxed);
    }

    /// Update global upload/download rates from monotonic byte counters.
    pub fn sample_throughput(&self) {
        self.sample_throughput_with_interval(Duration::ZERO);
    }

    /// A pull reader can refresh rates without admitting a periodic worker or
    /// moving the rolling baseline more often than the normal sampling cadence.
    pub(crate) fn sample_throughput_on_query(&self) {
        self.sample_throughput_with_interval(Duration::from_secs(1));
    }

    fn sample_throughput_with_interval(&self, minimum: Duration) {
        let mut baseline = self
            .throughput_baseline
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if baseline.is_some_and(|(at, _, _)| now.duration_since(at) < minimum) {
            return;
        }
        let up = self.bytes_up.load(Ordering::Relaxed);
        let down = self.bytes_down.load(Ordering::Relaxed);
        if let Some((prev_at, prev_up, prev_down)) = *baseline {
            let elapsed = now.saturating_duration_since(prev_at);
            if !elapsed.is_zero() {
                let secs = elapsed.as_secs_f64();
                let up_bps = (up.saturating_sub(prev_up) as f64 / secs).round() as u64;
                let down_bps = (down.saturating_sub(prev_down) as f64 / secs).round() as u64;
                self.upload_bps.store(up_bps, Ordering::Relaxed);
                self.download_bps.store(down_bps, Ordering::Relaxed);
            }
        }
        *baseline = Some((now, up, down));
    }

    /// Adjust live active-flow counts when a session binds to or leaves an outbound.
    pub fn record_outbound_active_change(&self, previous: Option<&str>, next: Option<&str>) {
        if previous == next {
            return;
        }
        let current = self
            .current_outbounds
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut map = self
            .per_outbound
            .lock()
            .expect("per-outbound lock poisoned");
        if let Some(old_tag) = previous {
            if let Some(entry) = map.get(old_tag) {
                let _ = entry
                    .active_flows
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                        Some(n.saturating_sub(1))
                    });
            }
        }
        if let Some(new_tag) = next {
            if current.as_ref().is_none_or(|tags| tags.contains(new_tag)) {
                map.entry(new_tag.to_owned())
                    .or_default()
                    .active_flows
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Attribute final totals to an outbound after the flow completes.
    pub fn record_completed_outbound_traffic(
        &self,
        outbound_tag: Option<&str>,
        bytes_up: u64,
        bytes_down: u64,
    ) {
        if let Some(tag) = outbound_tag {
            let current = self
                .current_outbounds
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if current.as_ref().is_some_and(|tags| !tags.contains(tag)) {
                return;
            }
            let mut map = self
                .per_outbound
                .lock()
                .expect("per-outbound lock poisoned");
            let entry = map.entry(tag.to_owned()).or_default();
            entry.flows.fetch_add(1, Ordering::Relaxed);
            entry.bytes_up.fetch_add(bytes_up, Ordering::Relaxed);
            entry.bytes_down.fetch_add(bytes_down, Ordering::Relaxed);
        }
    }

    pub fn snapshot(&self) -> StatsSnapshot {
        let per_outbound = self
            .per_outbound
            .lock()
            .expect("per-outbound lock poisoned")
            .iter()
            .map(|(tag, s)| {
                (
                    tag.clone(),
                    OutboundTrafficStats {
                        flows: s.flows.load(Ordering::Relaxed),
                        active_flows: s.active_flows.load(Ordering::Relaxed),
                        bytes_up: s.bytes_up.load(Ordering::Relaxed),
                        bytes_down: s.bytes_down.load(Ordering::Relaxed),
                    },
                )
            })
            .collect();

        StatsSnapshot {
            total_started: self.total_started.load(Ordering::Relaxed),
            active_sessions: self.active_sessions.load(Ordering::Relaxed),
            completed_sessions: self.completed_sessions.load(Ordering::Relaxed),
            failed_sessions: self.failed_sessions.load(Ordering::Relaxed),
            blocked_sessions: self.blocked_sessions.load(Ordering::Relaxed),
            direct_sessions: self.direct_sessions.load(Ordering::Relaxed),
            chained_sessions: self.chained_sessions.load(Ordering::Relaxed),
            bytes_up: self.bytes_up.load(Ordering::Relaxed),
            bytes_down: self.bytes_down.load(Ordering::Relaxed),
            upload_bps: self.upload_bps.load(Ordering::Relaxed),
            download_bps: self.download_bps.load(Ordering::Relaxed),
            since_unix_ms: self.since_unix_ms.load(Ordering::Relaxed),
            per_outbound,
            udp_upstream: UdpUpstreamStats {
                active_associations: self
                    .udp_upstream_active_associations
                    .load(Ordering::Relaxed),
                created_associations: self
                    .udp_upstream_created_associations
                    .load(Ordering::Relaxed),
                reused_associations: self
                    .udp_upstream_reused_associations
                    .load(Ordering::Relaxed),
                closed_associations: self
                    .udp_upstream_closed_associations
                    .load(Ordering::Relaxed),
                idle_timeouts: self.udp_upstream_idle_timeouts.load(Ordering::Relaxed),
                dropped_associations: self
                    .udp_upstream_dropped_associations
                    .load(Ordering::Relaxed),
                failed_association_attempts: self
                    .udp_upstream_failed_association_attempts
                    .load(Ordering::Relaxed),
                send_failures: self.udp_upstream_send_failures.load(Ordering::Relaxed),
                recv_failures: self.udp_upstream_recv_failures.load(Ordering::Relaxed),
                packets_sent: self.udp_upstream_packets_sent.load(Ordering::Relaxed),
                packets_received: self.udp_upstream_packets_received.load(Ordering::Relaxed),
            },
        }
    }

    pub fn record_start(&self) {
        self.total_started.fetch_add(1, Ordering::Relaxed);
        self.active_sessions.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_finish(&self, outcome: SessionOutcome) {
        self.active_sessions.fetch_sub(1, Ordering::Relaxed);

        match outcome {
            SessionOutcome::DirectRelayed => {
                self.completed_sessions.fetch_add(1, Ordering::Relaxed);
                self.direct_sessions.fetch_add(1, Ordering::Relaxed);
            }
            SessionOutcome::ChainedRelayed => {
                self.completed_sessions.fetch_add(1, Ordering::Relaxed);
                self.chained_sessions.fetch_add(1, Ordering::Relaxed);
            }
            SessionOutcome::Blocked => {
                self.blocked_sessions.fetch_add(1, Ordering::Relaxed);
            }
            SessionOutcome::Failed => {
                self.failed_sessions.fetch_add(1, Ordering::Relaxed);
            }
            SessionOutcome::Cancelled => {
                self.completed_sessions.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn record_udp_upstream_association_created(&self) {
        self.udp_upstream_active_associations
            .fetch_add(1, Ordering::Relaxed);
        self.udp_upstream_created_associations
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_udp_upstream_association_reused(&self) {
        self.udp_upstream_reused_associations
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_udp_upstream_association_closed(&self) {
        self.udp_upstream_active_associations
            .fetch_sub(1, Ordering::Relaxed);
        self.udp_upstream_closed_associations
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_udp_upstream_association_idle_timeout(&self) {
        self.udp_upstream_active_associations
            .fetch_sub(1, Ordering::Relaxed);
        self.udp_upstream_idle_timeouts
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_udp_upstream_association_dropped(&self) {
        self.udp_upstream_active_associations
            .fetch_sub(1, Ordering::Relaxed);
        self.udp_upstream_dropped_associations
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_udp_upstream_association_failed(&self) {
        self.udp_upstream_failed_association_attempts
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_udp_upstream_send_failure(&self) {
        self.udp_upstream_send_failures
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_udp_upstream_recv_failure(&self) {
        self.udp_upstream_recv_failures
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_udp_upstream_packet_sent(&self) {
        self.udp_upstream_packets_sent
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_udp_upstream_packet_received(&self) {
        self.udp_upstream_packets_received
            .fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionOutcome {
    DirectRelayed,
    ChainedRelayed,
    Blocked,
    Failed,
    Cancelled,
}

impl SessionOutcome {
    pub fn kind(self) -> &'static str {
        match self {
            SessionOutcome::DirectRelayed => "direct_relayed",
            SessionOutcome::ChainedRelayed => "chained_relayed",
            SessionOutcome::Blocked => "blocked",
            SessionOutcome::Failed => "failed",
            SessionOutcome::Cancelled => "cancelled",
        }
    }
}

#[derive(Debug, Default)]
struct PerOutboundStats {
    flows: AtomicU64,
    active_flows: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
}
