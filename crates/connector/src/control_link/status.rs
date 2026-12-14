use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

pub use zero_api::{ControlLinkPhase, ControlLinkStatus};

#[derive(Clone)]
pub(crate) struct ControlLinkStatusTracker {
    inner: Arc<Mutex<ControlLinkStatus>>,
}

impl ControlLinkStatusTracker {
    pub(crate) fn new(configured_endpoints: usize) -> Self {
        let initial = ControlLinkStatus {
            phase: if configured_endpoints == 0 {
                ControlLinkPhase::Disabled
            } else {
                ControlLinkPhase::Connecting
            },
            configured_endpoints,
            ..Default::default()
        };
        Self {
            inner: Arc::new(Mutex::new(initial)),
        }
    }

    pub(crate) fn snapshot(&self) -> ControlLinkStatus {
        self.lock().clone()
    }

    pub(crate) fn connected_url(&self) -> Option<String> {
        self.lock().connected_url.clone()
    }

    pub(crate) fn set_disabled(&self) {
        let mut s = self.lock();
        s.phase = ControlLinkPhase::Disabled;
        s.configured_endpoints = 0;
        s.connected_url = None;
        s.active_scheme = None;
        s.active_subscription = false;
        s.connected_since_unix_ms = None;
        s.next_backoff_ms = None;
    }

    pub(crate) fn mark_connecting(&self, configured_endpoints: usize, scheme: &str) {
        let mut s = self.lock();
        s.phase = ControlLinkPhase::Connecting;
        s.configured_endpoints = configured_endpoints;
        s.connected_url = None;
        s.active_scheme = Some(scheme.to_owned());
        s.active_subscription = false;
        s.connected_since_unix_ms = None;
        s.next_backoff_ms = None;
        s.connect_attempts = s.connect_attempts.saturating_add(1);
    }

    pub(crate) fn mark_connected(&self, url: String, scheme: &str) {
        let now = now_unix_ms();
        let mut s = self.lock();
        s.phase = ControlLinkPhase::Connected;
        s.connected_url = Some(url);
        s.active_scheme = Some(scheme.to_owned());
        s.successful_connects = s.successful_connects.saturating_add(1);
        s.consecutive_failures = 0;
        s.connected_since_unix_ms = Some(now);
        s.next_backoff_ms = None;
    }

    pub(crate) fn mark_disconnected(&self, reason: String, next_backoff_ms: Option<u64>) {
        let now = now_unix_ms();
        let mut s = self.lock();
        s.phase = ControlLinkPhase::Backoff;
        s.connected_url = None;
        s.active_subscription = false;
        s.connected_since_unix_ms = None;
        s.disconnects = s.disconnects.saturating_add(1);
        s.consecutive_failures = s.consecutive_failures.saturating_add(1);
        s.last_disconnect_at_unix_ms = Some(now);
        s.last_error = Some(reason);
        s.last_error_at_unix_ms = Some(now);
        s.next_backoff_ms = next_backoff_ms;
    }

    pub(crate) fn mark_connect_failed(&self, reason: String, next_backoff_ms: u64) {
        let now = now_unix_ms();
        let mut s = self.lock();
        s.phase = ControlLinkPhase::Backoff;
        s.connected_url = None;
        s.active_subscription = false;
        s.connected_since_unix_ms = None;
        s.consecutive_failures = s.consecutive_failures.saturating_add(1);
        s.last_error = Some(reason);
        s.last_error_at_unix_ms = Some(now);
        s.next_backoff_ms = Some(next_backoff_ms);
    }

    pub(crate) fn record_reconfigure(&self) {
        let mut s = self.lock();
        s.reconfigurations = s.reconfigurations.saturating_add(1);
    }

    pub(crate) fn clear_for_reconfigure(&self) {
        let mut s = self.lock();
        s.connected_url = None;
        s.active_subscription = false;
        s.connected_since_unix_ms = None;
        s.next_backoff_ms = None;
    }

    pub(crate) fn mark_stopped(&self) {
        let mut s = self.lock();
        s.phase = ControlLinkPhase::Stopped;
        s.connected_url = None;
        s.active_subscription = false;
        s.connected_since_unix_ms = None;
        s.next_backoff_ms = None;
    }

    pub(crate) fn record_query(&self) {
        let mut s = self.lock();
        s.queries_handled = s.queries_handled.saturating_add(1);
    }

    pub(crate) fn record_command(&self) {
        let mut s = self.lock();
        s.commands_handled = s.commands_handled.saturating_add(1);
    }

    pub(crate) fn record_event_forwarded(&self) {
        let mut s = self.lock();
        s.events_forwarded = s.events_forwarded.saturating_add(1);
    }

    pub(crate) fn set_active_subscription(&self, active: bool) {
        self.lock().active_subscription = active;
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ControlLinkStatus> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}
