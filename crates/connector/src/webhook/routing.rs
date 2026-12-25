use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;
use zero_api::SinkEgressStatus;

use crate::network::EventSinkDetourRoute;

use super::WebhookHttpClient;

#[derive(Debug, Clone)]
pub(super) enum DialMode {
    Direct,
    FallbackDirect,
    Detour {
        target: String,
        fallback_direct: bool,
    },
}

#[derive(Debug)]
pub(super) struct AttemptObservation {
    pub(super) deadline: Instant,
    pub(super) dial_called: bool,
    pub(super) actual_egress: Option<String>,
    pub(super) used_fallback: bool,
}

impl AttemptObservation {
    pub(super) fn new(deadline: Instant) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            deadline,
            dial_called: false,
            actual_egress: None,
            used_fallback: false,
        }))
    }

    pub(super) fn record_connected(&mut self, egress: String, used_fallback: bool) {
        self.dial_called = true;
        self.actual_egress = Some(egress);
        self.used_fallback = used_fallback;
    }

    pub(super) fn record_dial_failed(&mut self, used_fallback: bool) {
        self.dial_called = true;
        self.actual_egress = None;
        self.used_fallback = used_fallback;
    }
}

pub(super) type SharedAttemptSlot = Arc<Mutex<Option<Arc<Mutex<AttemptObservation>>>>>;

pub(super) struct CachedHttpClient {
    pub(super) client: WebhookHttpClient,
    pub(super) attempt_slot: SharedAttemptSlot,
    pub(super) route_key: Option<String>,
    pub(super) actual_egress: Option<String>,
}

pub(super) struct WebhookRoutingState {
    pub(super) primary_client: Option<CachedHttpClient>,
    pub(super) fallback_client: Option<CachedHttpClient>,
    pub(super) fallback_streak: u32,
    pub(super) detour_retry_after: Option<Instant>,
    pub(super) last_route: Option<EventSinkDetourRoute>,
    pub(super) actual_egress: Option<String>,
    pub(super) fallback_active: Option<bool>,
}

impl WebhookRoutingState {
    pub(super) fn new() -> Self {
        Self {
            primary_client: None,
            fallback_client: None,
            fallback_streak: 0,
            detour_retry_after: None,
            last_route: None,
            actual_egress: None,
            fallback_active: None,
        }
    }

    pub(super) fn status(&self, detour: Option<&str>, fallback_direct: bool) -> SinkEgressStatus {
        SinkEgressStatus {
            configured_target: detour.map(str::to_owned),
            fallback_direct,
            actual_egress: self.actual_egress.clone(),
            fallback_active: self.fallback_active,
        }
    }

    pub(super) fn in_fallback_cooldown(&self, fallback_direct: bool, now: Instant) -> bool {
        fallback_direct && self.detour_retry_after.is_some_and(|until| now < until)
    }

    pub(super) fn reset_for_route_change(&mut self, next_route: Option<EventSinkDetourRoute>) {
        self.primary_client = None;
        self.fallback_client = None;
        self.fallback_streak = 0;
        self.detour_retry_after = None;
        self.last_route = next_route;
    }

    pub(super) fn enter_fallback_cooldown(
        &mut self,
        now: Instant,
        initial: Duration,
        max: Duration,
    ) {
        self.primary_client = None;
        self.fallback_streak = self.fallback_streak.saturating_add(1);
        let exponent = self.fallback_streak.saturating_sub(1).min(31);
        let delay_ms = (initial.as_millis() as u64)
            .saturating_mul(1_u64 << exponent)
            .min(max.as_millis() as u64)
            .max(1);
        self.detour_retry_after = Some(now + Duration::from_millis(delay_ms));
    }

    pub(super) fn clear_fallback_cooldown(&mut self) {
        self.fallback_client = None;
        self.fallback_streak = 0;
        self.detour_retry_after = None;
    }
}

pub(super) fn detour_attempt_deadline(
    now: Instant,
    overall_deadline: Instant,
    fallback_direct: bool,
) -> Instant {
    if !fallback_direct {
        return overall_deadline;
    }
    let remaining = overall_deadline.saturating_duration_since(now);
    let half = remaining / 2;
    now + half.max(Duration::from_millis(50).min(remaining))
}
