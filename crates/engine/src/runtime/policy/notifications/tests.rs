use super::UrlTestNotifications;
use crate::Engine;
use std::{
    future::Future,
    pin::pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    task::{Context, Wake, Waker},
};
use zero_api::{event_type, EventFilter, PolicyProbeCompletedPayload};

struct Reenter {
    engine: Arc<Engine>,
    calls: AtomicUsize,
}
impl Wake for Reenter {
    fn wake(self: Arc<Self>) {
        // Both actual event-log locks must already be released. The completion
        // remains in history although its sole original queue disconnected.
        assert!(!self.engine.has_telemetry_readers());
        let events = self.engine.events_snapshot(&EventFilter {
            event_types: vec![event_type::POLICY_PROBE_COMPLETED.to_owned()],
            ..Default::default()
        });
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].payload["operation_id"], "lost-reader");
        self.engine.record_outbound_success("a");
        self.calls.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn disconnected_original_subscriber_notifies_only_after_completion_is_queued_and_caller_releases() {
    let engine = Arc::new(
        Engine::new(
            zero_config::RuntimeConfig::parse(
                &serde_json::json!({
                    "outbounds":[{"tag":"a","protocol":{"type":"direct"}}],
                    "route":{"final":{"type":"direct"}}
                })
                .to_string(),
            )
            .unwrap(),
        )
        .unwrap(),
    );
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let (_registration, _) = engine
        .test_subscribe_events(tx, EventFilter::default(), 1)
        .unwrap();
    let mut activity = engine.telemetry_reader_activity();
    let callbacks = Arc::new(Reenter {
        engine: engine.clone(),
        calls: AtomicUsize::new(0),
    });
    let waker = Waker::from(callbacks.clone());
    let mut changed = pin!(activity.changed());
    assert!(changed
        .as_mut()
        .poll(&mut Context::from_waker(&waker))
        .is_pending());
    drop(rx);
    let mut notifications = UrlTestNotifications::default();
    let mut payload = PolicyProbeCompletedPayload {
        operation_id: "lost-reader".to_owned(),
        core_instance_id: String::new(),
        policy_tag: "auto".to_owned(),
        trigger: "manual".to_owned(),
        url: "http://probe.example/".to_owned(),
        started_at_unix_ms: 1,
        completed_at_unix_ms: 2,
        duration_ms: 1,
        terminal_status: "failed".to_owned(),
        selected: None,
        selection: None,
        members: vec![],
    };
    engine.push_policy_probe_completed_with_notifications("auto", &mut payload, &mut notifications);
    assert_eq!(callbacks.calls.load(Ordering::SeqCst), 0);
    assert!(!engine.has_telemetry_readers());
    assert_eq!(
        engine
            .events_snapshot(&EventFilter::default())
            .iter()
            .filter(|e| e.event_type == event_type::POLICY_PROBE_COMPLETED)
            .count(),
        1
    );
    notifications.notify();
    assert_eq!(callbacks.calls.load(Ordering::SeqCst), 1);
    assert!(changed
        .as_mut()
        .poll(&mut Context::from_waker(&waker))
        .is_ready());
}
