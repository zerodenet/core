//! Actual selection wakers synchronously reenter the configuration writer.
use crate::{
    Engine, EngineRuntimeSnapshot, GroupSelectionBinding, TargetId, UrlTestGroupState,
    UrlTestSelection, UrlTestSelectionReason,
};
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Wake, Waker},
};
use zero_api::{event_type, EventFilter};

fn engine() -> Arc<Engine> {
    let config = zero_config::RuntimeConfig::parse(
        &serde_json::json!({
            "outbounds": [
                {"tag":"primary","protocol":{"type":"http","server":"127.0.0.1","port":9}},
                {"tag":"alternate","protocol":{"type":"http","server":"127.0.0.1","port":10}}
            ],
            "outbound_groups": [
                {"tag":"first","type":"url_test","outbounds":["primary","alternate"]},
                {"tag":"second","type":"url_test","outbounds":["primary","alternate"]}
            ],
            "route":{"final":{"type":"route","outbound":"first"}}
        })
        .to_string(),
    )
    .unwrap();
    Arc::new(Engine::new(config).unwrap())
}

fn selected_events(engine: &Engine) -> Vec<zero_api::RawApiEvent> {
    engine.events_snapshot(&EventFilter {
        event_types: vec![
            event_type::POLICY_SELECTED.to_owned(),
            event_type::POLICY_PROBE_COMPLETED.to_owned(),
        ],
        ..Default::default()
    })
}

struct Reconfigure {
    engine: Arc<Engine>,
    snapshot: Arc<EngineRuntimeSnapshot>,
    before: Vec<(TargetId, GroupSelectionBinding, UrlTestGroupState)>,
    group: &'static str,
    order: Arc<Mutex<Vec<&'static str>>>,
}

impl Wake for Reconfigure {
    fn wake(self: Arc<Self>) {
        // Every group and its original selection event must be committed before
        // the first callback. Do not poll/yield/spawn a replacement waker.
        let events = selected_events(&self.engine);
        assert_eq!(events.len(), 2);
        assert!(events
            .iter()
            .all(|e| e.event_type == event_type::POLICY_SELECTED));
        assert_eq!(
            events
                .iter()
                .map(|e| e.payload["policy_tag"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["first", "second"]
        );
        let alternate = self.snapshot.plan().target_id("alternate").unwrap();
        for (id, binding, before) in &self.before {
            let mut expected = before.clone();
            expected.selected = alternate;
            expected.latency_ms = None;
            expected.selection = Some(UrlTestSelection {
                previous: Some(binding.selected()),
                selected: alternate,
                best: Some(alternate),
                current_latency_ms: before.latency_ms,
                best_latency_ms: None,
                tolerance_ms: self
                    .snapshot
                    .plan()
                    .target(*id)
                    .unwrap()
                    .as_urltest()
                    .unwrap()
                    .tolerance_ms(),
                switched: true,
                reason: UrlTestSelectionReason::CurrentUnhealthy,
            });
            assert_eq!(self.snapshot.urltest_state(*id).unwrap(), expected);
        }
        // This takes the actual runtime_snapshot write lock on this same
        // thread. A retained outer read guard would deadlock deterministically.
        self.engine
            .reload_runtime_config(self.snapshot.config().as_ref().clone())
            .unwrap();
        assert!(!Arc::ptr_eq(
            self.snapshot.config(),
            self.engine.runtime_snapshot().config()
        ));
        assert_eq!(selected_events(&self.engine), events);
        self.order.lock().unwrap().push(self.group);
    }
}

enum Entry {
    Observation,
    Reconcile,
    Failure,
    FailureInSnapshot,
}

fn exercise(entry: Entry) {
    let engine = engine();
    let snapshot = engine.runtime_snapshot();
    let observation = engine.bind_outbound_health(&snapshot, "primary");
    // The original health counter, not a fabricated probe result or elapsed
    // cooldown. Four failures alone leave both actual selections unchanged.
    for _ in 0..4 {
        match entry {
            Entry::Observation => observation.record_failure(),
            Entry::Reconcile => {
                assert!(!engine.outbound_health.record_failure("primary"));
            }
            Entry::Failure => engine.record_outbound_failure("primary"),
            Entry::FailureInSnapshot => {
                engine.record_outbound_failure_in_snapshot(&snapshot, "primary")
            }
        }
    }
    let before = snapshot
        .plan()
        .urltest_groups()
        .iter()
        .map(|&id| {
            (
                id,
                snapshot.group_selection_binding(id).unwrap(),
                snapshot.urltest_state(id).unwrap(),
            )
        })
        .collect::<Vec<_>>();
    assert!(selected_events(&engine).is_empty());
    let order = Arc::new(Mutex::new(Vec::new()));
    let mut changes = Vec::new();
    for (index, tag) in ["first", "second"].into_iter().enumerate() {
        let mut change = before[index].1.changed();
        let callback = Arc::new(Reconfigure {
            engine: engine.clone(),
            snapshot: snapshot.clone(),
            before: before.clone(),
            group: tag,
            order: order.clone(),
        });
        let waker = Waker::from(callback);
        assert!(Pin::new(&mut change)
            .poll(&mut Context::from_waker(&waker))
            .is_pending());
        changes.push(change);
    }
    match entry {
        Entry::Observation => observation.record_failure(),
        Entry::Reconcile => {
            assert!(engine.outbound_health.record_failure("primary"));
            engine.reconcile_urltest_health();
        }
        Entry::Failure => engine.record_outbound_failure("primary"),
        Entry::FailureInSnapshot => {
            engine.record_outbound_failure_in_snapshot(&snapshot, "primary")
        }
    }
    assert_eq!(*order.lock().unwrap(), ["first", "second"]);
    let committed = selected_events(&engine);
    let current = engine.runtime_snapshot();
    let current_states = current
        .plan()
        .urltest_groups()
        .iter()
        .map(|&id| current.urltest_state(id).unwrap())
        .collect::<Vec<_>>();
    // Once configuration replacement wins, the original observation cannot
    // write into that new configuration or enqueue a later selection event.
    for _ in 0..5 {
        observation.record_failure();
    }
    assert_eq!(selected_events(&engine), committed);
    assert_eq!(
        current
            .plan()
            .urltest_groups()
            .iter()
            .map(|&id| current.urltest_state(id).unwrap())
            .collect::<Vec<_>>(),
        current_states
    );
    drop(changes);
}

#[test]
fn observation_failure_wakers_reenter_configuration_after_all_groups_and_events() {
    exercise(Entry::Observation);
}
#[test]
fn ordinary_reconcile_wakers_reenter_configuration_after_all_groups_and_events() {
    exercise(Entry::Reconcile);
}
#[test]
fn failure_wakers_reenter_configuration_after_all_groups_and_events() {
    exercise(Entry::Failure);
}
#[test]
fn snapshot_failure_wakers_reenter_configuration_after_all_groups_and_events() {
    exercise(Entry::FailureInSnapshot);
}
