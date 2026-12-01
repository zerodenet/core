use super::*;
use zero_api::{event_type, EventFilter, EventSource};
use zero_engine::{EngineRuntimeSnapshot, UrlTestMemberState};

fn observe_eof(engine: &Engine, snapshot: &EngineRuntimeSnapshot, host: &str) {
    engine.record_outbound_relay_eof_in_snapshot(
        snapshot,
        "primary",
        &Address::Domain(host.to_owned()),
    );
}

#[test]
fn cross_target_eof_switches_automatic_groups_and_survives_probe_success() {
    let engine = engine(
        &["primary", "alternate"],
        vec![
            json!({"tag":"other_auto", "type":"url_test", "outbounds":["primary","alternate"],
                   "url":"http://probe.example/", "interval_seconds":300}),
            json!({"tag":"fixed", "type":"selector", "outbounds":["primary","alternate"]}),
        ],
    );
    let snapshot = engine.runtime_snapshot();
    let plan = snapshot.plan();
    let group = plan.target_id("auto").unwrap();
    let other = plan.target_id("other_auto").unwrap();
    let primary = plan.target_id("primary").unwrap();
    let alternate = plan.target_id("alternate").unwrap();
    let members = [primary, alternate]
        .into_iter()
        .enumerate()
        .map(|(index, member_id)| UrlTestMemberState {
            member_id,
            healthy: true,
            latency_ms: Some(10 + 100 * index as u64),
            last_checked_unix_ms: Some(123),
            last_error: None,
            effective_chains: vec![],
        })
        .collect::<Vec<_>>();
    for id in [group, other] {
        engine
            .apply_urltest_probe_result(&snapshot, id, members.clone())
            .unwrap();
    }
    let events = engine
        .subscribe(EventFilter {
            event_types: vec![event_type::POLICY_SELECTED.to_owned()],
            ..EventFilter::default()
        })
        .unwrap();

    observe_eof(&engine, &snapshot, "first.example");
    observe_eof(&engine, &snapshot, "first.example");
    observe_eof(&engine, &snapshot, "FIRST.example.");
    assert_eq!(snapshot.urltest_selected_target(group), Some(primary));
    assert!(events.try_recv().is_none());

    // This is the same success call made by the active probe before publication.
    engine.record_outbound_success_in_snapshot(&snapshot, "primary");
    observe_eof(&engine, &snapshot, "second.example");
    for id in [group, other] {
        assert_eq!(snapshot.urltest_selected_target(id), Some(alternate));
    }
    let mut switched_groups = Vec::new();
    for _ in 0..2 {
        let event = events
            .try_recv()
            .expect("immediate automatic selection event");
        assert_eq!(event.payload["previous"], "primary");
        assert_eq!(event.payload["selected"], "alternate");
        switched_groups.push(event.payload["policy_tag"].as_str().unwrap().to_owned());
    }
    assert_ne!(switched_groups[0], switched_groups[1]);

    engine.record_outbound_success_in_snapshot(&snapshot, "primary");
    let state = engine
        .apply_urltest_probe_result(&snapshot, group, members.clone())
        .unwrap();
    assert!(engine.check_outbound_health("primary").is_err());
    assert_eq!(state.members, members);
    assert_eq!(state.selected, alternate);
    assert_eq!(single_index(resolve(&engine, "fixed")), 0);
    assert!(events.try_recv().is_none());
}

#[test]
fn relay_eof_evidence_cannot_cross_configuration_generations() {
    let engine = engine(&["primary", "alternate"], vec![]);
    let old = engine.runtime_snapshot();
    observe_eof(&engine, &old, "first.example");
    observe_eof(&engine, &old, "second.example");
    engine
        .reload_runtime_config(old.config().as_ref().clone())
        .unwrap();
    let current = engine.runtime_snapshot();
    for host in ["first.example", "second.example", "third.example"] {
        observe_eof(&engine, &old, host);
    }
    observe_eof(&engine, &current, "third.example");
    assert!(engine.check_outbound_health("primary").is_ok());
    assert_eq!(single_index(resolve(&engine, "auto")), 0);
    observe_eof(&engine, &current, "first.example");
    observe_eof(&engine, &current, "second.example");
    assert_eq!(single_index(resolve(&engine, "auto")), 1);
}
