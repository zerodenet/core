use serde_json::{json, Value};
use zero_config::RuntimeConfig;
use zero_engine::{
    shared_probe::{Batch, Invocation, Outcome, ProbeTask},
    Engine, EngineRuntimeSnapshot,
};
const URL: &str = "http://example.com/check?token=secret";
fn config() -> RuntimeConfig {
    let auto = |tag: &str, tolerance: u64, targets: Vec<&str>, url: &str| {
        json!({
            "tag":tag,"type":"url_test","outbounds":targets,"url":url,"interval_seconds":60,"tolerance_ms":tolerance
        })
    };
    RuntimeConfig::parse(&json!({
        "outbounds":(["a","b","c"]).map(|tag|json!({"tag":tag,"protocol":{"type":"socks5","server":"127.0.0.1","port":8888}})),
        "outbound_groups":[
            {"tag":"suite","type":"selector","outbounds":["a","b"],"selected":"a"},
            auto("fast",50,vec!["a","b"],URL),auto("stable",100,vec!["a","b"],URL),
            auto("equal",70,vec!["a","b"],URL),auto("nested",50,vec!["suite","b"],URL),
            auto("other",0,vec!["a","b"],"http://example.com/other"),auto("only-c",0,vec!["c"],URL)
        ],"route":{"final":{"type":"direct"}}
    }).to_string()).unwrap()
}

fn task<'a>(e: &'a Engine, s: &'a EngineRuntimeSnapshot, id: &str, n: u64) -> Batch<'a> {
    e.begin_probes(
        s,
        n,
        URL,
        ProbeTask {
            id: id.into(),
            source: "batch",
            total: 2,
            cancel: None,
        },
    )
    .unwrap()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}
fn view(e: &Engine, n: u64) -> Value {
    e.probe_snapshot(
        &e.runtime_snapshot(),
        n,
        URL,
        &serde_json::from_value(json!({"target_tags":["a","b","suite"],"history":true})).unwrap(),
    )
}

#[test]
fn single_sample_fans_out_by_actual_path_with_independent_strict_tolerances() {
    let e = Engine::new(config()).unwrap();
    let s = e.runtime_snapshot();
    let id = |tag| s.plan().target_id(tag).unwrap();
    let path = |tag| s.probe_path(id(tag)).unwrap();
    let mut initial = task(&e, &s, "init", 1);
    initial.record(
        &path("suite"),
        Invocation::default(),
        now(),
        Outcome::Success(150),
    );
    initial.record(
        &path("b"),
        Invocation::default(),
        now(),
        Outcome::Success(270),
    );
    assert_eq!(view(&e, 1)["decisions"], json!([]));
    initial.finish("completed", None).unwrap();
    let mut single = task(&e, &s, "click", 1);
    let completed = now();
    single.record(
        &path("b"),
        Invocation::default(),
        completed,
        Outcome::Success(80),
    );
    assert_eq!(s.urltest_selected_target(id("fast")), Some(id("a")));
    single.finish("completed", None).unwrap();
    for (group, selected) in [
        ("fast", "b"),
        ("stable", "a"),
        ("equal", "a"),
        ("nested", "b"),
    ] {
        let state = s.urltest_state(id(group)).unwrap();
        assert_eq!(state.selected, id(selected));
        assert_eq!(state.members[1].last_checked_unix_ms, Some(completed));
        assert_eq!(state.members[1].latency_ms, Some(80));
    }
    assert_eq!(path("suite").target, id("a"));
    assert_eq!(
        s.urltest_state(id("nested")).unwrap().members[0].member_id,
        id("suite")
    );
    for tag in ["other", "only-c"] {
        assert!(s.urltest_state(id(tag)).unwrap().selection.is_none());
    }
    let snap = view(&e, 1);
    assert_eq!(snap["decisions"].as_array().unwrap().len(), 4);
    assert_eq!(snap["targets"][0]["latest"], snap["targets"][2]["latest"]);
    assert!(!snap.to_string().contains("secret"));
}

#[test]
fn late_callbacks_duplicate_waiters_and_inconclusive_attempts_cannot_rewrite_success() {
    let e = Engine::new(config()).unwrap();
    let s = e.runtime_snapshot();
    let path = s.probe_path(s.plan().target_id("a").unwrap()).unwrap();
    let old = Invocation::default();
    let fresh = Invocation::default();
    let mut late = task(&e, &s, "slow", 1);
    let mut current = task(&e, &s, "new", 1);
    let stamp = now();
    current.record(&path, fresh, stamp, Outcome::Success(123));
    current.finish("completed", None);
    late.record(&path, old, stamp + 1, Outcome::Success(1));
    late.record(&path, fresh, stamp + 2, Outcome::Success(1));
    late.finish("cancelled", None);
    let mut local = task(&e, &s, "local", 1);
    local.record(
        &path,
        Invocation::default(),
        stamp + 3,
        Outcome::Inconclusive("dns", "dns".into()),
    );
    local.finish("timed_out", None);
    let data = view(&e, 1);
    let row = &data["targets"][0];
    assert_eq!(row["attempt_count"], 2);
    assert_eq!(row["last_success"]["latency_ms"], 123);
    assert_eq!(row["latest"]["outcome"], "inconclusive");
    let state = s
        .urltest_state(s.plan().target_id("fast").unwrap())
        .unwrap();
    assert_eq!(state.members[0].last_checked_unix_ms, Some(stamp));
    assert_eq!(state.members[0].latency_ms, Some(123));
}

#[test]
fn stale_path_network_and_configuration_are_fenced() {
    let e = Engine::new(config()).unwrap();
    let s = e.runtime_snapshot();
    let path = s.probe_path(s.plan().target_id("suite").unwrap()).unwrap();
    let mut batch = task(&e, &s, "old", 1);
    e.set_selector_target("suite", "b").unwrap();
    e.set_selector_target("suite", "a").unwrap();
    assert!(!batch.record(&path, Invocation::default(), now(), Outcome::Success(1)));
    let mut newer = task(&e, &s, "network", 2);
    let a = s.probe_path(s.plan().target_id("a").unwrap()).unwrap();
    assert!(!batch.record(&a, Invocation::default(), now(), Outcome::Success(1)));
    assert!(batch.finish("completed", None).is_none());
    e.reload_runtime_config(config()).unwrap();
    assert!(!newer.record(&a, Invocation::default(), now(), Outcome::Success(1)));
    assert!(newer.finish("completed", None).is_none());
    assert!(view(&e, 2)["targets"][0]["latest"].is_null());
}

#[test]
fn real_fault_preempts_batch_and_manual_success_never_releases_cooldown() {
    let e = Engine::new(config()).unwrap();
    let s = e.runtime_snapshot();
    let id = |tag| s.plan().target_id(tag).unwrap();
    let mut batch = task(&e, &s, "partial", 1);
    for (tag, ms) in [("a", 10), ("b", 150)] {
        batch.record(
            &s.probe_path(id(tag)).unwrap(),
            Invocation::default(),
            now(),
            Outcome::Success(ms),
        );
    }
    for _ in 0..5 {
        e.record_outbound_failure("a");
    }
    assert_eq!(s.urltest_selected_target(id("fast")), Some(id("b")));
    batch.finish("cancelled", None);
    assert!(e.check_outbound_health("a").is_err());
    assert_eq!(s.urltest_selected_target(id("fast")), Some(id("b")));
}

#[test]
fn hundred_progress_updates_produce_one_decision_including_partial_failure() {
    use zero_api::{event_type, EventFilter, EventSource};
    let tags = (0..100).map(|n| format!("n{n}")).collect::<Vec<_>>();
    let nodes = tags
        .iter()
        .map(|tag| json!({"tag":tag,"protocol":{"type":"direct"}}))
        .collect::<Vec<_>>();
    let config = RuntimeConfig::parse(
        &json!({"outbounds":nodes,"outbound_groups":[
        {"tag":"auto","type":"url_test","outbounds":tags,"url":URL,"interval_seconds":60}
    ],"route":{"final":{"type":"direct"}}})
        .to_string(),
    )
    .unwrap();
    let e = Engine::new(config).unwrap();
    let s = e.runtime_snapshot();
    let changes = e
        .subscribe(EventFilter {
            event_types: vec![
                event_type::PROBE_CHANGED.into(),
                event_type::POLICY_EVALUATED.into(),
            ],
            ..Default::default()
        })
        .unwrap();
    let mut batch = e
        .begin_probes(
            &s,
            1,
            URL,
            ProbeTask {
                id: "hundred".into(),
                total: 100,
                source: "batch",
                cancel: None,
            },
        )
        .unwrap();
    for (i, tag) in tags.iter().enumerate() {
        let path = s.probe_path(s.plan().target_id(tag).unwrap()).unwrap();
        let outcome = if i == 1 {
            Outcome::Failure("failed", "failed".into())
        } else {
            Outcome::Success(200 - i as u64)
        };
        assert!(batch.record(&path, Invocation::default(), now(), outcome));
        let event = changes.try_recv().unwrap();
        assert_eq!(event.event_type, event_type::PROBE_CHANGED);
        assert_eq!(event.payload["target_tag"], *tag);
        assert!(changes.try_recv().is_none());
    }
    let result = batch.finish("completed", None).unwrap();
    assert_eq!(result["completed"], 100);
    assert_eq!(result["status"], "partial_failure");
    let event = changes.try_recv().unwrap();
    assert_eq!(event.event_type, event_type::POLICY_EVALUATED);
    assert_eq!(event.payload["selected"], "n99");
    assert!(changes.try_recv().is_none());
}

#[test]
fn expired_baseline_is_rechecked_once_and_history_is_bounded() {
    let e = Engine::new(config()).unwrap();
    let s = e.runtime_snapshot();
    let path = |tag| s.probe_path(s.plan().target_id(tag).unwrap()).unwrap();
    for i in 0..21 {
        let mut b = task(&e, &s, &format!("old-{i}"), 1);
        b.record(
            &path("a"),
            Invocation::default(),
            now() - 61000,
            Outcome::Success(i),
        );
        b.finish("completed", None);
    }
    let data = view(&e, 1);
    assert_eq!(data["targets"][0]["history"].as_array().unwrap().len(), 20);
    assert_eq!(data["targets"][0]["min_ms"], 1);
    let mut paths = vec![path("b")];
    let batch = task(&e, &s, "click", 1);
    batch.include_missing_current(&mut paths);
    assert_eq!(paths.len(), 2);
    assert_eq!(paths[0].target, path("a").target);
    assert!(batch
        .cached(path("a").target, std::time::Duration::from_secs(60))
        .is_none());
}

#[test]
fn relay_measurement_never_replaces_single_hop_history() {
    let cfg=RuntimeConfig::parse(&json!({
        "outbounds":(["a","b"]).map(|tag|json!({"tag":tag,"protocol":{"type":"socks5","server":"127.0.0.1","port":8888}})),
        "outbound_groups":[{"tag":"chain","type":"relay","proxies":["a","b"]}],
        "route":{"final":{"type":"direct"}}
    }).to_string()).unwrap();
    let e = Engine::new(cfg).unwrap();
    let s = e.runtime_snapshot();
    let mut b = task(&e, &s, "relay", 1);
    for (tag, ms) in [("a", 10), ("chain", 45)] {
        let path = s.probe_path(s.plan().target_id(tag).unwrap()).unwrap();
        assert!(b.record(&path, Invocation::default(), now(), Outcome::Success(ms)));
    }
    b.finish("completed", None);
    let request = serde_json::from_value(json!({"target_tags":["a","chain","b"]})).unwrap();
    let rows = &e.probe_snapshot(&s, 1, URL, &request)["targets"];
    assert_eq!(rows[0]["latest"]["latency_ms"], 10);
    assert_eq!(rows[1]["latest"]["latency_ms"], 45);
    assert!(rows[2]["latest"].is_null());
}
