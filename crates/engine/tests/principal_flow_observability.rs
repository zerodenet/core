use zero_api::{
    event_type, EventFilter, EventSource, PrincipalFlowsQuery, QueryRequest, QueryResponse,
    QueryService,
};
use zero_config::RuntimeConfig;
use zero_core::{Address, Network, ProtocolType, Session, SessionAuth};
use zero_engine::{Engine, SessionOutcome};

#[test]
fn principal_flow_events_and_snapshot_share_authoritative_registry_revisions() {
    let engine = engine();
    let mut first = principal_session("account:42", "one.example");
    let mut second = principal_session("account:42", "two.example");

    engine
        .prepare_session(&mut first, "vless-in")
        .expect("admit first session");
    engine
        .prepare_session(&mut second, "vless-in")
        .expect("admit second session");

    let started = engine
        .latest(
            usize::MAX,
            EventFilter {
                event_types: vec![event_type::FLOW_STARTED.to_owned()],
                ..EventFilter::default()
            },
        )
        .expect("read started events");
    assert_eq!(started.len(), 2);
    assert_eq!(started[0].payload["principal_active_flows"], 1);
    assert_eq!(started[0].payload["session_registry_revision"], 1);
    assert_eq!(started[1].payload["principal_active_flows"], 2);
    assert_eq!(started[1].payload["session_registry_revision"], 2);
    assert!(started
        .iter()
        .all(|event| event.payload["observed_at_unix_ms"].as_u64().is_some()));

    assert_principal_snapshot(&engine, 2, 2, Some(2));

    engine
        .finish_session(first.id, SessionOutcome::DirectRelayed)
        .expect("finish first session");
    assert_principal_snapshot(&engine, 3, 1, Some(3));

    engine
        .finish_session(second.id, SessionOutcome::DirectRelayed)
        .expect("finish second session");
    assert_principal_snapshot(&engine, 4, 0, None);

    let completed = engine
        .latest(
            usize::MAX,
            EventFilter {
                event_types: vec![event_type::FLOW_COMPLETED.to_owned()],
                ..EventFilter::default()
            },
        )
        .expect("read completed events");
    assert_eq!(completed.len(), 2);
    assert_eq!(completed[0].payload["principal_active_flows"], 1);
    assert_eq!(completed[0].payload["session_registry_revision"], 3);
    assert_eq!(completed[1].payload["principal_active_flows"], 0);
    assert_eq!(completed[1].payload["session_registry_revision"], 4);

    for (event, state) in [
        (&started[0], zero_api::FlowState::Opening),
        (&completed[0], zero_api::FlowState::Completed),
    ] {
        let payload: zero_api::FlowEventPayload =
            serde_json::from_value(event.payload.clone()).unwrap();
        let record = payload.record.unwrap();
        assert_eq!(record.state, state);
        assert_eq!(
            record.auth.unwrap().principal_key.as_deref(),
            Some("account:42")
        );
        assert_eq!(record.throughput.upload_bps, 0);
        assert_eq!(record.throughput.download_bps, 0);
        assert_eq!(
            record.throughput.sampled_at_unix_ms,
            event.occurred_at_unix_ms
        );
    }
}

#[test]
fn flow_subscription_snapshot_contains_atomic_principal_reconciliation_state() {
    let engine = engine();
    let mut session = principal_session("account:7", "example.com");
    engine
        .prepare_session(&mut session, "vless-in")
        .expect("admit session");

    let subscriber = engine
        .subscribe(EventFilter {
            event_types: vec![event_type::FLOW_STARTED.to_owned()],
            ..EventFilter::default()
        })
        .expect("subscribe to flow lifecycle");
    let snapshot = subscriber.try_recv().expect("initial flow snapshot");

    assert_eq!(snapshot.event_type, event_type::FLOW_SNAPSHOT);
    assert_eq!(
        snapshot.core_instance_id.as_deref(),
        Some(engine.core_instance_id())
    );
    assert_eq!(snapshot.payload["watermark"].as_u64(), snapshot.sequence);
    assert_eq!(snapshot.payload["session_registry_revision"], 1);
    assert_eq!(
        snapshot.payload["principal_flows"][0]["principal_key"],
        "account:7"
    );
    assert_eq!(snapshot.payload["principal_flows"][0]["active_flows"], 1);
    assert_eq!(
        snapshot.payload["principal_flows"][0]["last_transition_revision"],
        1
    );
}

fn assert_principal_snapshot(
    engine: &Engine,
    expected_revision: u64,
    expected_active: u64,
    expected_last_transition: Option<u64>,
) {
    let QueryResponse::PrincipalFlows(snapshot) = engine
        .query(QueryRequest::PrincipalFlows(PrincipalFlowsQuery))
        .expect("query principal flows")
    else {
        panic!("expected principal flows response");
    };
    assert_eq!(snapshot.core_instance_id, engine.core_instance_id());
    assert_eq!(snapshot.session_registry_revision, expected_revision);
    match expected_last_transition {
        Some(revision) => {
            assert_eq!(snapshot.principals.len(), 1);
            assert_eq!(snapshot.principals[0].principal_key, "account:42");
            assert_eq!(snapshot.principals[0].active_flows, expected_active);
            assert_eq!(snapshot.principals[0].last_transition_revision, revision);
        }
        None => assert!(snapshot.principals.is_empty()),
    }
}

fn engine() -> Engine {
    let config = RuntimeConfig::parse(
        r#"{
            "inbounds": [],
            "outbounds": [{ "tag": "direct", "protocol": { "type": "direct" } }],
            "route": { "rules": [], "final": { "type": "direct" } }
        }"#,
    )
    .expect("parse config");
    Engine::new(config).expect("build engine")
}

fn principal_session(principal_key: &str, host: &str) -> Session {
    let mut session = Session::new(
        0,
        Address::Domain(host.to_owned()),
        443,
        Network::Tcp,
        ProtocolType::new("vless"),
    );
    let mut auth = SessionAuth::new("vless");
    auth.principal_key = Some(principal_key.to_owned());
    session.auth = Some(auth);
    session
}

#[test]
fn limited_details_and_replay_gaps_require_instance_scoped_reconciliation() {
    let mut config = RuntimeConfig::parse(r#"{"route":{"final":{"type":"direct"}}}"#).unwrap();
    config.runtime.event_log_capacity = 2;
    let first = Engine::new(config).unwrap();
    for _ in 0..101 {
        let mut session = principal_session("subject-a", "example.invalid");
        session.source_ip = Some(Address::Ipv4([192, 0, 2, 1]));
        first.prepare_session(&mut session, "in").unwrap();
    }
    let QueryResponse::ActiveFlows(rows) = first
        .query(QueryRequest::ActiveFlows(zero_api::FlowListQuery {
            limit: Some(100),
            filter: Default::default(),
        }))
        .unwrap()
    else {
        panic!("expected details")
    };
    assert_eq!(rows.len(), 100);
    let QueryResponse::Principals(detail) = first
        .query(QueryRequest::Principals(Default::default()))
        .unwrap()
    else {
        panic!("expected principals")
    };
    assert_eq!(detail.principals[0].active_sessions, 101);
    assert_eq!(detail.principals[0].unique_devices, 1);

    let replay = first.since(1, 100, EventFilter::default()).unwrap();
    assert!(replay.has_gap);
    assert_eq!(replay.events.len(), 2);
    let unsupported = first
        .query(QueryRequest::Unknown(serde_json::json!({"unknown": {}})))
        .unwrap_err();
    assert_eq!(unsupported.code, zero_api::ApiErrorCode::Unsupported);
    let request = QueryRequest::PrincipalFlows(PrincipalFlowsQuery);
    let QueryResponse::PrincipalFlows(full) = first.query(request.clone()).unwrap() else {
        panic!("expected snapshot")
    };
    assert_eq!(full.core_instance_id, replay.core_instance_id);
    assert_eq!(full.session_registry_revision, 101);
    assert_eq!(full.principals[0].active_flows, 101);

    let second = engine();
    let QueryResponse::PrincipalFlows(fresh) = second.query(request).unwrap() else {
        panic!("expected snapshot")
    };
    assert_ne!(fresh.core_instance_id, full.core_instance_id);
    assert_eq!(fresh.session_registry_revision, 0);
    assert!(fresh.principals.is_empty());
}
