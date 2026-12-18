use super::*;
use zero_api::QueryService;
use zero_core::{Address, Network, ProtocolType, Session};
use zero_runtime::configuration::{ControlBudget, ControlBudgetLimits, ControlCharge};
fn engine() -> Engine {
    Engine::new(
        zero_config::RuntimeConfig::parse(r#"{"route":{"final":{"type":"direct"}}}"#).unwrap(),
    )
    .unwrap()
}
fn budget() -> Arc<ControlBudget> {
    ControlBudget::new(ControlBudgetLimits::from_runtime(
        &zero_config::RuntimeOptionsConfig::default(),
    ))
}
fn flow(engine: &Engine) -> Session {
    let mut session = Session::new(
        0,
        Address::Domain("example-雪.invalid".into()),
        443,
        Network::Tcp,
        ProtocolType::new("test"),
    );
    engine.prepare_session(&mut session, "source-雪").unwrap();
    session.outbound_tag = Some("direct".into());
    engine.set_session_outbound_with_remote(&session, Some(("203.0.113.7", 443)));
    engine.record_session_inbound_rx(session.id, 17);
    engine.record_session_outbound_tx(session.id, 11);
    engine.record_session_outbound_rx(session.id, 23);
    engine.record_session_inbound_tx(session.id, 19);
    engine.record_session_network(
        session.id,
        crate::FlowNetworkObservation {
            local_address: Some(crate::FlowRemoteEndpoint {
                host: "127.0.0.1".into(),
                port: 1234,
            }),
            resolved_candidates: vec![crate::FlowRemoteEndpoint {
                host: "203.0.113.7".into(),
                port: 443,
            }],
            connection_attempts: vec![crate::FlowConnectionAttemptObservation {
                remote_address: crate::FlowRemoteEndpoint {
                    host: "203.0.113.7".into(),
                    port: 443,
                },
                local_address: None,
                stage: "connect".into(),
                outcome: "connected".into(),
                interface_bound: false,
                error_kind: None,
                os_error: None,
                error: None,
            }],
            ..Default::default()
        },
    );
    session
}
fn compare(engine: &Engine, request: QueryRequest) {
    let expected = serde_json::to_value(engine.query(request.clone()).unwrap()).unwrap();
    let book = budget();
    let mut workspace = book.reserve(ControlCharge::ResponseBytes(0)).unwrap();
    let guard = engine.control_runtime_query(&request).unwrap();
    let view = guard.freeze(&mut workspace).unwrap().unwrap();
    let actual = serde_json::to_value(&view).unwrap();
    // The old DTO samples wall time again; compare all other original wire fields.
    // Copy only that single time into expected, never counters/field values.
    let mut expected = expected;
    fn timestamps(expected: &mut serde_json::Value, actual: &serde_json::Value) {
        match (expected, actual) {
            (serde_json::Value::Object(a), serde_json::Value::Object(b)) => {
                for (key, value) in a.iter_mut() {
                    if key == "sampled_at_unix_ms" {
                        *value = b[key].clone();
                    } else if let Some(actual) = b.get(key) {
                        timestamps(value, actual);
                    }
                }
            }
            (serde_json::Value::Array(a), serde_json::Value::Array(b)) => {
                for (a, b) in a.iter_mut().zip(b) {
                    timestamps(a, b);
                }
            }
            _ => {}
        }
    }
    timestamps(&mut expected, &actual);
    assert_eq!(actual, expected);
    assert_eq!(
        &serde_json::to_value(view.body()).unwrap(),
        actual.as_object().unwrap().values().next().unwrap()
    );
}
#[test]
fn same_real_active_completed_network_and_legacy_wire_fields_are_borrowed() {
    let engine = engine();
    let session = flow(&engine);
    for request in [
        QueryRequest::Runtime(Default::default()),
        QueryRequest::Stats(Default::default()),
        QueryRequest::Diagnostics(Default::default()),
        QueryRequest::ActiveFlows(zero_api::FlowListQuery {
            limit: Some(1),
            filter: Default::default(),
        }),
        QueryRequest::Flow(zero_api::FlowGetQuery {
            flow_id: session.id.to_string(),
        }),
    ] {
        compare(&engine, request);
    }
    engine.finish_session_with_observation(
        session.id,
        crate::SessionOutcome::Failed,
        Some("same close 雪".into()),
        Some(crate::FlowFailureObservation {
            stage: "read".into(),
            code: Some("closed".into()),
            message: "original typed observation".into(),
            remote: Some(crate::FlowRemoteEndpoint {
                host: "203.0.113.7".into(),
                port: 443,
            }),
        }),
    );
    for request in [
        QueryRequest::Runtime(Default::default()),
        QueryRequest::RecentFlows(zero_api::FlowListQuery {
            limit: None,
            filter: Default::default(),
        }),
        QueryRequest::Flow(zero_api::FlowGetQuery {
            flow_id: session.id.to_string(),
        }),
    ] {
        compare(&engine, request);
    }
}
#[test]
fn mutable_statistics_are_frozen_once_while_the_original_atomic_counters_keep_advancing() {
    let engine = engine();
    let request = QueryRequest::Stats(Default::default());
    let book = budget();
    let mut workspace = book.reserve(ControlCharge::ResponseBytes(0)).unwrap();
    {
        let guard = engine.control_runtime_query(&request).unwrap();
        let view = guard.freeze(&mut workspace).unwrap().unwrap();
        let first = serde_json::to_vec(&view).unwrap();
        engine.record_udp_upstream_association_created();
        assert_eq!(serde_json::to_vec(&view).unwrap(), first);
    }
    drop(workspace);
    assert_eq!(book.usage().response_bytes, 0);
    let mut workspace = book.reserve(ControlCharge::ResponseBytes(0)).unwrap();
    let guard = engine.control_runtime_query(&request).unwrap();
    let view = guard.freeze(&mut workspace).unwrap().unwrap();
    let actual = serde_json::to_value(view.body()).unwrap();
    assert_eq!(actual["udp_upstream"]["created_associations"], 1);
}
#[test]
fn workspace_refusal_leaves_no_guards_or_byte_debt_and_flow_errors_borrow_the_same_request() {
    let engine = engine();
    let session = flow(&engine);
    let request = QueryRequest::Runtime(Default::default());
    let mut limits =
        ControlBudgetLimits::from_runtime(&zero_config::RuntimeOptionsConfig::default());
    limits.messages.response_bytes_total = 1;
    let book = ControlBudget::new(limits);
    let mut workspace = book.reserve(ControlCharge::ResponseBytes(0)).unwrap();
    {
        let guard = engine.control_runtime_query(&request).unwrap();
        assert_eq!(
            guard.freeze(&mut workspace).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    drop(workspace);
    assert_eq!(book.usage().response_bytes, 0);
    engine.record_session_upload(session.id, 1);
    engine.finish_session(session.id, crate::SessionOutcome::DirectRelayed);
    let request = QueryRequest::Flow(zero_api::FlowGetQuery {
        flow_id: "01\"雪".into(),
    });
    let book = budget();
    let mut workspace = book.reserve(ControlCharge::ResponseBytes(0)).unwrap();
    let expected_error = engine.query(request.clone()).unwrap_err();
    let guard = engine.control_runtime_query(&request).unwrap();
    let missing = guard.freeze(&mut workspace).unwrap().unwrap_err();
    assert_eq!(missing.message().to_string(), "flow `01\"雪` was not found");
    assert_eq!(
        missing.message_len(),
        Some(missing.message().to_string().len())
    );
    assert_eq!(missing.into_api_error(), expected_error);
}

#[test]
fn device_load_query_and_live_event_use_the_same_latest_snapshot() {
    use zero_api::{event_type::DEVICE_LOAD_SAMPLED, DeviceLoadSnapshot, EventFilter, EventSource};
    let engine = engine();
    let request: QueryRequest =
        serde_json::from_value(serde_json::json!({"device_load": {}})).unwrap();
    assert_eq!(
        serde_json::to_value(&request).unwrap(),
        serde_json::json!({"device_load": {}})
    );
    assert_eq!(
        engine.query(request.clone()).unwrap(),
        zero_api::QueryResponse::DeviceLoad(None)
    );
    compare(&engine, request.clone());

    let stream = engine
        .subscribe(EventFilter {
            event_types: vec![DEVICE_LOAD_SAMPLED.into()],
            ..Default::default()
        })
        .unwrap();
    let base = DeviceLoadSnapshot {
        core_instance_id: engine.core_instance_id().into(),
        sampled_at_unix_ms: 1000,
        window_ms: Some(30_000),
        cpu_percent: Some(40.0),
        cpu_accounting_basis: "fixture".into(),
        memory: None,
        filesystem: None,
        network: None,
        process: None,
    };
    for sampled_at_unix_ms in [1000, 31_000] {
        let snapshot = DeviceLoadSnapshot {
            sampled_at_unix_ms,
            ..base.clone()
        };
        engine.observe_device_load(snapshot.clone());
        let event = zero_api::EventStream::try_recv(&stream).expect("live resource sample");
        assert_eq!(event.event_type, DEVICE_LOAD_SAMPLED);
        assert_eq!(event.payload, serde_json::to_value(&snapshot).unwrap());
        let response = engine.query(request.clone()).unwrap();
        assert_eq!(
            response,
            zero_api::QueryResponse::DeviceLoad(Some(snapshot))
        );
        assert_eq!(
            serde_json::from_value::<zero_api::QueryResponse>(
                serde_json::to_value(&response).unwrap()
            )
            .unwrap(),
            response
        );
        compare(&engine, request.clone());
    }
}

#[test]
fn recent_dns_queries_filter_and_live_event_share_the_same_records() {
    use zero_api::{
        event_type::DNS_QUERY_COMPLETED, DnsQueryFilter, DnsQueryOrigin, DnsQueryOutcome,
        DnsQueryRecord, EventFilter, EventSource,
    };
    let engine = engine();
    let stream = engine
        .subscribe(EventFilter {
            event_types: vec![DNS_QUERY_COMPLETED.into()],
            ..Default::default()
        })
        .unwrap();
    let base = DnsQueryRecord {
        query_id: 0,
        occurred_at_unix_ms: 1000,
        origin: DnsQueryOrigin::Wire,
        qname: "example.com".into(),
        qtype: "A".into(),
        server_tag: Some("cache".into()),
        outcome: DnsQueryOutcome::CacheHit,
        rcode: Some("NOERROR".into()),
        answers: vec!["93.184.216.34".into()],
        ttl_secs: Some(60),
        latency_ms: 1,
        error: None,
    };
    engine.observe_dns_query(base.clone());
    engine.observe_dns_query(DnsQueryRecord {
        qname: "missing.example".into(),
        outcome: DnsQueryOutcome::NxDomain,
        rcode: Some("NXDOMAIN".into()),
        answers: Vec::new(),
        server_tag: None,
        ..base
    });
    let first_event = zero_api::EventStream::try_recv(&stream).expect("first dns event");
    assert_eq!(first_event.event_type, DNS_QUERY_COMPLETED);
    assert_eq!(first_event.payload["qname"], "example.com");
    let second_event = zero_api::EventStream::try_recv(&stream).expect("second dns event");
    assert_eq!(second_event.payload["outcome"], "nx_domain");

    let all = QueryRequest::RecentDnsQueries(DnsQueryFilter::default());
    compare(&engine, all.clone());
    let zero_api::QueryResponse::RecentDnsQueries(rows) = engine.query(all).unwrap() else {
        panic!("expected recent_dns_queries response");
    };
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].qname, "missing.example");
    assert_eq!(rows[1].qname, "example.com");

    let filtered = QueryRequest::RecentDnsQueries(DnsQueryFilter {
        qname: Some("missing".into()),
        outcome: Some(DnsQueryOutcome::NxDomain),
        limit: Some(5),
    });
    compare(&engine, filtered.clone());
    let zero_api::QueryResponse::RecentDnsQueries(rows) = engine.query(filtered).unwrap() else {
        panic!("expected filtered recent_dns_queries response");
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].qname, "missing.example");
}

#[test]
fn stats_tracks_outbound_active_flows_and_since_timestamp() {
    let engine = engine();
    let mut session = zero_core::Session::new(
        1,
        zero_core::Address::Domain("example.com".into()),
        443,
        zero_core::Network::Tcp,
        zero_core::ProtocolType::new("socks5"),
    );
    engine.prepare_session(&mut session, "in").unwrap();
    session.outbound_tag = Some("direct".into());
    engine.set_session_outbound(&session);

    let snap = engine.stats_snapshot();
    assert!(snap.since_unix_ms > 0);
    let direct = snap
        .per_outbound
        .iter()
        .find(|(tag, _)| tag == "direct")
        .map(|(_, stats)| *stats)
        .expect("direct per_outbound entry");
    assert_eq!(direct.active_flows, 1);
    compare(&engine, QueryRequest::Stats(Default::default()));

    engine
        .finish_session(session.id, crate::SessionOutcome::DirectRelayed)
        .unwrap();
    let after = engine.stats_snapshot();
    let direct = after
        .per_outbound
        .iter()
        .find(|(tag, _)| tag == "direct")
        .map(|(_, stats)| *stats)
        .expect("direct per_outbound entry after finish");
    assert_eq!(direct.active_flows, 0);
    assert_eq!(direct.flows, 1);
    compare(&engine, QueryRequest::Stats(Default::default()));
}

#[test]
fn engine_rollback_impairment_survives_invalid_config_rejections_and_matches_stream_diagnostics() {
    use zero_api::{
        CommandRequest, CommandService, ConfigApplyCommand, ConfigApplyHealthSnapshot,
        ConfigRollbackStatus, QueryResponse,
    };
    let engine = engine();

    // Seed an active rollback failure on the standalone engine.
    engine.record_config_apply(ConfigApplyHealthSnapshot {
        succeeded: false,
        stage: Some("rollback".to_owned()),
        retryable: false,
        rollback_status: Some(ConfigRollbackStatus::Failed),
        error: Some("rollback failed".to_owned()),
        recorded_at_unix_ms: 1_700_000_000_000,
    });
    compare(&engine, QueryRequest::Diagnostics(Default::default()));

    // Submitting an invalid config via standalone Engine must update last_config_apply
    // to prepare/not_needed/retryable=false while preserving config_rollback_failed!
    let bad_cmd = CommandRequest::ConfigApplyRuntime(ConfigApplyCommand {
        config: serde_json::json!({"inbounds": "invalid"}),
    });
    assert!(engine.execute(bad_cmd).is_err());

    let QueryResponse::Health(health) = engine
        .query(QueryRequest::Health(Default::default()))
        .unwrap()
    else {
        panic!("expected Health");
    };
    assert!(!health.healthy);
    assert_eq!(health.degraded_reasons, vec!["config_rollback_failed"]);
    let apply = health.last_config_apply.unwrap();
    assert!(!apply.succeeded);
    assert_eq!(apply.stage.as_deref(), Some("prepare"));
    assert_eq!(apply.rollback_status, Some(ConfigRollbackStatus::NotNeeded));
    assert!(!apply.retryable);
    compare(&engine, QueryRequest::Diagnostics(Default::default()));

    // Subsequent valid apply clears the impairment cleanly.
    let valid_cmd = CommandRequest::ConfigApplyRuntime(ConfigApplyCommand {
        config: serde_json::json!({"route": {"final": {"type": "direct"}}}),
    });
    engine.execute(valid_cmd).unwrap();
    let QueryResponse::Health(recovered) = engine
        .query(QueryRequest::Health(Default::default()))
        .unwrap()
    else {
        panic!("expected Health");
    };
    assert!(recovered.healthy);
    assert!(recovered.degraded_reasons.is_empty());
    assert!(recovered.last_config_apply.unwrap().succeeded);
    compare(&engine, QueryRequest::Diagnostics(Default::default()));
}
