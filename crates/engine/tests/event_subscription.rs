use zero_api::{
    event_type, ApiEvent, CommandRequest, CommandService, EventFilter, EventSource, FlowListQuery,
    PolicyProbeCommand, PolicyProbeCompletedPayload, PolicyProbeMember, QueryRequest,
    QueryResponse, QueryService,
};
use zero_config::RuntimeConfig;
use zero_core::{Address, FakeIpReverseStatus, Network, ProtocolType, Session, TargetHostSource};
use zero_engine::{
    Engine, EngineHandle, FlowAddressFamilyFallbackObservation, FlowConnectionAttemptObservation,
    FlowNetworkObservation, FlowRemoteEndpoint, ProbeTrigger, ProbeTriggerAck, SessionOutcome,
};

#[test]
fn policy_probe_command_returns_the_effective_operation_identity() {
    let config = RuntimeConfig::parse(
        r#"{
            "route": { "rules": [], "final": { "type": "direct" } }
        }"#,
    )
    .expect("parse config");
    let engine = Engine::new(config).expect("build engine");
    engine.probe_trigger_registry().register(
        "auto",
        ProbeTrigger::new(|operation_id| ProbeTriggerAck {
            operation_id,
            coalesced: false,
        }),
    );

    let response = engine
        .execute(CommandRequest::PolicyProbe(PolicyProbeCommand {
            policy_tag: "auto".to_owned(),
            operation_id: Some("client-operation".to_owned()),
        }))
        .expect("execute policy probe command");
    let result = response.result.expect("policy probe acknowledgement");
    assert_eq!(result["operation_id"], "client-operation");
    assert_eq!(result["coalesced"], false);
    assert_eq!(result["core_instance_id"], engine.core_instance_id());
    assert!(result.get("config_revision").is_none());
}

#[test]
fn generated_event_ids_do_not_collide_across_engine_instances() {
    let config = RuntimeConfig::parse(
        r#"{
            "inbounds": [],
            "outbounds": [{ "tag": "direct", "protocol": { "type": "direct" } }],
            "route": { "rules": [], "final": { "type": "direct" } }
        }"#,
    )
    .expect("parse config");
    let first = Engine::new(config.clone()).expect("build first engine");
    let second = Engine::new(config).expect("build second engine");
    let filter = EventFilter {
        event_types: vec![event_type::ENGINE_STARTED.to_owned()],
        ..EventFilter::default()
    };

    let first_event = first
        .latest(1, filter.clone())
        .expect("read first engine event")
        .into_iter()
        .next()
        .expect("first engine started event");
    let second_event = second
        .latest(1, filter)
        .expect("read second engine event")
        .into_iter()
        .next()
        .expect("second engine started event");

    assert_ne!(first_event.event_id, second_event.event_id);
    assert_ne!(first.core_instance_id(), second.core_instance_id());
    for (event, engine) in [(&first_event, &first), (&second_event, &second)] {
        // IDs are opaque. Instance facts come from the envelope, independent
        // of the generated ID format or its identity ordinal.
        assert!(!event.event_id.is_empty());
        assert_eq!(event.event_type, event_type::ENGINE_STARTED);
        assert_eq!(
            event.core_instance_id.as_deref(),
            Some(engine.core_instance_id())
        );
    }

    let replay = second
        .since(
            first.latest_event_sequence(),
            usize::MAX,
            EventFilter::default(),
        )
        .expect("read replay from second engine with first engine cursor");
    assert_eq!(replay.core_instance_id, second.core_instance_id());
    assert_ne!(replay.core_instance_id, first.core_instance_id());
}

#[test]
fn runtime_event_log_capacity_evicts_oldest_events() {
    let config = RuntimeConfig::parse(
        r#"{
            "runtime": { "event_log_capacity": 2 },
            "route": { "rules": [], "final": { "type": "direct" } }
        }"#,
    )
    .expect("parse config");
    let engine = Engine::new(config.clone()).expect("build engine");

    engine.emit_warning("first", "first retained warning");
    engine.emit_warning("second", "second retained warning");

    let events = engine
        .latest(usize::MAX, EventFilter::default())
        .expect("read retained events");
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].payload["code"], "first");
    assert_eq!(events[1].payload["code"], "second");
}

#[test]
fn live_reload_resizes_the_runtime_event_log() {
    let config = RuntimeConfig::parse(
        r#"{
            "runtime": { "event_log_capacity": 4 },
            "route": { "rules": [], "final": { "type": "direct" } }
        }"#,
    )
    .expect("parse config");
    let engine = Engine::new(config.clone()).expect("build engine");
    engine.emit_warning("first", "first warning");
    engine.emit_warning("second", "second warning");
    engine.emit_warning("third", "third warning");

    let mut reloaded = config;
    reloaded.runtime.event_log_capacity = 2;
    engine
        .reload_runtime_config(reloaded)
        .expect("reload runtime config");

    let events = engine
        .latest(usize::MAX, EventFilter::default())
        .expect("read resized event log");
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].payload["code"], "third");
    assert_eq!(events[1].event_type, event_type::CONFIG_CHANGED);
    assert_eq!(
        events[1].core_instance_id.as_deref(),
        Some(engine.core_instance_id())
    );
    assert!(events[1].payload.get("config_revision").is_none());
}

#[test]
fn streams_policy_probe_events_from_the_engine_event_log() {
    let config = RuntimeConfig::parse(
        r#"{
            "inbounds": [],
            "outbounds": [{ "tag": "direct", "protocol": { "type": "direct" } }],
            "route": { "rules": [], "final": { "type": "direct" } }
        }"#,
    )
    .expect("parse config");
    let engine = Engine::new(config.clone()).expect("build engine");
    let handle = EngineHandle::new(engine.clone());
    let subscriber = handle
        .subscribe(EventFilter {
            event_types: vec![event_type::POLICY_PROBE_COMPLETED.to_owned()],
            ..EventFilter::default()
        })
        .expect("subscribe to policy probes");

    engine
        .reload_runtime_config(config)
        .expect("activate a newer configuration generation");

    engine.push_policy_probe_completed(
        "auto",
        PolicyProbeCompletedPayload {
            operation_id: "manual-1".to_owned(),
            core_instance_id: String::new(),
            policy_tag: "auto".to_owned(),
            trigger: "manual".to_owned(),
            url: "http://example.com/".to_owned(),
            started_at_unix_ms: 100,
            completed_at_unix_ms: 125,
            duration_ms: 25,
            terminal_status: "succeeded".to_owned(),
            selected: Some("direct".to_owned()),
            selection: None,
            members: vec![PolicyProbeMember {
                target_tag: "direct".to_owned(),
                healthy: true,
                latency_ms: Some(25),
                error_code: None,
                error: None,
            }],
        },
    );

    let event = subscriber
        .try_recv()
        .expect("receive live policy probe event");
    assert_eq!(event.event_type, event_type::POLICY_PROBE_COMPLETED);
    assert_eq!(event.payload["trigger"], "manual");
    assert_eq!(event.payload["operation_id"], "manual-1");
    assert_eq!(event.payload["core_instance_id"], engine.core_instance_id());
    assert!(event.payload.get("config_revision").is_none());
    assert_eq!(event.payload["terminal_status"], "succeeded");
    assert_eq!(event.payload["started_at_unix_ms"], 100);
    assert_eq!(event.payload["completed_at_unix_ms"], 125);
    assert_eq!(event.payload["duration_ms"], 25);
    assert_eq!(event.payload["selected"], "direct");
    assert!(event.sequence.is_some());

    let latest = handle
        .latest(
            1,
            EventFilter {
                event_types: vec![event_type::POLICY_PROBE_COMPLETED.to_owned()],
                ..EventFilter::default()
            },
        )
        .expect("read event history");
    assert_eq!(latest, vec![event.clone()]);

    let sequence = event.sequence.expect("event sequence");
    let replay = handle
        .since(
            sequence - 1,
            1,
            EventFilter {
                event_types: vec![event_type::POLICY_PROBE_COMPLETED.to_owned()],
                ..EventFilter::default()
            },
        )
        .expect("replay events after cursor");
    assert_eq!(replay.requested_after, sequence - 1);
    assert_eq!(replay.actual_from, sequence);
    assert!(!replay.has_gap);
    assert_eq!(replay.events, vec![event]);

    let filtered_replay = handle
        .since(
            0,
            1,
            EventFilter {
                event_types: vec![event_type::POLICY_PROBE_COMPLETED.to_owned()],
                ..EventFilter::default()
            },
        )
        .expect("replay filtered events from the beginning");
    assert!(
        !filtered_replay.has_gap,
        "retained non-matching events must not look like an eviction gap"
    );
    assert_eq!(filtered_replay.actual_from, sequence);
}

#[test]
fn engine_event_source_subscribe_is_live_like_engine_handle() {
    let config = RuntimeConfig::parse(
        r#"{
            "inbounds": [],
            "outbounds": [{ "tag": "direct", "protocol": { "type": "direct" } }],
            "route": { "rules": [], "final": { "type": "direct" } }
        }"#,
    )
    .expect("parse config");
    let engine = Engine::new(config).expect("build engine");
    let subscriber = engine
        .subscribe(EventFilter {
            event_types: vec![event_type::ENGINE_WARNING.to_owned()],
            ..EventFilter::default()
        })
        .expect("subscribe directly through Engine");

    engine.emit_warning("test_warning", "live event");

    let event = subscriber.try_recv().expect("receive live engine event");
    assert_eq!(event.event_type, event_type::ENGINE_WARNING);
    assert_eq!(event.payload["code"], "test_warning");
    assert_eq!(event.payload["message"], "live event");
}

#[test]
fn flow_subscription_starts_with_self_contained_active_snapshot() {
    let config = RuntimeConfig::parse(
        r#"{
            "inbounds": [],
            "outbounds": [{ "tag": "direct", "protocol": { "type": "direct" } }],
            "route": { "rules": [], "final": { "type": "direct" } }
        }"#,
    )
    .expect("parse config");
    let engine = Engine::new(config).expect("build engine");
    let handle = EngineHandle::new(engine.clone());
    let mut session = Session::new(
        0,
        Address::Domain("example.com".to_owned()),
        443,
        Network::Tcp,
        ProtocolType::new("socks5"),
    );
    session.source_ip = Some(Address::Ipv4([192, 168, 1, 8]));
    session.source_port = Some(49152);
    session.source_mac = zero_core::MacAddress::parse("AA:BB:CC:DD:EE:08");
    session.process_id = Some(4242);
    session.process_uid = Some(1000);
    session.process_name = Some("browser".to_owned());
    session.process_path = Some("/opt/browser".to_owned());
    session.original_target = Some(Address::Ipv4([198, 18, 0, 1]));
    session.target_host_source = Some(TargetHostSource::FakeIp);
    session.fake_ip_reverse_status = Some(FakeIpReverseStatus::Resolved);
    engine
        .prepare_session(&mut session, "socks-in")
        .expect("session should be admitted");
    engine.record_session_inbound_rx(session.id, 64);
    engine.record_session_outbound_tx(session.id, 64);
    engine.record_session_outbound_rx(session.id, 32);
    engine.record_session_inbound_tx(session.id, 32);

    let subscriber = handle
        .subscribe(EventFilter {
            event_types: vec![event_type::FLOW_ROUTED.to_owned()],
            ..EventFilter::default()
        })
        .expect("subscribe to flow lifecycle");
    let snapshot = subscriber.try_recv().expect("initial flow snapshot");
    assert_eq!(snapshot.event_type, event_type::FLOW_SNAPSHOT);
    assert_eq!(snapshot.payload["records"][0]["flow_id"], "1");
    assert_eq!(snapshot.payload["records"][0]["state"], "active");
    assert_eq!(
        snapshot.payload["records"][0]["source"]["ip"],
        "192.168.1.8"
    );
    assert_eq!(
        snapshot.payload["records"][0]["source"]["mac"],
        "aa:bb:cc:dd:ee:08"
    );
    assert_eq!(
        snapshot.payload["records"][0]["source"]["process_uid"],
        1000
    );
    assert_eq!(
        snapshot.payload["records"][0]["target"]["host"],
        "example.com"
    );
    assert_eq!(
        snapshot.payload["records"][0]["target"]["original_ip"],
        "198.18.0.1"
    );
    assert_eq!(
        snapshot.payload["records"][0]["target"]["host_source"],
        "fake_ip"
    );
    assert_eq!(
        snapshot.payload["records"][0]["target"]["fake_ip_reverse_status"],
        "resolved"
    );
    assert_eq!(snapshot.payload["records"][0]["traffic"]["bytes_up"], 64);
    assert_eq!(snapshot.payload["records"][0]["traffic"]["bytes_down"], 32);
    assert_eq!(
        snapshot.payload["records"][0]["traffic"]["inbound_rx_bytes"],
        64
    );
    assert_eq!(
        snapshot.payload["records"][0]["traffic"]["outbound_tx_bytes"],
        64
    );

    let QueryResponse::ActiveFlows(active) = handle
        .query(QueryRequest::ActiveFlows(FlowListQuery {
            limit: None,
            filter: Default::default(),
        }))
        .expect("query active flows")
    else {
        panic!("expected active flow query response");
    };
    let active_record = active[0]
        .record
        .as_ref()
        .expect("active query includes canonical record");
    assert_eq!(active_record.revision, 5);
    let source = active_record.source.as_ref().expect("active flow source");
    assert_eq!(source.ip, "192.168.1.8");
    assert_eq!(source.port, Some(49152));
    assert_eq!(source.mac.as_deref(), Some("aa:bb:cc:dd:ee:08"));
    assert_eq!(source.process_id, Some(4242));
    assert_eq!(source.process_uid, Some(1000));
    assert_eq!(source.process_name.as_deref(), Some("browser"));
    assert_eq!(source.process_path.as_deref(), Some("/opt/browser"));
    assert!(active_record.throughput.sampled_at_unix_ms > 0);

    engine.record_session_network(
        session.id,
        FlowNetworkObservation {
            connection_attempts: vec![
                FlowConnectionAttemptObservation {
                    remote_address: FlowRemoteEndpoint {
                        host: "2001:db8::8".to_owned(),
                        port: 443,
                    },
                    local_address: None,
                    stage: "connect_socket".to_owned(),
                    outcome: "failed".to_owned(),
                    interface_bound: true,
                    error_kind: Some("network_unreachable".to_owned()),
                    os_error: Some(101),
                    error: Some("network is unreachable".to_owned()),
                },
                FlowConnectionAttemptObservation {
                    remote_address: FlowRemoteEndpoint {
                        host: "198.51.100.8".to_owned(),
                        port: 443,
                    },
                    local_address: Some(FlowRemoteEndpoint {
                        host: "192.0.2.10".to_owned(),
                        port: 49_152,
                    }),
                    stage: "connected".to_owned(),
                    outcome: "connected".to_owned(),
                    interface_bound: true,
                    error_kind: None,
                    os_error: None,
                    error: None,
                },
            ],
            address_family_policy: Some("prefer_ipv4".to_owned()),
            address_family_fallback: Some(FlowAddressFamilyFallbackObservation {
                from: "ipv6".to_owned(),
                to: "ipv4".to_owned(),
                reason: "tun_ipv6_egress_unavailable".to_owned(),
                trigger_egress_generation: 7,
                unavailable_reason: Some("no physical IPv6 default route".to_owned()),
            }),
            connect_stage: Some("connected".to_owned()),
            ..FlowNetworkObservation::default()
        },
    );
    let trace = engine.route_trace_with_inbound(&session.target, None, Some("socks-in"));
    engine.record_session_route(session.id, &trace);
    session.outbound_tag = Some("direct".to_owned());
    engine.set_session_outbound(&session);

    let routed = subscriber.try_recv().expect("flow routed event");
    assert_eq!(routed.event_type, event_type::FLOW_ROUTED);
    assert_eq!(routed.payload["record"]["state"], "active");
    assert_eq!(routed.payload["record"]["route"]["action"], "direct");
    assert_eq!(
        routed.payload["record"]["route"]["selection_chain"][0],
        "direct"
    );
    assert_eq!(
        routed.payload["record"]["path"]["outbound"]["tag"],
        "direct"
    );
    assert_eq!(
        routed.payload["record"]["path"]["network"]["address_family_policy"],
        "prefer_ipv4"
    );
    assert_eq!(
        routed.payload["record"]["path"]["network"]["address_family_fallback"]["reason"],
        "tun_ipv6_egress_unavailable"
    );
    let routed_attempts = routed.payload["record"]["path"]["network"]["connection_attempts"]
        .as_array()
        .expect("routed connection attempts");
    assert_eq!(routed_attempts.len(), 2);
    assert_eq!(routed_attempts[0]["stage"], "connect_socket");
    assert_eq!(routed_attempts[0]["error_kind"], "network_unreachable");
    assert_eq!(routed_attempts[0]["os_error"], 101);
    assert_eq!(routed_attempts[1]["outcome"], "connected");

    engine
        .finish_session(session.id, SessionOutcome::DirectRelayed)
        .expect("finish observed session");
    let QueryResponse::RecentFlows(recent) = handle
        .query(QueryRequest::RecentFlows(FlowListQuery {
            limit: None,
            filter: Default::default(),
        }))
        .expect("query recent flows")
    else {
        panic!("expected recent flow query response");
    };
    let completed_record = recent[0]
        .record
        .as_ref()
        .expect("recent query includes canonical record");
    assert_eq!(completed_record.state, zero_api::FlowState::Completed);
    assert!(completed_record.revision > active_record.revision);
    assert_eq!(
        completed_record
            .source
            .as_ref()
            .and_then(|source| source.process_path.as_deref()),
        Some("/opt/browser")
    );
    assert_eq!(
        completed_record
            .source
            .as_ref()
            .and_then(|source| source.mac.as_deref()),
        Some("aa:bb:cc:dd:ee:08")
    );
    assert_eq!(
        completed_record
            .source
            .as_ref()
            .and_then(|source| source.process_uid),
        Some(1000)
    );
    let recent_query = QueryRequest::RecentFlows(FlowListQuery {
        limit: Some(10),
        filter: Default::default(),
    });
    let book = zero_runtime::configuration::ControlBudget::new(
        zero_runtime::configuration::ControlBudgetLimits::from_runtime(
            &zero_config::RuntimeOptionsConfig::default(),
        ),
    );
    let mut workspace = book
        .reserve(zero_runtime::configuration::ControlCharge::ResponseBytes(0))
        .expect("reserve query workspace");
    let runtime_query_guard = engine
        .control_runtime_query(&recent_query)
        .expect("control runtime query should serve recent flows");
    let view = runtime_query_guard
        .freeze(&mut workspace)
        .expect("freeze recent flows")
        .expect("recent flows view");
    let runtime_query_json =
        serde_json::to_value(&view).expect("serialize zero-copy runtime_query recent flows");
    assert_eq!(
        runtime_query_json["recent_flows"][0]["record"]["source"]["mac"],
        "aa:bb:cc:dd:ee:08"
    );
    assert_eq!(
        runtime_query_json["recent_flows"][0]["record"]["source"]["process_uid"],
        1000
    );
    assert_eq!(
        completed_record.throughput.sampled_at_unix_ms,
        completed_record
            .timing
            .ended_at_unix_ms
            .expect("completed timestamp")
    );
    assert!(completed_record.result.is_some());
    let completed_attempts = &completed_record
        .path
        .network
        .as_ref()
        .expect("completed network context")
        .connection_attempts;
    assert_eq!(completed_attempts.len(), 2);
    assert_eq!(completed_attempts[0].stage, "connect_socket");
    assert_eq!(completed_attempts[0].os_error, Some(101));
    assert_eq!(completed_attempts[1].outcome, "connected");
}

#[test]
fn full_live_queue_does_not_unregister_subscriber() {
    let config = RuntimeConfig::parse(
        r#"{
            "route": { "rules": [], "final": { "type": "direct" } }
        }"#,
    )
    .expect("parse config");
    let engine = Engine::new(config).expect("build engine");
    let handle = EngineHandle::new(engine);
    let subscriber = handle
        .subscribe(EventFilter {
            event_types: vec![event_type::ENGINE_WARNING.to_owned()],
            ..EventFilter::default()
        })
        .expect("subscribe to warnings");

    for index in 0..1_100_u64 {
        handle.emit(ApiEvent::new(
            format!("warning-{index}"),
            event_type::ENGINE_WARNING,
            index,
            serde_json::json!({ "index": index }),
        ));
    }
    while subscriber.try_recv().is_some() {}

    handle.emit(ApiEvent::new(
        "warning-final",
        event_type::ENGINE_WARNING,
        1_101,
        serde_json::json!({ "index": 1_101 }),
    ));
    let final_event = subscriber
        .try_recv()
        .expect("subscriber should remain registered after backpressure");
    assert_eq!(final_event.event_id, "warning-final");
}
