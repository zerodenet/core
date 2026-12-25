//! Integration tests for `QueryRequest` deserialization and round-trip.
//!
//! These verify the custom `Deserialize` / `Serialize` implementations
//! match the documented wire format.  See `crates/api/src/query.rs` for
//! the implementation.

use zero_api::{
    CapabilitiesQuery, ConfigQuery, DiagnosticsQuery, FlowFilter, FlowListQuery, HealthQuery,
    PoliciesQuery, PrincipalFlowsQuery, PrincipalSnapshot, PrincipalsQuery, PrincipalsSnapshot,
    QueryRequest, QueryResponse, RuntimeQuery, SinksQuery, StatsQuery, TunStatusQuery,
};

// ── Unit-struct query types: deserialize from {"key":{}} ──────────
//
// These are the 9 query types that carry no parameters.  The wire
// format sends `{}` as the inner value, but serde_json's derived
// Deserialize rejects empty objects for unit structs.  The custom
// Deserialize impl for QueryRequest handles this by constructing
// the unit struct directly instead of going through from_value.

#[test]
fn deser_capabilities() {
    let qr: QueryRequest = serde_json::from_str(r#"{"capabilities":{}}"#).unwrap();
    assert_eq!(qr, QueryRequest::Capabilities(CapabilitiesQuery));
}

#[test]
fn deser_health() {
    let qr: QueryRequest = serde_json::from_str(r#"{"health":{}}"#).unwrap();
    assert_eq!(qr, QueryRequest::Health(HealthQuery));
}

#[test]
fn deser_config() {
    let qr: QueryRequest = serde_json::from_str(r#"{"config":{}}"#).unwrap();
    assert_eq!(qr, QueryRequest::Config(ConfigQuery));
}

#[test]
fn deser_runtime() {
    let qr: QueryRequest = serde_json::from_str(r#"{"runtime":{}}"#).unwrap();
    assert_eq!(qr, QueryRequest::Runtime(RuntimeQuery));
}

#[test]
fn deser_stats() {
    let qr: QueryRequest = serde_json::from_str(r#"{"stats":{}}"#).unwrap();
    assert_eq!(qr, QueryRequest::Stats(StatsQuery));
}

#[test]
fn deser_principal_flows() {
    let qr: QueryRequest = serde_json::from_str(r#"{"principal_flows":{}}"#).unwrap();
    assert_eq!(qr, QueryRequest::PrincipalFlows(PrincipalFlowsQuery));
}

#[test]
fn deser_principals() {
    let qr: QueryRequest = serde_json::from_str(r#"{"principals":{}}"#).unwrap();
    assert_eq!(qr, QueryRequest::Principals(PrincipalsQuery));
}

#[test]
fn deser_policies() {
    let qr: QueryRequest = serde_json::from_str(r#"{"policies":{}}"#).unwrap();
    assert_eq!(qr, QueryRequest::Policies(PoliciesQuery));
}

#[test]
fn deser_diagnostics() {
    let qr: QueryRequest = serde_json::from_str(r#"{"diagnostics":{}}"#).unwrap();
    assert_eq!(qr, QueryRequest::Diagnostics(DiagnosticsQuery));
}

#[test]
fn deser_sinks() {
    let qr: QueryRequest = serde_json::from_str(r#"{"sinks":{}}"#).unwrap();
    assert_eq!(qr, QueryRequest::Sinks(SinksQuery));
}

#[test]
fn deser_tun_status() {
    let qr: QueryRequest = serde_json::from_str(r#"{"tun_status":{}}"#).unwrap();
    assert_eq!(qr, QueryRequest::TunStatus(TunStatusQuery));
}

// ── Non-unit query types (have real fields) ────────────────────────

#[test]
fn deser_active_flows_with_limit() {
    let qr: QueryRequest =
        serde_json::from_str(r#"{"active_flows":{"limit":5,"filter":{}}}"#).unwrap();
    match qr {
        QueryRequest::ActiveFlows(f) => {
            assert_eq!(f.limit, Some(5));
        }
        _ => panic!("expected ActiveFlows, got {:?}", qr),
    }
}

#[test]
fn deser_active_flows_default_filter() {
    // FlowFilter has all Option fields — `"filter":{}` should deserialize
    let qr: QueryRequest = serde_json::from_str(r#"{"active_flows":{"filter":{}}}"#).unwrap();
    assert!(matches!(qr, QueryRequest::ActiveFlows(_)));
}

#[test]
fn deser_recent_flows() {
    let qr: QueryRequest =
        serde_json::from_str(r#"{"recent_flows":{"limit":10,"filter":{}}}"#).unwrap();
    assert!(matches!(qr, QueryRequest::RecentFlows(_)));
}

#[test]
fn deser_flow_by_id() {
    let qr: QueryRequest = serde_json::from_str(r#"{"flow":{"flow_id":"abc-123"}}"#).unwrap();
    match qr {
        QueryRequest::Flow(f) => assert_eq!(f.flow_id, "abc-123"),
        _ => panic!("expected Flow, got {:?}", qr),
    }
}

#[test]
fn deser_policy() {
    let qr: QueryRequest = serde_json::from_str(r#"{"policy":{"policy_tag":"proxy"}}"#).unwrap();
    match qr {
        QueryRequest::Policy(p) => assert_eq!(p.policy_tag, "proxy"),
        _ => panic!("expected Policy, got {:?}", qr),
    }
}

// ── Unknown query type (forward-compat) ────────────────────────────

#[test]
fn deser_unknown_query_type() {
    let qr: QueryRequest = serde_json::from_str(r#"{"future_query":{"some":"data"}}"#).unwrap();
    assert!(matches!(qr, QueryRequest::Unknown(_)));
}

// ── Error cases ────────────────────────────────────────────────────

#[test]
fn deser_non_object_is_error() {
    let err = serde_json::from_str::<QueryRequest>(r#"[]"#).unwrap_err();
    let msg = err.to_string().to_lowercase();
    assert!(msg.contains("object"), "unexpected error: {}", msg);
}

#[test]
fn deser_empty_object_is_error() {
    let err = serde_json::from_str::<QueryRequest>(r#"{}"#).unwrap_err();
    assert!(err.to_string().contains("expected non-empty object"));
}

// ── Round-trip ─────────────────────────────────────────────────────

#[test]
fn round_trip_unit_structs() {
    let cases: Vec<QueryRequest> = vec![
        QueryRequest::Capabilities(CapabilitiesQuery),
        QueryRequest::Health(HealthQuery),
        QueryRequest::Config(ConfigQuery),
        QueryRequest::Runtime(RuntimeQuery),
        QueryRequest::Stats(StatsQuery),
        QueryRequest::PrincipalFlows(PrincipalFlowsQuery),
        QueryRequest::Principals(PrincipalsQuery),
        QueryRequest::Policies(PoliciesQuery),
        QueryRequest::Diagnostics(DiagnosticsQuery),
        QueryRequest::Sinks(SinksQuery),
        QueryRequest::TunStatus(TunStatusQuery),
    ];
    for original in cases {
        let json = serde_json::to_string(&original).unwrap();
        let rt: QueryRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(original, rt, "round-trip failed for: {}", json);
    }
}

#[test]
fn round_trip_with_fields() {
    let original = QueryRequest::ActiveFlows(FlowListQuery {
        limit: Some(3),
        filter: FlowFilter::default(),
    });
    let json = serde_json::to_string(&original).unwrap();
    let rt: QueryRequest = serde_json::from_str(&json).unwrap();
    assert_eq!(original, rt);
}

#[test]
fn owned_recognized_query_moves_the_original_inner_string_without_changing_first_key_semantics() {
    let input = serde_json::json!({"active_flows":{"limit":3,"filter":{"inbound_tag":"original allocation","principal_key":null,"network":null}},"z_ignored":{"future":[1,2,3]}});
    let original = input["active_flows"]["filter"]["inbound_tag"]
        .as_str()
        .unwrap()
        .as_ptr();
    let query: QueryRequest = serde_json::from_value(input).unwrap();
    let QueryRequest::ActiveFlows(query) = query else {
        panic!("the same original first key remains selected")
    };
    assert_eq!(
        query.filter.inbound_tag.as_ref().unwrap().as_ptr(),
        original,
        "recognized owned input must not clone the original payload"
    );
    assert_eq!(query.limit, Some(3));
    let query: QueryRequest =
        serde_json::from_value(serde_json::json!({"health":false,"z_ignored":1})).unwrap();
    assert_eq!(query, QueryRequest::Health(HealthQuery));
    assert_eq!(
        serde_json::to_value(query).unwrap(),
        serde_json::json!({"health":{}})
    );
}
#[test]
fn borrowed_query_response_encoding_preserves_wire_shape_and_complete_unknown_values() {
    let response = zero_api::QueryResponse::ActiveFlows(Vec::new());
    assert_eq!(
        serde_json::to_value(&response).unwrap(),
        serde_json::json!({"active_flows":[]})
    );
    let known: zero_api::QueryResponse = serde_json::from_value(
        serde_json::json!({"active_flows":[],"z_ignored":{"opaque":"old first-key semantics"}}),
    )
    .unwrap();
    assert_eq!(known, response);
    let raw = serde_json::json!({"future":{"nested":[null,true,9007199254740991u64,"完整值"]},"z_extra":{"keep":true}});
    let request: QueryRequest = serde_json::from_value(raw.clone()).unwrap();
    let response: zero_api::QueryResponse = serde_json::from_value(raw.clone()).unwrap();
    assert_eq!(serde_json::to_value(request).unwrap(), raw);
    assert_eq!(serde_json::to_value(response).unwrap(), raw);
}

#[test]
fn principals_query_response_roundtrips_with_principals_key() {
    let response = QueryResponse::Principals(PrincipalsSnapshot {
        core_instance_id: "core-1".to_owned(),
        session_registry_revision: 7,
        principals: vec![PrincipalSnapshot {
            principal_key: "spiffe://example.org/ns/default/sa/web".to_owned(),
            active_sessions: 3,
            unique_devices: 2,
            bytes_up: 1024,
            bytes_down: 4096,
            policy_revision: Some(5),
            disabled: false,
            last_transition_revision: 7,
            observed_at_unix_ms: 1_760_000_000_000,
        }],
    });
    let value = serde_json::to_value(&response).expect("serialize principals response");
    assert_eq!(value["principals"]["core_instance_id"], "core-1");
    assert_eq!(value["principals"]["session_registry_revision"], 7);
    assert_eq!(
        value["principals"]["principals"][0]["principal_key"],
        "spiffe://example.org/ns/default/sa/web"
    );
    assert_eq!(value["principals"]["principals"][0]["unique_devices"], 2);
    assert_eq!(value["principals"]["principals"][0]["policy_revision"], 5);
    assert_eq!(value["principals"]["principals"][0]["disabled"], false);

    let decoded: QueryResponse =
        serde_json::from_value(value).expect("deserialize principals response");
    assert_eq!(decoded, response);
}

#[test]
fn flow_observation_examples_preserve_units_and_wire_presence() {
    let examples: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/flow_observations.json")).unwrap();
    for name in ["active_flows_limit_1", "counts", "after_close", "shared_ip"] {
        let response: QueryResponse = serde_json::from_value(examples[name].clone()).unwrap();
        assert_eq!(
            serde_json::to_value(response).unwrap(),
            examples[name],
            "{name}"
        );
    }
    let row = &examples["active_flows_limit_1"]["active_flows"][0];
    let rates = &row["record"]["throughput"];
    assert_eq!(rates["upload_bps"], 1200);
    assert_eq!(rates["download_bps"], 2400);
    assert_eq!(rates["upload_bps"], row["throughput_up_bps"]);
    assert_eq!(rates["download_bps"], row["throughput_down_bps"]);
    assert_eq!(rates["sampled_at_unix_ms"], 13500);
    assert_eq!(row["record"]["traffic"]["bytes_up"], 4001);

    let legacy = &examples["legacy_without_rates"];
    let QueryResponse::ActiveFlows(rows) = serde_json::from_value(legacy.clone()).unwrap() else {
        panic!("expected legacy flows")
    };
    assert!(rows[0].record.is_none());
    // The typed default cannot establish that a zero was observed.
    assert_eq!(rows[0].throughput_up_bps, 0);
    assert!(legacy["active_flows"][0].get("throughput_up_bps").is_none());
    assert!(legacy["active_flows"][0]
        .get("throughput_down_bps")
        .is_none());
}

#[test]
fn only_complete_success_can_clear_omitted_principals() {
    let examples: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/flow_observations.json")).unwrap();
    let failed: zero_api::RawResponse =
        serde_json::from_value(examples["failed_request"].clone()).unwrap();
    assert!(!failed.ok);
    assert!(failed.result.is_none());
    assert_eq!(failed.error.unwrap().code, "unsupported");
    let snapshot = |name: &str| {
        let QueryResponse::PrincipalFlows(value) =
            serde_json::from_value(examples[name].clone()).unwrap()
        else {
            panic!("expected counts")
        };
        value
    };
    let before = snapshot("counts");
    let after = snapshot("after_close");
    assert_eq!(before.principals[0].active_flows, 2);
    assert_eq!(before.core_instance_id, after.core_instance_id);
    assert!(after.session_registry_revision > before.session_registry_revision);
    assert!(after.principals.is_empty());

    let sync: zero_api::RawApiEvent =
        serde_json::from_value(examples["sync_after_close"].clone()).unwrap();
    assert_eq!(sync.event_type, zero_api::event_type::FLOW_SNAPSHOT);
    assert_eq!(
        sync.core_instance_id.as_deref(),
        Some(after.core_instance_id.as_str())
    );
    assert_eq!(
        sync.payload["session_registry_revision"],
        after.session_registry_revision
    );
    assert_eq!(
        sync.payload["principal_flows"],
        examples["after_close"]["principal_flows"]["principals"]
    );
    assert_eq!(sync.payload["watermark"].as_u64(), sync.sequence);
}
