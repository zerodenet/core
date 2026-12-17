//! The original cold device rows, old wire shape and same real response book.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use wireguard::x25519::{PublicKey, StaticSecret};
use zero_api::{QueryRequest, QueryService};
use zero_runtime::configuration::{ControlBudget, ControlBudgetLimits, ControlCharge};
#[test]
fn actual_health_peer_rows_are_paid_before_allocation_and_labels_stay_in_original_config() {
    let public = STANDARD.encode(PublicKey::from(&StaticSecret::from([2; 32])).as_bytes());
    let config = zero_config::RuntimeConfig::parse(&serde_json::json!({
        "outbounds":[{"tag":"same-雪-original","protocol":{
            "type":"wireguard","private_key":STANDARD.encode([1;32]),
            "addresses":["10.0.0.1/32"],"mtu":1420,
            "peers":[{"public_key":public,"endpoint":"127.0.0.1:51820","allowed_ips":["0.0.0.0/0"]}]
        }}],"route":{"final":{"type":"direct"}}
    }).to_string()).unwrap();
    let proxy = crate::Proxy::new(config).unwrap();
    let handle = ProxyHandle::new(
        zero_engine::EngineHandle::new(proxy.engine().clone()),
        proxy,
    );
    let request = QueryRequest::Health(Default::default());
    let expected = serde_json::to_value(handle.query(request).unwrap()).unwrap();
    let mut limits = ControlBudgetLimits::from_runtime(&Default::default());
    limits.messages.response_bytes_total = std::mem::size_of::<HealthRow>() - 1;
    let book = ControlBudget::new(limits);
    let mut workspace = book.reserve(ControlCharge::ResponseBytes(0)).unwrap();
    assert!(handle.control_health_query(&mut workspace).is_err());
    assert_eq!(book.usage().response_bytes, 0);
    drop(workspace);
    limits.messages.response_bytes_total = 4096;
    book.prepare(limits).unwrap().commit().unwrap();
    let mut workspace = book.reserve(ControlCharge::ResponseBytes(0)).unwrap();
    let view = handle.control_health_query(&mut workspace).unwrap();
    assert_eq!(view.rows.len(), 1);
    assert!(
        view.rows[0].facts.tag.is_empty(),
        "the frozen row never clones its config label"
    );
    assert_eq!(
        book.usage().response_bytes,
        std::mem::size_of::<HealthRow>()
    );
    assert_eq!(serde_json::to_value(&view).unwrap(), expected);
    assert_eq!(
        serde_json::to_value(view.body()).unwrap(),
        expected["health"]
    );
    drop(view);
    assert_eq!(
        book.usage().response_bytes,
        std::mem::size_of::<HealthRow>()
    );
    drop(workspace);
    assert_eq!(book.usage().response_bytes, 0);
    book.close_admission();
    book.confirm_released().unwrap();
}

#[test]
fn health_query_exposes_prepaid_control_link_status_when_registered() {
    let config =
        zero_config::RuntimeConfig::parse(r#"{"route":{"final":{"type":"direct"}}}"#).unwrap();
    let proxy = crate::Proxy::new(config).unwrap();
    let engine = proxy.engine().clone();
    let handle = ProxyHandle::new(zero_engine::EngineHandle::new(engine.clone()), proxy);

    // Absent by default.
    let baseline = serde_json::to_value(
        handle
            .query(QueryRequest::Health(Default::default()))
            .unwrap(),
    )
    .unwrap();
    assert!(baseline["health"].get("control_link").is_none());

    // Live provider surfaces identically across query() and budgeted control_health_query().
    engine.set_control_link_status_provider(|| {
        Some(zero_api::ControlLinkStatus {
            phase: zero_api::ControlLinkPhase::Connected,
            configured_endpoints: 2,
            connected_url: Some("wss://ctrl.example/api".to_owned()),
            active_scheme: Some("wss".to_owned()),
            successful_connects: 1,
            queries_handled: 7,
            ..Default::default()
        })
    });
    let expected = serde_json::to_value(
        handle
            .query(QueryRequest::Health(Default::default()))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(expected["health"]["control_link"]["phase"], "connected");
    assert_eq!(
        expected["health"]["control_link"]["connected_url"],
        "wss://ctrl.example/api"
    );

    let book = ControlBudget::new(ControlBudgetLimits::from_runtime(&Default::default()));
    let mut workspace = book.reserve(ControlCharge::ResponseBytes(0)).unwrap();
    let view = handle.control_health_query(&mut workspace).unwrap();
    assert!(book.usage().response_bytes > 0);
    assert_eq!(serde_json::to_value(&view).unwrap(), expected);
    drop(view);
    drop(workspace);
    assert_eq!(book.usage().response_bytes, 0);

    engine.clear_control_link_status_provider();
    let cleared = serde_json::to_value(
        handle
            .query(QueryRequest::Health(Default::default()))
            .unwrap(),
    )
    .unwrap();
    assert!(cleared["health"].get("control_link").is_none());
}

#[test]
fn health_and_diagnostics_reflect_config_apply_failure_and_recovery_identically_under_budget() {
    let config =
        zero_config::RuntimeConfig::parse(r#"{"route":{"final":{"type":"direct"}}}"#).unwrap();
    let proxy = crate::Proxy::new(config).unwrap();
    let engine = proxy.engine().clone();
    let handle = ProxyHandle::new(zero_engine::EngineHandle::new(engine.clone()), proxy);

    // Initially healthy with no recorded config apply failure.
    let initial = serde_json::to_value(
        handle
            .query(QueryRequest::Health(Default::default()))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(initial["health"]["healthy"], true);
    assert_eq!(initial["health"]["forwarding_ready"], true);
    // Zero/false operational fault fields are omitted on the wire to preserve
    // clean-path prepaid budget sizing, and default cleanly when deserialized.
    assert!(initial["health"].get("isolated_components").is_none());
    assert!(initial["health"].get("isolated_inbounds").is_none());
    assert!(initial["health"].get("pending_cleanup").is_none());
    assert!(initial["health"].get("last_config_apply").is_none());
    let parsed_initial: zero_api::HealthSnapshot =
        serde_json::from_value(initial["health"].clone()).unwrap();
    assert_eq!(parsed_initial.isolated_components, 0);
    assert_eq!(parsed_initial.isolated_inbounds, 0);
    assert!(!parsed_initial.pending_cleanup);

    // Record a failed config apply: process remains alive, but healthy and
    // forwarding_ready become false with explicit stage & retryability.
    engine.record_config_apply(zero_api::ConfigApplyHealthSnapshot {
        succeeded: false,
        stage: Some("reconcile".to_owned()),
        retryable: true,
        error: Some("simulated reload failure".to_owned()),
        recorded_at_unix_ms: 1_700_000_000_000,
    });

    let degraded = serde_json::to_value(
        handle
            .query(QueryRequest::Health(Default::default()))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(degraded["health"]["process_alive"], true);
    assert_eq!(degraded["health"]["healthy"], false);
    assert_eq!(degraded["health"]["forwarding_ready"], false);
    assert_eq!(degraded["health"]["last_config_apply"]["succeeded"], false);
    assert_eq!(
        degraded["health"]["last_config_apply"]["stage"],
        "reconcile"
    );
    assert_eq!(degraded["health"]["last_config_apply"]["retryable"], true);
    assert_eq!(
        degraded["health"]["last_config_apply"]["error"],
        "simulated reload failure"
    );
    let reasons = degraded["health"]["degraded_reasons"]
        .as_array()
        .expect("degraded_reasons array");
    assert!(
        reasons
            .iter()
            .any(|v| v.as_str() == Some("last_config_apply_failed:reconcile")),
        "expected last_config_apply_failed:reconcile in {reasons:?}"
    );

    // Prepaid control_health_query must match handle.query byte-for-byte and
    // release all charged response bytes on drop.
    let book = ControlBudget::new(ControlBudgetLimits::from_runtime(&Default::default()));
    let mut workspace = book.reserve(ControlCharge::ResponseBytes(0)).unwrap();
    let view = handle.control_health_query(&mut workspace).unwrap();
    assert!(book.usage().response_bytes > 0);
    assert_eq!(serde_json::to_value(&view).unwrap(), degraded);
    drop(view);
    drop(workspace);
    assert_eq!(book.usage().response_bytes, 0);

    // Diagnostics query surfaces the same operational status fields.
    let diag = serde_json::to_value(
        handle
            .query(QueryRequest::Diagnostics(Default::default()))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(diag["diagnostics"]["healthy"], false);
    assert_eq!(
        diag["diagnostics"]["last_config_apply"]["stage"],
        "reconcile"
    );

    // Recording a subsequent successful config apply restores healthy=true.
    engine.record_config_apply(zero_api::ConfigApplyHealthSnapshot {
        succeeded: true,
        stage: Some("complete".to_owned()),
        retryable: true,
        error: None,
        recorded_at_unix_ms: 1_700_000_001_000,
    });
    let recovered = serde_json::to_value(
        handle
            .query(QueryRequest::Health(Default::default()))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(recovered["health"]["healthy"], true);
    assert_eq!(recovered["health"]["forwarding_ready"], true);
    assert_eq!(recovered["health"]["last_config_apply"]["succeeded"], true);
    assert!(recovered["health"]["degraded_reasons"]
        .as_array()
        .is_none_or(|a| a.is_empty()));
}
