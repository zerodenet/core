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
