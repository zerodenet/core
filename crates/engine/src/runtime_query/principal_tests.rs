//! Authoritative principal membership/revision comes from the same registry.
use super::*;
use zero_api::QueryService;
use zero_runtime::configuration::{ControlBudget, ControlBudgetLimits, ControlCharge};
#[test]
fn actual_principal_index_is_sorted_borrowed_and_releases_all_workspace_before_next_transition() {
    let engine = Engine::new(
        zero_config::RuntimeConfig::parse(r#"{"route":{"final":{"type":"direct"}}}"#).unwrap(),
    )
    .unwrap();
    let mut ids = Vec::new();
    for principal in ["z-雪", "a-\"principal", "z-雪"] {
        let mut session = zero_core::Session::new(
            0,
            zero_core::Address::Domain("example.invalid".into()),
            443,
            zero_core::Network::Tcp,
            zero_core::ProtocolType::new("vless"),
        );
        let mut auth = zero_core::SessionAuth::new("vless");
        auth.principal_key = Some(principal.into());
        session.auth = Some(auth);
        engine.prepare_session(&mut session, "source").unwrap();
        ids.push(session.id);
    }
    let request = QueryRequest::PrincipalFlows(Default::default());
    let expected = serde_json::to_value(engine.query(request.clone()).unwrap()).unwrap();
    let limits = ControlBudgetLimits::from_runtime(&zero_config::RuntimeOptionsConfig::default());
    let book = ControlBudget::new(limits);
    let mut workspace = book.reserve(ControlCharge::ResponseBytes(0)).unwrap();
    {
        let guard = engine.control_runtime_query(&request).unwrap();
        let view = guard.freeze(&mut workspace).unwrap().unwrap();
        let actual = serde_json::to_value(&view).unwrap();
        assert_eq!(actual, expected);
        assert_eq!(
            actual["principal_flows"]["principals"][0]["principal_key"],
            "a-\"principal"
        );
        assert_eq!(
            actual["principal_flows"]["principals"][1]["active_flows"],
            2
        );
        assert!(
            book.usage().response_bytes > 0,
            "actual metadata vector was prepaid"
        );
    }
    drop(workspace);
    assert_eq!(book.usage().response_bytes, 0);
    let mut tiny_limits = limits;
    tiny_limits.messages.response_bytes_total = 1;
    let tiny = ControlBudget::new(tiny_limits);
    let mut tiny_workspace = tiny.reserve(ControlCharge::ResponseBytes(0)).unwrap();
    {
        let guard = engine.control_runtime_query(&request).unwrap();
        assert_eq!(
            guard.freeze(&mut tiny_workspace).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    drop(tiny_workspace);
    assert_eq!(tiny.usage().response_bytes, 0);
    engine
        .finish_session(ids[0], crate::SessionOutcome::DirectRelayed)
        .unwrap();
    let expected = serde_json::to_value(engine.query(request.clone()).unwrap()).unwrap();
    let mut workspace = book.reserve(ControlCharge::ResponseBytes(0)).unwrap();
    let guard = engine.control_runtime_query(&request).unwrap();
    let view = guard.freeze(&mut workspace).unwrap().unwrap();
    assert_eq!(serde_json::to_value(&view).unwrap(), expected);
}

#[test]
fn bounded_principals_query_matches_direct_snapshot_and_enforces_workspace_budget() {
    let engine = Engine::new(
        zero_config::RuntimeConfig::parse(r#"{"route":{"final":{"type":"direct"}}}"#).unwrap(),
    )
    .unwrap();
    let mut ids = Vec::new();
    use zero_core::Address::{Domain, Ipv4};
    for (principal, ip, rev, up, down) in [
        ("z-雪", Ipv4([10, 0, 0, 1]), Some(4), 120u64, 340u64),
        ("a-\"principal", Ipv4([10, 0, 0, 2]), Some(9), 50u64, 60u64),
        ("z-雪", Ipv4([10, 0, 0, 3]), Some(4), 80u64, 160u64),
        ("z-雪", Ipv4([10, 0, 0, 1]), Some(4), 10u64, 20u64),
        ("z-雪", Domain("10.0.0.1".into()), Some(4), 0, 0),
        ("z-雪", Domain("phone.invalid".into()), Some(4), 0, 0),
    ] {
        let mut session = zero_core::Session::new(
            0,
            zero_core::Address::Domain("example.invalid".into()),
            443,
            zero_core::Network::Tcp,
            zero_core::ProtocolType::new("vless"),
        );
        session.source_ip = Some(ip);
        let mut auth = zero_core::SessionAuth::new("vless");
        auth.principal_key = Some(principal.into());
        auth.policy_revision = rev;
        session.auth = Some(auth);
        engine.prepare_session(&mut session, "source").unwrap();
        engine.record_session_upload(session.id, up);
        engine.record_session_download(session.id, down);
        ids.push(session.id);
    }
    let _ = engine.revoke_principal("m-disabled", Some("revoked"), true);

    let request = QueryRequest::Principals(Default::default());
    let expected = serde_json::to_value(engine.query(request.clone()).unwrap()).unwrap();
    let limits = ControlBudgetLimits::from_runtime(&zero_config::RuntimeOptionsConfig::default());
    let book = ControlBudget::new(limits);
    let mut workspace = book.reserve(ControlCharge::ResponseBytes(0)).unwrap();
    {
        let guard = engine.control_runtime_query(&request).unwrap();
        let view = guard.freeze(&mut workspace).unwrap().unwrap();
        let actual = serde_json::to_value(&view).unwrap();
        assert_eq!(actual, expected);
        assert_eq!(
            actual["principals"]["principals"][0]["principal_key"],
            "a-\"principal"
        );
        assert_eq!(actual["principals"]["principals"][0]["unique_devices"], 1);
        assert_eq!(actual["principals"]["principals"][0]["policy_revision"], 9);
        assert_eq!(
            actual["principals"]["principals"][1]["principal_key"],
            "m-disabled"
        );
        assert_eq!(actual["principals"]["principals"][1]["active_sessions"], 0);
        assert_eq!(actual["principals"]["principals"][1]["disabled"], true);
        assert_eq!(
            actual["principals"]["principals"][2]["principal_key"],
            "z-雪"
        );
        assert_eq!(actual["principals"]["principals"][2]["active_sessions"], 5);
        assert_eq!(actual["principals"]["principals"][2]["unique_devices"], 2);
        assert_eq!(actual["principals"]["principals"][2]["bytes_up"], 210);
        assert_eq!(actual["principals"]["principals"][2]["bytes_down"], 520);
        assert_eq!(actual["principals"]["principals"][2]["policy_revision"], 4);
        assert!(
            book.usage().response_bytes > 0,
            "actual principals workspace was prepaid"
        );
    }
    drop(workspace);
    assert_eq!(book.usage().response_bytes, 0);

    let mut tiny_limits = limits;
    tiny_limits.messages.response_bytes_total = 1;
    let tiny = ControlBudget::new(tiny_limits);
    let mut tiny_workspace = tiny.reserve(ControlCharge::ResponseBytes(0)).unwrap();
    {
        let guard = engine.control_runtime_query(&request).unwrap();
        assert_eq!(
            guard.freeze(&mut tiny_workspace).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    drop(tiny_workspace);
    assert_eq!(tiny.usage().response_bytes, 0);

    for id in ids {
        engine
            .finish_session(id, crate::SessionOutcome::DirectRelayed)
            .unwrap();
    }
}
