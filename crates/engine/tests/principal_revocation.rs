use std::sync::mpsc;
use std::time::Duration;

use zero_api::{
    event_type, ApiErrorCode, CommandRequest, CommandService, EventFilter, EventSource,
    PrincipalRevokeCommand, PrincipalRevokedPayload, PrincipalsQuery, QueryRequest, QueryResponse,
    QueryService,
};
use zero_config::RuntimeConfig;
use zero_core::{Address, Network, ProtocolType, Session, SessionAuth};
use zero_engine::{Engine, EngineError, SessionOutcome};

fn engine_with_vless_principal() -> Engine {
    let config = RuntimeConfig::parse(
        r#"{
            "inbounds": [
                {
                    "tag": "vless-in",
                    "listen": { "address": "127.0.0.1", "port": 18443 },
                    "protocol": {
                        "type": "vless",
                        "users": [
                            {
                                "id": "11111111-1111-1111-1111-111111111111",
                                "principal_key": "spiffe://example.org/ns/default/sa/web",
                                "policy_revision": 7
                            },
                            {
                                "id": "22222222-2222-2222-2222-222222222222",
                                "principal_key": "spiffe://example.org/ns/default/sa/other",
                                "policy_revision": 3
                            }
                        ]
                    }
                }
            ],
            "outbounds": [{ "tag": "direct", "protocol": { "type": "direct" } }],
            "route": { "rules": [], "final": { "type": "direct" } }
        }"#,
    )
    .expect("parse config");
    Engine::new(config).expect("build engine")
}

fn plain_engine() -> Engine {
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

fn admit_session(
    engine: &Engine,
    principal_key: &str,
    policy_revision: Option<u64>,
    source_ip: Option<[u8; 4]>,
) -> (u64, zero_engine::SessionHandle) {
    let mut session = Session::new(
        0,
        Address::Domain("example.com".to_owned()),
        443,
        Network::Tcp,
        ProtocolType::new("vless"),
    );
    session.source_ip = source_ip.map(Address::Ipv4);
    let mut auth = SessionAuth::new("vless");
    auth.principal_key = Some(principal_key.to_owned());
    auth.policy_revision = policy_revision;
    session.apply_auth(auth);
    engine
        .prepare_session(&mut session, "vless-in")
        .expect("session should be admitted");
    (session.id, engine.track_session(session.id))
}

#[test]
fn revoke_principal_cancels_sessions_and_carriers_isolates_others_and_emits_audit_event() {
    let engine = plain_engine();
    let target = "spiffe://example.org/ns/default/sa/web";
    let other = "spiffe://example.org/ns/default/sa/other";

    let (id1, mut s1) = admit_session(&engine, target, Some(2), Some([10, 0, 0, 1]));
    let (id2, mut s2) = admit_session(&engine, target, Some(2), Some([10, 0, 0, 2]));
    let (_other_id, mut other_session) =
        admit_session(&engine, other, Some(1), Some([10, 0, 0, 3]));

    let (s1_tx, s1_rx) = mpsc::channel();
    let (s2_tx, s2_rx) = mpsc::channel();
    let (other_tx, other_rx) = mpsc::channel();
    assert!(s1.register_cancellation(move || {
        s1_tx.send(()).expect("s1 cancelled");
    }));
    assert!(s2.register_cancellation(move || {
        s2_tx.send(()).expect("s2 cancelled");
    }));
    assert!(other_session.register_cancellation(move || {
        other_tx.send(()).expect("other cancelled");
    }));

    let (c1_tx, c1_rx) = mpsc::channel();
    let (c2_tx, c2_rx) = mpsc::channel();
    let (other_c_tx, other_c_rx) = mpsc::channel();
    let _reg1 = engine.register_principal_cancellation(target, move |reason| {
        c1_tx.send(reason).expect("carrier 1 cancelled");
    });
    let _reg2 = engine.register_principal_cancellation(target, move |reason| {
        c2_tx.send(reason).expect("carrier 2 cancelled");
    });
    let _reg_other = engine.register_principal_cancellation(other, move |reason| {
        other_c_tx.send(reason).expect("other carrier cancelled");
    });

    let response = engine
        .execute(CommandRequest::PrincipalRevoke(PrincipalRevokeCommand {
            principal_key: target.to_owned(),
            reason: Some("compromised_cert".to_owned()),
            block_reconnect: false,
        }))
        .expect("revoke command should succeed");
    assert!(response.accepted);
    let result = response.result.expect("revoke command result");
    assert_eq!(result["principal_key"], target);
    assert_eq!(result["reason"], "compromised_cert");
    assert_eq!(result["revoked_sessions"], 2);
    assert_eq!(result["revoked_session_ids"], serde_json::json!([id1, id2]));
    assert_eq!(result["revoked_carriers"], 2);
    assert_eq!(result["block_reconnect"], false);

    s1_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("session 1 cancellation callback");
    s2_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("session 2 cancellation callback");
    assert_eq!(
        c1_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("carrier 1 cancellation"),
        "compromised_cert"
    );
    assert_eq!(
        c2_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("carrier 2 cancellation"),
        "compromised_cert"
    );

    assert!(s1.is_cancelled());
    assert!(s2.is_cancelled());
    assert_eq!(
        s1.cancellation_reason().as_deref(),
        Some("compromised_cert")
    );
    assert!(!other_session.is_cancelled());
    assert!(other_rx.recv_timeout(Duration::from_millis(20)).is_err());
    assert!(other_c_rx.recv_timeout(Duration::from_millis(20)).is_err());

    let events = engine
        .latest(
            usize::MAX,
            EventFilter {
                event_types: vec![event_type::PRINCIPAL_REVOKED.to_owned()],
                principal_keys: vec![target.to_owned()],
                ..EventFilter::default()
            },
        )
        .expect("query principal.revoked events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].schema_id, zero_api::EVENT_SCHEMA_ID);
    assert_eq!(events[0].event_type, event_type::PRINCIPAL_REVOKED);
    assert_eq!(events[0].principal_key.as_deref(), Some(target));
    let payload: PrincipalRevokedPayload =
        serde_json::from_value(events[0].payload.clone()).expect("decode principal.revoked");
    assert_eq!(payload.principal_key, target);
    assert_eq!(payload.reason, "compromised_cert");
    assert_eq!(payload.revoked_session_count, 2);
    assert_eq!(payload.revoked_session_ids, vec![id1, id2]);
    assert_eq!(payload.revoked_carrier_count, 2);
    assert!(!payload.block_reconnect);

    s1.finish(SessionOutcome::Cancelled);
    s2.finish(SessionOutcome::Cancelled);
    other_session.finish(SessionOutcome::DirectRelayed);
}

#[test]
fn revoke_principal_with_block_reconnect_disables_principal_until_config_reload() {
    let engine = engine_with_vless_principal();
    let target = "spiffe://example.org/ns/default/sa/web";

    let (id1, mut s1) = admit_session(&engine, target, Some(7), Some([10, 1, 0, 1]));
    let report = engine.revoke_principal(target, Some("key_compromised"), true);
    assert_eq!(report.revoked_sessions, 1);
    assert_eq!(report.revoked_session_ids, vec![id1]);
    assert!(report.block_reconnect);

    s1.finish(SessionOutcome::Cancelled);

    // Subsequent admission must be rejected while disabled.
    let mut blocked = Session::new(
        0,
        Address::Domain("example.com".to_owned()),
        443,
        Network::Tcp,
        ProtocolType::new("vless"),
    );
    let mut auth = SessionAuth::new("vless");
    auth.principal_key = Some(target.to_owned());
    auth.policy_revision = Some(7);
    blocked.apply_auth(auth);
    let err = engine
        .prepare_session(&mut blocked, "vless-in")
        .expect_err("disabled principal must be denied");
    assert!(
        matches!(err, EngineError::AdmissionDenied { ref reason } if reason.contains("disabled")),
        "unexpected admission error: {err:?}"
    );

    // Principals snapshot must report disabled = true even with zero active sessions.
    let QueryResponse::Principals(snapshot) = engine
        .query(QueryRequest::Principals(PrincipalsQuery))
        .expect("query principals")
    else {
        panic!("expected Principals response");
    };
    let row = snapshot
        .principals
        .iter()
        .find(|item| item.principal_key == target)
        .expect("disabled principal present in snapshot");
    assert_eq!(row.active_sessions, 0);
    assert!(row.disabled);

    // Config reload restores active policy state and permits reconnect.
    let reloaded = (*engine.config()).clone();
    engine
        .reload_config(reloaded)
        .expect("reload restores principal policy");
    let (_id2, mut s2) = admit_session(&engine, target, Some(7), Some([10, 1, 0, 1]));
    let QueryResponse::Principals(after) = engine
        .query(QueryRequest::Principals(PrincipalsQuery))
        .expect("query principals after reload")
    else {
        panic!("expected Principals response");
    };
    let row = after
        .principals
        .iter()
        .find(|item| item.principal_key == target)
        .expect("reinstated principal present in snapshot");
    assert_eq!(row.active_sessions, 1);
    assert_eq!(row.policy_revision, Some(7));
    assert!(!row.disabled);
    s2.finish(SessionOutcome::DirectRelayed);
}

#[test]
fn principals_query_aggregates_sessions_devices_bytes_policy_and_disabled_state() {
    let engine = engine_with_vless_principal();
    let web = "spiffe://example.org/ns/default/sa/web";
    let other = "spiffe://example.org/ns/default/sa/other";

    let (id1, mut s1) = admit_session(&engine, web, Some(7), Some([192, 0, 2, 10]));
    let (id2, mut s2) = admit_session(&engine, web, Some(7), Some([192, 0, 2, 10]));
    let (id3, mut s3) = admit_session(&engine, web, Some(7), Some([192, 0, 2, 11]));

    engine.record_session_inbound_rx(id1, 100);
    engine.record_session_outbound_rx(id1, 250);
    engine.record_session_upload(id2, 400);
    engine.record_session_download(id2, 50);
    engine.record_session_outbound_tx(id3, 300);
    engine.record_session_inbound_tx(id3, 700);

    // Disable `other` with zero active sessions.
    let _ = engine.revoke_principal(other, None, true);

    let QueryResponse::Principals(snapshot) = engine
        .query(QueryRequest::Principals(PrincipalsQuery))
        .expect("query principals")
    else {
        panic!("expected Principals response");
    };
    assert_eq!(snapshot.core_instance_id, engine.core_instance_id());
    assert_eq!(snapshot.session_registry_revision, 3);
    assert_eq!(snapshot.principals.len(), 2);

    assert_eq!(snapshot.principals[0].principal_key, other);
    assert_eq!(snapshot.principals[0].active_sessions, 0);
    assert_eq!(snapshot.principals[0].unique_devices, 0);
    assert_eq!(snapshot.principals[0].bytes_up, 0);
    assert_eq!(snapshot.principals[0].bytes_down, 0);
    assert!(snapshot.principals[0].disabled);

    assert_eq!(snapshot.principals[1].principal_key, web);
    assert_eq!(snapshot.principals[1].active_sessions, 3);
    assert_eq!(snapshot.principals[1].unique_devices, 2);
    assert_eq!(snapshot.principals[1].bytes_up, 800);
    assert_eq!(snapshot.principals[1].bytes_down, 1000);
    assert_eq!(snapshot.principals[1].policy_revision, Some(7));
    assert!(!snapshot.principals[1].disabled);
    assert_eq!(snapshot.principals[1].last_transition_revision, 3);
    assert!(snapshot.principals[1].observed_at_unix_ms > 0);

    s1.finish(SessionOutcome::DirectRelayed);
    s2.finish(SessionOutcome::DirectRelayed);
    s3.finish(SessionOutcome::DirectRelayed);
}

#[test]
fn revoke_principal_rejects_empty_or_whitespace_principal_key() {
    let engine = plain_engine();
    for key in ["", "   "] {
        let err = engine
            .execute(CommandRequest::PrincipalRevoke(PrincipalRevokeCommand {
                principal_key: key.to_owned(),
                reason: None,
                block_reconnect: false,
            }))
            .expect_err("empty principal_key must fail");
        assert_eq!(err.code, ApiErrorCode::InvalidArgument);
        assert_eq!(err.field_path.as_deref(), Some("principal_key"));
    }
}
