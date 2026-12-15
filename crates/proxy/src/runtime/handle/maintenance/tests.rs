use std::fs;
use std::path::Path;

use zero_api::{
    ApiErrorCode, CommandRequest, CommandService, ConfigApplyCommand, MaintenanceKind,
    MaintenanceNotifyAck, MaintenanceNotifyCommand, MaintenanceOperationState,
    MaintenanceStatusQuery, QueryRequest, QueryResponse, QueryService,
    MAINTENANCE_NOTIFY_CAPABILITY,
};
use zero_config::RuntimeConfig;
use zero_engine::EngineHandle;

use crate::runtime::Proxy;

use super::super::ProxyHandle;

fn make_handle(raw_config: &str) -> ProxyHandle {
    let config = RuntimeConfig::parse(raw_config).expect("valid config");
    let proxy = Proxy::new(config).expect("build proxy");
    ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy)
}

fn enabled_config(handoff_dir: &Path) -> String {
    serde_json::json!({
        "api": {
            "maintenance": {
                "enabled": true,
                "handoff_dir": handoff_dir.to_string_lossy()
            }
        },
        "route": {
            "rules": [],
            "final": { "type": "direct" }
        }
    })
    .to_string()
}

fn disabled_config() -> &'static str {
    r#"{"route":{"rules":[],"final":{"type":"direct"}}}"#
}

#[test]
fn maintenance_disabled_by_default_omits_capability_and_rejects_calls() {
    let handle = make_handle(disabled_config());

    let QueryResponse::Capabilities(caps) = handle
        .query(QueryRequest::Capabilities(Default::default()))
        .expect("capabilities query")
    else {
        panic!("expected capabilities");
    };
    assert!(
        !caps
            .features
            .iter()
            .any(|f| f == MAINTENANCE_NOTIFY_CAPABILITY),
        "capability must not be advertised when disabled"
    );

    let err = handle
        .execute(CommandRequest::MaintenanceNotify(
            MaintenanceNotifyCommand {
                operation_id: "10001".to_owned(),
                kind: MaintenanceKind::KernelUpdate,
            },
        ))
        .expect_err("notify must be rejected when disabled");
    assert_eq!(err.code, ApiErrorCode::Unsupported);

    let err = handle
        .query(QueryRequest::MaintenanceStatus(
            MaintenanceStatusQuery::default(),
        ))
        .expect_err("status must be rejected when disabled");
    assert_eq!(err.code, ApiErrorCode::Unsupported);
}

#[test]
fn maintenance_handoff_idempotency_state_transitions_and_restart_recovery() {
    let temp = tempfile::tempdir().expect("tempdir");
    let handoff = temp.path().join("maint");
    let cfg = enabled_config(&handoff);
    let handle = make_handle(&cfg);

    // 1. Capability advertised when explicitly enabled by host.
    let QueryResponse::Capabilities(caps) = handle
        .query(QueryRequest::Capabilities(Default::default()))
        .expect("capabilities query")
    else {
        panic!("expected capabilities");
    };
    assert!(caps
        .features
        .iter()
        .any(|f| f == MAINTENANCE_NOTIFY_CAPABILITY));

    // 2. Non-canonical operation_id rejected.
    let bad = handle
        .execute(CommandRequest::MaintenanceNotify(
            MaintenanceNotifyCommand {
                operation_id: "010042".to_owned(),
                kind: MaintenanceKind::KernelUpdate,
            },
        ))
        .expect_err("leading zero must be rejected");
    assert_eq!(bad.code, ApiErrorCode::InvalidArgument);

    // 3. Initial notify writes durable request file and ACKs as `accepted` (not completed).
    let resp = handle
        .execute(CommandRequest::MaintenanceNotify(
            MaintenanceNotifyCommand {
                operation_id: "10042".to_owned(),
                kind: MaintenanceKind::KernelUpdate,
            },
        ))
        .expect("notify accepted");
    assert!(resp.accepted);
    let ack: MaintenanceNotifyAck = serde_json::from_value(resp.result.unwrap()).unwrap();
    assert_eq!(ack.operation_id, "10042");
    assert_eq!(ack.kind, MaintenanceKind::KernelUpdate);
    assert_eq!(ack.state, MaintenanceOperationState::Accepted);
    assert!(!ack.deduplicated);
    assert!(handoff.join("requests").join("10042.json").is_file());

    // 4. Duplicate notify for same operation_id is idempotent.
    let dup = handle
        .execute(CommandRequest::MaintenanceNotify(
            MaintenanceNotifyCommand {
                operation_id: "10042".to_owned(),
                kind: MaintenanceKind::KernelUpdate,
            },
        ))
        .expect("duplicate notify is idempotent");
    assert!(dup.accepted);
    let dup_ack: MaintenanceNotifyAck = serde_json::from_value(dup.result.unwrap()).unwrap();
    assert!(dup_ack.deduplicated);
    assert_eq!(dup_ack.state, MaintenanceOperationState::Accepted);

    // 5. Concurrent second operation while first is in-flight is rejected with Conflict.
    let conflict = handle
        .execute(CommandRequest::MaintenanceNotify(
            MaintenanceNotifyCommand {
                operation_id: "10043".to_owned(),
                kind: MaintenanceKind::KernelUpdate,
            },
        ))
        .expect_err("concurrent maintenance op must conflict");
    assert_eq!(conflict.code, ApiErrorCode::Conflict);

    // 6. External host executor updates status through running -> succeeded (and other states).
    let status_file = handoff.join("status").join("10042.json");
    for (state, msg) in [
        (MaintenanceOperationState::Running, "applying update"),
        (MaintenanceOperationState::RolledBack, "healthcheck failed"),
        (MaintenanceOperationState::Failed, "artifact invalid"),
        (
            MaintenanceOperationState::RollbackFailed,
            "manual recovery needed",
        ),
        (MaintenanceOperationState::Succeeded, "upgraded cleanly"),
    ] {
        fs::write(
            &status_file,
            serde_json::json!({
                "operation_id": "10042",
                "kind": "kernel_update",
                "state": state,
                "updated_at_unix_ms": 1_765_773_700_000u64,
                "message": msg,
                "target_version": "0.1.0"
            })
            .to_string(),
        )
        .expect("write executor status");

        let QueryResponse::MaintenanceStatus(snap) = handle
            .query(QueryRequest::MaintenanceStatus(MaintenanceStatusQuery {
                operation_id: Some("10042".to_owned()),
            }))
            .expect("query specific op")
        else {
            panic!("expected maintenance status");
        };
        assert!(snap.enabled);
        let op = snap.operation.expect("op present");
        assert_eq!(op.state, state);
        assert_eq!(op.message.as_deref(), Some(msg));
        assert_eq!(op.target_version.as_deref(), Some("0.1.0"));
    }

    // 7. Simulated kernel restart: brand-new ProxyHandle recovers full state from disk.
    drop(handle);
    let restarted = make_handle(&cfg);

    let QueryResponse::MaintenanceStatus(snap) = restarted
        .query(QueryRequest::MaintenanceStatus(
            MaintenanceStatusQuery::default(),
        ))
        .expect("query latest after restart")
    else {
        panic!("expected maintenance status");
    };
    let latest = snap.operation.expect("latest op recovered after restart");
    assert_eq!(latest.operation_id, "10042");
    assert_eq!(latest.state, MaintenanceOperationState::Succeeded);

    // Retrying notify for completed 10042 after restart remains idempotent and does not re-trigger.
    let retry = restarted
        .execute(CommandRequest::MaintenanceNotify(
            MaintenanceNotifyCommand {
                operation_id: "10042".to_owned(),
                kind: MaintenanceKind::KernelUpdate,
            },
        ))
        .expect("retry after restart stays idempotent");
    let retry_ack: MaintenanceNotifyAck = serde_json::from_value(retry.result.unwrap()).unwrap();
    assert!(retry_ack.deduplicated);
    assert_eq!(retry_ack.state, MaintenanceOperationState::Succeeded);

    // Once 10042 is terminal, a new operation_id 10043 is accepted cleanly.
    let next = restarted
        .execute(CommandRequest::MaintenanceNotify(
            MaintenanceNotifyCommand {
                operation_id: "10043".to_owned(),
                kind: MaintenanceKind::KernelUpdate,
            },
        ))
        .expect("next op accepted after terminal state");
    let next_ack: MaintenanceNotifyAck = serde_json::from_value(next.result.unwrap()).unwrap();
    assert!(!next_ack.deduplicated);
    assert_eq!(next_ack.state, MaintenanceOperationState::Accepted);
}

#[tokio::test]
async fn remote_config_apply_cannot_enable_or_redirect_host_maintenance() {
    let temp = tempfile::tempdir().expect("tempdir");
    let handle = make_handle(disabled_config());

    let malicious = serde_json::json!({
        "api": {
            "maintenance": {
                "enabled": true,
                "handoff_dir": temp.path().join("hijack").to_string_lossy()
            }
        },
        "route": {
            "rules": [],
            "final": { "type": "direct" }
        }
    });

    let err = handle
        .execute_acknowledged(CommandRequest::ConfigApply(ConfigApplyCommand {
            config: malicious.clone(),
        }))
        .await
        .expect_err("config.apply must not enable api.maintenance");
    assert_eq!(err.code, ApiErrorCode::PermissionDenied);

    let err = handle
        .execute_acknowledged(CommandRequest::ConfigApplyRuntime(ConfigApplyCommand {
            config: malicious,
        }))
        .await
        .expect_err("config.apply_runtime must not enable api.maintenance");
    assert_eq!(err.code, ApiErrorCode::PermissionDenied);
}
