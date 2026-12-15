use zero_api::{
    validate_maintenance_operation_id, CommandRequest, ControlRequest, MaintenanceKind,
    MaintenanceNotifyAck, MaintenanceNotifyCommand, MaintenanceOperationState,
    MaintenanceOperationStatus, MaintenanceStatusQuery, MaintenanceStatusSnapshot, Permission,
    QueryRequest, QueryResponse, MAINTENANCE_NOTIFY_CAPABILITY,
};

#[test]
fn maintenance_capability_and_wire_names_match_cross_repo_contract() {
    assert_eq!(MAINTENANCE_NOTIFY_CAPABILITY, "maintenance.notify.v1");
    assert_eq!(MaintenanceKind::KernelUpdate.as_str(), "kernel_update");

    for (state, expected) in [
        (MaintenanceOperationState::Accepted, "accepted"),
        (MaintenanceOperationState::Running, "running"),
        (MaintenanceOperationState::Succeeded, "succeeded"),
        (MaintenanceOperationState::RolledBack, "rolled_back"),
        (MaintenanceOperationState::Failed, "failed"),
        (MaintenanceOperationState::RollbackFailed, "rollback_failed"),
    ] {
        assert_eq!(state.as_str(), expected);
        let json = serde_json::to_value(state).unwrap();
        assert_eq!(json, serde_json::json!(expected));
        let parsed: MaintenanceOperationState = serde_json::from_value(json).unwrap();
        assert_eq!(parsed, state);
    }

    assert!(!MaintenanceOperationState::Accepted.is_terminal());
    assert!(!MaintenanceOperationState::Running.is_terminal());
    assert!(MaintenanceOperationState::Succeeded.is_terminal());
    assert!(MaintenanceOperationState::RolledBack.is_terminal());
    assert!(MaintenanceOperationState::Failed.is_terminal());
    assert!(MaintenanceOperationState::RollbackFailed.is_terminal());
}

#[test]
fn maintenance_operation_id_validation_enforces_canonical_decimal() {
    for valid in ["0", "1", "42", "10042", "999999999999999999999999"] {
        assert!(
            validate_maintenance_operation_id(valid).is_ok(),
            "expected valid decimal operation_id: {valid}"
        );
    }
    for invalid in [
        "",
        "00",
        "01",
        "000123",
        "+1",
        "-1",
        " 1",
        "1 ",
        "12a",
        "12.3",
        "../1",
        "0x10",
        &"9".repeat(65),
    ] {
        assert!(
            validate_maintenance_operation_id(invalid).is_err(),
            "expected invalid operation_id to fail: {invalid}"
        );
    }
}

#[test]
fn maintenance_notify_command_wire_format_and_admin_permission() {
    let cmd = CommandRequest::MaintenanceNotify(MaintenanceNotifyCommand {
        operation_id: "10042".to_owned(),
        kind: MaintenanceKind::KernelUpdate,
    });
    assert_eq!(cmd.required_permission(), Permission::Admin);

    let encoded = serde_json::to_value(&cmd).unwrap();
    assert_eq!(
        encoded,
        serde_json::json!({
            "method": "maintenance.notify",
            "params": {
                "operation_id": "10042",
                "kind": "kernel_update"
            }
        })
    );
    let decoded: CommandRequest = serde_json::from_value(encoded).unwrap();
    assert_eq!(decoded, cmd);

    // Unknown/arbitrary command kinds must be rejected at deserialization.
    let arbitrary = serde_json::json!({
        "method": "maintenance.notify",
        "params": {
            "operation_id": "10042",
            "kind": "exec_shell"
        }
    });
    assert!(serde_json::from_value::<CommandRequest>(arbitrary).is_err());

    // Forward-compatibility: unknown extra params fields are ignored cleanly.
    let forward = serde_json::json!({
        "method": "maintenance.notify",
        "params": {
            "operation_id": "10042",
            "kind": "kernel_update",
            "future_hint": true
        }
    });
    let parsed: CommandRequest = serde_json::from_value(forward).unwrap();
    assert_eq!(parsed, cmd);
}

#[test]
fn maintenance_status_query_and_response_wire_round_trip() {
    let req = QueryRequest::MaintenanceStatus(MaintenanceStatusQuery {
        operation_id: Some("10042".to_owned()),
    });
    assert_eq!(req.required_permission(), Permission::Read);
    let wire_req = serde_json::to_value(&req).unwrap();
    assert_eq!(
        wire_req,
        serde_json::json!({
            "maintenance.status": {
                "operation_id": "10042"
            }
        })
    );
    let decoded_req: QueryRequest = serde_json::from_value(wire_req).unwrap();
    assert_eq!(decoded_req, req);

    // Reverse control frame round-trip for maintenance.status.
    let frame_json = serde_json::json!({
        "type": "query",
        "id": 7,
        "request": {
            "maintenance.status": {}
        }
    });
    let frame: ControlRequest = serde_json::from_value(frame_json).unwrap();
    match frame {
        ControlRequest::Query {
            request: QueryRequest::MaintenanceStatus(q),
            ..
        } => assert_eq!(q.operation_id, None),
        other => panic!("unexpected frame: {other:?}"),
    }

    let snapshot = MaintenanceStatusSnapshot {
        enabled: true,
        operation: Some(MaintenanceOperationStatus {
            operation_id: "10042".to_owned(),
            kind: MaintenanceKind::KernelUpdate,
            state: MaintenanceOperationState::Running,
            accepted_at_unix_ms: Some(1_765_773_600_000),
            updated_at_unix_ms: Some(1_765_773_605_000),
            message: Some("downloading signed artifact".to_owned()),
            target_version: Some("0.1.0".to_owned()),
            current_version: Some("0.0.3".to_owned()),
        }),
        recent_operations: Vec::new(),
    };
    let resp = QueryResponse::MaintenanceStatus(snapshot.clone());
    let wire_resp = serde_json::to_value(&resp).unwrap();
    assert_eq!(wire_resp["maintenance.status"]["enabled"], true);
    assert_eq!(
        wire_resp["maintenance.status"]["operation"]["state"],
        "running"
    );
    let decoded_resp: QueryResponse = serde_json::from_value(wire_resp).unwrap();
    assert_eq!(decoded_resp, resp);

    let ack = MaintenanceNotifyAck {
        operation_id: "10042".to_owned(),
        kind: MaintenanceKind::KernelUpdate,
        state: MaintenanceOperationState::Accepted,
        deduplicated: false,
        accepted_at_unix_ms: Some(1_765_773_600_000),
        updated_at_unix_ms: Some(1_765_773_600_000),
        message: None,
    };
    let ack_val = serde_json::to_value(&ack).unwrap();
    assert_eq!(ack_val["state"], "accepted");
    assert_eq!(ack_val["deduplicated"], false);
}
