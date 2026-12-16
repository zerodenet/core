use zero_api::{
    parse_maintenance_operation_id, validate_json_no_duplicate_keys,
    validate_maintenance_operation_id, CommandRequest, CommandResponse, ControlRequest,
    MaintenanceKind, MaintenanceNotifyAck, MaintenanceNotifyCommand, MaintenanceOperationState,
    MaintenanceStatusQuery, MaintenanceStatusSnapshot, Permission, QueryRequest, QueryResponse,
    MAINTENANCE_NOTIFY_CAPABILITY,
};

#[test]
fn maintenance_capability_and_wire_names_match_frozen_contract() {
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

    assert!(!MaintenanceOperationState::Accepted.allows_successor());
    assert!(!MaintenanceOperationState::Running.allows_successor());
    assert!(MaintenanceOperationState::Succeeded.allows_successor());
    assert!(MaintenanceOperationState::RolledBack.allows_successor());
    assert!(MaintenanceOperationState::Failed.allows_successor());
    assert!(!MaintenanceOperationState::RollbackFailed.allows_successor());

    assert!(!MaintenanceOperationState::Accepted.is_valid_executor_receipt_state());
    assert!(MaintenanceOperationState::Running.is_valid_executor_receipt_state());
    assert!(MaintenanceOperationState::Succeeded.is_valid_executor_receipt_state());
    assert!(MaintenanceOperationState::RolledBack.is_valid_executor_receipt_state());
    assert!(MaintenanceOperationState::Failed.is_valid_executor_receipt_state());
    assert!(MaintenanceOperationState::RollbackFailed.is_valid_executor_receipt_state());
}

#[test]
fn maintenance_operation_id_validation_enforces_u64_positive_canonical_decimal() {
    for (valid, expected) in [
        ("1", 1u64),
        ("42", 42u64),
        ("10042", 10042u64),
        ("18446744073709551615", u64::MAX),
    ] {
        assert_eq!(
            parse_maintenance_operation_id(valid).expect("valid operation_id"),
            expected
        );
        assert!(validate_maintenance_operation_id(valid).is_ok());
    }
    for invalid in [
        "",
        "0",
        "00",
        "01",
        "042",
        "000123",
        "18446744073709551616",
        "999999999999999999999999",
        "+1",
        "-1",
        " 1",
        "1 ",
        "12a",
        "12.3",
        "../1",
        "0x10",
    ] {
        assert!(
            validate_maintenance_operation_id(invalid).is_err(),
            "expected invalid operation_id to fail: {invalid}"
        );
    }
}

#[test]
fn maintenance_notify_command_wire_format_rejects_extra_fields_and_non_strings() {
    let cmd = CommandRequest::MaintenanceNotify(MaintenanceNotifyCommand {
        operation_id: "42".to_owned(),
        kind: MaintenanceKind::KernelUpdate,
    });
    assert_eq!(cmd.required_permission(), Permission::Admin);

    let encoded = serde_json::to_value(&cmd).unwrap();
    assert_eq!(
        encoded,
        serde_json::json!({
            "method": "maintenance.notify",
            "params": {
                "operation_id": "42",
                "kind": "kernel_update"
            }
        })
    );
    let decoded: CommandRequest = serde_json::from_value(encoded).unwrap();
    assert_eq!(decoded, cmd);

    // Numeric operation_id must be rejected.
    let numeric = serde_json::json!({
        "method": "maintenance.notify",
        "params": {
            "operation_id": 42,
            "kind": "kernel_update"
        }
    });
    assert!(serde_json::from_value::<CommandRequest>(numeric).is_err());

    // Unknown kind must be rejected.
    let arbitrary = serde_json::json!({
        "method": "maintenance.notify",
        "params": {
            "operation_id": "42",
            "kind": "exec_shell"
        }
    });
    assert!(serde_json::from_value::<CommandRequest>(arbitrary).is_err());

    // Extra fields must be rejected strictly by the frozen v1 contract.
    let extra = serde_json::json!({
        "method": "maintenance.notify",
        "params": {
            "operation_id": "42",
            "kind": "kernel_update",
            "url": "https://example.com/binary"
        }
    });
    assert!(serde_json::from_value::<CommandRequest>(extra).is_err());
}

#[test]
fn maintenance_status_and_ack_match_frozen_wire_structure() {
    let req = QueryRequest::MaintenanceStatus(MaintenanceStatusQuery {
        operation_id: "42".to_owned(),
    });
    assert_eq!(req.required_permission(), Permission::Admin);
    let wire_req = serde_json::to_value(&req).unwrap();
    assert_eq!(
        wire_req,
        serde_json::json!({
            "maintenance.status": {
                "operation_id": "42"
            }
        })
    );
    let decoded_req: QueryRequest = serde_json::from_value(wire_req).unwrap();
    assert_eq!(decoded_req, req);

    // Missing operation_id or extra field must be rejected.
    assert!(serde_json::from_value::<ControlRequest>(serde_json::json!({
        "type": "query",
        "id": 3,
        "request": { "maintenance.status": {} }
    }))
    .is_err());
    assert!(serde_json::from_value::<ControlRequest>(serde_json::json!({
        "type": "query",
        "id": 3,
        "request": { "maintenance.status": { "operation_id": "42", "extra": 1 } }
    }))
    .is_err());
    assert!(serde_json::from_value::<ControlRequest>(serde_json::json!({
        "type": "query",
        "id": 3,
        "request": {
            "maintenance.status": { "operation_id": "42" },
            "health": {}
        }
    }))
    .is_err());

    // Exact frozen query response structure (no `enabled` or `operation` wrapper).
    let snapshot = MaintenanceStatusSnapshot {
        operation_id: "42".to_owned(),
        kind: MaintenanceKind::KernelUpdate,
        state: MaintenanceOperationState::Running,
    };
    let resp = QueryResponse::MaintenanceStatus(snapshot.clone());
    let wire_resp = serde_json::to_value(&resp).unwrap();
    assert_eq!(
        wire_resp,
        serde_json::json!({
            "maintenance.status": {
                "operation_id": "42",
                "kind": "kernel_update",
                "state": "running"
            }
        })
    );
    let decoded_resp: QueryResponse = serde_json::from_value(wire_resp).unwrap();
    assert_eq!(decoded_resp, resp);

    // Exact frozen notify ACK structure (`duplicate`, not `deduplicated`).
    let ack = MaintenanceNotifyAck {
        operation_id: "42".to_owned(),
        kind: MaintenanceKind::KernelUpdate,
        state: MaintenanceOperationState::Accepted,
        duplicate: false,
    };
    let cmd_resp = CommandResponse {
        accepted: true,
        result: Some(serde_json::to_value(&ack).unwrap()),
    };
    let wire_cmd_resp = serde_json::to_value(&cmd_resp).unwrap();
    assert_eq!(
        wire_cmd_resp,
        serde_json::json!({
            "accepted": true,
            "result": {
                "operation_id": "42",
                "kind": "kernel_update",
                "state": "accepted",
                "duplicate": false
            }
        })
    );
}

#[test]
fn strict_json_validator_rejects_duplicate_keys_including_unicode_escapes() {
    assert!(validate_json_no_duplicate_keys(
        r#"{"type":"command","id":2,"method":"maintenance.notify","params":{"operation_id":"42","kind":"kernel_update"}}"#
    )
    .is_ok());

    assert!(validate_json_no_duplicate_keys(
        r#"{"operation_id":"42","operation_id":"43","kind":"kernel_update"}"#
    )
    .is_err());

    assert!(validate_json_no_duplicate_keys(
        r#"{"operation_id":"42","\u006fperation_id":"43","kind":"kernel_update"}"#
    )
    .is_err());

    assert!(validate_json_no_duplicate_keys(
        r#"{"type":"command","id":2,"method":"maintenance.notify","params":{"operation_id":"42","kind":"kernel_update","kind":"kernel_update"}}"#
    )
    .is_err());
}
