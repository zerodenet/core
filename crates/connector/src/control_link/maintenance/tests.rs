use std::fs::{self, OpenOptions};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fs2::FileExt;
use serde_json::json;
use zero_api::{
    ApiErrorCode, MaintenanceKind, MaintenanceNotifyCommand, MaintenanceOperationState,
    MaintenanceStatusQuery, Permission, QueryResponse,
};
use zero_config::ControlConnectScheme;
use zero_platform_tokio::contract::CancellationToken;

use super::{MaintenanceAuthority, SessionMaintenanceContext};

const TEST_URL: &str = "wss://panel.example.com/api/zero/control/ws";
const TEST_SOURCE_ID: &str = "node-lock-test";

#[cfg(unix)]
fn set_dir_0700(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[cfg(not(unix))]
fn set_dir_0700(_path: &Path) {}

#[cfg(unix)]
fn set_file_0600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[cfg(not(unix))]
fn set_file_0600(_path: &Path) {}

fn setup_bound_dir() -> (tempfile::TempDir, SessionMaintenanceContext) {
    let dir = tempfile::Builder::new()
        .prefix("zero-maint-unit-")
        .tempdir()
        .unwrap();
    set_dir_0700(dir.path());
    let binding_path = dir.path().join("binding.json");
    fs::write(
        &binding_path,
        json!({"url": TEST_URL, "source_id": TEST_SOURCE_ID}).to_string(),
    )
    .unwrap();
    set_file_0600(&binding_path);

    let authority = Arc::new(MaintenanceAuthority::new(dir.path().to_path_buf()).unwrap());
    let ctx = SessionMaintenanceContext::new(
        Some(authority),
        ControlConnectScheme::Wss,
        TEST_URL.to_owned(),
        Some(TEST_SOURCE_ID.to_owned()),
        true,
        false,
        None,
    );
    (dir, ctx)
}

fn lock_handoff_exclusively(dir: &Path) -> fs::File {
    let lock_path = dir.join("handoff.lock");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    set_file_0600(&lock_path);
    file.lock_exclusive().unwrap();
    file
}

#[tokio::test]
async fn lock_contention_timeout_never_produces_late_request_write() {
    let (dir, ctx) = setup_bound_dir();
    let held_lock = lock_handoff_exclusively(dir.path());

    let started = Instant::now();
    let err = ctx
        .execute_notify_with_timeout(
            MaintenanceNotifyCommand {
                operation_id: "42".to_owned(),
                kind: MaintenanceKind::KernelUpdate,
            },
            Duration::from_millis(120),
            CancellationToken::new(),
        )
        .await
        .expect_err("notify must time out while handoff.lock is held");
    assert_eq!(err.code, ApiErrorCode::Internal);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "timeout must return promptly without hanging"
    );

    // Release the lock and wait well past lock polling interval: the timed-out
    // request MUST NOT wake up and write request.json late!
    held_lock.unlock().unwrap();
    drop(held_lock);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !dir.path().join("request.json").exists(),
        "timed-out maintenance.notify must NEVER produce a late write to request.json"
    );

    // Subsequent retry now acquires the lock and succeeds cleanly as a first delivery.
    let ok = ctx
        .execute_notify_with_timeout(
            MaintenanceNotifyCommand {
                operation_id: "42".to_owned(),
                kind: MaintenanceKind::KernelUpdate,
            },
            Duration::from_secs(10),
            CancellationToken::new(),
        )
        .await
        .expect("retry after lock release must succeed");
    assert!(ok.accepted);
    assert_eq!(ok.result.as_ref().unwrap()["operation_id"], "42");
    assert_eq!(ok.result.as_ref().unwrap()["state"], "accepted");
    assert_eq!(ok.result.as_ref().unwrap()["duplicate"], false);
}

#[tokio::test]
async fn session_disconnect_cancels_lock_wait_without_late_write() {
    let (dir, ctx) = setup_bound_dir();
    let held_lock = lock_handoff_exclusively(dir.path());
    let session_cancel = CancellationToken::new();

    let ctx_clone = ctx.clone();
    let cancel_clone = session_cancel.clone();
    let handle = tokio::spawn(async move {
        ctx_clone
            .execute_notify_with_timeout(
                MaintenanceNotifyCommand {
                    operation_id: "42".to_owned(),
                    kind: MaintenanceKind::KernelUpdate,
                },
                Duration::from_secs(10),
                cancel_clone,
            )
            .await
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    let cancel_at = Instant::now();
    session_cancel.cancel();

    let err = handle
        .await
        .unwrap()
        .expect_err("disconnect must cancel lock wait");
    assert_eq!(err.code, ApiErrorCode::Internal);
    assert!(
        cancel_at.elapsed() < Duration::from_millis(500),
        "session disconnect must abort lock wait immediately"
    );

    held_lock.unlock().unwrap();
    drop(held_lock);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !dir.path().join("request.json").exists(),
        "disconnected maintenance.notify must NEVER write request.json after lock release"
    );
}

#[tokio::test]
async fn status_query_under_lock_contention_cancels_and_times_out_cleanly() {
    let (dir, ctx) = setup_bound_dir();
    let held_lock = lock_handoff_exclusively(dir.path());

    let err = ctx
        .execute_status_with_timeout(
            MaintenanceStatusQuery {
                operation_id: "42".to_owned(),
            },
            Duration::from_millis(100),
            CancellationToken::new(),
        )
        .await
        .expect_err("status query must time out under lock contention");
    assert_eq!(err.code, ApiErrorCode::Internal);

    held_lock.unlock().unwrap();
    drop(held_lock);
    tokio::time::sleep(Duration::from_millis(80)).await;

    let not_found = ctx
        .execute_status_with_timeout(
            MaintenanceStatusQuery {
                operation_id: "42".to_owned(),
            },
            Duration::from_secs(10),
            CancellationToken::new(),
        )
        .await
        .expect_err("empty directory returns not_found after lock release");
    assert_eq!(not_found.code, ApiErrorCode::NotFound);
}

#[tokio::test]
async fn rollback_failed_manual_recovery_and_executor_crash_semantics() {
    let (dir, ctx) = setup_bound_dir();

    // 1. Accept op 42.
    let ack = ctx
        .execute_notify_with_timeout(
            MaintenanceNotifyCommand {
                operation_id: "42".to_owned(),
                kind: MaintenanceKind::KernelUpdate,
            },
            Duration::from_secs(10),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(ack.result.unwrap()["duplicate"], false);

    // 2. Executor crashes while leaving receipt in `running`: successor 43 is blocked,
    //    duplicate retry of 42 returns `running, duplicate=true`.
    let receipt_path = dir.path().join("receipt.json");
    fs::write(
        &receipt_path,
        json!({"operation_id": "42", "kind": "kernel_update", "state": "running"}).to_string(),
    )
    .unwrap();
    set_file_0600(&receipt_path);

    let blocked = ctx
        .execute_notify_with_timeout(
            MaintenanceNotifyCommand {
                operation_id: "43".to_owned(),
                kind: MaintenanceKind::KernelUpdate,
            },
            Duration::from_secs(10),
            CancellationToken::new(),
        )
        .await
        .expect_err("running operation must block successor");
    assert_eq!(blocked.code, ApiErrorCode::Conflict);

    let retry = ctx
        .execute_notify_with_timeout(
            MaintenanceNotifyCommand {
                operation_id: "42".to_owned(),
                kind: MaintenanceKind::KernelUpdate,
            },
            Duration::from_secs(10),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(retry.result.as_ref().unwrap()["state"], "running");
    assert_eq!(retry.result.as_ref().unwrap()["duplicate"], true);

    // 3. Executor transitions 42 to `rollback_failed`: successor 43 MUST remain blocked.
    fs::write(
        &receipt_path,
        json!({"operation_id": "42", "kind": "kernel_update", "state": "rollback_failed"})
            .to_string(),
    )
    .unwrap();
    set_file_0600(&receipt_path);

    let rf_blocked = ctx
        .execute_notify_with_timeout(
            MaintenanceNotifyCommand {
                operation_id: "43".to_owned(),
                kind: MaintenanceKind::KernelUpdate,
            },
            Duration::from_secs(10),
            CancellationToken::new(),
        )
        .await
        .expect_err("rollback_failed must block successor until manual recovery");
    assert_eq!(rf_blocked.code, ApiErrorCode::Conflict);

    // 4. After host-side verified manual recovery, executor records `rolled_back`:
    //    status reads `rolled_back` and successor 43 is now accepted.
    fs::write(
        &receipt_path,
        json!({"operation_id": "42", "kind": "kernel_update", "state": "rolled_back"}).to_string(),
    )
    .unwrap();
    set_file_0600(&receipt_path);

    let status = ctx
        .execute_status_with_timeout(
            MaintenanceStatusQuery {
                operation_id: "42".to_owned(),
            },
            Duration::from_secs(10),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    match status {
        QueryResponse::MaintenanceStatus(snap) => {
            assert_eq!(snap.operation_id, "42");
            assert_eq!(snap.state, MaintenanceOperationState::RolledBack);
        }
        other => panic!("unexpected status response: {other:?}"),
    }

    let next = ctx
        .execute_notify_with_timeout(
            MaintenanceNotifyCommand {
                operation_id: "43".to_owned(),
                kind: MaintenanceKind::KernelUpdate,
            },
            Duration::from_secs(10),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(next.result.as_ref().unwrap()["operation_id"], "43");
    assert_eq!(next.result.as_ref().unwrap()["state"], "accepted");
    assert_eq!(next.result.as_ref().unwrap()["duplicate"], false);
}

#[tokio::test]
async fn unauthenticated_reverse_session_is_read_only_and_cannot_access_maintenance() {
    let (dir, _) = setup_bound_dir();
    let authority = Arc::new(MaintenanceAuthority::new(dir.path().to_path_buf()).unwrap());
    let unauth = SessionMaintenanceContext::new(
        Some(authority),
        ControlConnectScheme::Wss,
        TEST_URL.to_owned(),
        Some(TEST_SOURCE_ID.to_owned()),
        false,
        false,
        None,
    );

    assert!(unauth.session_auth().allows(Permission::Read));
    assert!(!unauth.session_auth().allows(Permission::Control));
    assert!(!unauth.session_auth().allows(Permission::Config));
    assert!(!unauth.session_auth().allows(Permission::Admin));
    assert!(!unauth.is_session_authorized_for_capability());

    let notify_err = unauth
        .execute_notify_with_timeout(
            MaintenanceNotifyCommand {
                operation_id: "42".to_owned(),
                kind: MaintenanceKind::KernelUpdate,
            },
            Duration::from_secs(10),
            CancellationToken::new(),
        )
        .await
        .expect_err("unauthenticated session must be denied maintenance.notify");
    assert_eq!(notify_err.code, ApiErrorCode::PermissionDenied);

    let status_err = unauth
        .execute_status_with_timeout(
            MaintenanceStatusQuery {
                operation_id: "42".to_owned(),
            },
            Duration::from_secs(10),
            CancellationToken::new(),
        )
        .await
        .expect_err("unauthenticated session must be denied maintenance.status");
    assert_eq!(status_err.code, ApiErrorCode::PermissionDenied);
}

#[tokio::test]
async fn scoped_permissions_and_mtls_without_bearer_enforce_least_privilege() {
    let (dir, _) = setup_bound_dir();
    let authority = Arc::new(MaintenanceAuthority::new(dir.path().to_path_buf()).unwrap());

    // 1. Authenticated bearer session explicitly capped to Read + Control + Config (no Admin):
    //    cannot advertise or call maintenance even with --maintenance-dir and valid binding.json.
    let scoped = SessionMaintenanceContext::new(
        Some(authority.clone()),
        ControlConnectScheme::Wss,
        TEST_URL.to_owned(),
        Some(TEST_SOURCE_ID.to_owned()),
        true,
        false,
        Some(&[Permission::Read, Permission::Control, Permission::Config]),
    );
    assert!(scoped.session_auth().allows(Permission::Read));
    assert!(scoped.session_auth().allows(Permission::Control));
    assert!(scoped.session_auth().allows(Permission::Config));
    assert!(!scoped.session_auth().allows(Permission::Admin));
    assert!(!scoped.is_session_authorized_for_capability());

    let err = scoped
        .execute_notify_with_timeout(
            MaintenanceNotifyCommand {
                operation_id: "42".to_owned(),
                kind: MaintenanceKind::KernelUpdate,
            },
            Duration::from_secs(10),
            CancellationToken::new(),
        )
        .await
        .expect_err("non-admin scoped session must be denied maintenance.notify");
    assert_eq!(err.code, ApiErrorCode::PermissionDenied);

    // 2. mTLS-only session (no bearer token): receives full control permissions by default,
    //    but maintenance.notify.v1 still requires Connector Bearer auth per frozen v1 contract.
    let mtls_only = SessionMaintenanceContext::new(
        Some(authority.clone()),
        ControlConnectScheme::Wss,
        TEST_URL.to_owned(),
        Some(TEST_SOURCE_ID.to_owned()),
        false,
        true,
        None,
    );
    assert!(mtls_only.session_auth().allows(Permission::Admin));
    assert!(!mtls_only.is_session_authorized_for_capability());

    // 3. Unauthenticated session defensively strips Admin even if passed explicitly.
    let unauth_forced = SessionMaintenanceContext::new(
        Some(authority),
        ControlConnectScheme::Wss,
        TEST_URL.to_owned(),
        Some(TEST_SOURCE_ID.to_owned()),
        false,
        false,
        Some(&[Permission::Read, Permission::Admin]),
    );
    assert!(unauth_forced.session_auth().allows(Permission::Read));
    assert!(!unauth_forced.session_auth().allows(Permission::Admin));
}
