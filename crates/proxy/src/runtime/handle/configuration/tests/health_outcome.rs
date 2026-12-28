//! Real end-to-end configuration transaction regression tests covering
//! Scenarios A-F: application reconcile failure, port conflict, prepare
//! rejection, persistence failure, rollback failure/unconfirmed cleanup,
//! waiter timeout, credential sanitization, and subsequent recovery.

use super::owned::paused;
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::net::TcpStream;
use zero_api::{
    CommandRequest, CommandService, ConfigApplyCommand, ConfigRollbackStatus, HealthSnapshot,
    QueryRequest, QueryResponse, QueryService,
};
use zero_runtime::configuration::{ControlBudget, ControlBudgetLimits, ControlCharge};

fn query_health_and_verify_stream_parity(handle: &ProxyHandle) -> HealthSnapshot {
    let QueryResponse::Health(health) = handle
        .query(QueryRequest::Health(Default::default()))
        .expect("health query")
    else {
        panic!("expected Health response");
    };
    let QueryResponse::Diagnostics(diag) = handle
        .query(QueryRequest::Diagnostics(Default::default()))
        .expect("diagnostics query")
    else {
        panic!("expected Diagnostics response");
    };
    assert_eq!(diag["healthy"], health.healthy);
    assert_eq!(diag["process_alive"], true);
    assert_eq!(diag["forwarding_ready"], health.forwarding_ready.unwrap());

    let book = ControlBudget::new(ControlBudgetLimits::from_runtime(&Default::default()));
    let mut workspace = book.reserve(ControlCharge::ResponseBytes(0)).unwrap();
    let stream_health = handle.control_health_query(&mut workspace).unwrap();
    assert_eq!(
        serde_json::to_value(stream_health.body()).unwrap(),
        serde_json::to_value(&health).unwrap()
    );
    drop(stream_health);
    drop(workspace);
    assert_eq!(book.usage().response_bytes, 0);

    let mut workspace = book.reserve(ControlCharge::ResponseBytes(0)).unwrap();
    let stream_diag = handle.control_diagnostics_query(&mut workspace).unwrap();
    crate::diagnostics_fixture::assert_parity(
        serde_json::to_value(stream_diag.body()).unwrap(),
        diag,
    );
    drop(stream_diag);
    drop(workspace);
    assert_eq!(book.usage().response_bytes, 0);

    health
}

struct ConfigurableReconciler {
    fail_validate: AtomicBool,
    fail_candidate_reconcile: AtomicBool,
    fail_retire_candidate: AtomicBool,
    fail_rollback_reconcile: AtomicBool,
}

impl ConfigurableReconciler {
    fn new() -> Self {
        Self {
            fail_validate: AtomicBool::new(false),
            fail_candidate_reconcile: AtomicBool::new(false),
            fail_retire_candidate: AtomicBool::new(false),
            fail_rollback_reconcile: AtomicBool::new(false),
        }
    }
}

#[async_trait::async_trait]
impl ConfigApplyReconciler for ConfigurableReconciler {
    fn validate(&self, _current: &RuntimeConfig, _candidate: &RuntimeConfig) -> Result<(), String> {
        if self.fail_validate.load(Ordering::Acquire) {
            return Err(
                "rejected webhook https://admin:superSecret@panel.example.com/hook?token=tok_val_1"
                    .to_owned(),
            );
        }
        Ok(())
    }

    async fn reconcile(&self, target: Arc<RuntimeConfig>) -> Result<ConfigReconcileResult, String> {
        let cidr = target
            .runtime
            .dns
            .as_ref()
            .and_then(|dns| dns.fake_ip())
            .map(|fake_ip| fake_ip.cidr)
            .unwrap_or("");
        if cidr == "198.19.0.0/24" && self.fail_candidate_reconcile.load(Ordering::Acquire) {
            return Err(
                "webhook sync failed for https://alice:s3cr3t@panel.example.com/sub?token=tok_xyz; Authorization: Bearer eyJsecret"
                    .to_owned(),
            );
        }
        if cidr == "198.18.0.0/24" && self.fail_rollback_reconcile.load(Ordering::Acquire) {
            return Err("injected rollback application reconcile failure".to_owned());
        }
        Ok(ConfigReconcileResult::default())
    }

    async fn retire_candidate(&self, _target: Arc<RuntimeConfig>) -> Result<(), String> {
        if self.fail_retire_candidate.load(Ordering::Acquire) {
            return Err("injected unconfirmed application retirement".to_owned());
        }
        Ok(())
    }
}

#[tokio::test]
async fn application_reconcile_failure_records_restored_failure_without_degrading_live_health() {
    let reserved = crate::socket_fixture::tcp_udp();
    let port = reserved.0.local_addr().unwrap().port();
    let proxy = Proxy::new(config("198.18.0.0/24", port)).expect("build proxy");
    let reconciler = Arc::new(ConfigurableReconciler::new());
    reconciler
        .fail_candidate_reconcile
        .store(true, Ordering::Release);
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone())
        .with_config_apply_reconciler(reconciler.clone());
    drop(reserved);
    let running = proxy.spawn();

    // Wait for initial listener to come up cleanly (Scenario A).
    let mut ready = proxy.orchestration_ready.subscribe();
    while !*ready.borrow() {
        ready.changed().await.unwrap();
    }
    let initial = query_health_and_verify_stream_parity(&handle);
    assert!(initial.healthy);
    assert_eq!(initial.process_alive, Some(true));
    assert_eq!(initial.forwarding_ready, Some(true));
    assert!(initial.degraded_reasons.is_empty());
    assert!(initial.last_config_apply.is_none());

    // Issue #1 + Scenario B: application service reconciliation fails; internal
    // compensation restores proxy & listeners, and MUST NOT overwrite
    // last_config_apply with succeeded=true!
    let err = handle
        .apply_config_and_wait(config("198.19.0.0/24", port), Duration::from_secs(5))
        .await
        .expect_err("application reconcile failure must fail apply");
    assert!(
        err.contains("application service reconciliation failed"),
        "{err}"
    );
    assert!(
        err.contains("restored last-known-good configuration"),
        "{err}"
    );

    // Original listener is restored and accepts real TCP connections.
    let conn = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("restored listener must accept connections");
    drop(conn);

    let after_fail = query_health_and_verify_stream_parity(&handle);
    assert_eq!(after_fail.process_alive, Some(true));
    assert_eq!(after_fail.forwarding_ready, Some(true));
    assert!(after_fail.healthy, "restored runtime must stay healthy");
    assert!(
        after_fail.degraded_reasons.is_empty(),
        "recovered config failure must not linger in degraded_reasons: {:?}",
        after_fail.degraded_reasons
    );
    let apply = after_fail
        .last_config_apply
        .expect("last_config_apply recorded");
    assert!(!apply.succeeded, "failed apply must not report succeeded");
    assert_eq!(apply.stage.as_deref(), Some("reconcile"));
    assert_eq!(apply.rollback_status, Some(ConfigRollbackStatus::Restored));
    assert!(apply.retryable);
    let summary = apply.error.as_deref().expect("sanitized error summary");
    assert!(
        summary.contains("application service reconciliation failed"),
        "{summary}"
    );
    for secret in ["alice", "s3cr3t", "tok_xyz", "eyJsecret"] {
        assert!(!summary.contains(secret), "leaked {secret} in {summary}");
    }

    // Scenario F: Subsequent valid apply succeeds and clears prior error.
    reconciler
        .fail_candidate_reconcile
        .store(false, Ordering::Release);
    handle
        .apply_config_and_wait(config("198.19.0.0/24", port), Duration::from_secs(5))
        .await
        .expect("subsequent valid apply must succeed");
    let after_ok = query_health_and_verify_stream_parity(&handle);
    assert!(after_ok.healthy);
    assert_eq!(after_ok.forwarding_ready, Some(true));
    let ok_apply = after_ok.last_config_apply.expect("complete apply snapshot");
    assert!(ok_apply.succeeded);
    assert_eq!(ok_apply.stage.as_deref(), Some("complete"));
    assert_eq!(ok_apply.rollback_status, None);
    assert_eq!(ok_apply.error, None);

    running.shutdown().await.expect("shutdown proxy");
}

#[tokio::test]
async fn port_conflict_and_prepare_rejection_preserve_healthy_runtime_and_record_rollback_status() {
    let reserved_a = crate::socket_fixture::tcp_udp();
    let port_a = reserved_a.0.local_addr().unwrap().port();
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port_b = occupied.local_addr().unwrap().port();

    let proxy = Proxy::new(config("198.18.0.0/24", port_a)).expect("build proxy");
    let reconciler = Arc::new(ConfigurableReconciler::new());
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone())
        .with_config_apply_reconciler(reconciler.clone());
    drop(reserved_a);
    let running = proxy.spawn();

    let mut ready = proxy.orchestration_ready.subscribe();
    while !*ready.borrow() {
        ready.changed().await.unwrap();
    }

    // Scenario C: Prepare-stage rejection via CommandService::execute_acknowledged
    // (malformed config JSON).
    let invalid_cmd = CommandRequest::ConfigApplyRuntime(ConfigApplyCommand {
        config: serde_json::json!({"inbounds": "not-an-array"}),
    });
    assert!(handle.execute_acknowledged(invalid_cmd).await.is_err());
    let after_parse_err = query_health_and_verify_stream_parity(&handle);
    assert!(after_parse_err.healthy);
    assert_eq!(after_parse_err.forwarding_ready, Some(true));
    assert!(after_parse_err.degraded_reasons.is_empty());
    let parse_apply = after_parse_err.last_config_apply.unwrap();
    assert!(!parse_apply.succeeded);
    assert_eq!(parse_apply.stage.as_deref(), Some("prepare"));
    assert_eq!(
        parse_apply.rollback_status,
        Some(ConfigRollbackStatus::NotNeeded)
    );
    assert!(parse_apply.retryable);

    // Scenario C2: Reconciler pre-validation rejection with secret sanitization.
    reconciler.fail_validate.store(true, Ordering::Release);
    assert!(handle
        .apply_runtime_config_and_wait(config("198.19.0.0/24", port_a), Duration::from_secs(5))
        .await
        .is_err());
    let after_validate = query_health_and_verify_stream_parity(&handle);
    assert!(after_validate.healthy);
    assert_eq!(after_validate.forwarding_ready, Some(true));
    let validate_apply = after_validate.last_config_apply.unwrap();
    assert!(!validate_apply.succeeded);
    assert_eq!(validate_apply.stage.as_deref(), Some("prepare"));
    assert_eq!(
        validate_apply.rollback_status,
        Some(ConfigRollbackStatus::NotNeeded)
    );
    assert!(validate_apply.retryable);
    let validate_err = validate_apply.error.as_deref().unwrap();
    assert!(!validate_err.contains("superSecret"), "{validate_err}");
    assert!(!validate_err.contains("tok_val_1"), "{validate_err}");
    reconciler.fail_validate.store(false, Ordering::Release);

    // Issue #2 + Scenario B: Real occupied port conflict during reload.
    let conflict_err = handle
        .apply_config_and_wait(config("198.19.0.0/24", port_b), Duration::from_secs(5))
        .await
        .expect_err("occupied port must fail reload");
    assert!(!conflict_err.is_empty());

    // Original listener on port_a remains up and accepts TCP connections.
    let conn = TcpStream::connect(("127.0.0.1", port_a))
        .await
        .expect("original listener on port_a must stay reachable");
    drop(conn);

    let after_conflict = query_health_and_verify_stream_parity(&handle);
    assert_eq!(after_conflict.process_alive, Some(true));
    assert_eq!(after_conflict.forwarding_ready, Some(true));
    assert!(after_conflict.healthy);
    assert!(after_conflict.degraded_reasons.is_empty());
    let conflict_apply = after_conflict.last_config_apply.unwrap();
    assert!(!conflict_apply.succeeded);
    assert!(
        matches!(
            conflict_apply.rollback_status,
            Some(ConfigRollbackStatus::Restored | ConfigRollbackStatus::NotNeeded)
        ),
        "{conflict_apply:?}"
    );
    assert!(conflict_apply.retryable);

    drop(occupied);
    running.shutdown().await.expect("shutdown proxy");
}

#[tokio::test]
async fn persistence_failure_and_rollback_failures_record_exact_status_and_retryability() {
    let reserved = crate::socket_fixture::tcp_udp();
    let port = reserved.0.local_addr().unwrap().port();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("zero.json");
    let previous = config("198.18.0.0/24", port);
    std::fs::write(&path, serde_json::to_vec_pretty(&previous).unwrap()).unwrap();
    let engine = zero_engine::Engine::new_with_config_path(previous, &path).unwrap();
    let proxy = Proxy::from_engine(engine).unwrap();
    let reconciler = Arc::new(ConfigurableReconciler::new());
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone())
        .with_config_apply_reconciler(reconciler.clone());
    drop(reserved);
    let running = proxy.spawn();

    // First verify persistence failure: replace the config file with a
    // directory so atomic persistence fails during commit_configuration.
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let persist_err = handle
        .apply_config_and_wait(config("198.19.0.0/24", port), Duration::from_secs(5))
        .await
        .expect_err("persisting onto a directory must fail");
    assert!(
        persist_err.contains("configuration persistence failed"),
        "{persist_err}"
    );
    let after_persist = query_health_and_verify_stream_parity(&handle);
    assert!(after_persist.healthy);
    assert_eq!(after_persist.forwarding_ready, Some(true));
    let persist_apply = after_persist.last_config_apply.unwrap();
    assert!(!persist_apply.succeeded);
    assert_eq!(persist_apply.stage.as_deref(), Some("reconcile"));
    assert_eq!(
        persist_apply.rollback_status,
        Some(ConfigRollbackStatus::Restored)
    );
    assert!(persist_apply.retryable);

    // Restore valid backing file for subsequent checks.
    std::fs::remove_dir(&path).unwrap();
    std::fs::write(
        &path,
        serde_json::to_vec_pretty(&config("198.18.0.0/24", port)).unwrap(),
    )
    .unwrap();

    // Scenario E1: Rollback reconcile itself fails -> rollback_status=failed,
    // retryable=false, healthy=false, forwarding_ready=false.
    reconciler
        .fail_candidate_reconcile
        .store(true, Ordering::Release);
    reconciler
        .fail_rollback_reconcile
        .store(true, Ordering::Release);
    assert!(handle
        .apply_runtime_config_and_wait(config("198.19.0.0/24", port), Duration::from_secs(5))
        .await
        .is_err());
    let after_rb_fail = query_health_and_verify_stream_parity(&handle);
    assert!(!after_rb_fail.healthy);
    assert_eq!(after_rb_fail.forwarding_ready, Some(false));
    assert!(
        after_rb_fail
            .degraded_reasons
            .iter()
            .any(|r| r == "config_rollback_failed"),
        "expected config_rollback_failed in {:?}",
        after_rb_fail.degraded_reasons
    );
    let rb_fail_apply = after_rb_fail.last_config_apply.unwrap();
    assert!(!rb_fail_apply.succeeded);
    assert_eq!(rb_fail_apply.stage.as_deref(), Some("rollback"));
    assert_eq!(
        rb_fail_apply.rollback_status,
        Some(ConfigRollbackStatus::Failed)
    );
    assert!(!rb_fail_apply.retryable);

    // Scenario F: Once rollback failure clears, a subsequent valid apply
    // succeeds and clears the degraded state.
    reconciler
        .fail_candidate_reconcile
        .store(false, Ordering::Release);
    reconciler
        .fail_rollback_reconcile
        .store(false, Ordering::Release);
    handle
        .apply_config_and_wait(config("198.19.0.0/24", port), Duration::from_secs(5))
        .await
        .expect("valid apply must recover");
    let recovered = query_health_and_verify_stream_parity(&handle);
    assert!(recovered.healthy);
    assert_eq!(recovered.forwarding_ready, Some(true));
    assert!(recovered.degraded_reasons.is_empty());
    let ok_apply = recovered.last_config_apply.unwrap();
    assert!(ok_apply.succeeded);
    assert_eq!(ok_apply.stage.as_deref(), Some("complete"));
    assert_eq!(ok_apply.rollback_status, None);
    assert_eq!(ok_apply.error, None);

    // Scenario E2: Unconfirmed cleanup during recovery (`retire_candidate` fails)
    // blocks proxy reconstruction and reports rollback_status=unconfirmed,
    // retryable=false, healthy=false, forwarding_ready=false.
    reconciler
        .fail_candidate_reconcile
        .store(true, Ordering::Release);
    reconciler
        .fail_retire_candidate
        .store(true, Ordering::Release);
    assert!(handle
        .apply_runtime_config_and_wait(config("198.19.0.0/24", port), Duration::from_secs(5))
        .await
        .is_err());
    let after_unconfirmed = query_health_and_verify_stream_parity(&handle);
    assert!(!after_unconfirmed.healthy);
    assert_eq!(after_unconfirmed.forwarding_ready, Some(false));
    assert!(
        after_unconfirmed
            .degraded_reasons
            .iter()
            .any(|r| r == "config_rollback_unconfirmed"),
        "expected config_rollback_unconfirmed in {:?}",
        after_unconfirmed.degraded_reasons
    );
    let unconfirmed_apply = after_unconfirmed.last_config_apply.unwrap();
    assert!(!unconfirmed_apply.succeeded);
    assert_eq!(unconfirmed_apply.stage.as_deref(), Some("rollback"));
    assert_eq!(
        unconfirmed_apply.rollback_status,
        Some(ConfigRollbackStatus::Unconfirmed)
    );
    assert!(!unconfirmed_apply.retryable);

    running.shutdown().await.expect("shutdown proxy");
}

#[tokio::test]
async fn caller_timeout_does_not_fabricate_terminal_last_config_apply_before_transaction_finishes()
{
    let reserved = crate::socket_fixture::tcp_udp();
    let port = reserved.0.local_addr().unwrap().port();
    let proxy = Proxy::new(config("198.18.0.0/24", port)).unwrap();
    let reconciler = paused(false);
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone())
        .with_config_apply_reconciler(reconciler.clone());
    drop(reserved);
    let running = proxy.spawn();

    let caller_handle = handle.clone();
    let request = tokio::spawn(async move {
        caller_handle
            .apply_runtime_config_and_wait(
                config("198.19.0.0/24", port),
                Duration::from_millis(250),
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), reconciler.entered.notified())
        .await
        .unwrap();

    // Caller times out while the accepted transaction is still in-flight.
    let timeout_err = request.await.unwrap().unwrap_err();
    assert!(
        timeout_err.contains("configuration wait timed out"),
        "{timeout_err}"
    );
    // In-flight transaction must NOT have recorded a fabricated failure yet.
    let mid = query_health_and_verify_stream_parity(&handle);
    assert!(
        mid.last_config_apply.is_none(),
        "caller timeout must not fabricate terminal last_config_apply: {:?}",
        mid.last_config_apply
    );

    // Let the accepted transaction complete and verify true terminal state.
    reconciler.release.notify_one();
    tokio::time::timeout(Duration::from_secs(5), proxy.host.apply().wait_idle())
        .await
        .unwrap()
        .unwrap();
    let done = query_health_and_verify_stream_parity(&handle);
    assert!(done.healthy);
    let apply = done.last_config_apply.expect("terminal apply recorded");
    assert!(apply.succeeded);
    assert_eq!(apply.stage.as_deref(), Some("complete"));

    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn late_control_receipt_restores_live_retry_without_rewriting_history() {
    let proxy =
        Proxy::new(RuntimeConfig::parse(r#"{"route":{"final":{"type":"direct"}}}"#).unwrap())
            .unwrap();
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone());
    let book = proxy.application_control_budget();
    let old = book.prepare(book.limits()).unwrap();
    old.retire().unwrap();
    let current = book.prepare(book.limits()).unwrap();
    handle.record_config_apply_failure(
        &crate::runtime::ProxyReloadFailure::restored_with_live_pending_cleanup("session rejected"),
    );
    assert!(old.retire().is_err());
    let QueryResponse::Health(health) = handle
        .query(QueryRequest::Health(Default::default()))
        .unwrap()
    else {
        unreachable!()
    };
    assert!(health.pending_cleanup);
    assert_eq!(health.config_retryable_now, Some(false));
    assert_eq!(health.cleanup_waits.len(), 1);
    assert_eq!(health.cleanup_waits[0].source, "control_candidate");
    assert_eq!(health.cleanup_waits[0].generation, Some(2));
    current.retire().unwrap();
    let recovered = query_health_and_verify_stream_parity(&handle);
    assert!(recovered.healthy && !recovered.pending_cleanup);
    assert!(recovered.cleanup_waits.is_empty());
    assert_eq!(recovered.config_retryable_now, Some(true));
    assert_eq!(recovered.last_config_apply, health.last_config_apply);
    assert!(!recovered.last_config_apply.unwrap().succeeded);
}
