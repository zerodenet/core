//! Real-runtime regression tests for:
//! - P1: Live rollback impairment (`failed` / `unconfirmed`) surviving repeated
//!   subsequent invalid config rejections (`not_needed`), port-conflict partial
//!   rollbacks, and unrelated control operations, and clearing ONLY upon real
//!   confirmed recovery or a subsequent successful full config apply.
//! - P2: Real config-apply error paths sanitizing camelCase keys (`privateKey`,
//!   `authKey`), multi-field `Cookie`/`Set-Cookie` headers, IPv6 URLs, and
//!   nested/escaped config blobs identically across normal and streaming
//!   `health` and `diagnostics` queries.

use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use zero_api::{
    CommandRequest, CommandService, ConfigApplyCommand, ConfigRollbackStatus,
    ConfigValidateCommand, DiagnosticsDnsCacheCommand, HealthSnapshot, QueryRequest, QueryResponse,
    QueryService, StatsResetCommand,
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
    assert_eq!(
        diag.get("pending_cleanup")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        health.pending_cleanup
    );
    assert_eq!(
        diag.get("degraded_reasons")
            .cloned()
            .unwrap_or_else(|| serde_json::json!([])),
        serde_json::json!(health.degraded_reasons)
    );
    assert_eq!(
        diag.get("last_config_apply").cloned(),
        health
            .last_config_apply
            .as_ref()
            .map(|apply| serde_json::to_value(apply).unwrap())
    );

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

struct ImpairmentTestReconciler {
    fail_validate: AtomicBool,
    validate_error: Mutex<String>,
    fail_candidate_reconcile: AtomicBool,
    candidate_error: Mutex<String>,
    fail_retire_candidate: AtomicBool,
    fail_rollback_reconcile: AtomicBool,
    fail_committed: AtomicBool,
}

impl ImpairmentTestReconciler {
    fn new() -> Self {
        Self {
            fail_validate: AtomicBool::new(false),
            validate_error: Mutex::new("injected validation failure".to_owned()),
            fail_candidate_reconcile: AtomicBool::new(false),
            candidate_error: Mutex::new("injected candidate reconcile failure".to_owned()),
            fail_retire_candidate: AtomicBool::new(false),
            fail_rollback_reconcile: AtomicBool::new(false),
            fail_committed: AtomicBool::new(false),
        }
    }
}

#[async_trait::async_trait]
impl ConfigApplyReconciler for ImpairmentTestReconciler {
    fn validate(&self, _current: &RuntimeConfig, _candidate: &RuntimeConfig) -> Result<(), String> {
        if self.fail_validate.load(Ordering::Acquire) {
            return Err(self.validate_error.lock().unwrap().clone());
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
            return Err(self.candidate_error.lock().unwrap().clone());
        }
        if cidr == "198.18.0.0/24" && self.fail_rollback_reconcile.load(Ordering::Acquire) {
            return Err("injected rollback reconcile failure".to_owned());
        }
        Ok(ConfigReconcileResult::default())
    }

    async fn retire_candidate(&self, _target: Arc<RuntimeConfig>) -> Result<(), String> {
        if self.fail_retire_candidate.load(Ordering::Acquire) {
            return Err("injected unconfirmed candidate retirement".to_owned());
        }
        Ok(())
    }

    async fn committed(&self, _target: Arc<RuntimeConfig>) -> Result<(), String> {
        if self.fail_committed.load(Ordering::Acquire) {
            return Err("injected unconfirmed application finalization".to_owned());
        }
        Ok(())
    }
}

#[tokio::test]
async fn rollback_failed_survives_repeated_invalid_configs_unrelated_ops_and_recovers_only_on_real_recovery(
) {
    let reserved_a = crate::socket_fixture::tcp_udp();
    let port_a = reserved_a.0.local_addr().unwrap().port();
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();

    let proxy = Proxy::new(config("198.18.0.0/24", port_a)).expect("build proxy");
    let reconciler = Arc::new(ImpairmentTestReconciler::new());
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone())
        .with_config_apply_reconciler(reconciler.clone());
    drop(reserved_a);
    let running = proxy.spawn();

    let mut ready = proxy.orchestration_ready.subscribe();
    while !*ready.borrow() {
        ready.changed().await.unwrap();
    }
    let baseline = query_health_and_verify_stream_parity(&handle);
    assert!(baseline.healthy);
    assert_eq!(baseline.config_generation, Some(1));
    let core_id = baseline.core_instance_id.clone();

    // 1. Trigger candidate reconcile failure + rollback reconcile failure -> `failed`.
    reconciler
        .fail_candidate_reconcile
        .store(true, Ordering::Release);
    reconciler
        .fail_rollback_reconcile
        .store(true, Ordering::Release);
    assert!(handle
        .apply_runtime_config_and_wait(config("198.19.0.0/24", port_a), Duration::from_secs(5))
        .await
        .is_err());

    let failed = query_health_and_verify_stream_parity(&handle);
    assert_eq!(failed.core_instance_id, core_id);
    assert_eq!(failed.config_generation, Some(1));
    assert!(!failed.healthy);
    assert_eq!(failed.forwarding_ready, Some(false));
    assert_eq!(failed.degraded_reasons, vec!["config_rollback_failed"]);
    let failed_apply = failed.last_config_apply.unwrap();
    assert!(!failed_apply.succeeded);
    assert_eq!(failed_apply.stage.as_deref(), Some("rollback"));
    assert_eq!(
        failed_apply.rollback_status,
        Some(ConfigRollbackStatus::Failed)
    );
    assert!(!failed_apply.retryable);

    // 2. Submit repeated invalid configs (malformed JSON + schema invalid + reconciler validate)
    //    WITHOUT performing recovery. Live rollback fault MUST remain intact and retryable=false.
    for invalid_payload in [
        serde_json::json!({"inbounds": "not-an-array"}),
        serde_json::json!({"inbounds": [{"tag": "bad", "listen": {"address": "invalid-ip", "port": 0}}]}),
    ] {
        let cmd = CommandRequest::ConfigApplyRuntime(ConfigApplyCommand {
            config: invalid_payload,
        });
        assert!(handle.execute_acknowledged(cmd).await.is_err());

        let after_invalid = query_health_and_verify_stream_parity(&handle);
        assert_eq!(after_invalid.core_instance_id, core_id);
        assert_eq!(after_invalid.config_generation, Some(1));
        assert!(
            !after_invalid.healthy,
            "invalid config must not clear rollback failure: {after_invalid:?}"
        );
        assert_eq!(after_invalid.forwarding_ready, Some(false));
        assert_eq!(
            after_invalid.degraded_reasons,
            vec!["config_rollback_failed"]
        );
        let apply = after_invalid.last_config_apply.unwrap();
        assert!(!apply.succeeded);
        assert_eq!(apply.stage.as_deref(), Some("prepare"));
        assert_eq!(apply.rollback_status, Some(ConfigRollbackStatus::NotNeeded));
        assert!(
            !apply.retryable,
            "retryable must remain false while rollback fault is active"
        );
    }

    // 3. Reconciler pre-validate rejection must also preserve the live rollback fault.
    reconciler.fail_validate.store(true, Ordering::Release);
    assert!(handle
        .apply_runtime_config_and_wait(config("198.19.0.0/24", port_a), Duration::from_secs(5))
        .await
        .is_err());
    reconciler.fail_validate.store(false, Ordering::Release);
    let after_validate = query_health_and_verify_stream_parity(&handle);
    assert!(!after_validate.healthy);
    assert_eq!(after_validate.forwarding_ready, Some(false));
    assert_eq!(
        after_validate.degraded_reasons,
        vec!["config_rollback_failed"]
    );
    assert!(!after_validate.last_config_apply.unwrap().retryable);

    // 4. Port-conflict reload (proxy-only partial rollback; broken reconciler never restored)
    //    must NOT clear the active rollback failure.
    assert!(handle
        .apply_runtime_config_and_wait(
            config("198.19.0.0/24", occupied_port),
            Duration::from_secs(5),
        )
        .await
        .is_err());
    let after_port_conflict = query_health_and_verify_stream_parity(&handle);
    assert!(!after_port_conflict.healthy);
    assert_eq!(after_port_conflict.forwarding_ready, Some(false));
    assert_eq!(
        after_port_conflict.degraded_reasons,
        vec!["config_rollback_failed"]
    );
    assert!(!after_port_conflict.last_config_apply.unwrap().retryable);

    // 5. Unrelated operations (validate, stats.reset, dns cache query) must NOT clear fault.
    let _ = handle.execute(CommandRequest::ConfigValidate(ConfigValidateCommand {
        config: serde_json::json!({"route": {"final": {"type": "direct"}}}),
    }));
    let _ = handle
        .execute_acknowledged(CommandRequest::StatsReset(StatsResetCommand {
            expected_core_instance_id: core_id.clone(),
            targets: Vec::new(),
            operation_id: None,
        }))
        .await;
    let dns_handle = handle.clone();
    let _ = tokio::task::spawn_blocking(move || {
        dns_handle.execute(CommandRequest::DiagnosticsDnsCache(
            DiagnosticsDnsCacheCommand::default(),
        ))
    })
    .await;
    let after_unrelated = query_health_and_verify_stream_parity(&handle);
    assert!(!after_unrelated.healthy);
    assert_eq!(after_unrelated.forwarding_ready, Some(false));
    assert_eq!(
        after_unrelated.degraded_reasons,
        vec!["config_rollback_failed"]
    );

    // 6. Real resource recovery via confirmed full rollback (both proxy and application
    //    reconciler genuinely restore gen 1) clears the rollback impairment.
    reconciler
        .fail_rollback_reconcile
        .store(false, Ordering::Release);
    assert!(handle
        .apply_runtime_config_and_wait(config("198.19.0.0/24", port_a), Duration::from_secs(5))
        .await
        .is_err());
    let after_real_restore = query_health_and_verify_stream_parity(&handle);
    assert!(after_real_restore.healthy);
    assert_eq!(after_real_restore.forwarding_ready, Some(true));
    assert!(after_real_restore.degraded_reasons.is_empty());
    let restore_apply = after_real_restore.last_config_apply.unwrap();
    assert!(!restore_apply.succeeded);
    assert_eq!(
        restore_apply.rollback_status,
        Some(ConfigRollbackStatus::Restored)
    );
    assert!(restore_apply.retryable);

    // 7. Re-inject rollback failure, reject an invalid config, then recover via a
    //    subsequent successful full config apply.
    reconciler
        .fail_rollback_reconcile
        .store(true, Ordering::Release);
    assert!(handle
        .apply_runtime_config_and_wait(config("198.19.0.0/24", port_a), Duration::from_secs(5))
        .await
        .is_err());
    assert!(handle
        .execute_acknowledged(CommandRequest::ConfigApplyRuntime(ConfigApplyCommand {
            config: serde_json::json!({"inbounds": "broken"}),
        }))
        .await
        .is_err());
    let still_failed = query_health_and_verify_stream_parity(&handle);
    assert!(!still_failed.healthy);
    assert_eq!(
        still_failed.degraded_reasons,
        vec!["config_rollback_failed"]
    );

    reconciler
        .fail_candidate_reconcile
        .store(false, Ordering::Release);
    reconciler
        .fail_rollback_reconcile
        .store(false, Ordering::Release);
    handle
        .apply_runtime_config_and_wait(config("198.19.0.0/24", port_a), Duration::from_secs(5))
        .await
        .expect("subsequent valid apply must recover");
    let recovered = query_health_and_verify_stream_parity(&handle);
    assert!(recovered.healthy);
    assert_eq!(recovered.forwarding_ready, Some(true));
    assert!(recovered.degraded_reasons.is_empty());
    assert!(!recovered.pending_cleanup);
    assert!(recovered.config_generation.unwrap() > 1);
    let ok_apply = recovered.last_config_apply.unwrap();
    assert!(ok_apply.succeeded);
    assert_eq!(ok_apply.stage.as_deref(), Some("complete"));
    assert_eq!(ok_apply.rollback_status, None);
    assert_eq!(ok_apply.error, None);
    assert!(ok_apply.retryable);

    drop(occupied);
    running.shutdown().await.expect("shutdown proxy");
}

#[tokio::test]
async fn rollback_unconfirmed_survives_repeated_invalid_configs_and_clears_on_valid_apply() {
    let reserved = crate::socket_fixture::tcp_udp();
    let port = reserved.0.local_addr().unwrap().port();
    let proxy = Proxy::new(config("198.18.0.0/24", port)).expect("build proxy");
    let reconciler = Arc::new(ImpairmentTestReconciler::new());
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone())
        .with_config_apply_reconciler(reconciler.clone());
    drop(reserved);
    let running = proxy.spawn();

    let mut ready = proxy.orchestration_ready.subscribe();
    while !*ready.borrow() {
        ready.changed().await.unwrap();
    }

    // Part 1: Unconfirmed post-commit finalization (`committed` fails) ->
    // `rollback_status=unconfirmed`, `pending_cleanup=true`, `healthy=false`.
    reconciler.fail_committed.store(true, Ordering::Release);
    assert!(handle
        .apply_runtime_config_and_wait(config("198.19.0.0/24", port), Duration::from_secs(5))
        .await
        .is_err());

    let unconfirmed = query_health_and_verify_stream_parity(&handle);
    assert!(!unconfirmed.healthy);
    assert_eq!(unconfirmed.forwarding_ready, Some(false));
    assert!(unconfirmed.pending_cleanup);
    assert!(unconfirmed
        .degraded_reasons
        .iter()
        .any(|r| r == "config_rollback_unconfirmed"));
    assert!(unconfirmed
        .degraded_reasons
        .iter()
        .any(|r| r == "pending_resource_cleanup"));
    let apply = unconfirmed.last_config_apply.unwrap();
    assert_eq!(
        apply.rollback_status,
        Some(ConfigRollbackStatus::Unconfirmed)
    );
    assert!(!apply.retryable);

    // Repeated invalid configs + unrelated ops must NOT clear `unconfirmed` or `pending_cleanup`.
    for bad in [
        serde_json::json!({"inbounds": 12345}),
        serde_json::json!({"outbounds": "bad"}),
    ] {
        assert!(handle
            .execute_acknowledged(CommandRequest::ConfigApplyRuntime(ConfigApplyCommand {
                config: bad,
            }))
            .await
            .is_err());
        let after = query_health_and_verify_stream_parity(&handle);
        assert!(!after.healthy);
        assert_eq!(after.forwarding_ready, Some(false));
        assert!(after.pending_cleanup);
        assert!(after
            .degraded_reasons
            .iter()
            .any(|r| r == "config_rollback_unconfirmed"));
        let bad_apply = after.last_config_apply.unwrap();
        assert_eq!(bad_apply.stage.as_deref(), Some("prepare"));
        assert_eq!(
            bad_apply.rollback_status,
            Some(ConfigRollbackStatus::NotNeeded)
        );
        assert!(!bad_apply.retryable);
    }

    let _ = handle.execute(CommandRequest::ConfigValidate(ConfigValidateCommand {
        config: serde_json::json!({"route": {"final": {"type": "direct"}}}),
    }));
    let still_unconfirmed = query_health_and_verify_stream_parity(&handle);
    assert!(!still_unconfirmed.healthy);
    assert!(still_unconfirmed.pending_cleanup);
    assert!(still_unconfirmed
        .degraded_reasons
        .iter()
        .any(|r| r == "config_rollback_unconfirmed"));

    // Once blocker clears and a valid config applies end-to-end, live state recovers cleanly.
    reconciler.fail_committed.store(false, Ordering::Release);
    handle
        .apply_runtime_config_and_wait(config("198.18.0.0/24", port), Duration::from_secs(5))
        .await
        .expect("valid apply recovers from unconfirmed state");
    let recovered = query_health_and_verify_stream_parity(&handle);
    assert!(recovered.healthy);
    assert_eq!(recovered.forwarding_ready, Some(true));
    assert!(!recovered.pending_cleanup);
    assert!(recovered.degraded_reasons.is_empty());
    let ok = recovered.last_config_apply.unwrap();
    assert!(ok.succeeded);
    assert_eq!(ok.stage.as_deref(), Some("complete"));
    assert_eq!(ok.rollback_status, None);
    assert!(ok.retryable);

    // Part 2: Unconfirmed candidate retirement (`retire_candidate` fails) also
    // survives repeated invalid config rejections without ever falsely recovering.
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
    assert!(handle
        .execute_acknowledged(CommandRequest::ConfigApplyRuntime(ConfigApplyCommand {
            config: serde_json::json!({"inbounds": "still-invalid"}),
        }))
        .await
        .is_err());
    let blocked = query_health_and_verify_stream_parity(&handle);
    assert!(!blocked.healthy);
    assert_eq!(blocked.forwarding_ready, Some(false));
    assert!(blocked.pending_cleanup);
    assert!(blocked
        .degraded_reasons
        .iter()
        .any(|r| r == "config_rollback_unconfirmed"));
    let blocked_apply = blocked.last_config_apply.unwrap();
    assert_eq!(blocked_apply.stage.as_deref(), Some("prepare"));
    assert_eq!(
        blocked_apply.rollback_status,
        Some(ConfigRollbackStatus::NotNeeded)
    );
    assert!(!blocked_apply.retryable);

    running.shutdown().await.expect("shutdown proxy");
}

#[tokio::test]
async fn real_config_apply_errors_sanitize_camelcase_cookies_ipv6_urls_and_nested_configs() {
    let reserved = crate::socket_fixture::tcp_udp();
    let port = reserved.0.local_addr().unwrap().port();
    let proxy = Proxy::new(config("198.18.0.0/24", port)).expect("build proxy");
    let reconciler = Arc::new(ImpairmentTestReconciler::new());
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone())
        .with_config_apply_reconciler(reconciler.clone());
    drop(reserved);
    let running = proxy.spawn();

    let mut ready = proxy.orchestration_ready.subscribe();
    while !*ready.borrow() {
        ready.changed().await.unwrap();
    }

    // 1. Validate rejection carrying camelCase keys + multi-field Cookie + IPv6 URL.
    *reconciler.validate_error.lock().unwrap() = concat!(
        "validation failed: privateKey=\"WG_PRIV_CAMEL_REAL\", authKey=tskey-camel-real-9, ",
        "Cookie: session=sess_real_1; csrf=csrf_real_2; sid=sid_real_3; ",
        "upstream https://admin:ipv6Pass@[2001:db8::1]:8443/sub/secret?token=v6tok#node"
    )
    .to_owned();
    reconciler.fail_validate.store(true, Ordering::Release);
    assert!(handle
        .apply_runtime_config_and_wait(config("198.19.0.0/24", port), Duration::from_secs(5))
        .await
        .is_err());
    reconciler.fail_validate.store(false, Ordering::Release);

    let after_val = query_health_and_verify_stream_parity(&handle);
    let val_err = after_val
        .last_config_apply
        .unwrap()
        .error
        .expect("sanitized validate error");
    for secret in [
        "WG_PRIV_CAMEL_REAL",
        "tskey-camel-real-9",
        "sess_real_1",
        "csrf_real_2",
        "sid_real_3",
        "ipv6Pass",
        "v6tok",
    ] {
        assert!(!val_err.contains(secret), "leaked {secret} in {val_err}");
    }
    assert!(val_err.contains("validation failed"), "{val_err}");
    assert!(
        val_err.contains("https://[2001:db8::1]:8443/[REDACTED]"),
        "{val_err}"
    );

    // 2. Reconcile failure carrying nested JSON & escaped secrets.
    *reconciler.candidate_error.lock().unwrap() = r#"sync failed: {"wireguard":{"privateKey":"nested_wg_real","presharedKey":"nested_psk_real"}}; Set-Cookie: auth_sid=cookie_real_99; Path=/; HttpOnly"#
        .to_owned();
    reconciler
        .fail_candidate_reconcile
        .store(true, Ordering::Release);
    assert!(handle
        .apply_runtime_config_and_wait(config("198.19.0.0/24", port), Duration::from_secs(5))
        .await
        .is_err());
    let after_rec = query_health_and_verify_stream_parity(&handle);
    let rec_err = after_rec
        .last_config_apply
        .unwrap()
        .error
        .expect("sanitized reconcile error");
    for secret in ["nested_wg_real", "nested_psk_real", "cookie_real_99"] {
        assert!(!rec_err.contains(secret), "leaked {secret} in {rec_err}");
    }
    assert!(rec_err.contains("[REDACTED_CONFIG]"), "{rec_err}");

    // 3. Real RuntimeConfig::parse rejection carrying IPv6 URL & camelCase secrets.
    let bad_parse = CommandRequest::ConfigApplyRuntime(ConfigApplyCommand {
        config: serde_json::json!({
            "inbounds": [{
                "tag": "bad-in",
                "listen": {
                    "address": "https://u_parse:p_parse@[2001:db8::9]:8443/sub?authKey=parse_auth_99",
                    "port": 1080
                },
                "protocol": { "type": "socks5" }
            }],
            "route": { "final": { "type": "direct" } }
        }),
    });
    assert!(handle.execute_acknowledged(bad_parse).await.is_err());
    let after_parse = query_health_and_verify_stream_parity(&handle);
    let parse_err = after_parse
        .last_config_apply
        .unwrap()
        .error
        .expect("sanitized parse error");
    for secret in ["u_parse", "p_parse", "parse_auth_99"] {
        assert!(
            !parse_err.contains(secret),
            "leaked {secret} in {parse_err}"
        );
    }

    // 4. Multi-space Authorization schemes through real validate path and control_link.last_error.
    *reconciler.validate_error.lock().unwrap() =
        "auth check failed: Authorization: Bearer  real_bearer_ms_77; Basic\t dXNlcjpwYXNz_ms; bind [::1]:8443 refused"
            .to_owned();
    reconciler.fail_validate.store(true, Ordering::Release);
    assert!(handle
        .apply_runtime_config_and_wait(config("198.19.0.0/24", port), Duration::from_secs(5))
        .await
        .is_err());
    reconciler.fail_validate.store(false, Ordering::Release);
    let after_auth = query_health_and_verify_stream_parity(&handle);
    let auth_err = after_auth
        .last_config_apply
        .unwrap()
        .error
        .expect("sanitized auth error");
    for secret in ["real_bearer_ms_77", "dXNlcjpwYXNz_ms"] {
        assert!(!auth_err.contains(secret), "leaked {secret} in {auth_err}");
    }
    assert!(auth_err.contains("Bearer [REDACTED]"), "{auth_err}");
    assert!(auth_err.contains("Basic [REDACTED]"), "{auth_err}");
    assert!(auth_err.contains("bind [::1]:8443 refused"), "{auth_err}");

    proxy.engine().set_control_link_status_provider(|| {
        Some(zero_api::ControlLinkStatus {
            phase: zero_api::ControlLinkPhase::Backoff,
            last_error: Some(
                "dial https://ctrl:ctrlPass@[2001:db8::2]:443/ws?token=cltok failed: Authorization: Bearer  cl_bearer_88; Cookie: sid=cl_sid_1; csrf=cl_csrf_2"
                    .to_owned(),
            ),
            ..Default::default()
        })
    });
    let with_link = query_health_and_verify_stream_parity(&handle);
    let link_err = with_link
        .control_link
        .expect("control_link")
        .last_error
        .expect("sanitized control_link.last_error");
    for secret in ["ctrlPass", "cltok", "cl_bearer_88", "cl_sid_1", "cl_csrf_2"] {
        assert!(!link_err.contains(secret), "leaked {secret} in {link_err}");
    }
    assert!(
        link_err.contains("https://[2001:db8::2]:443/[REDACTED]"),
        "{link_err}"
    );
    proxy.engine().clear_control_link_status_provider();

    running.shutdown().await.expect("shutdown proxy");
}

async fn exercise_impairment_noise_and_assert(
    handle: &ProxyHandle,
    core_id: &str,
    expected_gen: u64,
    expected_reason: &str,
    expected_pending_cleanup: bool,
    occupied_port: u16,
) {
    // Repeated invalid configs (prepare / not_needed).
    for invalid_payload in [
        serde_json::json!({"inbounds": "not-an-array"}),
        serde_json::json!({"inbounds": [{"tag": "bad", "listen": {"address": "not-an-ip", "port": 0}}]}),
    ] {
        assert!(handle
            .execute_acknowledged(CommandRequest::ConfigApplyRuntime(ConfigApplyCommand {
                config: invalid_payload,
            }))
            .await
            .is_err());
        let snap = query_health_and_verify_stream_parity(handle);
        assert_eq!(snap.core_instance_id, core_id);
        assert_eq!(snap.config_generation, Some(expected_gen));
        assert!(!snap.healthy);
        assert_eq!(snap.forwarding_ready, Some(false));
        assert_eq!(snap.pending_cleanup, expected_pending_cleanup);
        assert!(
            snap.degraded_reasons.iter().any(|r| r == expected_reason),
            "expected {expected_reason} in {:?}",
            snap.degraded_reasons
        );
        let apply = snap.last_config_apply.unwrap();
        assert!(!apply.succeeded);
        assert_eq!(apply.stage.as_deref(), Some("prepare"));
        assert_eq!(apply.rollback_status, Some(ConfigRollbackStatus::NotNeeded));
        assert!(!apply.retryable);
    }

    // Partial recovery (port-conflict proxy-only rollback; reconciler not restored).
    assert!(handle
        .apply_runtime_config_and_wait(
            config("198.19.0.0/24", occupied_port),
            Duration::from_secs(5),
        )
        .await
        .is_err());
    let snap = query_health_and_verify_stream_parity(handle);
    assert_eq!(snap.core_instance_id, core_id);
    assert_eq!(snap.config_generation, Some(expected_gen));
    assert!(!snap.healthy);
    assert_eq!(snap.forwarding_ready, Some(false));
    assert_eq!(snap.pending_cleanup, expected_pending_cleanup);
    assert!(snap.degraded_reasons.iter().any(|r| r == expected_reason));
    assert!(!snap.last_config_apply.unwrap().retryable);

    // Unrelated control operations and read queries.
    let _ = handle.execute(CommandRequest::ConfigValidate(ConfigValidateCommand {
        config: serde_json::json!({"route": {"final": {"type": "direct"}}}),
    }));
    let _ = handle
        .execute_acknowledged(CommandRequest::StatsReset(StatsResetCommand {
            expected_core_instance_id: core_id.to_owned(),
            targets: Vec::new(),
            operation_id: None,
        }))
        .await;
    let dns_handle = handle.clone();
    let _ = tokio::task::spawn_blocking(move || {
        dns_handle.execute(CommandRequest::DiagnosticsDnsCache(
            DiagnosticsDnsCacheCommand::default(),
        ))
    })
    .await;
    let _ = handle.query(QueryRequest::Runtime(Default::default()));
    let _ = handle.query(QueryRequest::Stats(Default::default()));

    let snap = query_health_and_verify_stream_parity(handle);
    assert_eq!(snap.core_instance_id, core_id);
    assert_eq!(snap.config_generation, Some(expected_gen));
    assert!(!snap.healthy);
    assert_eq!(snap.forwarding_ready, Some(false));
    assert_eq!(snap.pending_cleanup, expected_pending_cleanup);
    assert!(snap.degraded_reasons.iter().any(|r| r == expected_reason));
}

#[tokio::test]
async fn three_consecutive_rollback_impairment_rounds_preserve_fault_and_recover_cleanly() {
    let reserved = crate::socket_fixture::tcp_udp();
    let port = reserved.0.local_addr().unwrap().port();
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();

    let proxy = Proxy::new(config("198.18.0.0/24", port)).expect("build proxy");
    let reconciler = Arc::new(ImpairmentTestReconciler::new());
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone())
        .with_config_apply_reconciler(reconciler.clone());
    drop(reserved);
    let running = proxy.spawn();

    let mut ready = proxy.orchestration_ready.subscribe();
    while !*ready.borrow() {
        ready.changed().await.unwrap();
    }
    let baseline = query_health_and_verify_stream_parity(&handle);
    assert!(baseline.healthy);
    assert_eq!(baseline.forwarding_ready, Some(true));
    assert_eq!(baseline.config_generation, Some(1));
    let core_id = baseline.core_instance_id.clone();

    // Round 1: rollback `failed` (candidate + rollback reconcile both fail).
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
    let r1 = query_health_and_verify_stream_parity(&handle);
    assert_eq!(r1.core_instance_id, core_id);
    assert_eq!(r1.config_generation, Some(1));
    assert!(!r1.healthy);
    assert_eq!(r1.forwarding_ready, Some(false));
    assert!(!r1.pending_cleanup);
    assert_eq!(r1.degraded_reasons, vec!["config_rollback_failed"]);
    let r1_apply = r1.last_config_apply.unwrap();
    assert_eq!(r1_apply.rollback_status, Some(ConfigRollbackStatus::Failed));
    assert!(!r1_apply.retryable);
    exercise_impairment_noise_and_assert(
        &handle,
        &core_id,
        1,
        "config_rollback_failed",
        false,
        occupied_port,
    )
    .await;

    // Round 2: rollback `unconfirmed` (post-commit finalization fails; generation advances 1 -> 2).
    reconciler
        .fail_candidate_reconcile
        .store(false, Ordering::Release);
    reconciler
        .fail_rollback_reconcile
        .store(false, Ordering::Release);
    reconciler.fail_committed.store(true, Ordering::Release);
    assert!(handle
        .apply_runtime_config_and_wait(config("198.19.0.0/24", port), Duration::from_secs(5))
        .await
        .is_err());
    let r2 = query_health_and_verify_stream_parity(&handle);
    assert_eq!(r2.core_instance_id, core_id);
    assert_eq!(r2.config_generation, Some(2));
    assert!(!r2.healthy);
    assert_eq!(r2.forwarding_ready, Some(false));
    assert!(r2.pending_cleanup);
    assert!(r2
        .degraded_reasons
        .iter()
        .any(|r| r == "config_rollback_unconfirmed"));
    let r2_apply = r2.last_config_apply.unwrap();
    assert_eq!(
        r2_apply.rollback_status,
        Some(ConfigRollbackStatus::Unconfirmed)
    );
    assert!(!r2_apply.retryable);
    exercise_impairment_noise_and_assert(
        &handle,
        &core_id,
        2,
        "config_rollback_unconfirmed",
        true,
        occupied_port,
    )
    .await;

    // Round 3: rollback `unconfirmed` again (post-commit finalization fails; generation 2 -> 3).
    assert!(handle
        .apply_runtime_config_and_wait(config("198.18.0.0/24", port), Duration::from_secs(5))
        .await
        .is_err());
    let r3 = query_health_and_verify_stream_parity(&handle);
    assert_eq!(r3.core_instance_id, core_id);
    assert_eq!(r3.config_generation, Some(3));
    assert!(!r3.healthy);
    assert_eq!(r3.forwarding_ready, Some(false));
    assert!(r3.pending_cleanup);
    assert!(r3
        .degraded_reasons
        .iter()
        .any(|r| r == "config_rollback_unconfirmed"));
    let r3_apply = r3.last_config_apply.unwrap();
    assert_eq!(
        r3_apply.rollback_status,
        Some(ConfigRollbackStatus::Unconfirmed)
    );
    assert!(!r3_apply.retryable);
    exercise_impairment_noise_and_assert(
        &handle,
        &core_id,
        3,
        "config_rollback_unconfirmed",
        true,
        occupied_port,
    )
    .await;

    // Full recovery via subsequent valid apply clears all live impairment (generation 3 -> 4).
    reconciler.fail_committed.store(false, Ordering::Release);
    handle
        .apply_runtime_config_and_wait(config("198.19.0.0/24", port), Duration::from_secs(5))
        .await
        .expect("valid apply recovers after three consecutive impairment rounds");
    let recovered = query_health_and_verify_stream_parity(&handle);
    assert_eq!(recovered.core_instance_id, core_id);
    assert_eq!(recovered.config_generation, Some(4));
    assert!(recovered.healthy);
    assert_eq!(recovered.forwarding_ready, Some(true));
    assert!(!recovered.pending_cleanup);
    assert!(recovered.degraded_reasons.is_empty());
    let ok = recovered.last_config_apply.unwrap();
    assert!(ok.succeeded);
    assert_eq!(ok.stage.as_deref(), Some("complete"));
    assert_eq!(ok.rollback_status, None);
    assert_eq!(ok.error, None);
    assert!(ok.retryable);

    drop(occupied);
    running.shutdown().await.expect("shutdown proxy");
}
