use crate::runtime::{Proxy, TunControl};

fn proxy() -> Proxy {
    Proxy::new(
        zero_config::RuntimeConfig::parse(r#"{"route":{"rules":[],"final":{"type":"direct"}}}"#)
            .unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn manual_recovery_requires_a_running_route_runtime() {
    assert!(proxy()
        .recover_tun()
        .await
        .unwrap_err()
        .to_string()
        .contains("automatic routes are not running"));
}

#[tokio::test]
async fn manual_recovery_waits_for_the_audit_and_returns_its_failure() {
    for outcome in [
        Ok(()),
        Err(std::io::Error::other(
            "physical default route is still unavailable",
        )),
    ] {
        let proxy = proxy();
        let (requests, mut receiver) = tokio::sync::mpsc::channel(1);
        let (shutdown, _) = tokio::sync::watch::channel(false);
        let (_done, done) = tokio::sync::oneshot::channel();
        *proxy.tun_control.lock().unwrap() = Some(TunControl {
            id: 7,
            shutdown,
            completion: super::super::completion::TunCompletion::new(done, None),
            #[cfg(feature = "raw-ip-runtime")]
            budget_recovery: None,
            route_recovery: Some(requests),
            protector_pin: None,
        });
        let recovery = proxy.recover_tun();
        tokio::pin!(recovery);
        let acknowledgement = tokio::select! {
            result = &mut recovery => panic!("returned before route audit: {result:?}"),
            request = receiver.recv() => request.unwrap(),
        };
        let expected = outcome.as_ref().map(|_| ()).map_err(|e| e.to_string());
        acknowledgement.send(outcome).unwrap();
        let result = recovery.await;
        match expected {
            Ok(()) => result.unwrap(),
            Err(message) => assert!(result.unwrap_err().to_string().contains(&message)),
        }
        assert_eq!(proxy.tun_control.lock().unwrap().as_ref().unwrap().id, 7);
    }
}

#[test]
fn successful_shutdown_releases_a_previously_fail_closed_egress() {
    let control = zero_platform_tokio::EgressInterfaceControl::default();
    control.replace_tunnel_addresses(["10.66.0.1".parse().unwrap()]);
    control.mark_unavailable_for(false, "old interface disappeared");
    let peer = "192.0.2.1:443".parse().unwrap();
    assert!(control.select_for_peer(peer).ensure_connectable().is_err());
    super::super::clear_egress_after_route_cleanup(&control, true);
    assert!(!control.select_for_peer(peer).tun_active());
    control.select_for_peer(peer).ensure_connectable().unwrap();
}

#[tokio::test]
async fn explicit_stop_interrupts_recovery_without_waiting_for_its_timeout() {
    let proxy = proxy();
    let (requests, mut receiver) = tokio::sync::mpsc::channel(1);
    let (shutdown, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let (done_tx, done) = tokio::sync::oneshot::channel();
    let (route_tx, route_done) = tokio::sync::oneshot::channel();
    let completion = super::super::completion::TunCompletion::new(done, Some(route_done));
    let (finish_main, main_finished) = tokio::sync::oneshot::channel();
    completion.install_main(tokio::spawn(async move {
        main_finished.await.unwrap();
        done_tx.send(()).unwrap();
        Ok(())
    }));
    let (finish_route, route_finished) = tokio::sync::oneshot::channel();
    completion.install_routes(tokio::spawn(async move {
        route_finished.await.unwrap();
        route_tx.send(Ok(())).unwrap();
        Ok(())
    }));
    *proxy.tun_control.lock().unwrap() = Some(TunControl {
        id: 7,
        shutdown,
        completion,
        #[cfg(feature = "raw-ip-runtime")]
        budget_recovery: None,
        route_recovery: Some(requests),
        protector_pin: None,
    });
    let recovering = proxy.clone();
    let recovery = tokio::spawn(async move { recovering.recover_tun().await });
    let acknowledgement = receiver.recv().await.unwrap();
    let stopping = proxy.clone();
    let stop = tokio::spawn(async move { stopping.stop_tun().await });
    tokio::time::timeout(std::time::Duration::from_secs(1), shutdown_rx.changed())
        .await
        .expect("stop must interrupt a pending recovery")
        .unwrap();
    drop(acknowledgement);
    finish_main.send(()).unwrap();
    finish_route.send(()).unwrap();
    stop.await.unwrap().unwrap();
    assert!(recovery.await.unwrap().is_err());
    assert!(proxy.tun_control.lock().unwrap().is_none());
}

#[cfg(feature = "raw-ip-runtime")]
#[tokio::test]
async fn ipc_stop_waits_for_tun_cleanup_without_waiting_for_outbound_recovery() {
    use std::time::Duration;
    use zero_api::{CommandRequest, CommandService, QueryRequest, QueryResponse, QueryService};

    let proxy = proxy();
    proxy.set_device_reconciliation_active(true);
    proxy.egress_interface.invalidate_network();
    let handle = crate::ProxyHandle::new(
        zero_engine::EngineHandle::new(proxy.engine().clone()),
        proxy.clone(),
    );
    let (shutdown, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let (_main_tx, main_done) = tokio::sync::oneshot::channel();
    let (route_tx, route_done) = tokio::sync::oneshot::channel();
    let (finish_routes, finish) = tokio::sync::oneshot::channel();
    let completion = super::super::completion::TunCompletion::new(main_done, Some(route_done));
    completion.install_routes(tokio::spawn(async move {
        finish.await.unwrap();
        route_tx.send(Ok(())).unwrap();
        Ok(())
    }));
    *proxy.tun_control.lock().unwrap() = Some(TunControl {
        id: 7,
        shutdown,
        completion,
        budget_recovery: None,
        route_recovery: None,
        protector_pin: None,
    });

    let stopped = handle.execute_acknowledged(CommandRequest::TunStop(zero_api::TunStopCommand {}));
    tokio::pin!(stopped);
    tokio::select! {
        result = &mut stopped => panic!("returned before route cleanup: {result:?}"),
        change = shutdown_rx.changed() => change.unwrap(),
    }
    finish_routes.send(()).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(2), stopped)
        .await
        .expect("stop must return with outbound recovery still pending")
        .unwrap();
    assert!(result.accepted);
    assert!(proxy.tun_control.lock().unwrap().is_none());

    let QueryResponse::TunStatus(status) = handle
        .query(QueryRequest::TunStatus(zero_api::TunStatusQuery))
        .unwrap()
    else {
        panic!("expected TUN status");
    };
    assert!(!status.running);
    assert_eq!(
        status.lifecycle_phase,
        Some(zero_api::TunLifecyclePhase::Stopped)
    );
    assert!(status.last_error.is_none());
    assert_eq!(status.reconciled_network_generation, Some(0));
    assert!(status.network_generation > 0);
    let request = QueryRequest::TunStatus(zero_api::TunStatusQuery);
    let ipc = serde_json::to_value(handle.control_proxy_query(&request).unwrap()).unwrap();
    assert_eq!(ipc["tun_status"], serde_json::to_value(status).unwrap());
}

#[test]
fn generation_logs_distinguish_notifications_from_changed_route_policy() {
    // Tracing callsite interest is process-wide. Preserve all assertions in an
    // isolated copy of this test instead of depending on parallel subscribers.
    const CHILD: &str = "ZERO_TEST_TUN_GENERATION_LOG_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "inbound::tun::tests::recovery::generation_logs_distinguish_notifications_from_changed_route_policy",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed; 0 failed"),
            "isolated logging assertions failed:\n{}\n{}",
            stdout,
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    use std::sync::{Arc, Mutex};
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let output = buffer.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .json()
        .with_writer(move || LogWriter(output.clone()))
        .finish();
    let control = zero_platform_tokio::EgressInterfaceControl::default();
    tracing::subscriber::with_default(subscriber, || {
        for (cause, changed) in [
            ("network_event", Some(false)),
            ("route_repair", Some(true)),
            ("tun_addresses_published", None),
        ] {
            let before = control.generation();
            control.invalidate_network();
            super::super::log_tun_generation_change(&control, before, cause, changed);
        }
        let unchanged = control.generation();
        super::super::log_tun_generation_change(&control, unchanged, "network_event", Some(false));
        assert_eq!(control.generation(), unchanged);
    });
    let bytes = buffer.lock().unwrap().clone();
    let text = String::from_utf8(bytes).unwrap();
    let events = text
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0]["fields"]["reconciliation_changed"], false);
    assert_eq!(events[1]["fields"]["reconciliation_changed"], true);
    assert!(events[2]["fields"].get("reconciliation_changed").is_none());
    for event in events {
        assert_eq!(
            event["fields"]["event_type"],
            "tun_network_generation_changed"
        );
    }
}

struct LogWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
impl std::io::Write for LogWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(all(feature = "udp-runtime", feature = "dns"))]
#[tokio::test]
async fn stopped_tun_with_unconfirmed_cleanup_reports_consistent_status_and_reaps_once_complete() {
    use zero_api::{QueryRequest, QueryResponse, QueryService, TunStatusQuery};
    use zero_engine::EngineHandle;

    let config = zero_config::RuntimeConfig::parse(
        r#"{
            "runtime": {
                "dns": {
                    "servers": { "global": { "type": "udp", "host": "1.1.1.1" } },
                    "default_server": "global",
                    "answer": { "type": "fake_ip" }
                }
            },
            "route": { "rules": [], "final": { "type": "direct" } }
        }"#,
    )
    .expect("parse fake-IP config");
    let proxy = Proxy::new(config).expect("build proxy");
    let handle = crate::ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone());

    // 1. Simulate a stopped TUN (`tun_info = None`, `shutdown = true`) whose
    //    resource cleanup failed confirmation (`resources_complete() == false`).
    let (shutdown, _) = tokio::sync::watch::channel(true);
    let (_done_tx, done) = tokio::sync::oneshot::channel();
    let (route_tx, route_done) = tokio::sync::oneshot::channel();
    route_tx
        .send(Err(
            "inbound carrier cleanup remains unconfirmed: 1 raw-IP child obligations".to_owned(),
        ))
        .unwrap();
    let completion = super::super::completion::TunCompletion::new(done, Some(route_done));
    completion.install_routes(tokio::spawn(async {
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "inbound carrier cleanup remains unconfirmed: 1 raw-IP child obligations",
        ))
    }));
    *proxy.tun_control.lock().unwrap() = Some(TunControl {
        id: 81,
        shutdown,
        completion,
        #[cfg(feature = "raw-ip-runtime")]
        budget_recovery: None,
        route_recovery: None,
        protector_pin: None,
    });

    let QueryResponse::TunStatus(status) = handle
        .query(QueryRequest::TunStatus(TunStatusQuery))
        .expect("query TUN status while cleanup is unconfirmed")
    else {
        panic!("expected TunStatus response");
    };
    assert!(!status.running);
    assert_eq!(
        status.lifecycle_phase,
        Some(zero_api::TunLifecyclePhase::Stopping)
    );
    assert_eq!(
        status.last_error.as_deref(),
        Some("previous TUN cleanup remains unconfirmed")
    );

    let unconfirmed_start = proxy
        .start_tun(
            super::super::TunInterfaceOptions {
                name: Some("zero-unconfirmed-test"),
                addr: "198.18.0.1/24",
                mask: "255.255.255.0",
                secondary_addr: None,
            },
            1500,
            "tun-test",
            super::super::TunRuntimeOptions {
                auto_route: false,
                include_cidrs: Vec::new(),
                exclude_cidrs: Vec::new(),
                dual_stack: false,
                strict_route: true,
                dns_hijack: true,
            },
        )
        .await
        .expect_err("unconfirmed prior TUN must block new start with a truthful error");
    let text = unconfirmed_start.to_string();
    assert!(
        text.contains("previous TUN cleanup remains unconfirmed")
            && !text.contains("TUN is already running"),
        "expected unconfirmed-cleanup error instead of already-running, got: {text}"
    );
    assert_eq!(
        proxy.tun_control.lock().unwrap().as_ref().map(|c| c.id),
        Some(81),
        "unconfirmed TunControl must remain retained"
    );

    // 2. Once the stopping TUN's resources confirm completion, `start_tun`
    //    reaps the retired `TunControl` and proceeds past the running check.
    let (shutdown_ok, _) = tokio::sync::watch::channel(true);
    let (_done_ok_tx, done_ok) = tokio::sync::oneshot::channel();
    let (route_ok_tx, route_ok_done) = tokio::sync::oneshot::channel();
    route_ok_tx.send(Ok(())).unwrap();
    let completion_ok = super::super::completion::TunCompletion::new(done_ok, Some(route_ok_done));
    completion_ok.install_routes(tokio::spawn(async { Ok(()) }));
    *proxy.tun_last_error.lock().unwrap() = Some("stale cleanup warning".to_owned());
    *proxy.tun_control.lock().unwrap() = Some(TunControl {
        id: 82,
        shutdown: shutdown_ok,
        completion: completion_ok,
        #[cfg(feature = "raw-ip-runtime")]
        budget_recovery: None,
        route_recovery: None,
        protector_pin: None,
    });

    let collision = proxy
        .start_tun(
            super::super::TunInterfaceOptions {
                name: Some("zero-reaped-test"),
                addr: "198.18.0.1/24",
                mask: "255.255.255.0",
                secondary_addr: None,
            },
            1500,
            "tun-test",
            super::super::TunRuntimeOptions {
                auto_route: false,
                include_cidrs: Vec::new(),
                exclude_cidrs: Vec::new(),
                dual_stack: false,
                strict_route: true,
                dns_hijack: true,
            },
        )
        .await
        .expect_err("after reaping completed control, Fake-IP collision check runs");
    assert!(
        collision.to_string().contains("overlaps TUN-owned address"),
        "expected Fake-IP validation error after reaping stopped control, got: {collision}"
    );
    assert!(proxy.tun_control.lock().unwrap().is_none());
    assert!(proxy.tun_last_error.lock().unwrap().is_none());
}

#[tokio::test]
async fn reconcile_configured_tun_waits_for_tun_operation_lock() {
    let config = zero_config::RuntimeConfig::parse(
        r#"{
            "outbounds": [{ "tag": "direct", "protocol": { "type": "direct" } }],
            "route": { "final": { "type": "direct" } }
        }"#,
    )
    .expect("parse config");
    let proxy = Proxy::new(config.clone()).expect("create proxy");
    let operation_guard = proxy.tun_operation_lock.lock().await;

    let proxy_for_task = proxy.clone();
    let config_for_task = std::sync::Arc::new(config);
    let mut reconcile_task = tokio::spawn(async move {
        proxy_for_task
            .reconcile_configured_tun_for_config(config_for_task)
            .await
    });

    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(80), &mut reconcile_task)
            .await
            .is_err(),
        "config-driven TUN reconcile must wait while tun_operation_lock is held"
    );

    drop(operation_guard);
    tokio::time::timeout(std::time::Duration::from_secs(2), reconcile_task)
        .await
        .expect("reconcile completes once tun_operation_lock is released")
        .expect("reconcile task did not panic")
        .expect("reconcile with no configured TUN succeeds cleanly");
}

#[tokio::test]
async fn recover_tun_preserves_permission_denied_error_kind_for_api_mapping() {
    use zero_api::{ApiErrorCode, CommandRequest, CommandService, TunRecoverCommand};
    let proxy = proxy();
    let handle = crate::ProxyHandle::new(
        zero_engine::EngineHandle::new(proxy.engine().clone()),
        proxy.clone(),
    );
    let (requests, mut receiver) = tokio::sync::mpsc::channel(1);
    let (shutdown, _) = tokio::sync::watch::channel(false);
    let (_done, done) = tokio::sync::oneshot::channel();
    *proxy.tun_control.lock().unwrap() = Some(TunControl {
        id: 91,
        shutdown,
        completion: super::super::completion::TunCompletion::new(done, None),
        #[cfg(feature = "raw-ip-runtime")]
        budget_recovery: None,
        route_recovery: Some(requests),
        protector_pin: None,
    });
    let task = tokio::spawn(async move {
        handle
            .execute_acknowledged(CommandRequest::TunRecover(TunRecoverCommand {}))
            .await
    });
    let reply = receiver.recv().await.unwrap();
    reply
        .send(Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "route table update requires elevation",
        )))
        .unwrap();
    let err = task
        .await
        .unwrap()
        .expect_err("permission denied must fail");
    assert_eq!(err.code, ApiErrorCode::InsufficientOsPrivilege);
}

#[cfg(feature = "udp-runtime")]
#[tokio::test]
async fn non_strict_start_tun_rejects_dns_hijack_without_dns_and_leaves_clean_state() {
    let proxy = proxy();
    let err = proxy
        .start_tun(
            super::super::TunInterfaceOptions {
                name: Some("zero-nonstrict-nodns"),
                addr: "10.66.0.1/24",
                mask: "255.255.255.0",
                secondary_addr: None,
            },
            1500,
            "tun-test",
            super::super::TunRuntimeOptions {
                auto_route: false,
                include_cidrs: Vec::new(),
                exclude_cidrs: Vec::new(),
                dual_stack: false,
                strict_route: false,
                dns_hijack: true,
            },
        )
        .await
        .expect_err("dns_hijack without configured DNS must fail even when strict_route=false");
    assert!(
        err.to_string()
            .contains("TUN DNS hijack requires a configured DNS server"),
        "{err}"
    );
    assert!(proxy.tun_control.lock().unwrap().is_none());
    assert!(proxy.tun_info.lock().unwrap().is_none());
    // Outbound egress must remain connectable (no stale tunnel_addresses published).
    let peer = "192.0.2.1:443".parse().unwrap();
    assert!(!proxy.egress_interface.select_for_peer(peer).tun_active());
    proxy
        .egress_interface
        .select_for_peer(peer)
        .ensure_connectable()
        .unwrap();
}
