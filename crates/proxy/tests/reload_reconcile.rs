use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use zero_api::{CommandRequest, CommandService, ConfigApplyCommand};
use zero_config::RuntimeConfig;
use zero_engine::EngineHandle;
use zero_proxy::{ConfigApplyReconciler, ConfigReconcileResult, Proxy, ProxyHandle};

struct RecordingReconciler {
    calls: Mutex<Vec<u16>>,
    fail_port: Option<u16>,
}

#[async_trait::async_trait]
impl ConfigApplyReconciler for RecordingReconciler {
    // This fixture owns only domain values/notifications, no native I/O or tasks.
    async fn retire_candidate(
        &self,
        _target: std::sync::Arc<zero_config::RuntimeConfig>,
    ) -> Result<(), String> {
        Ok(())
    }

    fn validate(&self, _current: &RuntimeConfig, _candidate: &RuntimeConfig) -> Result<(), String> {
        Ok(())
    }

    async fn reconcile(&self, target: Arc<RuntimeConfig>) -> Result<ConfigReconcileResult, String> {
        let port = target.inbounds[0].listen.port;
        self.calls.lock().unwrap().push(port);
        if self.fail_port == Some(port) {
            return Err("injected application service failure".to_owned());
        }
        Ok(ConfigReconcileResult {
            components: vec!["test-service".to_owned()],
        })
    }
}

fn config(port: u16) -> RuntimeConfig {
    RuntimeConfig::parse(&format!(
        r#"{{
            "inbounds":[{{
                "tag":"managed-in",
                "listen":{{"address":"127.0.0.1","port":{port}}},
                "protocol":{{"type":"direct"}}
            }}],
            "route":{{"rules":[],"final":{{"type":"direct"}}}}
        }}"#
    ))
    .unwrap()
}

async fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

async fn wait_for_connect(port: u16) {
    tokio::time::timeout(Duration::from_secs(2), async move {
        loop {
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("listener did not become reachable");
}

fn vless_config(port: u16, websocket: bool) -> RuntimeConfig {
    let ws = if websocket {
        r#", "ws":{"path":"/panel","headers":{}}"#
    } else {
        ""
    };
    RuntimeConfig::parse(&format!(
        r#"{{
            "inbounds":[{{
                "tag":"managed-vless",
                "listen":{{"address":"127.0.0.1","port":{port}}},
                "protocol":{{
                    "type":"vless",
                    "users":[{{"id":"11111111-1111-1111-1111-111111111111"}}]
                    {ws}
                }}
            }}],
            "outbounds":[{{"tag":"direct","protocol":{{"type":"direct"}}}}],
            "route":{{"rules":[],"final":{{"type":"direct"}}}}
        }}"#
    ))
    .unwrap()
}

#[tokio::test]
async fn acknowledged_reload_restarts_changed_same_tag_listener() {
    let old_port = free_port().await;
    let new_port = free_port().await;
    let proxy = Proxy::new(config(old_port)).unwrap();
    let engine = proxy.engine().clone();
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy.clone());
    let running = proxy.spawn();
    wait_for_connect(old_port).await;
    let before = engine.runtime_snapshot();

    handle
        .apply_config_and_wait(config(new_port), Duration::from_secs(5))
        .await
        .expect("listener reconcile acknowledgement");
    assert!(!engine.runtime_snapshot().same_committed_baseline(&before));
    wait_for_connect(new_port).await;
    assert!(TcpStream::connect(("127.0.0.1", old_port)).await.is_err());

    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn runtime_only_reload_does_not_replace_operator_config_file() {
    let old_port = free_port().await;
    let new_port = free_port().await;
    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("config.json");
    let original = config(old_port);
    std::fs::write(&config_path, serde_json::to_vec_pretty(&original).unwrap()).unwrap();
    let engine = zero_engine::Engine::new_with_config_path(original, &config_path).unwrap();
    let proxy = Proxy::from_engine(engine.clone()).unwrap();
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy.clone());
    let running = proxy.spawn();
    wait_for_connect(old_port).await;
    let before = engine.runtime_snapshot();

    handle
        .apply_runtime_config_and_wait(config(new_port), Duration::from_secs(5))
        .await
        .expect("runtime-only listener reconcile acknowledgement");

    assert!(!engine.runtime_snapshot().same_committed_baseline(&before));
    wait_for_connect(new_port).await;
    assert_eq!(engine.config().inbounds[0].listen.port, new_port);
    let persisted =
        zero_runtime::configuration::ConfigurationSource::load_document(&config_path).unwrap();
    assert_eq!(persisted.inbounds[0].listen.port, old_port);

    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn failed_runtime_only_reload_rolls_back_without_replacing_operator_config_file() {
    let old_port = free_port().await;
    let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();
    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("config.json");
    let original = config(old_port);
    std::fs::write(&config_path, serde_json::to_vec_pretty(&original).unwrap()).unwrap();
    let engine = zero_engine::Engine::new_with_config_path(original, &config_path).unwrap();
    let proxy = Proxy::from_engine(engine.clone()).unwrap();
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy.clone());
    let running = proxy.spawn();
    wait_for_connect(old_port).await;
    let before = engine.runtime_snapshot();

    handle
        .apply_runtime_config_and_wait(config(occupied_port), Duration::from_secs(5))
        .await
        .expect_err("occupied runtime-only listener must reject reload");

    assert!(engine.runtime_snapshot().same_committed_baseline(&before));
    assert_eq!(engine.config().inbounds[0].listen.port, old_port);
    let persisted =
        zero_runtime::configuration::ConfigurationSource::load_document(&config_path).unwrap();
    assert_eq!(persisted.inbounds[0].listen.port, old_port);
    wait_for_connect(old_port).await;

    drop(occupied);
    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn acknowledged_reload_rebinds_changed_transport_on_same_endpoint() {
    let port = free_port().await;
    let proxy = Proxy::new(vless_config(port, false)).unwrap();
    let engine = proxy.engine().clone();
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy.clone());
    let running = proxy.spawn();
    wait_for_connect(port).await;

    handle
        .apply_config_and_wait(vless_config(port, true), Duration::from_secs(5))
        .await
        .expect("same-endpoint listener reconcile acknowledgement");
    wait_for_connect(port).await;
    let zero_config::InboundProtocolConfig::Vless { ws, .. } =
        &engine.config().inbounds[0].protocol
    else {
        panic!("expected VLESS");
    };
    assert_eq!(ws.as_deref().unwrap().path, "/panel");

    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn failed_listener_rebind_restores_last_known_good_config() {
    let old_port = free_port().await;
    let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();
    let proxy = Proxy::new(config(old_port)).unwrap();
    let engine = proxy.engine().clone();
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy.clone());
    let running = proxy.spawn();
    wait_for_connect(old_port).await;
    let before = engine.runtime_snapshot();

    let error = handle
        .apply_config_and_wait(config(occupied_port), Duration::from_secs(5))
        .await
        .expect_err("occupied listener must reject acknowledged reload");
    assert!(!error.is_empty());
    assert!(engine.runtime_snapshot().same_committed_baseline(&before));
    assert_eq!(engine.config().inbounds[0].listen.port, old_port);
    wait_for_connect(old_port).await;

    drop(occupied);
    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn timed_out_reload_keeps_accepted_rollback_owned_until_the_next_public_ack() {
    let old_port = free_port().await;
    let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();
    let proxy = Proxy::new(config(old_port)).unwrap();
    let engine = proxy.engine().clone();
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy.clone());
    let running = proxy.spawn();
    wait_for_connect(old_port).await;

    let error = handle
        .apply_config_and_wait(config(occupied_port), Duration::from_millis(10))
        .await
        .expect_err("short apply timeout must fail and roll back");
    assert!(
        error.contains("configuration wait timed out; accepted work remains owned")
            || error.contains("restored last-known-good config"),
        "{error}"
    );
    // The short caller deadline is only an observation. This next public ACK
    // queues behind the same host apply lock, so it cannot overtake the first
    // operation's actual rejection/compensation and final ACK.
    assert!(handle
        .apply_runtime_config_if_current_with_principal_impact_and_wait(
            &config(old_port),
            config(old_port),
            vec![],
            vec![],
            Duration::from_secs(5),
        )
        .await
        .unwrap());
    assert_eq!(engine.config().inbounds[0].listen.port, old_port);
    wait_for_connect(old_port).await;

    drop(occupied);
    running.shutdown().await.unwrap();
}

#[cfg(feature = "vless")]
#[tokio::test]
async fn runtime_config_principal_impact_is_enforced_after_reconciliation() {
    let port = free_port().await;
    let initial = vless_principals_config(
        port,
        serde_json::json!([
            {
                "id": "11111111-1111-1111-1111-111111111111",
                "principal_key": "account:old"
            },
            {
                "id": "22222222-2222-2222-2222-222222222222",
                "principal_key": "account:keep"
            }
        ]),
        false,
    );
    let proxy = Proxy::new(initial).unwrap();
    let engine = proxy.engine().clone();
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy.clone());
    let running = proxy.spawn();
    wait_for_connect(port).await;

    let (old_tx, mut old_rx) = tokio::sync::mpsc::unbounded_channel();
    let _old_reg = engine.register_principal_cancellation("account:old", move |reason| {
        let _ = old_tx.send(reason);
    });
    let (keep_tx, mut keep_rx) = tokio::sync::mpsc::unbounded_channel();
    let _keep_reg = engine.register_principal_cancellation("account:keep", move |reason| {
        let _ = keep_tx.send(reason);
    });

    // Removing `account:old` closes it via internal semantic diff even without
    // caller hints; `account:keep` remains untouched.
    let updated = vless_principals_config(
        port,
        serde_json::json!([{
            "id": "22222222-2222-2222-2222-222222222222",
            "principal_key": "account:keep"
        }]),
        false,
    );
    handle
        .apply_runtime_config_with_principal_impact_and_wait(
            updated,
            Vec::new(),
            Vec::new(),
            Duration::from_secs(5),
        )
        .await
        .expect("acknowledged user apply");
    assert_eq!(old_rx.recv().await.as_deref(), Some("principal_disabled"));
    assert!(keep_rx.try_recv().is_err());

    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn stale_runtime_overlay_cannot_overwrite_a_newer_local_config_apply() {
    let original_port = free_port().await;
    let local_port = free_port().await;
    let proxy = Proxy::new(config(original_port)).unwrap();
    let engine = proxy.engine().clone();
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy.clone());
    let running = proxy.spawn();
    wait_for_connect(original_port).await;

    let connector_snapshot = (*engine.config()).clone();
    handle
        .apply_config_and_wait(config(local_port), Duration::from_secs(5))
        .await
        .expect("local config apply");
    wait_for_connect(local_port).await;

    let applied = handle
        .apply_runtime_config_if_current_with_principal_impact_and_wait(
            &connector_snapshot,
            connector_snapshot.clone(),
            Vec::new(),
            Vec::new(),
            Duration::from_secs(5),
        )
        .await
        .expect("conditional connector apply");
    assert!(!applied, "stale runtime overlay must be rejected");
    assert_eq!(engine.config().inbounds[0].listen.port, local_port);
    wait_for_connect(local_port).await;

    running.shutdown().await.unwrap();
}

#[cfg(feature = "vless")]
#[tokio::test]
async fn failed_runtime_config_does_not_enforce_principal_impact() {
    let old_port = free_port().await;
    let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();
    let initial = vless_principals_config(
        old_port,
        serde_json::json!([{
            "id": "11111111-1111-1111-1111-111111111111",
            "principal_key": "account:old"
        }]),
        false,
    );
    let proxy = Proxy::new(initial).unwrap();
    let engine = proxy.engine().clone();
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy.clone());
    let running = proxy.spawn();
    wait_for_connect(old_port).await;

    let (cancelled_tx, mut cancelled_rx) = tokio::sync::mpsc::unbounded_channel();
    let _registration = engine.register_principal_cancellation("account:old", move |reason| {
        let _ = cancelled_tx.send(reason);
    });
    let failing = vless_principals_config(
        occupied_port,
        serde_json::json!([{
            "id": "22222222-2222-2222-2222-222222222222",
            "principal_key": "account:new"
        }]),
        false,
    );
    handle
        .apply_runtime_config_with_principal_impact_and_wait(
            failing,
            vec!["account:old".to_owned()],
            Vec::new(),
            Duration::from_secs(5),
        )
        .await
        .expect_err("occupied listener must reject user apply");
    assert!(
        tokio::time::timeout(Duration::from_millis(200), cancelled_rx.recv())
            .await
            .is_err(),
        "rolled-back user apply revoked a last-known-good principal"
    );
    assert_eq!(engine.config().inbounds[0].listen.port, old_port);
    wait_for_connect(old_port).await;

    drop(occupied);
    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn config_apply_command_waits_for_proxy_and_application_reconciliation() {
    let old_port = free_port().await;
    let new_port = free_port().await;
    let proxy = Proxy::new(config(old_port)).unwrap();
    let engine = proxy.engine().clone();
    let reconciler = Arc::new(RecordingReconciler {
        calls: Mutex::new(Vec::new()),
        fail_port: None,
    });
    let handle = ProxyHandle::new(EngineHandle::new(engine), proxy.clone())
        .with_config_apply_reconciler(reconciler.clone());
    let running = proxy.spawn();
    wait_for_connect(old_port).await;

    let response = handle
        .execute_acknowledged(CommandRequest::ConfigApply(ConfigApplyCommand {
            config: serde_json::to_value(config(new_port)).unwrap(),
        }))
        .await
        .expect("acknowledged config.apply");

    assert_eq!(
        response.result.as_ref().unwrap()["persistence"],
        "source_file"
    );
    assert_eq!(
        response.result.as_ref().unwrap()["application_components"],
        serde_json::json!(["test-service"])
    );
    assert_eq!(*reconciler.calls.lock().unwrap(), vec![new_port]);
    wait_for_connect(new_port).await;
    assert!(TcpStream::connect(("127.0.0.1", old_port)).await.is_err());

    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn application_reconcile_failure_restores_proxy_file_and_services() {
    let old = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let new = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let old_port = old.local_addr().unwrap().port();
    let new_port = new.local_addr().unwrap().port();
    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("config.json");
    std::fs::write(
        &config_path,
        serde_json::to_vec_pretty(&config(old_port)).unwrap(),
    )
    .unwrap();
    let original =
        zero_runtime::configuration::ConfigurationSource::load_document(&config_path).unwrap();
    let engine = zero_engine::Engine::new_with_config_path(original, &config_path).unwrap();
    let proxy = Proxy::from_engine(engine.clone()).unwrap();
    let reconciler = Arc::new(RecordingReconciler {
        calls: Mutex::new(Vec::new()),
        fail_port: Some(new_port),
    });
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy.clone())
        .with_config_apply_reconciler(reconciler.clone());
    drop(old);
    let running = proxy.spawn();
    wait_for_connect(old_port).await;
    let before = engine.runtime_snapshot();

    drop(new);
    let error = handle
        .apply_config_and_wait(config(new_port), Duration::from_secs(5))
        .await
        .expect_err("application reconcile failure must reject the transaction");

    assert!(
        error.contains("restored last-known-good configuration"),
        "{error}"
    );
    assert!(engine.runtime_snapshot().same_committed_baseline(&before));
    assert_eq!(engine.config().inbounds[0].listen.port, old_port);
    assert_eq!(
        zero_runtime::configuration::ConfigurationSource::load_document(&config_path)
            .unwrap()
            .inbounds[0]
            .listen
            .port,
        old_port
    );
    assert_eq!(*reconciler.calls.lock().unwrap(), vec![new_port, old_port]);
    wait_for_connect(old_port).await;
    assert!(TcpStream::connect(("127.0.0.1", new_port)).await.is_err());

    running.shutdown().await.unwrap();
}

#[cfg(feature = "vless")]
fn vless_principals_config(
    port: u16,
    users: serde_json::Value,
    extra_outbound: bool,
) -> RuntimeConfig {
    let mut doc = serde_json::json!({
        "inbounds": [{
            "tag": "managed-vless",
            "listen": { "address": "127.0.0.1", "port": port },
            "protocol": {
                "type": "vless",
                "users": users
            }
        }],
        "outbounds": [{ "tag": "direct", "protocol": { "type": "direct" } }],
        "route": { "rules": [], "final": { "type": "direct" } }
    });
    if extra_outbound {
        doc["outbounds"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({ "tag": "extra", "protocol": { "type": "direct" } }));
    }
    RuntimeConfig::parse(&doc.to_string()).expect("parse vless principals config")
}

#[cfg(feature = "vless")]
#[tokio::test]
async fn semantic_diff_reapply_reorder_and_unrelated_changes_cause_no_churn() {
    let port = free_port().await;
    let initial = vless_principals_config(
        port,
        serde_json::json!([
            {
                "id": "11111111-1111-1111-1111-111111111111",
                "principal_key": "account:a",
                "up_bps": 1000,
                "policy_revision": 1
            },
            {
                "id": "22222222-2222-2222-2222-222222222222",
                "principal_key": "account:b",
                "device_limit": 2
            }
        ]),
        false,
    );
    let proxy = Proxy::new(initial).unwrap();
    let engine = proxy.engine().clone();
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy.clone());
    let running = proxy.spawn();
    wait_for_connect(port).await;

    let (tx_a, mut rx_a) = tokio::sync::mpsc::unbounded_channel();
    let (tx_b, mut rx_b) = tokio::sync::mpsc::unbounded_channel();
    let _reg_a = engine.register_principal_cancellation("account:a", move |reason| {
        let _ = tx_a.send(reason);
    });
    let _reg_b = engine.register_principal_cancellation("account:b", move |reason| {
        let _ = tx_b.send(reason);
    });

    // High-frequency equivalent applies across persistent, runtime-only, and
    // command entrypoints: reordered users, normalized UUID/testseed, unrelated
    // outbound additions, and adding a brand new principal must never cancel
    // existing unchanged principals.
    for iteration in 0..10 {
        let users = if iteration % 2 == 0 {
            serde_json::json!([
                {
                    "id": "22222222222222222222222222222222",
                    "principal_key": "account:b",
                    "device_limit": 2,
                    "testseed": [900, 500, 900, 256]
                },
                {
                    "id": "11111111-1111-1111-1111-111111111111",
                    "principal_key": "account:a",
                    "up_bps": 1000,
                    "policy_revision": 1
                }
            ])
        } else {
            serde_json::json!([
                {
                    "id": "11111111111111111111111111111111",
                    "principal_key": "account:a",
                    "up_bps": 1000,
                    "policy_revision": 1
                },
                {
                    "id": "22222222-2222-2222-2222-222222222222",
                    "principal_key": "account:b",
                    "device_limit": 2
                },
                {
                    "id": "33333333-3333-3333-3333-333333333333",
                    "principal_key": "account:added"
                }
            ])
        };
        let candidate = vless_principals_config(port, users, iteration % 2 == 1);
        match iteration % 3 {
            0 => handle
                .apply_config_and_wait(candidate, Duration::from_secs(5))
                .await
                .expect("persistent equivalent apply"),
            1 => handle
                .apply_runtime_config_and_wait(candidate, Duration::from_secs(5))
                .await
                .expect("runtime equivalent apply"),
            _ => {
                handle
                    .execute_acknowledged(CommandRequest::ConfigApplyRuntime(ConfigApplyCommand {
                        config: serde_json::to_value(candidate).unwrap(),
                    }))
                    .await
                    .expect("command equivalent apply");
            }
        }
    }

    assert!(
        rx_a.try_recv().is_err(),
        "unchanged account:a was cancelled"
    );
    assert!(
        rx_b.try_recv().is_err(),
        "unchanged account:b was cancelled"
    );

    running.shutdown().await.unwrap();
}

#[cfg(feature = "vless")]
#[tokio::test]
async fn semantic_diff_invalidates_only_removed_or_changed_principals_across_entrypoints() {
    let port = free_port().await;
    let initial = vless_principals_config(
        port,
        serde_json::json!([
            {
                "id": "11111111-1111-1111-1111-111111111111",
                "principal_key": "account:keep"
            },
            {
                "id": "22222222-2222-2222-2222-222222222222",
                "principal_key": "account:remove"
            },
            {
                "id": "33333333-3333-3333-3333-333333333333",
                "principal_key": "account:rotate"
            },
            {
                "id": "44444444-4444-4444-4444-444444444444",
                "principal_key": "account:rate",
                "up_bps": 1000
            },
            {
                "id": "55555555-5555-5555-5555-555555555555",
                "principal_key": "account:command",
                "policy_revision": 1
            }
        ]),
        false,
    );
    let proxy = Proxy::new(initial).unwrap();
    let engine = proxy.engine().clone();
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy.clone());
    let running = proxy.spawn();
    wait_for_connect(port).await;

    let (tx_keep, mut rx_keep) = tokio::sync::mpsc::unbounded_channel();
    let (tx_remove, mut rx_remove) = tokio::sync::mpsc::unbounded_channel();
    let (tx_rotate, mut rx_rotate) = tokio::sync::mpsc::unbounded_channel();
    let (tx_rate, mut rx_rate) = tokio::sync::mpsc::unbounded_channel();
    let (tx_command, mut rx_command) = tokio::sync::mpsc::unbounded_channel();
    let _reg_keep = engine.register_principal_cancellation("account:keep", move |r| {
        let _ = tx_keep.send(r);
    });
    let _reg_remove = engine.register_principal_cancellation("account:remove", move |r| {
        let _ = tx_remove.send(r);
    });
    let _reg_rotate = engine.register_principal_cancellation("account:rotate", move |r| {
        let _ = tx_rotate.send(r);
    });
    let _reg_rate = engine.register_principal_cancellation("account:rate", move |r| {
        let _ = tx_rate.send(r);
    });
    let _reg_command = engine.register_principal_cancellation("account:command", move |r| {
        let _ = tx_command.send(r);
    });

    // Persistent apply derives impact internally with no caller-supplied lists.
    let updated = vless_principals_config(
        port,
        serde_json::json!([
            {
                "id": "11111111-1111-1111-1111-111111111111",
                "principal_key": "account:keep"
            },
            {
                "id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                "principal_key": "account:rotate"
            },
            {
                "id": "44444444-4444-4444-4444-444444444444",
                "principal_key": "account:rate",
                "up_bps": 2000
            },
            {
                "id": "55555555-5555-5555-5555-555555555555",
                "principal_key": "account:command",
                "policy_revision": 1
            }
        ]),
        false,
    );
    handle
        .apply_config_and_wait(updated, Duration::from_secs(5))
        .await
        .expect("persistent apply");

    assert_eq!(
        rx_remove.recv().await.as_deref(),
        Some("principal_disabled")
    );
    assert_eq!(
        rx_rotate.recv().await.as_deref(),
        Some("principal_policy_changed")
    );
    assert_eq!(
        rx_rate.recv().await.as_deref(),
        Some("principal_policy_changed")
    );
    assert!(rx_keep.try_recv().is_err());
    assert!(rx_command.try_recv().is_err());

    // Command entrypoint (HTTP/IPC/gRPC) uses the exact same semantic diff.
    let command_updated = vless_principals_config(
        port,
        serde_json::json!([
            {
                "id": "11111111-1111-1111-1111-111111111111",
                "principal_key": "account:keep"
            },
            {
                "id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                "principal_key": "account:rotate"
            },
            {
                "id": "44444444-4444-4444-4444-444444444444",
                "principal_key": "account:rate",
                "up_bps": 2000
            },
            {
                "id": "55555555-5555-5555-5555-555555555555",
                "principal_key": "account:command",
                "policy_revision": 2
            }
        ]),
        false,
    );
    handle
        .execute_acknowledged(CommandRequest::ConfigApplyRuntime(ConfigApplyCommand {
            config: serde_json::to_value(command_updated).unwrap(),
        }))
        .await
        .expect("command runtime apply");

    assert_eq!(
        rx_command.recv().await.as_deref(),
        Some("principal_policy_changed")
    );
    assert!(rx_keep.try_recv().is_err());

    running.shutdown().await.unwrap();
}

#[cfg(feature = "vless")]
#[tokio::test]
async fn semantic_diff_does_not_invalidate_on_failed_apply_or_stale_conditional_overlay() {
    let old_port = free_port().await;
    let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();
    let initial = vless_principals_config(
        old_port,
        serde_json::json!([{
            "id": "11111111-1111-1111-1111-111111111111",
            "principal_key": "account:active"
        }]),
        false,
    );
    let proxy = Proxy::new(initial).unwrap();
    let engine = proxy.engine().clone();
    let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy.clone());
    let running = proxy.spawn();
    wait_for_connect(old_port).await;

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let _reg = engine.register_principal_cancellation("account:active", move |r| {
        let _ = tx.send(r);
    });

    // 1. Failed apply removing account:active must not cancel its flows.
    let failing = vless_principals_config(
        occupied_port,
        serde_json::json!([{
            "id": "22222222-2222-2222-2222-222222222222",
            "principal_key": "account:other"
        }]),
        false,
    );
    handle
        .apply_config_and_wait(failing, Duration::from_secs(5))
        .await
        .expect_err("occupied port must fail apply");
    assert!(
        tokio::time::timeout(Duration::from_millis(150), rx.recv())
            .await
            .is_err(),
        "failed apply must not invalidate active principal"
    );

    // 2. Stale conditional runtime overlay removing account:active must neither
    // apply nor invalidate flows.
    let stale_expected = vless_principals_config(
        old_port,
        serde_json::json!([{
            "id": "11111111-1111-1111-1111-111111111111",
            "principal_key": "account:active"
        }]),
        true,
    );
    let candidate_removing_active = vless_principals_config(
        old_port,
        serde_json::json!([{
            "id": "22222222-2222-2222-2222-222222222222",
            "principal_key": "account:other"
        }]),
        false,
    );
    let applied = handle
        .apply_runtime_config_if_current_with_principal_impact_and_wait(
            &stale_expected,
            candidate_removing_active,
            Vec::new(),
            Vec::new(),
            Duration::from_secs(5),
        )
        .await
        .expect("stale conditional apply returns Ok(false)");
    assert!(!applied);
    assert!(
        tokio::time::timeout(Duration::from_millis(150), rx.recv())
            .await
            .is_err(),
        "stale conditional overlay must not invalidate active principal"
    );

    drop(occupied);
    running.shutdown().await.unwrap();
}

#[cfg(feature = "vless")]
fn admit_principal_quota_session(
    engine: &zero_engine::Engine,
    principal_key: &str,
    policy_revision: u64,
    quota_remaining_bytes: u64,
) -> Result<(u64, zero_engine::SessionHandle), zero_engine::EngineError> {
    let mut session = zero_core::Session::new(
        0,
        zero_core::Address::Domain("example.com".to_owned()),
        443,
        zero_core::Network::Tcp,
        zero_core::ProtocolType::new("vless"),
    );
    let mut auth = zero_core::SessionAuth::new("vless");
    auth.principal_key = Some(principal_key.to_owned());
    auth.policy_revision = Some(policy_revision);
    auth.quota_remaining_bytes = Some(quota_remaining_bytes);
    session.apply_auth(auth);
    engine.prepare_session(&mut session, "managed-vless")?;
    Ok((session.id, engine.track_session(session.id)))
}

#[cfg(feature = "vless")]
fn exhaust_principal_quota(
    engine: &zero_engine::Engine,
    principal_key: &str,
    policy_revision: u64,
    quota_remaining_bytes: u64,
) {
    let (id, mut session) = admit_principal_quota_session(
        engine,
        principal_key,
        policy_revision,
        quota_remaining_bytes,
    )
    .expect("initial quota admission must succeed");
    engine.record_session_inbound_rx(id, quota_remaining_bytes);
    assert!(session.is_cancelled());
    session
        .finish_with_reason(
            zero_engine::SessionOutcome::Cancelled,
            session.cancellation_reason(),
        )
        .expect("finish exhausted session");
    assert!(
        matches!(
            admit_principal_quota_session(
                engine,
                principal_key,
                policy_revision,
                quota_remaining_bytes,
            ),
            Err(zero_engine::EngineError::AdmissionDenied { .. })
        ),
        "exhausted quota must deny re-admission before policy state is forgotten"
    );
}

#[cfg(feature = "vless")]
#[tokio::test]
async fn runtime_overlay_entrypoints_ignore_caller_hints_and_enforce_only_internal_diff() {
    for use_conditional_entrypoint in [false, true] {
        let port = free_port().await;
        let initial = vless_principals_config(
            port,
            serde_json::json!([
                {
                    "id": "11111111-1111-1111-1111-111111111111",
                    "principal_key": "account:unchanged",
                    "up_bps": 1000
                },
                {
                    "id": "22222222-2222-2222-2222-222222222222",
                    "principal_key": "account:changed",
                    "up_bps": 1000,
                    "quota_remaining_bytes": 100,
                    "policy_revision": 1
                },
                {
                    "id": "33333333-3333-3333-3333-333333333333",
                    "principal_key": "account:removed",
                    "quota_remaining_bytes": 100,
                    "policy_revision": 1
                }
            ]),
            false,
        );
        let proxy = Proxy::new(initial).unwrap();
        let engine = proxy.engine().clone();
        let handle = ProxyHandle::new(EngineHandle::new(engine.clone()), proxy.clone());
        let running = proxy.spawn();
        wait_for_connect(port).await;

        exhaust_principal_quota(&engine, "account:changed", 1, 100);
        exhaust_principal_quota(&engine, "account:removed", 1, 100);

        let (unchanged_tx, mut unchanged_rx) = tokio::sync::mpsc::unbounded_channel();
        let _unchanged_reg =
            engine.register_principal_cancellation("account:unchanged", move |reason| {
                let _ = unchanged_tx.send(reason);
            });
        let (ghost_tx, mut ghost_rx) = tokio::sync::mpsc::unbounded_channel();
        let _ghost_reg = engine.register_principal_cancellation("account:ghost", move |reason| {
            let _ = ghost_tx.send(reason);
        });
        let (changed_tx, mut changed_rx) = tokio::sync::mpsc::unbounded_channel();
        let _changed_reg =
            engine.register_principal_cancellation("account:changed", move |reason| {
                let _ = changed_tx.send(reason);
            });
        let (removed_tx, mut removed_rx) = tokio::sync::mpsc::unbounded_channel();
        let _removed_reg =
            engine.register_principal_cancellation("account:removed", move |reason| {
                let _ = removed_tx.send(reason);
            });

        // 1. Identical config + wrong caller hints (both disabled and changed,
        // including an active unchanged principal and an unknown principal)
        // must cancel nothing and must not clear quota state.
        let current_snapshot = (*engine.config()).clone();
        if use_conditional_entrypoint {
            let applied = handle
                .apply_runtime_config_if_current_with_principal_impact_and_wait(
                    &current_snapshot,
                    current_snapshot.clone(),
                    vec![
                        "account:unchanged".to_owned(),
                        "account:changed".to_owned(),
                        "account:ghost".to_owned(),
                    ],
                    vec![
                        "account:unchanged".to_owned(),
                        "account:removed".to_owned(),
                        "account:ghost".to_owned(),
                    ],
                    Duration::from_secs(5),
                )
                .await
                .expect("conditional identical apply");
            assert!(applied);
        } else {
            handle
                .apply_runtime_config_with_principal_impact_and_wait(
                    current_snapshot.clone(),
                    vec![
                        "account:unchanged".to_owned(),
                        "account:changed".to_owned(),
                        "account:ghost".to_owned(),
                    ],
                    vec![
                        "account:unchanged".to_owned(),
                        "account:removed".to_owned(),
                        "account:ghost".to_owned(),
                    ],
                    Duration::from_secs(5),
                )
                .await
                .expect("unconditional identical apply");
        }
        assert!(unchanged_rx.try_recv().is_err());
        assert!(changed_rx.try_recv().is_err());
        assert!(removed_rx.try_recv().is_err());
        assert!(ghost_rx.try_recv().is_err());
        match admit_principal_quota_session(&engine, "account:changed", 1, 100) {
            Err(zero_engine::EngineError::AdmissionDenied { reason }) => {
                assert!(
                    reason.contains("exhausted its traffic quota"),
                    "expected quota exhaustion denial, got: {reason}"
                );
            }
            other => panic!("expected quota exhaustion denial, got: {other:?}"),
        }

        // 2. Materially modifying `account:changed` (up_bps 1000 -> 2000) while
        // the caller falsely passes `account:changed` in `disabled_principals`
        // must NOT escalate it to `principal_disabled` and must NOT clear its
        // exhausted quota policy state.
        let changed_only = vless_principals_config(
            port,
            serde_json::json!([
                {
                    "id": "11111111-1111-1111-1111-111111111111",
                    "principal_key": "account:unchanged",
                    "up_bps": 1000
                },
                {
                    "id": "22222222-2222-2222-2222-222222222222",
                    "principal_key": "account:changed",
                    "up_bps": 2000,
                    "quota_remaining_bytes": 100,
                    "policy_revision": 1
                },
                {
                    "id": "33333333-3333-3333-3333-333333333333",
                    "principal_key": "account:removed",
                    "quota_remaining_bytes": 100,
                    "policy_revision": 1
                }
            ]),
            false,
        );
        let expected_before_change = (*engine.config()).clone();
        if use_conditional_entrypoint {
            let applied = handle
                .apply_runtime_config_if_current_with_principal_impact_and_wait(
                    &expected_before_change,
                    changed_only,
                    vec!["account:changed".to_owned(), "account:unchanged".to_owned()],
                    vec!["account:ghost".to_owned()],
                    Duration::from_secs(5),
                )
                .await
                .expect("conditional changed apply");
            assert!(applied);
        } else {
            handle
                .apply_runtime_config_with_principal_impact_and_wait(
                    changed_only,
                    vec!["account:changed".to_owned(), "account:unchanged".to_owned()],
                    vec!["account:ghost".to_owned()],
                    Duration::from_secs(5),
                )
                .await
                .expect("unconditional changed apply");
        }
        assert_eq!(
            changed_rx.recv().await.as_deref(),
            Some("principal_policy_changed"),
            "changed principal must not be escalated to principal_disabled (conditional={use_conditional_entrypoint})"
        );
        assert!(unchanged_rx.try_recv().is_err());
        assert!(removed_rx.try_recv().is_err());
        assert!(ghost_rx.try_recv().is_err());
        match admit_principal_quota_session(&engine, "account:changed", 1, 100) {
            Err(zero_engine::EngineError::AdmissionDenied { reason }) => {
                assert!(
                    reason.contains("exhausted its traffic quota"),
                    "changed principal quota state must remain exhausted (conditional={use_conditional_entrypoint}), got: {reason}"
                );
            }
            other => panic!(
                "changed principal quota state must not be forgotten (conditional={use_conditional_entrypoint}), got: {other:?}"
            ),
        }

        // 3. Genuine removal of `account:removed` must still close it with
        // `principal_disabled` and forget its quota policy state, even when the
        // caller supplies wrong/empty hints.
        let removed_only = vless_principals_config(
            port,
            serde_json::json!([
                {
                    "id": "11111111-1111-1111-1111-111111111111",
                    "principal_key": "account:unchanged",
                    "up_bps": 1000
                },
                {
                    "id": "22222222-2222-2222-2222-222222222222",
                    "principal_key": "account:changed",
                    "up_bps": 2000,
                    "quota_remaining_bytes": 100,
                    "policy_revision": 1
                }
            ]),
            false,
        );
        let expected_before_remove = (*engine.config()).clone();
        if use_conditional_entrypoint {
            let applied = handle
                .apply_runtime_config_if_current_with_principal_impact_and_wait(
                    &expected_before_remove,
                    removed_only,
                    vec!["account:unchanged".to_owned()],
                    vec!["account:removed".to_owned()],
                    Duration::from_secs(5),
                )
                .await
                .expect("conditional remove apply");
            assert!(applied);
        } else {
            handle
                .apply_runtime_config_with_principal_impact_and_wait(
                    removed_only,
                    vec!["account:unchanged".to_owned()],
                    vec!["account:removed".to_owned()],
                    Duration::from_secs(5),
                )
                .await
                .expect("unconditional remove apply");
        }
        assert_eq!(
            removed_rx.recv().await.as_deref(),
            Some("principal_disabled"),
            "genuinely removed principal must close with principal_disabled (conditional={use_conditional_entrypoint})"
        );
        assert!(unchanged_rx.try_recv().is_err());
        assert!(ghost_rx.try_recv().is_err());
        match admit_principal_quota_session(&engine, "account:removed", 1, 100) {
            Err(zero_engine::EngineError::AdmissionDenied { reason }) => {
                assert!(
                    reason.contains("is disabled"),
                    "removed principal must fail closed while absent, got: {reason}"
                );
            }
            other => panic!("removed principal must fail closed while absent, got: {other:?}"),
        }

        // Re-adding `account:removed` with the same (policy_revision, quota)
        // must admit cleanly because `forget_principal_policy_state` cleared
        // its old exhausted quota state upon genuine removal.
        let readded = vless_principals_config(
            port,
            serde_json::json!([
                {
                    "id": "11111111-1111-1111-1111-111111111111",
                    "principal_key": "account:unchanged",
                    "up_bps": 1000
                },
                {
                    "id": "22222222-2222-2222-2222-222222222222",
                    "principal_key": "account:changed",
                    "up_bps": 2000,
                    "quota_remaining_bytes": 100,
                    "policy_revision": 1
                },
                {
                    "id": "33333333-3333-3333-3333-333333333333",
                    "principal_key": "account:removed",
                    "quota_remaining_bytes": 100,
                    "policy_revision": 1
                }
            ]),
            false,
        );
        let expected_before_readd = (*engine.config()).clone();
        if use_conditional_entrypoint {
            let applied = handle
                .apply_runtime_config_if_current_with_principal_impact_and_wait(
                    &expected_before_readd,
                    readded,
                    Vec::new(),
                    Vec::new(),
                    Duration::from_secs(5),
                )
                .await
                .expect("conditional re-add apply");
            assert!(applied);
        } else {
            handle
                .apply_runtime_config_with_principal_impact_and_wait(
                    readded,
                    Vec::new(),
                    Vec::new(),
                    Duration::from_secs(5),
                )
                .await
                .expect("unconditional re-add apply");
        }
        let (_, mut fresh_removed_session) =
            admit_principal_quota_session(&engine, "account:removed", 1, 100)
                .expect("removed principal quota state must be forgotten on principal_disabled");
        fresh_removed_session
            .finish(zero_engine::SessionOutcome::DirectRelayed)
            .expect("finish fresh session");

        running.shutdown().await.unwrap();
    }
}
