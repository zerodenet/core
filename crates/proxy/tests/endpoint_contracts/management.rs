#![cfg(feature = "wireguard")]

use crate::{management_support as management, support};

use management::{config, endpoint, handle, ready, set_state};
use support::{free_udp_port, spawn_engine};
use tokio::{net::UdpSocket, time::Duration};
use zero_api::{
    event_type, ApiErrorCode, CommandRequest, CommandService, EndpointDirections,
    EndpointOperationCommand, EndpointPersistence, EndpointRuntimeState,
    EndpointSetDirectionsCommand, EndpointSetStateCommand, EndpointStateSource, EventFilter,
};
use zero_engine::Engine;
use zero_proxy::Proxy;

fn operation(tag: &str) -> EndpointOperationCommand {
    EndpointOperationCommand {
        endpoint_id: format!("endpoint:{tag}"),
        expected_intent_revision: None,
        expected_core_instance_id: None,
    }
}

#[tokio::test]
async fn stop_releases_one_listener_reload_retains_override_and_clear_restarts_it() {
    let (a, b) = (free_udp_port(), free_udp_port());
    let initial = config(a, b);
    let proxy = Proxy::new(initial.clone()).unwrap();
    let handle = handle(&proxy);
    let running = spawn_engine(proxy.clone());
    ready(&handle).await;
    let started = endpoint(&handle, "a");
    assert!(started.generation.is_some_and(|generation| generation > 0));
    assert!(started.started_at_unix_ms.is_some());
    let result = handle
        .execute_acknowledged(set_state("a", false))
        .await
        .unwrap();
    assert_eq!(result.result.unwrap()["applied"], true);
    let first = endpoint(&handle, "a");
    assert_eq!(first.state, EndpointRuntimeState::Stopped);
    assert_eq!(first.generation, started.generation);
    assert!(first.started_at_unix_ms.is_none());
    assert_eq!(first.state_source, EndpointStateSource::RuntimeOverride);
    assert!(!first.effective.inbound && !first.effective.outbound);
    let released = UdpSocket::bind(("127.0.0.1", a))
        .await
        .expect("stop confirms socket release");
    assert!(UdpSocket::bind(("127.0.0.1", b)).await.is_err());
    handle
        .execute_acknowledged(set_state("a", false))
        .await
        .unwrap();
    assert_eq!(
        first.intent_revision,
        endpoint(&handle, "a").intent_revision
    );
    handle
        .apply_runtime_config_and_wait(initial, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(!endpoint(&handle, "a").enabled);
    assert!(proxy.engine().config().endpoints[0].enabled);
    assert_eq!(endpoint(&handle, "b").state, EndpointRuntimeState::Running);
    drop(released);
    handle
        .execute_acknowledged(CommandRequest::EndpointClearOverrides(operation("a")))
        .await
        .unwrap();
    assert_eq!(endpoint(&handle, "a").state, EndpointRuntimeState::Running);
    let resumed = endpoint(&handle, "a");
    assert!(resumed.generation > started.generation);
    assert!(resumed.started_at_unix_ms.is_some());
    let events = proxy.engine().events_snapshot(&EventFilter::default());
    let transitions = events
        .iter()
        .filter(|event| {
            event.event_type == event_type::ENDPOINT_STATE_CHANGED
                && event.payload["endpoint_id"] == "endpoint:a"
        })
        .collect::<Vec<_>>();
    let states = transitions
        .iter()
        .map(|event| event.payload["state"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert!(
        states
            .windows(2)
            .any(|pair| pair == ["stopping", "stopped"]),
        "{states:?}"
    );
    assert!(
        states
            .windows(2)
            .any(|pair| pair == ["starting", "running"]),
        "{states:?}"
    );
    assert_eq!(transitions.last().unwrap().payload["state"], "running");
    assert_eq!(
        endpoint(&handle, "a").state_source,
        EndpointStateSource::Config
    );
    assert!(UdpSocket::bind(("127.0.0.1", a)).await.is_err());
    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn runtime_enable_builds_from_initially_disabled_source_and_survives_reload() {
    let reserved = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let a = reserved.local_addr().unwrap().port();
    let b = free_udp_port();
    let mut initial = config(a, b);
    initial.endpoints[0].enabled = false;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let source = serde_json::to_vec(&initial).unwrap();
    std::fs::write(&path, &source).unwrap();
    let proxy =
        Proxy::from_engine(Engine::new_with_config_path(initial.clone(), &path).unwrap()).unwrap();
    let handle = handle(&proxy);
    let running = spawn_engine(proxy.clone());
    support::wait_for("other endpoint running", || {
        endpoint(&handle, "b").state == EndpointRuntimeState::Running
    })
    .await;
    assert_eq!(endpoint(&handle, "a").state, EndpointRuntimeState::Stopped);
    drop(reserved);
    handle
        .execute_acknowledged(set_state("a", true))
        .await
        .expect("the cold device and listener use the enabled runtime intent");
    let enabled = endpoint(&handle, "a");
    assert_eq!(enabled.state, EndpointRuntimeState::Running);
    assert_eq!(enabled.state_source, EndpointStateSource::RuntimeOverride);
    assert!(!proxy.engine().config().endpoints[0].enabled);
    assert_eq!(std::fs::read(&path).unwrap(), source);
    assert!(UdpSocket::bind(("127.0.0.1", a)).await.is_err());

    handle
        .apply_config_and_wait(initial, Duration::from_secs(5))
        .await
        .expect("reload keeps the enabled override and its original device");
    assert_eq!(endpoint(&handle, "a").generation, enabled.generation);
    let saved = zero_runtime::configuration::ConfigurationSource::load_document(&path).unwrap();
    assert!(!saved.endpoints[0].enabled);

    handle
        .execute_acknowledged(CommandRequest::EndpointClearOverrides(operation("a")))
        .await
        .unwrap();
    let restored = endpoint(&handle, "a");
    assert_eq!(restored.state, EndpointRuntimeState::Stopped);
    assert_eq!(restored.state_source, EndpointStateSource::Config);
    let _released = UdpSocket::bind(("127.0.0.1", a)).await.unwrap();
    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn failed_start_restores_disabled_intent_and_other_endpoint_keeps_running() {
    let (a, b) = (free_udp_port(), free_udp_port());
    let proxy = Proxy::new(config(a, b)).unwrap();
    let handle = handle(&proxy);
    let running = spawn_engine(proxy);
    ready(&handle).await;
    handle
        .execute_acknowledged(set_state("a", false))
        .await
        .unwrap();
    let stopped = endpoint(&handle, "a");
    let occupied = UdpSocket::bind(("127.0.0.1", a)).await.unwrap();
    let error = handle
        .execute_acknowledged(set_state("a", true))
        .await
        .unwrap_err();
    assert_eq!(error.code, ApiErrorCode::Internal);
    assert!(
        error.message.contains("restored previous"),
        "{}",
        error.message
    );
    let restored = endpoint(&handle, "a");
    assert!(!restored.enabled);
    assert_eq!(restored.intent_revision, stopped.intent_revision);
    assert_eq!(restored.state, EndpointRuntimeState::Stopped);
    assert!(restored.last_error.is_some());
    assert_eq!(endpoint(&handle, "b").state, EndpointRuntimeState::Running);
    assert_eq!(occupied.local_addr().unwrap().port(), a);
    drop(occupied);
    handle
        .execute_acknowledged(set_state("a", true))
        .await
        .unwrap();
    assert_eq!(endpoint(&handle, "a").state, EndpointRuntimeState::Running);
    assert!(endpoint(&handle, "a").last_error.is_none());
    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn config_apply_can_contract_inbound_without_restarting_endpoint() {
    let (a, b) = (free_udp_port(), free_udp_port());
    let proxy = Proxy::new(config(a, b)).unwrap();
    let handle = handle(&proxy);
    let running = spawn_engine(proxy);
    ready(&handle).await;
    let original = endpoint(&handle, "a");
    let mut candidate = config(a, b);
    candidate.endpoints[0].directions = EndpointDirections::outbound_only();
    handle
        .apply_runtime_config_and_wait(candidate, Duration::from_secs(5))
        .await
        .expect("inbound contraction through config.apply");
    let contracted = endpoint(&handle, "a");
    assert_eq!(contracted.state, EndpointRuntimeState::Running);
    assert!(!contracted.effective.inbound && contracted.effective.outbound);
    assert_eq!(contracted.generation, original.generation);
    assert!(UdpSocket::bind(("127.0.0.1", a)).await.is_err());
    assert_eq!(endpoint(&handle, "b").state, EndpointRuntimeState::Running);
    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn restart_is_conditional_and_outbound_contraction_preserves_the_listener() {
    let (a, b) = (free_udp_port(), free_udp_port());
    let proxy = Proxy::new(config(a, b)).unwrap();
    let handle = handle(&proxy);
    let running = spawn_engine(proxy);
    ready(&handle).await;
    let original = endpoint(&handle, "a");
    handle
        .execute_acknowledged(CommandRequest::EndpointRestart(operation("a")))
        .await
        .unwrap();
    let restarted = endpoint(&handle, "a");
    assert_eq!(restarted.state, EndpointRuntimeState::Running);
    assert!(restarted.intent_revision > original.intent_revision);
    assert_eq!(endpoint(&handle, "b").state, EndpointRuntimeState::Running);
    let error = handle
        .execute_acknowledged(CommandRequest::EndpointSetState(EndpointSetStateCommand {
            expected_intent_revision: Some(original.intent_revision),
            expected_core_instance_id: None,
            ..match set_state("a", false) {
                CommandRequest::EndpointSetState(command) => command,
                _ => unreachable!(),
            }
        }))
        .await
        .unwrap_err();
    assert_eq!(error.code, ApiErrorCode::Conflict);
    let directions = CommandRequest::EndpointSetDirections(EndpointSetDirectionsCommand {
        endpoint_id: "endpoint:a".into(),
        directions: EndpointDirections {
            inbound: true,
            outbound: false,
        },
        persistence: EndpointPersistence::RuntimeOnly,
        expected_intent_revision: None,
        expected_core_instance_id: None,
    });
    handle
        .execute_acknowledged(directions.clone())
        .await
        .unwrap();
    assert!(!endpoint(&handle, "a").allowed.outbound);
    assert_eq!(endpoint(&handle, "a").state, EndpointRuntimeState::Running);
    let mut contraction = config(a, b);
    contraction.endpoints[0].directions = EndpointDirections {
        inbound: true,
        outbound: false,
    };
    handle
        .apply_runtime_config_and_wait(contraction, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(!endpoint(&handle, "a").allowed.outbound);
    assert_eq!(endpoint(&handle, "b").state, EndpointRuntimeState::Running);
    handle
        .execute_acknowledged(set_state("a", false))
        .await
        .unwrap();
    assert_eq!(
        handle
            .execute_acknowledged(CommandRequest::EndpointRestart(operation("a")))
            .await
            .unwrap_err()
            .code,
        ApiErrorCode::InvalidArgument
    );
    handle.execute_acknowledged(directions).await.unwrap();
    handle
        .execute_acknowledged(set_state("a", true))
        .await
        .unwrap();
    let next = endpoint(&handle, "a");
    assert!(next.effective.inbound);
    assert!(!next.effective.outbound);
    assert_eq!(next.state, EndpointRuntimeState::Running);
    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn source_file_control_persists_canonical_config_and_clears_runtime_override() {
    let (a, b) = (free_udp_port(), free_udp_port());
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let initial = config(a, b);
    std::fs::write(&path, serde_json::to_vec(&initial).unwrap()).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let proxy = Proxy::from_engine(Engine::new_with_config_path(initial, &path).unwrap()).unwrap();
    let handle = handle(&proxy);
    let running = spawn_engine(proxy);
    ready(&handle).await;
    handle
        .execute_acknowledged(set_state("a", false))
        .await
        .unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    handle
        .execute_acknowledged(CommandRequest::EndpointSetState(EndpointSetStateCommand {
            endpoint_id: "endpoint:a".into(),
            enabled: false,
            persistence: EndpointPersistence::SourceFile,
            expected_intent_revision: None,
            expected_core_instance_id: None,
        }))
        .await
        .unwrap();
    let persisted = zero_runtime::configuration::ConfigurationSource::load_document(&path).unwrap();
    assert!(!persisted.endpoints[0].enabled);
    assert!(persisted.endpoints[1].enabled);
    let raw: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(raw["endpoints"].as_array().unwrap().len(), 2);
    assert!(!raw["outbounds"]
        .as_array()
        .is_some_and(|values| !values.is_empty()));
    assert!(!raw["inbounds"]
        .as_array()
        .is_some_and(|values| !values.is_empty()));
    assert_eq!(
        endpoint(&handle, "a").state_source,
        EndpointStateSource::Config
    );
    handle
        .execute_acknowledged(CommandRequest::EndpointClearOverrides(operation("a")))
        .await
        .unwrap();
    assert!(!endpoint(&handle, "a").enabled);
    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn reload_explicit_endpoint_change_supersedes_runtime_override_and_preserves_orthogonal_source_file_writes(
) {
    let (a, b) = (free_udp_port(), free_udp_port());
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let initial = config(a, b);
    std::fs::write(&path, serde_json::to_vec(&initial).unwrap()).unwrap();
    let proxy =
        Proxy::from_engine(Engine::new_with_config_path(initial.clone(), &path).unwrap()).unwrap();
    let handle = handle(&proxy);
    let running = spawn_engine(proxy.clone());
    ready(&handle).await;

    // 1. Apply RuntimeOnly override: disable `a`, then reload with explicit config `enabled: false`.
    //    State source must converge cleanly back to `Config`.
    handle
        .execute_acknowledged(set_state("a", false))
        .await
        .unwrap();
    assert_eq!(
        endpoint(&handle, "a").state_source,
        EndpointStateSource::RuntimeOverride
    );
    let mut disabled_cfg = initial.clone();
    disabled_cfg.endpoints[0].enabled = false;
    handle
        .apply_runtime_config_and_wait(disabled_cfg.clone(), Duration::from_secs(5))
        .await
        .unwrap();
    let converged = endpoint(&handle, "a");
    assert!(!converged.enabled);
    assert_eq!(converged.state_source, EndpointStateSource::Config);

    // 2. RuntimeOnly enable `a`, then reload with explicit config change `enabled: true` vs `false`:
    //    when config explicitly flips `enabled`, the new config takes precedence.
    handle
        .execute_acknowledged(set_state("a", true))
        .await
        .unwrap();
    assert!(endpoint(&handle, "a").enabled);
    assert_eq!(
        endpoint(&handle, "a").state_source,
        EndpointStateSource::RuntimeOverride
    );
    // Toggle RuntimeOnly back to config value (`false`) -> normalizes back to Config!
    handle
        .execute_acknowledged(set_state("a", false))
        .await
        .unwrap();
    assert!(!endpoint(&handle, "a").enabled);
    assert_eq!(
        endpoint(&handle, "a").state_source,
        EndpointStateSource::Config
    );

    // 3. Re-enable in config, set RuntimeOnly directions = inbound_only, then persist `enabled: false`
    //    to SourceFile: orthogonal RuntimeOnly directions override must survive.
    handle
        .apply_runtime_config_and_wait(initial.clone(), Duration::from_secs(5))
        .await
        .unwrap();
    handle
        .execute_acknowledged(CommandRequest::EndpointSetDirections(
            EndpointSetDirectionsCommand {
                endpoint_id: "endpoint:a".into(),
                directions: EndpointDirections {
                    inbound: true,
                    outbound: false,
                },
                persistence: EndpointPersistence::RuntimeOnly,
                expected_intent_revision: None,
                expected_core_instance_id: None,
            },
        ))
        .await
        .unwrap();
    handle
        .execute_acknowledged(CommandRequest::EndpointSetState(EndpointSetStateCommand {
            endpoint_id: "endpoint:a".into(),
            enabled: false,
            persistence: EndpointPersistence::SourceFile,
            expected_intent_revision: None,
            expected_core_instance_id: None,
        }))
        .await
        .unwrap();
    let after_persist = endpoint(&handle, "a");
    assert!(!after_persist.enabled);
    assert!(after_persist.allowed.inbound && !after_persist.allowed.outbound);
    assert_eq!(
        after_persist.state_source,
        EndpointStateSource::RuntimeOverride
    );

    // 4. Reload narrowing `supported_directions` (removing inbound listen) must supersede stale
    //    RuntimeOnly inbound direction override cleanly instead of rejecting the reload.
    let mut outbound_only = initial.clone();
    outbound_only.inbounds.clear();
    outbound_only.outbounds.clear();
    outbound_only.endpoints[0].enabled = false;
    outbound_only.endpoints[0].listen = None;
    outbound_only.endpoints[0].directions = EndpointDirections::outbound_only();
    handle
        .apply_runtime_config_and_wait(outbound_only, Duration::from_secs(5))
        .await
        .expect("narrowing supported_directions must reconcile stale RuntimeOnly override");
    let narrowed = endpoint(&handle, "a");
    assert!(!narrowed.allowed.inbound && narrowed.allowed.outbound);
    assert_eq!(narrowed.state_source, EndpointStateSource::Config);

    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn disabling_endpoint_cancels_active_sessions_and_failed_reload_reports_subsystem() {
    let (a, b) = (free_udp_port(), free_udp_port());
    let initial = config(a, b);
    let proxy = Proxy::new(initial.clone()).unwrap();
    let handle = handle(&proxy);
    let running = spawn_engine(proxy.clone());
    ready(&handle).await;

    // Register an active TCP session routed through endpoint `a`.
    let mut session = zero_core::Session::new(
        0,
        zero_core::Address::Ipv4([198, 51, 100, 1]),
        443,
        zero_core::Network::Tcp,
        zero_core::ProtocolType::new("wireguard"),
    );
    proxy
        .engine()
        .prepare_session(&mut session, "endpoint/a")
        .unwrap();
    session.outbound_tag = Some("a".into());
    proxy.engine().set_session_outbound(&session);
    let session_handle = proxy.engine().track_session(session.id);
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
    assert!(session_handle.register_cancellation(move || {
        let _ = cancel_tx.send(());
    }));

    // Disabling endpoint `a` via RuntimeOnly must explicitly cancel its active session.
    let disable = tokio::spawn({
        let handle = handle.clone();
        async move { handle.execute_acknowledged(set_state("a", false)).await }
    });
    tokio::time::timeout(Duration::from_secs(3), cancel_rx)
        .await
        .expect("disabling endpoint must cancel active sessions")
        .unwrap();
    drop(session_handle);
    disable.await.unwrap().unwrap();

    // Failed ConfigApplyRuntime with missing rule_set must preserve old state and report `rule_sets`.
    let bad_doc = serde_json::json!({
        "route": {
            "rule_sets": [{
                "tag": "missing-set",
                "type": "file",
                "path": "definitely-does-not-exist-rule-set.json",
                "format": "domain_list"
            }],
            "rules": [{
                "condition": { "type": "rule_set", "tag": "missing-set" },
                "action": { "type": "direct" }
            }],
            "final": { "type": "direct" }
        }
    });
    let err = handle
        .execute_acknowledged(CommandRequest::ConfigApplyRuntime(
            zero_api::ConfigApplyCommand { config: bad_doc },
        ))
        .await
        .expect_err("missing rule_set must fail atomically");
    assert_eq!(err.code, ApiErrorCode::InvalidArgument);
    assert_eq!(err.field_path.as_deref(), Some("rule_sets"));
    assert_eq!(endpoint(&handle, "b").state, EndpointRuntimeState::Running);

    running.shutdown().await.unwrap();
}
