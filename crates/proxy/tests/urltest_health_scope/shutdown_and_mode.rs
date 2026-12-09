use super::*;
use zero_api::CommandService;
use zero_config::ModeConfig;

#[tokio::test]
async fn suspended_and_manual_urltest_rounds_publish_after_mode_switch() {
    use super::local_capacity::{accept_http_probe, next_completion, respond};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = Proxy::new(config(listener.local_addr().unwrap().port(), None)).unwrap();
    let engine = proxy.engine().clone();
    let events = engine
        .subscribe(EventFilter {
            event_types: vec![event_type::POLICY_PROBE_COMPLETED.to_owned()],
            ..EventFilter::default()
        })
        .unwrap();
    let handle = zero_proxy::ProxyHandle::new(
        zero_engine::EngineHandle::new(engine.clone()),
        proxy.clone(),
    );
    let running = proxy.spawn();
    let mut startup = timeout(Duration::from_secs(5), accept_http_probe(&listener))
        .await
        .expect("startup is waiting for the actual HTTP status line");
    engine.set_mode(ModeConfig::Direct);
    let current = engine.runtime_snapshot();
    let sequence = engine.latest_event_sequence();
    engine.set_mode(ModeConfig::Direct);
    assert!(std::sync::Arc::ptr_eq(&current, &engine.runtime_snapshot()));
    assert_eq!(sequence, engine.latest_event_sequence());
    respond(&mut startup).await;
    assert_eq!(
        next_completion(&events).await.payload["terminal_status"],
        "succeeded"
    );

    let command = serde_json::from_value(serde_json::json!({
        "method": "policies.probe", "params": {"policy_tag": "auto", "operation_id": "post-mode"}
    }))
    .unwrap();
    assert!(handle.execute_acknowledged(command).await.unwrap().accepted);
    let mut manual = timeout(Duration::from_secs(5), accept_http_probe(&listener))
        .await
        .expect("the manual probe reached its actual peer");
    respond(&mut manual).await;
    let result = next_completion(&events).await;
    assert_eq!(result.payload["operation_id"], "post-mode");
    assert_eq!(result.payload["terminal_status"], "succeeded");
    assert_eq!(result.payload["selected"], "node");

    let previous = engine.runtime_snapshot();
    let group = previous.plan().target_id("auto").unwrap();
    let mut replacement = (*engine.config()).clone();
    replacement.runtime.event_log_capacity += 1;
    let command = serde_json::from_value(serde_json::json!({
        "method": "config.apply_runtime", "params": {"config": replacement}
    }))
    .unwrap();
    assert!(handle.execute_acknowledged(command).await.unwrap().accepted);
    assert!(engine
        .apply_urltest_probe_result(&previous, group, Vec::new())
        .is_none());
    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn shutdown_cancels_a_suspended_startup_sweep_without_admitting_more_members() {
    use super::local_capacity::accept_http_probe;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config =
        serde_json::to_value(config(listener.local_addr().unwrap().port(), None)).unwrap();
    let node = config["outbounds"][0].clone();
    let mut outbounds = Vec::new();
    let mut members = Vec::new();
    for i in 0..12 {
        let tag = format!("node-{i}");
        let mut node = node.clone();
        node["tag"] = serde_json::json!(tag);
        members.push(node["tag"].clone());
        outbounds.push(node);
    }
    config["outbounds"] = serde_json::json!(outbounds);
    config["outbound_groups"][0]["outbounds"] = serde_json::json!(members);
    config["route"]["final"]["outbound"] = serde_json::json!("auto");
    let proxy = Proxy::new(serde_json::from_value(config).unwrap()).unwrap();
    let engine = proxy.engine().clone();
    let running = proxy.spawn();
    let mut held = timeout(Duration::from_secs(5), accept_http_probe(&listener))
        .await
        .expect("one real member is waiting on a response that will never arrive");
    timeout(Duration::from_secs(3), running.shutdown())
        .await
        .expect("shutdown must not wait on the five-second sweep deadline")
        .expect("no spurious orchestration timeout");
    assert!(engine.probe_trigger_registry().get("auto").is_none());
    assert_eq!(
        timeout(Duration::from_secs(1), held.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
}
