use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use zero_api::{event_type, CommandRequest, CommandService, EventFilter, EventSource};
use zero_config::RuntimeConfig;
use zero_engine::EngineHandle;
use zero_proxy::{Proxy, ProxyHandle};

fn request(method: &str, params: Value) -> CommandRequest {
    serde_json::from_value(json!({"method":method,"params":params})).unwrap()
}

fn fixture(url: &str) -> (Proxy, ProxyHandle) {
    let cfg=RuntimeConfig::parse(&json!({
        "outbounds":(["a","b"]).map(|tag|json!({"tag":tag,"protocol":{"type":"direct"}})),
        "outbound_groups":[
            {"tag":"suite","type":"selector","outbounds":["a","b"],"selected":"a"},
            {"tag":"auto","type":"url_test","outbounds":["a","b"],"interval_seconds":300,"tolerance_ms":50,"url":url}
        ],"route":{"final":{"type":"direct"}}
    }).to_string()).unwrap();
    let proxy = Proxy::new(cfg).unwrap();
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone());
    (proxy, handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acknowledged_probe_measures_once_per_path_and_reselects_without_policy_completion() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/probe?token=private",
        listener.local_addr().unwrap()
    );
    let (proxy, handle) = fixture(&url);
    let events = proxy
        .engine()
        .subscribe(EventFilter {
            event_types: vec![
                event_type::POLICY_PROBE_COMPLETED.into(),
                event_type::POLICY_EVALUATED.into(),
            ],
            ..Default::default()
        })
        .unwrap();
    let server = tokio::spawn(async move {
        for delay in [180, 0] {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0; 512];
            assert!(socket.read(&mut buf).await.unwrap() > 0);
            tokio::time::sleep(Duration::from_millis(delay)).await;
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
        }
        listener
    });
    for (id, tags) in [("first", vec!["suite", "a"]), ("next", vec!["b"])] {
        let reply = handle
            .execute_acknowledged(request(
                "probes.run",
                json!({"target_tags":tags,"operation_id":id,"url":url}),
            ))
            .await
            .unwrap()
            .result
            .unwrap();
        assert_eq!(reply["status"], "completed", "{reply}");
        assert_eq!(reply["completed"], 1);
        let event = events.try_recv().unwrap();
        assert_eq!(event.event_type, event_type::POLICY_EVALUATED);
        assert_eq!(event.payload["operation_id"], id);
        assert!(events.try_recv().is_none());
    }
    let listener = server.await.unwrap();
    assert!(timeout(Duration::from_millis(50), listener.accept())
        .await
        .is_err());
    let data = handle
        .execute_acknowledged(request(
            "probes.snapshot",
            json!({"target_tags":["suite","a","b","auto"],"url":url,"history":true}),
        ))
        .await
        .unwrap()
        .result
        .unwrap();
    assert!(!data.to_string().contains("private"));
    let rows = &data["targets"];
    assert_eq!(rows[0]["actual_target"], "a");
    assert_eq!(rows[3]["actual_target"], "b");
    assert_eq!(rows[0]["latest"], rows[1]["latest"]);
    assert_eq!(rows[3]["latest"], rows[2]["latest"]);
    assert_eq!(rows[2]["attempt_count"], 1);
    assert_eq!(data["decisions"][0]["reason"], "better_beyond_tolerance");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_retains_completed_batch_members_and_does_not_count_held_target_as_failed() {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/probe", listener.local_addr().unwrap());
        let (proxy, handle) = fixture(&url);
        let events = proxy
            .engine()
            .subscribe(EventFilter {
                event_types: vec![
                    event_type::PROBE_CHANGED.into(),
                    event_type::POLICY_EVALUATED.into(),
                ],
                ..Default::default()
            })
            .unwrap();
        let client = handle.clone();
        let cmd = request(
            "probes.run",
            json!({"target_tags":["a","b"],"operation_id":"stop","url":url}),
        );
        let task = tokio::spawn(async move { client.execute_acknowledged(cmd).await.unwrap() });
        let (mut first, _) = listener.accept().await.unwrap();
        let (mut held, _) = listener.accept().await.unwrap();
        let mut buf = [0; 512];
        assert!(held.read(&mut buf).await.unwrap() > 0);
        assert!(first.read(&mut buf).await.unwrap() > 0);
        first
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
        loop {
            if let Some(e) = events.try_recv() {
                assert_eq!(e.event_type, event_type::PROBE_CHANGED);
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(events.try_recv().is_none());
        assert!(
            handle
                .execute_acknowledged(request("probes.cancel", json!({"operation_id":"stop"})))
                .await
                .unwrap()
                .accepted
        );
        let data = task.await.unwrap().result.unwrap();
        assert_eq!(data["completed"], 1);
        assert_eq!(data["failed"], 0);
        assert_eq!(data["status"], "cancelled");
        assert_eq!(
            events.try_recv().unwrap().event_type,
            event_type::POLICY_EVALUATED
        );
        assert!(events.try_recv().is_none());
        assert_eq!(held.read(&mut buf).await.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timed_out_probe_does_not_publish_a_failure_or_fabricate_a_selection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/held", listener.local_addr().unwrap());
    let (_, handle) = fixture(&url);
    let client = handle.clone();
    let cmd = request(
        "probes.run",
        json!({"target_tags":["a"],"operation_id":"timeout","timeout_ms":1000,"url":url}),
    );
    let task = tokio::spawn(async move { client.execute_acknowledged(cmd).await.unwrap() });
    let (mut peer, _) = timeout(Duration::from_secs(4), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut buf = [0; 512];
    assert!(peer.read(&mut buf).await.unwrap() > 0);
    let data = timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .result
        .unwrap();
    assert_eq!(data["status"], "timed_out");
    assert_eq!(data["completed"], 0);
    assert_eq!(data["failed"], 0);
    let data = handle
        .execute_acknowledged(request(
            "probes.snapshot",
            json!({"target_tags":["a"],"url":url}),
        ))
        .await
        .unwrap()
        .result
        .unwrap();
    assert!(data["targets"][0]["latest"].is_null());
    assert_eq!(data["decisions"], json!([]));
}
