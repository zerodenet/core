//! No timeout or socket Drop substitutes for the original handler join.
use super::super::*;
use super::events::handles;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, DuplexStream};

async fn read(peer: &mut BufReader<DuplexStream>) -> Value {
    let mut line = String::new();
    assert_ne!(peer.read_line(&mut line).await.unwrap(), 0);
    serde_json::from_str(&line).unwrap()
}

fn client(
    handle: &ProxyHandle,
    budget: &Arc<ControlBudget>,
    size: usize,
) -> (
    BufReader<DuplexStream>,
    tokio::task::JoinHandle<io::Result<()>>,
) {
    let (client, server) = tokio::io::duplex(size);
    let task = tokio::spawn(handle_ipc_connection_with_budget_until(
        server,
        handle.clone(),
        CancellationToken::new(),
        budget.clone(),
    ));
    (BufReader::new(client), task)
}

#[tokio::test]
async fn final_matching_event_loss_signals_gap_then_fresh_subscription_snapshots() {
    tokio::time::timeout(Duration::from_secs(4), async {
        let mut config =
            zero_config::RuntimeConfig::parse(r#"{"route":{"final":{"type":"direct"}}}"#).unwrap();
        config.runtime.event_subscriber_max_pending_events = Some(1);
        let budget = ControlBudget::new(ControlBudgetLimits::from_runtime(&config.runtime));
        let proxy = zero_proxy::Proxy::new(config).unwrap();
        let engine = zero_engine::EngineHandle::new(proxy.engine().clone());
        let handle = ProxyHandle::new(engine.clone(), proxy);
        let (mut peer, task) = client(&handle, &budget, 4096);
        peer.get_mut()
            .write_all(b"{\"type\":\"subscribe\",\"events\":[\"policy.selected\"]}\n")
            .await
            .unwrap();
        assert_eq!(read(&mut peer).await["result"], "subscribed");
        // Single-thread test: no bridge poll can interleave this burst. An
        // unrelated filtered event must not inflate the refusal count.
        for kind in ["policy.selected", "ignored", "policy.selected"] {
            engine.emit(zero_api::RawApiEvent::new(kind, kind, 0, json!({})));
        }
        let gap = read(&mut peer).await;
        assert_eq!(gap["event_type"], "ipc.gap");
        assert_eq!(gap["payload"]["missed_at_least"], 1);
        assert_eq!(gap["payload"]["snapshot_required"], true);
        assert_eq!(gap["core_instance_id"], engine.inner().core_instance_id());
        assert!(gap["sequence"].is_null());
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        task.await.unwrap().unwrap();
        assert_eq!(budget.usage(), Default::default());

        let (mut peer, task) = client(&handle, &budget, 4096);
        peer.get_mut()
            .write_all(b"{\"type\":\"subscribe\"}\n")
            .await
            .unwrap();
        assert_eq!(read(&mut peer).await["result"], "subscribed");
        assert_eq!(read(&mut peer).await["event_type"], "flow.snapshot");
        drop(peer);
        task.await.unwrap().unwrap();
        assert_eq!(budget.usage(), Default::default());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn blocked_event_write_retires_only_its_reader_while_health_and_commands_survive() {
    tokio::time::timeout(Duration::from_secs(6), exercise_stalled_reader())
        .await
        .unwrap();
}

async fn exercise_stalled_reader() {
    let (engine, handle) = handles();
    let mut limits = ControlBudgetLimits::from_runtime(&Default::default());
    limits.connections = 2;
    limits.messages.ipc_event_frames = 1;
    let budget = ControlBudget::new(limits);
    let (mut slow, original) = client(&handle, &budget, 128);
    slow.get_mut()
        .write_all(b"{\"type\":\"subscribe\",\"events\":[\"held\"]}\n")
        .await
        .unwrap();
    assert_eq!(read(&mut slow).await["ok"], true);
    engine.emit(zero_api::RawApiEvent::new(
        "held",
        "held",
        0,
        json!({"text":"x".repeat(2048)}),
    ));
    // Read just one byte; the actual flush cannot fit in the duplex.
    assert_eq!(slow.read_u8().await.unwrap(), b'{');
    assert!(budget.usage().queued_event_bytes > 128);
    let (mut fast, second) = client(&handle, &budget, 4096);
    fast.get_mut()
        .write_all(
            concat!(
                r#"{"type":"subscribe","id":1}"#,
                "\n",
                r#"{"type":"query","request":{"health":{}},"id":2}"#,
                "\n",
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    assert_eq!(read(&mut fast).await["error"]["code"], "resource_exhausted");
    let health = read(&mut fast).await;
    assert_eq!(health["id"], 2);
    assert_eq!(
        health["result"]["health"]["core_instance_id"],
        engine.inner().core_instance_id()
    );
    original.await.unwrap().unwrap();
    assert_eq!(budget.usage().subscriptions, 0);
    assert_eq!(budget.usage().queued_event_bytes, 0);
    fast.get_mut()
        .write_all(b"{\"type\":\"ping\"}\n")
        .await
        .unwrap();
    assert_eq!(read(&mut fast).await["result"], "pong");
    drop((slow, fast));
    second.await.unwrap().unwrap();
    assert_eq!(budget.usage(), Default::default());
}

#[tokio::test]
async fn saturated_snapshot_workers_reject_heavy_work_without_losing_the_connection() {
    let (_, handle) = handles();
    let book = ControlBudget::new(ControlBudgetLimits::from_runtime(&Default::default()));
    let held = book.try_snapshot().unwrap();
    let (mut peer, task) = client(&handle, &book, 4096);
    for (id, kind) in [(1, "runtime"), (2, "health")] {
        let frame = json!({"type":"query","id":id,"request":{kind:{}}});
        peer.get_mut()
            .write_all(format!("{frame}\n").as_bytes())
            .await
            .unwrap();
        let reply = read(&mut peer).await;
        assert_eq!(reply["id"], id);
        if id == 1 {
            assert_eq!(reply["error"]["code"], "resource_exhausted");
        } else {
            assert_eq!(reply["ok"], true);
        }
    }
    drop(held);
    peer.get_mut()
        .write_all(b"{\"type\":\"query\",\"request\":{\"runtime\":{}}}\n")
        .await
        .unwrap();
    assert_eq!(read(&mut peer).await["ok"], true);
    drop(peer);
    task.await.unwrap().unwrap();
    assert_eq!(book.usage(), Default::default());
}
