use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use tokio::task::JoinHandle;
use tracing::instrument::WithSubscriber;
use zero_core::{Address, Network, ProtocolType, Session};
use zero_runtime::configuration::{
    ControlBudget, ControlBudgetLimits, ControlBudgetUsage, ControlCharge,
};

use super::super::handle_ipc_connection_with_budget_until;
use zero_platform_tokio::contract::CancellationToken;
use zero_proxy::ProxyHandle;

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl Write for Logs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Logs {
    fn fields(&self, message: &str) -> Vec<Value> {
        self.0
            .lock()
            .unwrap()
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice::<Value>(line).unwrap())
            .filter_map(|event| {
                let fields = &event["fields"];
                (fields["message"] == message).then(|| fields.clone())
            })
            .collect()
    }
}

fn connection(
    handle: ProxyHandle,
    budget: Arc<ControlBudget>,
    logs: &Logs,
) -> (BufReader<DuplexStream>, JoinHandle<std::io::Result<()>>) {
    let (client, server) = tokio::io::duplex(128);
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || writer.clone())
        .finish();
    let task = tokio::spawn(
        handle_ipc_connection_with_budget_until(server, handle, CancellationToken::new(), budget)
            .with_subscriber(subscriber),
    );
    (BufReader::new(client), task)
}

async fn subscribe(client: &mut BufReader<DuplexStream>, events: Value) -> Value {
    let request = json!({"type": "subscribe", "id": "test", "events": events});
    client
        .get_mut()
        .write_all(format!("{request}\n").as_bytes())
        .await
        .unwrap();
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(2), client.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    serde_json::from_str(&line).unwrap()
}

fn assert_rejected(ack: Value) {
    assert_eq!(ack["id"], "test");
    assert_eq!(ack["ok"], false);
    assert_eq!(ack["error"]["code"], "resource_exhausted");
    assert_eq!(
        ack["error"]["message"],
        "root control owner capacity exhausted"
    );
}

async fn wait_for_cleanup(task: JoinHandle<std::io::Result<()>>) {
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

async fn disconnect(client: BufReader<DuplexStream>, task: JoinHandle<std::io::Result<()>>) {
    drop(client);
    wait_for_cleanup(task).await;
}

#[tokio::test]
async fn ipc_budget_diagnostics_correlate_a_live_subscription_with_disconnect_and_refund() {
    let (_, handle) = super::events::handles();
    let mut limits = ControlBudgetLimits::from_runtime(&Default::default());
    limits.subscriptions = 1;
    let budget = ControlBudget::new(limits);
    let logs = Logs::default();
    let (mut first, first_task) = connection(handle.clone(), budget.clone(), &logs);
    let (mut second, second_task) = connection(handle, budget.clone(), &logs);

    assert_eq!(subscribe(&mut first, json!([])).await["ok"], true);
    assert_rejected(subscribe(&mut second, json!(["test.never"])).await);
    let rejected = logs.fields("IPC subscription budget rejected");
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0]["charge"], "Subscription");
    assert_eq!(rejected[0]["stage"], "subscription");
    assert_eq!(rejected[0]["used"], 1);
    assert_eq!(rejected[0]["requested"], 1);
    assert_eq!(rejected[0]["limit"], 1);
    assert_eq!(budget.usage().subscriptions, 1);
    assert!(budget.usage().queued_event_bytes > 128);
    assert!(logs.fields("IPC subscription cleanup started").is_empty());

    first.get_mut().shutdown().await.unwrap();
    wait_for_cleanup(first_task).await;
    drop(first);
    assert_eq!(budget.usage().subscriptions, 0);
    assert_eq!(budget.usage().queued_event_bytes, 0);
    let acquired = logs.fields("IPC subscription budget acquired");
    let cleanup = logs.fields("IPC subscription cleanup started");
    let released = logs.fields("IPC subscription budget released");
    assert_eq!(acquired.len(), 1);
    assert_eq!(cleanup.len(), 1);
    assert_eq!(released.len(), 1);
    for field in ["core_instance_id", "connection_id"] {
        assert_eq!(acquired[0][field], cleanup[0][field]);
        assert_eq!(acquired[0][field], released[0][field]);
    }
    assert_ne!(acquired[0]["connection_id"], rejected[0]["connection_id"]);
    assert_eq!(cleanup[0]["reason"], "peer_eof");
    let elapsed = [
        "inline_settled_ms",
        "event_workers_settled_ms",
        "subscription_released_ms",
        "response_workspace_released_ms",
    ]
    .map(|field| released[0][field].as_u64().unwrap());
    assert!(elapsed.windows(2).all(|pair| pair[0] <= pair[1]));

    assert_eq!(
        subscribe(&mut second, json!(["test.never"])).await["ok"],
        true
    );
    disconnect(second, second_task).await;
    assert_eq!(budget.usage(), ControlBudgetUsage::default());
}

#[tokio::test]
async fn ipc_budget_diagnostics_report_the_pending_queued_event_limit() {
    let (_, handle) = super::events::handles();
    let limits = ControlBudgetLimits::from_runtime(&Default::default());
    let budget = ControlBudget::new(limits);
    let held = budget.reserve(ControlCharge::QueuedEventBytes(4)).unwrap();
    let candidate = budget
        .prepare(ControlBudgetLimits {
            queued_event_bytes: 8,
            ..limits
        })
        .unwrap();
    let logs = Logs::default();
    let (mut client, task) = connection(handle, budget.clone(), &logs);

    assert_rejected(subscribe(&mut client, json!([])).await);
    let rejected = logs.fields("IPC subscription budget rejected");
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0]["charge"], "QueuedEventBytes");
    assert_eq!(rejected[0]["stage"], "initial_snapshot");
    assert_eq!(rejected[0]["used"], 4);
    assert!(rejected[0]["requested"].as_u64().unwrap() > 8);
    assert_eq!(rejected[0]["limit"], 8);
    assert_eq!(rejected[0]["active_limit"], limits.queued_event_bytes);
    assert_eq!(rejected[0]["pending_limit"], 8);
    assert_eq!(budget.usage().subscriptions, 0);
    assert_eq!(budget.usage().queued_event_bytes, 4);
    disconnect(client, task).await;
    candidate.retire().unwrap();
    drop(held);
    assert_eq!(budget.usage(), ControlBudgetUsage::default());
}

#[tokio::test]
async fn ipc_budget_diagnostics_report_the_snapshot_response_workspace_growth() {
    // With the 1024-byte writer and a 2816-byte holder the ACK still fits.
    // A small selection fits the physical book but crosses foreground
    // headroom. A larger first allocation must still report the Root limit.
    for (rows, charge, limit) in [
        (12, "SnapshotResponseBytes", 3584),
        (80, "ResponseBytes", 4096),
    ] {
        let (engine, handle) = super::events::handles();
        for index in 0..rows {
            let mut session = Session::new(
                0,
                Address::Domain(format!("flow-{index}.invalid")),
                443,
                Network::Tcp,
                ProtocolType::new("test"),
            );
            engine
                .inner()
                .prepare_session(&mut session, "test")
                .unwrap();
        }
        let mut limits = ControlBudgetLimits::from_runtime(&Default::default());
        limits.messages.response_bytes_total = 4096;
        let budget = ControlBudget::new(limits);
        let held = budget.reserve(ControlCharge::ResponseBytes(2816)).unwrap();
        let logs = Logs::default();
        let (mut client, task) = connection(handle, budget.clone(), &logs);

        assert_rejected(subscribe(&mut client, json!([])).await);
        let rejected = logs.fields("IPC subscription budget rejected");
        assert_eq!(rejected.len(), 1);
        assert_eq!(rejected[0]["charge"], charge);
        assert_eq!(rejected[0]["stage"], "initial_snapshot");
        let used = rejected[0]["used"].as_u64().unwrap();
        let requested = rejected[0]["requested"].as_u64().unwrap();
        assert!(used >= 3840);
        assert!(used + requested > limit);
        if charge == "SnapshotResponseBytes" {
            assert!(used + requested <= 4096);
        }
        assert_eq!(rejected[0]["limit"], limit);
        assert_eq!(budget.usage().subscriptions, 0);
        assert_eq!(budget.usage().queued_event_bytes, 0);
        disconnect(client, task).await;
        assert_eq!(budget.usage().response_bytes, 2816);
        drop(held);
        assert_eq!(budget.usage(), ControlBudgetUsage::default());
    }
}

#[tokio::test]
async fn frame_timeline_correlates_ids_and_distinguishes_writer_wait_without_logging_bodies() {
    let (engine, handle) = super::events::handles();
    let budget = ControlBudget::new(ControlBudgetLimits::from_runtime(&Default::default()));
    let logs = Logs::default();
    let (mut peer, original) = connection(handle, budget.clone(), &logs);
    for id in [
        json!(159),
        json!("caller-159"),
        json!({"not-a-log-field":"sensitive"}),
    ] {
        let query = json!({"type":"query","request":{"health":{}},"id":id});
        peer.get_mut()
            .write_all(format!("{query}\n").as_bytes())
            .await
            .unwrap();
        let mut line = String::new();
        peer.read_line(&mut line).await.unwrap();
        assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["id"], id);
    }
    disconnect(peer, original).await;
    let rows = logs.fields("IPC frame timeline");
    assert_eq!(rows.len(), 3);
    for (row, id) in rows.iter().zip(["159", "caller-159", "-"]) {
        assert_eq!(row["request_id"], id);
        assert_eq!(row["kind"], "health");
        assert_eq!(row["core_instance_id"], engine.inner().core_instance_id());
        assert_eq!(row["wrote"], true);
        for key in [
            "connection_id",
            "receive_us",
            "decode_us",
            "queue_us",
            "execute_us",
            "writer_lock_us",
            "serialize_us",
            "write_us",
            "pending_commands",
            "queued_event_bytes",
        ] {
            assert!(row[key].is_u64(), "{key}: {row}");
        }
        assert!(!row.to_string().contains("sensitive"));
    }
    assert_eq!(budget.usage(), ControlBudgetUsage::default());
}
