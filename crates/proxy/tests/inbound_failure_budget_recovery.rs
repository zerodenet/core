//! Regression tests for bounded accepted-task failure reclamation, cross-inbound
//! metadata budget isolation, real readiness/health reporting, and reload/shutdown.

#[path = "support/diagnostics.rs"]
mod diagnostics_fixture;

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use zero_api::{QueryRequest, QueryResponse, QueryService};
use zero_config::RuntimeConfig;
use zero_engine::EngineHandle;
use zero_proxy::{Proxy, ProxyHandle};
use zero_runtime::configuration::{ControlBudget, ControlBudgetLimits, ControlCharge};

fn reserve_free_tcp_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral port")
        .local_addr()
        .expect("ephemeral local addr")
        .port()
}

/// Spawns a real TCP upstream fixture that holds its bound socket for its entire
/// lifetime. When `rst_mode` is true, each accepted connection is reset with
/// `SO_LINGER(0)` to produce a genuine TCP RST; when false, it echoes bytes.
async fn spawn_toggleable_upstream(
    rst_mode: Arc<AtomicBool>,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream fixture");
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let reset = rst_mode.load(Ordering::Acquire);
            tokio::spawn(async move {
                if reset {
                    #[allow(deprecated)]
                    let _ = stream.set_linger(Some(Duration::ZERO));
                    drop(stream);
                    return;
                }
                let mut buf = [0u8; 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (port, task)
}

async fn echo_roundtrip(port: u16, payload: &[u8]) {
    let mut stream = timeout(
        Duration::from_secs(3),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .expect("connect timeout")
    .expect("connect ok");
    timeout(Duration::from_secs(3), stream.write_all(payload))
        .await
        .expect("write timeout")
        .expect("write ok");
    let mut buf = vec![0u8; payload.len()];
    timeout(Duration::from_secs(3), stream.read_exact(&mut buf))
        .await
        .expect("read timeout")
        .expect("read ok");
    assert_eq!(&buf, payload);
}

fn direct_two_inbound_config(
    faulty_in_port: u16,
    faulty_upstream_port: u16,
    healthy_in_port: u16,
    healthy_upstream_port: u16,
    max_allocations: usize,
) -> RuntimeConfig {
    RuntimeConfig::parse(
        &serde_json::json!({
            "runtime": {
                "packet_driver_metadata_total_max_allocations": max_allocations
            },
            "inbounds": [
                {
                    "tag": "faulty-in",
                    "listen": { "address": "127.0.0.1", "port": faulty_in_port },
                    "protocol": {
                        "type": "direct",
                        "target": "127.0.0.1",
                        "port": faulty_upstream_port
                    }
                },
                {
                    "tag": "healthy-in",
                    "listen": { "address": "127.0.0.1", "port": healthy_in_port },
                    "protocol": {
                        "type": "direct",
                        "target": "127.0.0.1",
                        "port": healthy_upstream_port
                    }
                }
            ],
            "outbounds": [
                { "tag": "direct", "protocol": { "type": "direct" } }
            ],
            "route": {
                "rules": [],
                "final": { "type": "direct" }
            }
        })
        .to_string(),
    )
    .expect("parse direct two-inbound config")
}

#[tokio::test]
async fn sustained_direct_inbound_failures_reclaim_budget_isolate_sibling_and_survive_reload() {
    let faulty_rst = Arc::new(AtomicBool::new(true));
    let healthy_rst = Arc::new(AtomicBool::new(false));
    let (faulty_up_port, faulty_up_task) = spawn_toggleable_upstream(faulty_rst.clone()).await;
    let (healthy_up_port, healthy_up_task) = spawn_toggleable_upstream(healthy_rst.clone()).await;

    let faulty_in_port = reserve_free_tcp_port();
    let healthy_in_port = reserve_free_tcp_port();

    // Matches the issue's isolated repro budget (1024 allocations), where ~198
    // failures previously froze the listener forever.
    let config = direct_two_inbound_config(
        faulty_in_port,
        faulty_up_port,
        healthy_in_port,
        healthy_up_port,
        1024,
    );
    let proxy = Proxy::new(config).expect("build proxy");
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone());
    let running = proxy.spawn();
    running
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .expect("proxy ready");

    // Baseline check on healthy-in.
    echo_roundtrip(healthy_in_port, b"baseline-ok").await;

    // Drive 300 consecutive TCP RST failures through faulty-in (well past the
    // historical ~198 failure exhaustion cliff at 1024 metadata allocations).
    for i in 0..300usize {
        let mut client = timeout(
            Duration::from_secs(3),
            TcpStream::connect(("127.0.0.1", faulty_in_port)),
        )
        .await
        .unwrap_or_else(|_| panic!("faulty-in connect timed out at failure #{i}"))
        .expect("connect to faulty-in");
        let _ = client.write_all(b"ping").await;
        let mut buf = [0u8; 16];
        let _ = timeout(Duration::from_secs(2), client.read(&mut buf)).await;
        drop(client);
    }

    // Trigger one real RST on healthy-in, then restore echo (the exact cross-
    // inbound failure sequence that previously dragged down healthy-in too).
    healthy_rst.store(true, Ordering::Release);
    {
        let mut client = timeout(
            Duration::from_secs(3),
            TcpStream::connect(("127.0.0.1", healthy_in_port)),
        )
        .await
        .expect("healthy-in rst connect")
        .expect("connect ok");
        let _ = client.write_all(b"rst-blip").await;
        let mut buf = [0u8; 16];
        let _ = timeout(Duration::from_secs(2), client.read(&mut buf)).await;
    }
    healthy_rst.store(false, Ordering::Release);
    echo_roundtrip(healthy_in_port, b"sibling-still-healthy").await;

    // Restore faulty-in's upstream and verify faulty-in immediately forwards
    // traffic again without restarting the process.
    faulty_rst.store(false, Ordering::Release);
    echo_roundtrip(faulty_in_port, b"faulty-recovered").await;

    // Verify Health and Diagnostics snapshots agree and expose bounded failure
    // reclamation and non-exhausted metadata budget.
    let QueryResponse::Health(health) = handle
        .query(QueryRequest::Health(Default::default()))
        .expect("health query")
    else {
        panic!("expected Health response");
    };
    assert!(health.healthy, "expected healthy=true, got {health:?}");
    assert_eq!(health.process_alive, Some(true));
    assert_eq!(health.forwarding_ready, Some(true));
    assert!(health.degraded_reasons.is_empty());
    let budget = health.metadata_budget.expect("metadata_budget present");
    assert!(
        !budget.exhausted,
        "budget must not be exhausted: {budget:?}"
    );
    assert_eq!(budget.limit_allocations, 1024);
    assert!(
        budget.occupied_allocations < 256,
        "occupied allocations should stay strictly bounded, got {budget:?}"
    );
    let faulty_row = health
        .inbound_listeners
        .iter()
        .find(|row| row.tag == "faulty-in")
        .expect("faulty-in listener health row");
    assert!(!faulty_row.capacity_waiting);
    assert!(
        faulty_row.retained_failures <= 10,
        "retained failures must stay bounded, got {faulty_row:?}"
    );
    assert!(
        faulty_row.total_reclaimed_failures > 0 || faulty_row.total_received_failures <= 10,
        "expected reclaimed failures when failures exceeded retention window: {faulty_row:?}"
    );

    // Control streaming health/diagnostics must match `ProxyHandle::query`.
    let book = ControlBudget::new(ControlBudgetLimits::from_runtime(&Default::default()));
    let mut workspace = book.reserve(ControlCharge::ResponseBytes(0)).unwrap();
    let stream_health = handle.control_health_query(&mut workspace).unwrap();
    assert_eq!(
        serde_json::to_value(stream_health.body()).unwrap(),
        serde_json::to_value(&health).unwrap()
    );
    drop(stream_health);
    drop(workspace);

    let QueryResponse::Diagnostics(diag) = handle
        .query(QueryRequest::Diagnostics(Default::default()))
        .expect("diagnostics query")
    else {
        panic!("expected Diagnostics response");
    };
    assert_eq!(diag["healthy"], true);
    assert_eq!(diag["process_alive"], true);
    assert_eq!(diag["forwarding_ready"], true);
    let mut workspace = book.reserve(ControlCharge::ResponseBytes(0)).unwrap();
    let stream_diag = handle.control_diagnostics_query(&mut workspace).unwrap();
    diagnostics_fixture::assert_parity(serde_json::to_value(stream_diag.body()).unwrap(), diag);
    drop(stream_diag);
    drop(workspace);

    // Verify hot config reload and clean shutdown succeed without dangling budget.
    let new_healthy_port = reserve_free_tcp_port();
    let reloaded = direct_two_inbound_config(
        faulty_in_port,
        faulty_up_port,
        new_healthy_port,
        healthy_up_port,
        1024,
    );
    handle
        .apply_config_and_wait(reloaded, Duration::from_secs(5))
        .await
        .expect("hot reload succeeds");
    echo_roundtrip(new_healthy_port, b"after-reload-ok").await;

    timeout(Duration::from_secs(5), running.shutdown())
        .await
        .expect("shutdown timeout")
        .expect("clean shutdown");
    faulty_up_task.abort();
    healthy_up_task.abort();
}

#[tokio::test]
async fn health_and_diagnostics_report_degraded_when_capacity_waiting_and_recover_when_freed() {
    let healthy_rst = Arc::new(AtomicBool::new(false));
    let (up_port, up_task) = spawn_toggleable_upstream(healthy_rst).await;
    let in_port = reserve_free_tcp_port();

    // Very tight global metadata budget so a small burst of concurrent active
    // connections fills the budget and forces the listener into real
    // `accept_owned_wait` capacity backpressure.
    let config = RuntimeConfig::parse(
        &serde_json::json!({
            "runtime": {
                "packet_driver_metadata_total_max_allocations": 32
            },
            "inbounds": [
                {
                    "tag": "watched-in",
                    "listen": { "address": "127.0.0.1", "port": in_port },
                    "protocol": {
                        "type": "direct",
                        "target": "127.0.0.1",
                        "port": up_port
                    }
                }
            ],
            "outbounds": [
                { "tag": "direct", "protocol": { "type": "direct" } }
            ],
            "route": {
                "rules": [],
                "final": { "type": "direct" }
            }
        })
        .to_string(),
    )
    .expect("parse config");

    let proxy = Proxy::new(config).expect("build proxy");
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone());
    let running = proxy.spawn();
    running
        .wait_ready(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .expect("proxy ready");

    // Hold concurrent connections open until the listener enters genuine
    // capacity waiting (or budget exhaustion) while the process stays alive.
    let mut held = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let degraded_health = loop {
        if held.len() < 16 {
            if let Ok(Ok(mut stream)) = timeout(
                Duration::from_millis(200),
                TcpStream::connect(("127.0.0.1", in_port)),
            )
            .await
            {
                let _ = stream.write_all(b"h").await;
                held.push(stream);
            }
        }
        let QueryResponse::Health(h) = handle
            .query(QueryRequest::Health(Default::default()))
            .expect("health query")
        else {
            panic!("expected Health");
        };
        if !h.healthy {
            break h;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected listener to report degraded/capacity_waiting under 32-alloc budget; last={h:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };

    assert_eq!(degraded_health.process_alive, Some(true));
    assert_eq!(degraded_health.forwarding_ready, Some(false));
    assert!(!degraded_health.healthy);
    assert!(
        !degraded_health.degraded_reasons.is_empty(),
        "degraded_reasons must explain why forwarding is not ready: {degraded_health:?}"
    );
    let watched = degraded_health
        .inbound_listeners
        .iter()
        .find(|row| row.tag == "watched-in")
        .expect("watched-in row");
    assert!(
        watched.capacity_waiting || degraded_health.metadata_budget.unwrap().exhausted,
        "expected capacity_waiting or budget exhausted: {degraded_health:?}"
    );

    let QueryResponse::Diagnostics(degraded_diag) = handle
        .query(QueryRequest::Diagnostics(Default::default()))
        .expect("diagnostics query while degraded")
    else {
        panic!("expected Diagnostics");
    };
    assert_eq!(degraded_diag["process_alive"], true);
    assert_eq!(degraded_diag["forwarding_ready"], false);
    assert_eq!(degraded_diag["healthy"], false);

    // Close the held connections so budget pressure lifts: the listener must
    // self-recover without restarting Zero, Health must return healthy=true,
    // and new forwarding traffic must succeed immediately.
    drop(held);

    let recover_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let QueryResponse::Health(recovered) = handle
            .query(QueryRequest::Health(Default::default()))
            .expect("health query after release")
        else {
            panic!("expected Health");
        };
        if recovered.healthy && recovered.forwarding_ready == Some(true) {
            assert!(recovered.degraded_reasons.is_empty());
            break;
        }
        assert!(
            tokio::time::Instant::now() < recover_deadline,
            "health did not recover after releasing pressure: {recovered:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    echo_roundtrip(in_port, b"recovered-after-pressure").await;

    timeout(Duration::from_secs(5), running.shutdown())
        .await
        .expect("shutdown timeout")
        .expect("clean shutdown");
    up_task.abort();
}
