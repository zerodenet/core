//! Regression coverage for zerodenet/core#149:
//! 1. Single accepted connection outliving the reclaim close budget must not
//!    terminate the TCP listener or refund capacity early, and must complete
//!    with its original close receipt once the held I/O reference is released
//!    while a sibling TCP inbound keeps transferring.
//! 2. Accept, task-registration, and connection-reclaim errors preserve
//!    original operation, stage, reason, impact, IO kind, OS error code, and
//!    inbound attribution without leaking user credentials; nested Host faults
//!    continue to trigger `stop_host`.
//! 3. An isolated single TCP listener exit confirms old task/native closure
//!    before automatically rebuilding only that inbound from the active config,
//!    with bounded exponential backoff, circuit breaking, and no resurrection
//!    after removal/disable/supersession/shutdown, leaving sibling connections
//!    uninterrupted.
//! 4. Health & diagnostics APIs expose per-inbound port/transport/readiness/
//!    isolation/missing/recovery state identically across query and budgeted
//!    streaming paths.

use std::num::NonZeroUsize;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio::time::{timeout, Instant};
use zero_api::{
    HealthSnapshot, InboundListenerRecoveryPhase, InboundListenerState, QueryRequest,
    QueryResponse, QueryService,
};
use zero_config::RuntimeConfig;
use zero_engine::{EngineError, EngineHandle};
use zero_platform_tokio::contract::{
    context::{AcceptContext, HandshakeContext},
    inbound::{AcceptedRequest, DynInboundSource, InboundHandshake, PendingInbound},
    BoxFuture, ChannelError, DeliveryState, Impact, Reason, Stage,
};
use zero_platform_tokio::{ControlledTcpListener, TokioSocket};
use zero_runtime::configuration::{ControlBudget, ControlBudgetLimits, ControlCharge};

use crate::runtime::inbound_operation::diagnostics::{
    extract_failure_diagnostics, InboundOperation, InboundOperationError,
};
use crate::runtime::inbound_operation::source::override_reclaim_close_budget_for_test;
use crate::runtime::orchestration::inbound_recovery::{
    override_recovery_policy_for_test, override_recovery_policy_with_stability_for_test,
};
use crate::runtime::orchestration::state::OrchestrationState;
use crate::runtime::orchestration::supervision::{
    component_failure, listener_failure, SourceFailureDisposition,
};
use crate::runtime::{Proxy, ProxyHandle};

#[derive(Default)]
struct CapturedEvent {
    fields: Vec<(String, String)>,
}

impl CapturedEvent {
    fn rendered(&self) -> String {
        self.fields
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

struct EventFieldVisitor<'a> {
    fields: &'a mut Vec<(String, String)>,
}

impl tracing::field::Visit for EventFieldVisitor<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.fields
            .push((field.name().to_owned(), format!("{value:?}")));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.fields
            .push((field.name().to_owned(), value.to_owned()));
    }

    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        self.fields
            .push((field.name().to_owned(), value.to_string()));
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.fields
            .push((field.name().to_owned(), value.to_string()));
    }

    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.fields
            .push((field.name().to_owned(), value.to_string()));
    }
}

#[derive(Clone, Default)]
struct CapturingSubscriber {
    events: Arc<Mutex<Vec<CapturedEvent>>>,
}

impl tracing::Subscriber for CapturingSubscriber {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut fields = Vec::new();
        event.record(&mut EventFieldVisitor {
            fields: &mut fields,
        });
        self.events.lock().unwrap().push(CapturedEvent { fields });
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

static RECLAIM_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn free_tcp_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral port")
        .local_addr()
        .expect("ephemeral local addr")
        .port()
}

async fn spawn_echo_server() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind echo server");
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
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

async fn roundtrip_existing(stream: &mut TcpStream, payload: &[u8]) {
    timeout(Duration::from_secs(3), stream.write_all(payload))
        .await
        .expect("write timeout")
        .expect("write ok");
    let mut buf = vec![0u8; payload.len()];
    timeout(Duration::from_secs(3), stream.read_exact(&mut buf))
        .await
        .expect("read timeout")
        .expect("read ok");
    assert_eq!(buf, payload);
}

async fn roundtrip_new(port: u16, payload: &[u8]) {
    let mut stream = timeout(
        Duration::from_secs(3),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .expect("connect timeout")
    .expect("connect ok");
    roundtrip_existing(&mut stream, payload).await;
}

fn two_direct_tcp_config(
    port_a: u16,
    upstream_a: u16,
    port_b: u16,
    upstream_b: u16,
) -> RuntimeConfig {
    RuntimeConfig::parse(
        &serde_json::json!({
            "inbounds": [
                {
                    "tag": "entry-a",
                    "listen": { "address": "127.0.0.1", "port": port_a },
                    "udp": { "enabled": false },
                    "protocol": {
                        "type": "direct",
                        "target": "127.0.0.1",
                        "port": upstream_a
                    }
                },
                {
                    "tag": "entry-b",
                    "listen": { "address": "127.0.0.1", "port": port_b },
                    "udp": { "enabled": false },
                    "protocol": {
                        "type": "direct",
                        "target": "127.0.0.1",
                        "port": upstream_b
                    }
                }
            ],
            "route": { "rules": [], "final": { "type": "direct" } }
        })
        .to_string(),
    )
    .expect("valid two-inbound config")
}

fn single_direct_tcp_config(tag: &str, port: u16, upstream: u16) -> RuntimeConfig {
    RuntimeConfig::parse(
        &serde_json::json!({
            "inbounds": [
                {
                    "tag": tag,
                    "listen": { "address": "127.0.0.1", "port": port },
                    "udp": { "enabled": false },
                    "protocol": {
                        "type": "direct",
                        "target": "127.0.0.1",
                        "port": upstream
                    }
                }
            ],
            "route": { "rules": [], "final": { "type": "direct" } }
        })
        .to_string(),
    )
    .expect("valid single-inbound config")
}

fn normalize_volatile_health_fields(value: &mut serde_json::Value) {
    if let Some(waits) = value
        .get_mut("cleanup_waits")
        .and_then(serde_json::Value::as_array_mut)
    {
        for wait in waits {
            if let Some(obj) = wait.as_object_mut() {
                if obj.contains_key("elapsed_ms") {
                    obj.insert("elapsed_ms".to_owned(), serde_json::json!(0));
                }
            }
        }
    }
}

fn query_health_with_budget_parity(handle: &ProxyHandle) -> HealthSnapshot {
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
    assert_eq!(diag["forwarding_ready"], health.forwarding_ready.unwrap());

    let book = ControlBudget::new(ControlBudgetLimits::from_runtime(&Default::default()));
    let mut workspace = book.reserve(ControlCharge::ResponseBytes(0)).unwrap();
    let stream_health = handle.control_health_query(&mut workspace).unwrap();
    let mut stream_health_json = serde_json::to_value(stream_health.body()).unwrap();
    let mut query_health_json = serde_json::to_value(&health).unwrap();
    normalize_volatile_health_fields(&mut stream_health_json);
    normalize_volatile_health_fields(&mut query_health_json);
    assert_eq!(stream_health_json, query_health_json);
    drop(stream_health);
    drop(workspace);
    assert_eq!(book.usage().response_bytes, 0);

    let mut workspace = book.reserve(ControlCharge::ResponseBytes(0)).unwrap();
    let stream_diag = handle.control_diagnostics_query(&mut workspace).unwrap();
    let mut stream_diag_json = serde_json::to_value(stream_diag.body()).unwrap();
    let mut query_diag_json = diag;
    normalize_volatile_health_fields(&mut stream_diag_json);
    normalize_volatile_health_fields(&mut query_diag_json);
    crate::diagnostics_fixture::assert_parity(stream_diag_json, query_diag_json);
    drop(stream_diag);
    drop(workspace);
    assert_eq!(book.usage().response_bytes, 0);

    health
}

struct HeldIoHandshake {
    socket: TokioSocket,
    hold_slot: Option<oneshot::Sender<TokioSocket>>,
    second_started: Option<oneshot::Sender<()>>,
}

impl InboundHandshake for HeldIoHandshake {
    async fn complete(
        mut self,
        _context: HandshakeContext,
    ) -> Result<AcceptedRequest, ChannelError> {
        if let Some(hold) = self.hold_slot.take() {
            // Transfer the real accepted socket out before ending the primary
            // accepted task so the I/O reference intentionally outlives the
            // primary task and exceeds the single reclaim close budget.
            let _ = hold.send(self.socket);
            return Err(ChannelError::new(
                Stage::Receive,
                Reason::Io,
                Impact::Session,
            ));
        }
        if let Some(started) = self.second_started.take() {
            let _ = started.send(());
        }
        let mut buf = [0u8; 4];
        let _ = self.socket.read_exact(&mut buf).await;
        let _ = self.socket.write_all(&buf).await;
        let _ = self.socket.shutdown().await;
        Err(ChannelError::new(Stage::Close, Reason::Io, Impact::Session))
    }
}

struct ControlledHoldSource {
    listener: ControlledTcpListener,
    accepted_count: Arc<AtomicUsize>,
    first_hold: Mutex<Option<oneshot::Sender<TokioSocket>>>,
    second_started: Mutex<Option<oneshot::Sender<()>>>,
}

impl DynInboundSource for ControlledHoldSource {
    fn next(
        &mut self,
        context: AcceptContext,
    ) -> BoxFuture<'_, Result<Option<PendingInbound>, ChannelError>> {
        Box::pin(async move {
            let (accepted, _peer) = tokio::select! { biased;
                _ = context.cancel.cancelled() => {
                    return Err(ChannelError::new(
                        Stage::Receive,
                        Reason::Cancelled,
                        Impact::Component,
                    ));
                }
                res = self.listener.accept_owned() => res?,
            };
            let seq = self.accepted_count.fetch_add(1, Ordering::AcqRel);
            let hold_slot = if seq == 0 {
                self.first_hold.lock().unwrap().take()
            } else {
                None
            };
            let second_started = if seq == 1 {
                self.second_started.lock().unwrap().take()
            } else {
                None
            };
            let pending = accepted.into_pending(move |socket| HeldIoHandshake {
                socket,
                hold_slot,
                second_started,
            })?;
            Ok(Some(pending))
        })
    }
}

#[tokio::test]
async fn reclaim_timeout_does_not_terminate_listener_or_refund_capacity_until_io_released() {
    let _guard = RECLAIM_TEST_LOCK.lock().await;
    let _budget_guard = override_reclaim_close_budget_for_test(Duration::from_millis(50));

    // Entry B: real sibling TCP inbound with a continuously active long-lived connection.
    let (upstream_b, echo_b) = spawn_echo_server().await;
    let port_b = free_tcp_port();
    let proxy_b = Proxy::new(single_direct_tcp_config("entry-b", port_b, upstream_b)).unwrap();
    let running_b = proxy_b.spawn();
    let mut ready_b = proxy_b.orchestration_ready.subscribe();
    timeout(Duration::from_secs(5), ready_b.wait_for(|ready| *ready))
        .await
        .expect("entry-b ready")
        .unwrap();
    let mut sibling_b = TcpStream::connect(("127.0.0.1", port_b)).await.unwrap();
    roundtrip_existing(&mut sibling_b, b"sibling-b-before-reclaim-delay").await;

    // Entry A: real ControlledTcpListener running through production `source::run`
    // with accepted capacity limit = 1.
    let (upstream_a, echo_a) = spawn_echo_server().await;
    let proxy_a = Proxy::new(single_direct_tcp_config("entry-a", 0, upstream_a)).unwrap();
    let config_a = proxy_a.engine().config();
    proxy_a
        .protocols
        .start_components(config_a.clone(), Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    proxy_a
        .protocols
        .commit_components(&config_a, || Ok(()))
        .unwrap();
    let prepared = proxy_a
        .protocols
        .prepare_inbound_bind(config_a.inbounds[0].clone(), None)
        .unwrap()
        .unwrap();
    let (shutdown_tx, _) = watch::channel(false);
    let mut lease = proxy_a
        .inbound_owners
        .reserve_listener(
            "entry-a",
            &config_a,
            &proxy_a.protocols,
            prepared,
            shutdown_tx.clone(),
            NonZeroUsize::new(1).unwrap(),
        )
        .unwrap();
    lease.bind_tcp().unwrap();
    let (_recipe, view, installed) = lease.finish().unwrap().promote_definition().unwrap();
    let crate::runtime::inbound_owners::NativeListenerView::Tcp(listener) = view else {
        panic!("expected TCP listener view");
    };
    let owner_a = installed.owner();
    let addr_a = listener.local_addr().unwrap();

    let (hold_tx, hold_rx) = oneshot::channel();
    let (second_tx, mut second_rx) = oneshot::channel();
    let accepted_count = Arc::new(AtomicUsize::new(0));
    let source = Box::new(ControlledHoldSource {
        listener,
        accepted_count: accepted_count.clone(),
        first_hold: Mutex::new(Some(hold_tx)),
        second_started: Mutex::new(Some(second_tx)),
    });
    let runtime_a = crate::runtime::route_runtime::InboundListenerRuntime::new(
        crate::runtime::route_runtime::SharedIngressRuntimeServices::new(
            proxy_a.tcp_runtime_services(),
        ),
        "entry-a".into(),
        Some(owner_a.task_access()),
    )
    .with_inbound_instance(owner_a.identity())
    .with_readiness(owner_a.readiness());

    owner_a
        .spawn_driver(crate::runtime::inbound_operation::source::run(
            source,
            runtime_a,
            shutdown_tx.subscribe(),
            NonZeroUsize::new(1).unwrap(),
            "direct",
        ))
        .unwrap();
    owner_a.seal_listener_installation();
    let observer_owner = owner_a.clone();
    let observer = tokio::spawn(async move { observer_owner.observe_listener().await });
    timeout(Duration::from_secs(2), owner_a.wait_ready())
        .await
        .expect("entry-a ready timeout")
        .unwrap();

    // Connection 1 arrives, primary task finishes, yet `held_socket` keeps the
    // accepted I/O reference alive well beyond the 50 ms reclaim close budget.
    let _client1 = TcpStream::connect(addr_a).await.unwrap();
    let held_socket = timeout(Duration::from_secs(2), hold_rx)
        .await
        .expect("connection 1 accepted and held")
        .unwrap();

    // Wait > 4x the single reclaim budget while connection 2 tries to enter.
    let mut client2 = TcpStream::connect(addr_a).await.unwrap();
    tokio::time::sleep(Duration::from_millis(220)).await;

    assert!(
        owner_a.is_running() && !owner_a.is_faulted(),
        "listener A must stay alive while waiting for held accepted I/O reclaim"
    );
    assert!(
        owner_a.accepted_closed_for_test().is_none(),
        "original accepted close receipt must not be fabricated before I/O release"
    );
    assert_eq!(
        accepted_count.load(Ordering::Acquire),
        1,
        "capacity limit=1 must not be refunded early while connection 1 reclaim is pending"
    );
    assert!(
        second_rx.try_recv().is_err(),
        "connection 2 must remain unaccepted until connection 1 finishes original reclaim"
    );

    // Sibling B continues transferring uninterrupted during A's delayed reclaim.
    roundtrip_existing(&mut sibling_b, b"sibling-b-during-reclaim-delay").await;

    // Release connection 1's held I/O reference -> original close receipt is
    // recorded, capacity is refunded, and connection 2 is immediately served.
    drop(held_socket);
    drop(_client1);

    timeout(Duration::from_secs(2), &mut second_rx)
        .await
        .expect("connection 2 accepted after original reclaim")
        .unwrap();
    let (claim, closed) = owner_a
        .accepted_closed_for_test()
        .expect("original accepted close receipt recorded after I/O release");
    assert!(closed.matches(&claim));

    roundtrip_existing(&mut client2, b"ping").await;
    drop(client2);

    // Sibling B remains completely unaffected.
    roundtrip_existing(&mut sibling_b, b"sibling-b-after-reclaim-complete").await;

    // Cleanly shut down both listeners and confirm original receipts.
    shutdown_tx.send_replace(true);
    owner_a.request_stop();
    timeout(Duration::from_secs(2), observer)
        .await
        .expect("observer join")
        .unwrap()
        .expect("listener A clean shutdown");
    let receipt = proxy_a
        .inbound_owners
        .confirm_shutdown("entry-a", Instant::now() + Duration::from_secs(2))
        .await
        .unwrap()
        .unwrap();
    proxy_a
        .inbound_owners
        .release_closed(receipt, |_| Ok(()))
        .unwrap();
    proxy_a
        .protocols
        .shutdown_components(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();

    drop(sibling_b);
    running_b.shutdown().await.unwrap();
    echo_a.abort();
    echo_b.abort();
}

#[tokio::test]
async fn structured_diagnostics_preserve_accept_register_reclaim_and_host_faults() {
    let (upstream_a, echo_a) = spawn_echo_server().await;
    let port_a = free_tcp_port();
    let proxy = Proxy::new(single_direct_tcp_config("entry-a", port_a, upstream_a)).unwrap();
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone());

    let cases: [(&str, InboundOperation, Stage, Reason, Option<i32>); 3] = [
        (
            "accept",
            InboundOperation::Accept,
            Stage::Receive,
            Reason::Io,
            Some(24),
        ),
        (
            "register_task",
            InboundOperation::RegisterTask,
            Stage::Prepare,
            Reason::Capacity,
            None,
        ),
        (
            "reclaim_connection",
            InboundOperation::ReclaimConnection,
            Stage::Close,
            Reason::Io,
            Some(104),
        ),
    ];

    for (expected_op, op, stage, reason, os_code) in cases {
        let (stop_tx, _) = watch::channel(false);
        let installed = proxy
            .inbound_owners
            .install_listener("entry-a", &proxy.protocols, 1, stop_tx)
            .unwrap();
        let owner = installed.owner();
        let instance = owner.identity();
        owner.seal_listener_installation();

        let inner_err: Box<dyn std::error::Error + Send + Sync> = match os_code {
            Some(code) => Box::new(std::io::Error::from_raw_os_error(code)),
            None => Box::new(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "secret leak guard https://alice:superSecret@panel.example/sub?token=tok_999",
            )),
        };
        let channel_err = ChannelError::new(stage, reason, Impact::Component)
            .with_source(std::io::Error::other(inner_err));
        let op_err: EngineError =
            std::io::Error::other(InboundOperationError::new(op, channel_err)).into();
        let observed = owner.observer_error(op_err);

        let diag = extract_failure_diagnostics(&observed, InboundOperation::ListenerExit);
        assert_eq!(diag.operation, op);
        assert_eq!(diag.stage, stage);
        assert_eq!(diag.reason, reason);
        assert_eq!(diag.impact, Impact::Component);
        assert_eq!(diag.os_error, os_code);
        assert!(!diag.cause_chain.contains("superSecret"));
        assert!(!diag.cause_chain.contains("tok_999"));

        let subscriber = CapturingSubscriber::default();
        let captured = subscriber.events.clone();
        let disposition =
            tracing::subscriber::with_default(subscriber, || listener_failure(&proxy, observed))
                .expect("component fault isolated");
        assert_eq!(
            disposition,
            SourceFailureDisposition::Isolated {
                instance,
                tag: Some("entry-a".to_owned()),
                auto_recover: true,
            }
        );

        {
            let events = captured.lock().unwrap();
            assert!(
                !events.is_empty(),
                "supervision must emit structured tracing events"
            );
            for event in events.iter() {
                let rendered = event.rendered();
                assert!(
                    !rendered.contains("superSecret"),
                    "tracing event leaked raw password: {rendered}"
                );
                assert!(
                    !rendered.contains("tok_999"),
                    "tracing event leaked raw query token: {rendered}"
                );
                assert!(
                    !rendered.contains("alice:superSecret"),
                    "tracing event leaked raw userinfo: {rendered}"
                );
                assert!(
                    event.field("source").is_none(),
                    "supervision tracing event must not emit unsanitized raw Debug `source` field: {rendered}"
                );
            }
            let fault_event = events
                .iter()
                .find(|e| e.field("operation") == Some(expected_op))
                .expect("captured supervision event with expected operation");
            assert_eq!(fault_event.field("inbound_tag"), Some("entry-a"));
            assert_eq!(fault_event.field("protocol"), Some("direct"));
            assert_eq!(fault_event.field("transport"), Some("tcp"));
            assert!(fault_event.field("stage").is_some());
            assert!(fault_event.field("reason").is_some());
            assert!(fault_event.field("cause_chain").is_some());
            if let Some(code) = os_code {
                assert_eq!(
                    fault_event.field("os_error"),
                    Some(code.to_string().as_str())
                );
            }
        }

        let health = query_health_with_budget_parity(&handle);
        assert!(!health.healthy);
        assert_eq!(health.isolated_inbounds, 1);
        let listener_health = health
            .inbound_listeners
            .iter()
            .find(|l| l.tag == "entry-a")
            .expect("entry-a in health snapshot");
        assert_eq!(listener_health.protocol.as_deref(), Some("direct"));
        assert_eq!(listener_health.transport.as_deref(), Some("tcp"));
        assert_eq!(listener_health.listen_port, Some(port_a));
        assert_eq!(
            listener_health.instance_component,
            Some(instance.component.0)
        );
        assert_eq!(
            listener_health.instance_generation,
            Some(instance.generation.0)
        );
        assert!(listener_health.isolated);
        assert_eq!(listener_health.state, Some(InboundListenerState::Isolated));
        let failure = listener_health
            .last_failure
            .as_ref()
            .expect("structured last_failure recorded");
        assert_eq!(failure.operation, expected_op);
        assert_eq!(failure.stage, diag.stage_str());
        assert_eq!(failure.reason, diag.reason_str());
        assert_eq!(failure.impact, "component");
        assert_eq!(failure.os_error, os_code);
        assert!(!failure.summary.contains("superSecret"));
        assert!(!failure.summary.contains("tok_999"));

        let receipt = proxy
            .inbound_owners
            .confirm_shutdown("entry-a", Instant::now() + Duration::from_secs(2))
            .await
            .unwrap()
            .unwrap();
        proxy
            .inbound_owners
            .release_closed(receipt, |_| Ok(()))
            .unwrap();
    }

    // Unattributed listener failure and component_failure logs must also scrub
    // raw URL credentials while retaining structured fields and OS error codes.
    let unattributed_err: EngineError = std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "bind failed via https://bob:topSecret@panel.example/sub?token=tok_unattrib",
    )
    .into();
    let unattrib_sub = CapturingSubscriber::default();
    let unattrib_events = unattrib_sub.events.clone();
    let unattrib_res = tracing::subscriber::with_default(unattrib_sub, || {
        listener_failure(&proxy, unattributed_err)
    });
    assert!(unattrib_res.is_err());
    for event in unattrib_events.lock().unwrap().iter() {
        let rendered = event.rendered();
        assert!(
            !rendered.contains("topSecret"),
            "leaked password: {rendered}"
        );
        assert!(
            !rendered.contains("tok_unattrib"),
            "leaked token: {rendered}"
        );
        assert!(
            event.field("source").is_none(),
            "raw Debug source field present: {rendered}"
        );
        assert!(event.field("cause_chain").is_some());
    }

    let comp_err = Arc::new(
        ChannelError::new(Stage::Prepare, Reason::Io, Impact::Host).with_source(
            std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "control https://carol:compSecret@panel.example/hook?token=tok_comp",
            ),
        ),
    );
    let comp_sub = CapturingSubscriber::default();
    let comp_events = comp_sub.events.clone();
    let comp_res = tracing::subscriber::with_default(comp_sub, || {
        component_failure(
            &proxy,
            zero_runtime::component::catalog::supervision::SupervisionFailure {
                instance: None,
                kind: zero_runtime::component::catalog::supervision::SupervisionFailureKind::Host,
                isolated: false,
                source: comp_err,
            },
        )
    });
    assert!(comp_res.is_err());
    for event in comp_events.lock().unwrap().iter() {
        let rendered = event.rendered();
        assert!(
            !rendered.contains("compSecret"),
            "leaked password: {rendered}"
        );
        assert!(!rendered.contains("tok_comp"), "leaked token: {rendered}");
        assert!(
            event.field("source").is_none(),
            "raw Debug source field present: {rendered}"
        );
        assert!(event.field("cause_chain").is_some());
    }

    // Host-impact faults must never be demoted to `isolate_source`.
    let (stop_tx, _) = watch::channel(false);
    let installed = proxy
        .inbound_owners
        .install_listener("entry-a", &proxy.protocols, 1, stop_tx)
        .unwrap();
    let owner = installed.owner();
    owner.seal_listener_installation();
    let nested_host = ChannelError::new(Stage::Close, Reason::Io, Impact::Component).with_source(
        std::io::Error::other(ChannelError::new(Stage::Receive, Reason::Io, Impact::Host)),
    );
    let observed_host = owner.observer_error(
        std::io::Error::other(InboundOperationError::new(
            InboundOperation::Accept,
            nested_host,
        ))
        .into(),
    );
    let host_diag = extract_failure_diagnostics(&observed_host, InboundOperation::ListenerExit);
    assert_eq!(host_diag.impact, Impact::Host);
    assert!(
        listener_failure(&proxy, observed_host).is_err(),
        "nested Host fault must preserve stop_host disposition"
    );

    let receipt = proxy
        .inbound_owners
        .confirm_shutdown("entry-a", Instant::now() + Duration::from_secs(2))
        .await
        .unwrap()
        .unwrap();
    proxy
        .inbound_owners
        .release_closed(receipt, |_| Ok(()))
        .unwrap();
    echo_a.abort();
}

#[tokio::test]
async fn isolated_tcp_listener_automatically_recovers_while_sibling_connection_stays_live() {
    let _guard = RECLAIM_TEST_LOCK.lock().await;
    let _policy_guard =
        override_recovery_policy_for_test(Duration::from_millis(25), Duration::from_millis(100), 5);

    let (upstream_a, echo_a) = spawn_echo_server().await;
    let (upstream_b, echo_b) = spawn_echo_server().await;
    let port_a = free_tcp_port();
    let port_b = free_tcp_port();

    let proxy = Proxy::new(two_direct_tcp_config(
        port_a, upstream_a, port_b, upstream_b,
    ))
    .unwrap();
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone());
    let running = proxy.spawn();
    let mut ready = proxy.orchestration_ready.subscribe();
    timeout(Duration::from_secs(5), ready.wait_for(|is_ready| *is_ready))
        .await
        .expect("proxy ready")
        .unwrap();

    // Verify initial traffic on both A and long-lived B.
    let mut sibling_b = TcpStream::connect(("127.0.0.1", port_b)).await.unwrap();
    roundtrip_existing(&mut sibling_b, b"b-initial-live").await;
    roundtrip_new(port_a, b"a-initial-live").await;

    let old_a = proxy.inbound_owners.owner("entry-a").unwrap();
    let old_b = proxy.inbound_owners.owner("entry-b").unwrap();
    let old_a_id = old_a.identity();
    let old_b_id = old_b.identity();

    let initial_health = query_health_with_budget_parity(&handle);
    assert!(initial_health.healthy);
    assert_eq!(initial_health.forwarding_ready, Some(true));
    assert_eq!(initial_health.inbound_listeners.len(), 2);
    for (tag, port) in [("entry-a", port_a), ("entry-b", port_b)] {
        let row = initial_health
            .inbound_listeners
            .iter()
            .find(|l| l.tag == tag)
            .unwrap();
        assert_eq!(row.protocol.as_deref(), Some("direct"));
        assert_eq!(row.transport.as_deref(), Some("tcp"));
        assert_eq!(row.listen_port, Some(port));
        assert_eq!(row.state, Some(InboundListenerState::Ready));
        assert_eq!(row.ready, Some(true));
        assert!(!row.isolated);
        assert!(!row.missing);
    }

    // Inject an isolatable listener task failure solely into entry-a.
    let mut accept_err = ChannelError::new(Stage::Receive, Reason::Io, Impact::Component)
        .with_source(std::io::Error::from_raw_os_error(24));
    accept_err.delivery = DeliveryState::NotSubmitted;
    old_a
        .task_access()
        .spawn(async move {
            Err(std::io::Error::other(InboundOperationError::new(
                InboundOperation::Accept,
                accept_err,
            ))
            .into())
        })
        .expect("spawn injected listener fault");

    // Wait for automatic recovery to confirm old A closure and bring up a new generation.
    let new_a = timeout(Duration::from_secs(5), async {
        loop {
            if let Some(current) = proxy.inbound_owners.owner("entry-a") {
                if current.identity() != old_a_id && current.is_running() && current.is_ready() {
                    return current;
                }
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("entry-a must automatically recover with a new generation");

    // Confirm old A was physically closed and B was never touched.
    assert!(
        old_a.terminal_for_test().is_some(),
        "old A owner must produce a confirmed physical terminal before rebuild"
    );
    assert_ne!(new_a.identity(), old_a_id);
    assert_eq!(
        proxy.inbound_owners.owner("entry-b").unwrap().identity(),
        old_b_id,
        "sibling entry-b must keep its exact original instance"
    );

    // Real forwarding verification: new TCP connection on recovered A + unbroken sibling B.
    roundtrip_new(port_a, b"a-recovered-real-forwarding").await;
    roundtrip_existing(&mut sibling_b, b"b-uninterrupted-after-a-recovery").await;

    let recovered_health = query_health_with_budget_parity(&handle);
    assert!(recovered_health.healthy);
    assert_eq!(recovered_health.forwarding_ready, Some(true));
    assert_eq!(recovered_health.isolated_inbounds, 0);
    assert_eq!(recovered_health.missing_inbounds, 0);
    let row_a = recovered_health
        .inbound_listeners
        .iter()
        .find(|l| l.tag == "entry-a")
        .unwrap();
    assert_eq!(row_a.state, Some(InboundListenerState::Ready));
    assert_eq!(row_a.ready, Some(true));
    assert!(!row_a.isolated);
    assert!(!row_a.missing);
    assert_eq!(row_a.listen_port, Some(port_a));
    assert_eq!(
        row_a.instance_generation,
        Some(new_a.identity().generation.0)
    );
    let failure = row_a.last_failure.as_ref().expect("last_failure retained");
    assert_eq!(failure.operation, "accept");
    assert_eq!(failure.stage, "receive");
    assert_eq!(failure.reason, "io");
    assert_eq!(failure.os_error, Some(24));
    let recovery = row_a.recovery.as_ref().expect("recovery summary retained");
    assert_eq!(recovery.phase, InboundListenerRecoveryPhase::Recovered);
    assert_eq!(recovery.recovery_count, 1);
    assert!(recovery.recovered_at_unix_ms.is_some());

    drop(sibling_b);
    running.shutdown().await.unwrap();
    echo_a.abort();
    echo_b.abort();
}

#[tokio::test]
async fn recovery_backoff_missing_health_circuit_breaker_and_no_resurrection_after_removal() {
    let _guard = RECLAIM_TEST_LOCK.lock().await;
    let _policy_guard = override_recovery_policy_with_stability_for_test(
        Duration::from_millis(20),
        Duration::from_millis(40),
        3,
        Duration::from_millis(60),
    );

    let (upstream_a, echo_a) = spawn_echo_server().await;
    let (upstream_b, echo_b) = spawn_echo_server().await;
    let port_a = free_tcp_port();
    let port_b = free_tcp_port();

    let proxy = Proxy::new(two_direct_tcp_config(
        port_a, upstream_a, port_b, upstream_b,
    ))
    .unwrap();
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone());
    let mut state = OrchestrationState::new(&proxy).await.unwrap();

    // Keep sibling B transferring throughout the entire test.
    let mut sibling_b = TcpStream::connect(("127.0.0.1", port_b)).await.unwrap();
    roundtrip_existing(&mut sibling_b, b"b-live-start").await;
    roundtrip_new(port_a, b"a-live-start").await;

    // Isolate A, confirm its physical retirement, then occupy port_a externally
    // to deterministically trigger bounded backoff and missing-inbound health.
    let old_a = proxy.inbound_owners.owner("entry-a").unwrap();
    let old_a_id = old_a.identity();
    let fault = ChannelError::new(Stage::Receive, Reason::Io, Impact::Component)
        .with_source(std::io::Error::from_raw_os_error(24));
    let observed = old_a.observer_error(
        std::io::Error::other(InboundOperationError::new(InboundOperation::Accept, fault)).into(),
    );
    let disp = listener_failure(&proxy, observed).unwrap();
    assert_eq!(
        disp,
        SourceFailureDisposition::Isolated {
            instance: old_a_id,
            tag: Some("entry-a".to_owned()),
            auto_recover: true,
        }
    );
    state
        .inbound_recovery
        .enqueue(&proxy, "entry-a".to_owned(), old_a_id);

    // Retire old A physically before occupying port_a.
    let receipt = proxy
        .inbound_owners
        .confirm_shutdown("entry-a", Instant::now() + Duration::from_secs(2))
        .await
        .unwrap()
        .unwrap();
    proxy
        .inbound_owners
        .release_closed(receipt, |_| Ok(()))
        .unwrap();
    state.listener_stops.remove("entry-a");
    state.active_inbounds.remove("entry-a");
    let blocker = TcpListener::bind(("127.0.0.1", port_a))
        .await
        .expect("occupy port_a after confirmed old A closure");

    // Attempt 1 fails due to occupied port -> backoff scheduled, entry-a visible as missing/recovering.
    state.reconcile_isolated_inbounds(&proxy).await.unwrap();
    let degraded = query_health_with_budget_parity(&handle);
    assert!(!degraded.healthy);
    assert_eq!(
        degraded.forwarding_ready,
        Some(true),
        "sibling entry-b is still ready so forwarding_ready stays true"
    );
    assert_eq!(degraded.missing_inbounds, 1);
    assert!(degraded
        .degraded_reasons
        .iter()
        .any(|r| r == "missing_inbounds:1"));
    let row_a = degraded
        .inbound_listeners
        .iter()
        .find(|l| l.tag == "entry-a")
        .expect("missing entry-a must remain visible in health");
    assert!(row_a.missing);
    assert_eq!(row_a.ready, Some(false));
    assert_eq!(row_a.listen_port, Some(port_a));
    assert_eq!(row_a.transport.as_deref(), Some("tcp"));
    assert_eq!(row_a.state, Some(InboundListenerState::Recovering));
    let rec = row_a.recovery.as_ref().unwrap();
    assert_eq!(rec.phase, InboundListenerRecoveryPhase::Scheduled);
    assert_eq!(rec.attempts, 1);
    assert_eq!(rec.max_attempts, 3);
    assert!(rec.next_retry_at_unix_ms.is_some());
    let row_b = degraded
        .inbound_listeners
        .iter()
        .find(|l| l.tag == "entry-b")
        .unwrap();
    assert_eq!(row_b.state, Some(InboundListenerState::Ready));
    assert_eq!(row_b.ready, Some(true));

    // Free port_a and wait for backoff deadline -> automatic recovery succeeds!
    drop(blocker);
    let next_at = state
        .inbound_recovery
        .next_deadline()
        .expect("backoff deadline scheduled");
    tokio::time::sleep_until(next_at + Duration::from_millis(5)).await;
    state.reconcile_isolated_inbounds(&proxy).await.unwrap();

    roundtrip_new(port_a, b"a-recovered-after-backoff").await;
    roundtrip_existing(&mut sibling_b, b"b-still-live-after-backoff").await;
    let healthy = query_health_with_budget_parity(&handle);
    assert!(healthy.healthy);
    assert_eq!(healthy.missing_inbounds, 0);

    // Wait beyond the stability window so the cross-generation flap counter
    // resets before verifying single-generation circuit breaking across 3 bind failures.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Circuit breaker test: isolate A again and keep port_a occupied across all 3 attempts.
    let second_a = proxy.inbound_owners.owner("entry-a").unwrap();
    let second_a_id = second_a.identity();
    let fault2 = ChannelError::new(Stage::Close, Reason::Io, Impact::Component)
        .with_source(std::io::Error::from_raw_os_error(104));
    let observed2 = second_a.observer_error(
        std::io::Error::other(InboundOperationError::new(
            InboundOperation::ReclaimConnection,
            fault2,
        ))
        .into(),
    );
    listener_failure(&proxy, observed2).unwrap();
    state
        .inbound_recovery
        .enqueue(&proxy, "entry-a".to_owned(), second_a_id);
    let receipt2 = proxy
        .inbound_owners
        .confirm_shutdown("entry-a", Instant::now() + Duration::from_secs(2))
        .await
        .unwrap()
        .unwrap();
    proxy
        .inbound_owners
        .release_closed(receipt2, |_| Ok(()))
        .unwrap();
    state.listener_stops.remove("entry-a");
    state.active_inbounds.remove("entry-a");
    let blocker2 = TcpListener::bind(("127.0.0.1", port_a)).await.unwrap();

    for attempt in 1..=3 {
        if let Some(deadline) = state.inbound_recovery.next_deadline() {
            tokio::time::sleep_until(deadline + Duration::from_millis(5)).await;
        }
        state.reconcile_isolated_inbounds(&proxy).await.unwrap();
        let snap = query_health_with_budget_parity(&handle);
        let row_a = snap
            .inbound_listeners
            .iter()
            .find(|l| l.tag == "entry-a")
            .unwrap();
        assert_eq!(row_a.recovery.as_ref().unwrap().attempts, attempt);
    }

    // Circuit breaker must now be open with no further retries scheduled.
    assert!(
        state.inbound_recovery.next_deadline().is_none(),
        "circuit breaker must stop infinite retry loop"
    );
    let circuit = query_health_with_budget_parity(&handle);
    assert!(!circuit.healthy);
    assert_eq!(circuit.missing_inbounds, 1);
    let row_a = circuit
        .inbound_listeners
        .iter()
        .find(|l| l.tag == "entry-a")
        .unwrap();
    assert_eq!(row_a.state, Some(InboundListenerState::CircuitOpen));
    assert_eq!(
        row_a.recovery.as_ref().unwrap().phase,
        InboundListenerRecoveryPhase::CircuitOpen
    );
    assert!(row_a
        .recovery
        .as_ref()
        .unwrap()
        .next_retry_at_unix_ms
        .is_none());

    // Remove entry-a via config reload and release blocker -> entry-a must NEVER be resurrected.
    drop(blocker2);
    proxy
        .engine
        .stage_runtime_config(single_direct_tcp_config("entry-b", port_b, upstream_b))
        .unwrap();
    state.reconcile_reload(&proxy).await;

    assert!(proxy.inbound_owners.owner("entry-a").is_none());
    assert!(state.inbound_recovery.next_deadline().is_none());
    assert!(
        TcpStream::connect(("127.0.0.1", port_a)).await.is_err(),
        "removed inbound must not be resurrected"
    );
    roundtrip_existing(&mut sibling_b, b"b-still-live-after-a-removed").await;

    let final_health = query_health_with_budget_parity(&handle);
    assert!(final_health.healthy);
    assert_eq!(final_health.missing_inbounds, 0);
    assert_eq!(final_health.inbound_listeners.len(), 1);
    assert_eq!(final_health.inbound_listeners[0].tag, "entry-b");

    drop(sibling_b);
    state.finish(&proxy, Ok(())).await.unwrap();
    echo_a.abort();
    echo_b.abort();
}

#[tokio::test]
async fn rapid_cross_generation_exits_trip_circuit_breaker_and_reset_after_stable_uptime() {
    let _guard = RECLAIM_TEST_LOCK.lock().await;
    let _policy_guard = override_recovery_policy_with_stability_for_test(
        Duration::from_millis(25),
        Duration::from_millis(80),
        3,
        Duration::from_millis(160),
    );

    let (upstream_a, echo_a) = spawn_echo_server().await;
    let (upstream_b, echo_b) = spawn_echo_server().await;
    let port_a = free_tcp_port();
    let port_b = free_tcp_port();

    let proxy = Proxy::new(two_direct_tcp_config(
        port_a, upstream_a, port_b, upstream_b,
    ))
    .unwrap();
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone());
    let running = proxy.spawn();
    let mut ready = proxy.orchestration_ready.subscribe();
    timeout(Duration::from_secs(5), ready.wait_for(|is_ready| *is_ready))
        .await
        .expect("proxy ready")
        .unwrap();

    // Keep sibling B's long-lived TCP connection and control plane active throughout.
    let mut sibling_b = TcpStream::connect(("127.0.0.1", port_b)).await.unwrap();
    roundtrip_existing(&mut sibling_b, b"b-live-before-flap").await;
    let initial_b_id = proxy.inbound_owners.owner("entry-b").unwrap().identity();

    let inject_rapid_exit = |owner: &Arc<crate::runtime::inbound_owners::InboundOwner>| {
        let mut accept_err = ChannelError::new(Stage::Receive, Reason::Io, Impact::Component)
            .with_source(std::io::Error::from_raw_os_error(24));
        accept_err.delivery = DeliveryState::NotSubmitted;
        owner
            .task_access()
            .spawn(async move {
                Err(std::io::Error::other(InboundOperationError::new(
                    InboundOperation::Accept,
                    accept_err,
                ))
                .into())
            })
            .expect("spawn rapid exit fault");
    };

    // Generations 1 -> 2 -> 3 -> 4 recover within the 160ms stability window (budget = 3).
    let mut current_a = proxy.inbound_owners.owner("entry-a").unwrap();
    for expected_recovery in 1u64..=3 {
        let prev_id = current_a.identity();
        inject_rapid_exit(&current_a);
        current_a = timeout(Duration::from_secs(5), async {
            loop {
                if let Some(next) = proxy.inbound_owners.owner("entry-a") {
                    if next.identity() != prev_id && next.is_running() && next.is_ready() {
                        return next;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("entry-a should recover while within cross-generation budget");
        let snap = query_health_with_budget_parity(&handle);
        let row_a = snap
            .inbound_listeners
            .iter()
            .find(|l| l.tag == "entry-a")
            .unwrap();
        assert_eq!(
            row_a.recovery.as_ref().unwrap().recovery_count,
            expected_recovery
        );
        assert_eq!(
            row_a.recovery.as_ref().unwrap().attempts,
            expected_recovery as u32
        );
        roundtrip_existing(&mut sibling_b, b"b-live-during-flap").await;
    }

    // Exiting immediately on generation 4 (still within stability window) must
    // trip the cross-generation circuit breaker instead of looping forever.
    let tripped_id = current_a.identity();
    inject_rapid_exit(&current_a);

    timeout(Duration::from_secs(5), async {
        loop {
            let snap = query_health_with_budget_parity(&handle);
            if let Some(row_a) = snap.inbound_listeners.iter().find(|l| l.tag == "entry-a") {
                if row_a.state == Some(InboundListenerState::CircuitOpen) {
                    assert_eq!(
                        row_a.recovery.as_ref().unwrap().phase,
                        InboundListenerRecoveryPhase::CircuitOpen
                    );
                    assert_eq!(row_a.recovery.as_ref().unwrap().attempts, 3);
                    assert!(row_a
                        .recovery
                        .as_ref()
                        .unwrap()
                        .next_retry_at_unix_ms
                        .is_none());
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("rapid cross-generation exits must trip circuit breaker");

    // Wait well past max_delay and verify the faulted generation was cleanly
    // retired and no 5th generation was spawned.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        current_a.terminal_for_test().is_some(),
        "tripped generation must still confirm physical close receipt before opening circuit"
    );
    assert!(
        proxy.inbound_owners.owner("entry-a").is_none(),
        "circuit-open inbound must retire faulted owner and not spawn additional generations"
    );
    let _ = tripped_id;
    assert_eq!(
        proxy.inbound_owners.owner("entry-b").unwrap().identity(),
        initial_b_id,
        "sibling B must stay untouched across A's cross-generation circuit break"
    );
    roundtrip_existing(&mut sibling_b, b"b-live-while-a-circuit-open").await;

    // Reload configuration to restore entry-a cleanly, then keep it healthy past
    // the 160ms stability window and verify the flap counter resets.
    let mut refreshed_cfg = two_direct_tcp_config(port_a, upstream_a, port_b, upstream_b);
    refreshed_cfg.runtime.event_log_capacity += 1;
    handle
        .apply_runtime_config_and_wait(refreshed_cfg, Duration::from_secs(10))
        .await
        .expect("reload restores circuit-open inbound");
    roundtrip_new(port_a, b"a-restored-after-reload").await;

    // Trigger one recovery, let it stay healthy past stable_uptime (160ms), then
    // trigger a second recovery and confirm attempts reset back to 1.
    let post_reload = proxy.inbound_owners.owner("entry-a").unwrap();
    let post_reload_id = post_reload.identity();
    inject_rapid_exit(&post_reload);
    let stable_gen = timeout(Duration::from_secs(5), async {
        loop {
            if let Some(next) = proxy.inbound_owners.owner("entry-a") {
                if next.identity() != post_reload_id && next.is_running() && next.is_ready() {
                    return next;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("first post-reload recovery");

    tokio::time::sleep(Duration::from_millis(220)).await;
    roundtrip_new(port_a, b"a-stable-window-passed").await;

    let stable_gen_id = stable_gen.identity();
    inject_rapid_exit(&stable_gen);
    let reset_gen = timeout(Duration::from_secs(5), async {
        loop {
            if let Some(next) = proxy.inbound_owners.owner("entry-a") {
                if next.identity() != stable_gen_id && next.is_running() && next.is_ready() {
                    return next;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("recovery after stable uptime must succeed with reset counter");
    assert_ne!(reset_gen.identity(), stable_gen_id);
    let reset_health = query_health_with_budget_parity(&handle);
    let row_a = reset_health
        .inbound_listeners
        .iter()
        .find(|l| l.tag == "entry-a")
        .unwrap();
    assert_eq!(row_a.state, Some(InboundListenerState::Ready));
    assert_eq!(
        row_a.recovery.as_ref().unwrap().attempts,
        1,
        "flap counter must reset to 0 -> 1 after stable uptime"
    );
    roundtrip_new(port_a, b"a-live-after-stable-reset").await;
    roundtrip_existing(&mut sibling_b, b"b-live-at-end").await;

    drop(sibling_b);
    running.shutdown().await.unwrap();
    echo_a.abort();
    echo_b.abort();
}

#[tokio::test]
async fn recovery_escalates_late_host_fault_after_initial_component_fault_in_close_receipt() {
    use zero_platform_tokio::contract::lifecycle::{
        CloseReport, DynResourceLifecycle, ResourceFailure, ResourceFailurePhase,
    };

    struct LateHostFaultResource {
        instance: zero_core::component::ComponentInstanceId,
    }
    impl DynResourceLifecycle for LateHostFaultResource {
        fn start(&mut self, _deadline: Instant) -> BoxFuture<'_, Result<(), ChannelError>> {
            Box::pin(async { Ok(()) })
        }
        fn revoke(&self, _reason: zero_platform_tokio::contract::CloseReason) {}
        fn shutdown(
            &mut self,
            _deadline: Instant,
        ) -> BoxFuture<'_, Result<CloseReport, ChannelError>> {
            let instance = self.instance;
            Box::pin(async move {
                let mut report = CloseReport::default();
                report.resource_failures.push(Arc::new(ResourceFailure::new(
                    instance,
                    ResourceFailurePhase::DeclaredResources,
                    Arc::new(
                        ChannelError::new(Stage::Close, Reason::Io, Impact::Host)
                            .with_source(std::io::Error::from_raw_os_error(5)),
                    ),
                )));
                Ok(report)
            })
        }
    }

    let _guard = RECLAIM_TEST_LOCK.lock().await;
    let _policy_guard =
        override_recovery_policy_for_test(Duration::from_millis(20), Duration::from_millis(40), 3);

    let (upstream_a, echo_a) = spawn_echo_server().await;
    let port_a = free_tcp_port();
    let proxy = Proxy::new(single_direct_tcp_config("entry-a", port_a, upstream_a)).unwrap();
    let mut state = OrchestrationState::new(&proxy).await.unwrap();

    // Replace entry-a with a fresh owner that has a native resource returning a
    // completed CloseReport containing a late Impact::Host ResourceFailure after
    // an initial Impact::Component fault already occupied `owner.failure`.
    let old_receipt = proxy
        .inbound_owners
        .confirm_shutdown("entry-a", Instant::now() + Duration::from_secs(2))
        .await
        .unwrap()
        .unwrap();
    proxy
        .inbound_owners
        .release_closed(old_receipt, |_| Ok(()))
        .unwrap();
    state.listener_stops.remove("entry-a");
    state.active_inbounds.remove("entry-a");

    let (stop_tx, _) = watch::channel(false);
    let installed = proxy
        .inbound_owners
        .install_listener("entry-a", &proxy.protocols, 1, stop_tx.clone())
        .unwrap();
    let owner = installed.owner();
    let instance = owner.identity();
    installed
        .register(Box::new(LateHostFaultResource { instance }))
        .expect("register late host fault resource");
    owner.seal_listener_installation();
    state.listener_stops.insert("entry-a".to_owned(), stop_tx);

    // First fault is Component-scoped, which occupies `owner.failure`.
    let comp_fault = ChannelError::new(Stage::Receive, Reason::Io, Impact::Component)
        .with_source(std::io::Error::from_raw_os_error(24));
    let observed = owner.observer_error(
        std::io::Error::other(InboundOperationError::new(
            InboundOperation::Accept,
            comp_fault,
        ))
        .into(),
    );
    let disp = listener_failure(&proxy, observed).expect("first Component fault isolated");
    assert_eq!(
        disp,
        SourceFailureDisposition::Isolated {
            instance,
            tag: Some("entry-a".to_owned()),
            auto_recover: true,
        }
    );
    state
        .inbound_recovery
        .enqueue(&proxy, "entry-a".to_owned(), instance);

    // During automatic recovery's StopOld close receipt, the native resource
    // produces a late Impact::Host error inside `terminal.native_bound_failures()`.
    // Recovery must escalate that Host fault instead of releasing and rebuilding.
    let recovery_res = state.reconcile_isolated_inbounds(&proxy).await;
    let err = recovery_res.expect_err("late Host fault in close receipt must escalate stop_host");
    assert!(
        !zero_runtime::component::catalog::supervision::safe_component_source(&err),
        "escalated error must preserve Host impact: {err:?}"
    );
    assert!(
        proxy
            .inbound_owners
            .owner("entry-a")
            .is_some_and(|current| current.identity() == instance),
        "recovery must not replace entry-a with a new generation after late Host fault"
    );
    let terminal = owner
        .terminal_for_test()
        .expect("physical terminal sealed before escalating late Host fault");
    assert!(
        terminal.failure().is_some_and(|first| {
            zero_runtime::component::catalog::supervision::safely_component_scoped(&first)
        }),
        "first retained failure remains the initial Component fault"
    );
    assert!(
        terminal.native_bound_failures().iter().any(|late| {
            !zero_runtime::component::catalog::supervision::safely_component_scoped(late)
        }),
        "late Host fault is retained in terminal.native_bound_failures()"
    );

    // Cleanly finish test state (shutdown surfaces the retained fault as expected).
    let _ = state.finish(&proxy, Ok(())).await;
    echo_a.abort();
}

#[cfg(feature = "managed-datagram-runtime")]
mod notification_order;
