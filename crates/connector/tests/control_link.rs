#![cfg(feature = "control-link-ws")]

use std::collections::BTreeMap;
use std::sync::{mpsc as std_mpsc, Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::Message;
use zero_api::{
    ApiError, ApiErrorCode, ApiEvent, ApiResult, CommandRequest, CommandResponse, CommandService,
    EventFilter, EventReplay, EventSource, EventStream, EventStreamReceive, HealthSnapshot,
    QueryRequest, QueryResponse, QueryService, RawApiEvent, RawResponse,
};
use zero_config::{ControlConnectConfig, ControlConnectTlsConfig};
use zero_connector::{
    prepare_control_link, ControlLinkOptions, ControlLinkPhase, ControlLinkTransports,
    SystemControlLinkDialer, WsControlLinkTransport,
};
use zero_runtime::configuration::{ControlBudget, ControlBudgetLimits};

type SubscriberList = Arc<Mutex<Vec<(EventFilter, std_mpsc::Sender<RawApiEvent>)>>>;
type CommandHandler = Arc<dyn Fn(&CommandRequest) -> ApiResult<CommandResponse> + Send + Sync>;

#[derive(Clone)]
struct MockControlService {
    subscribers: SubscriberList,
    on_command: CommandHandler,
}

impl MockControlService {
    fn new() -> Self {
        Self {
            subscribers: Arc::new(Mutex::new(Vec::new())),
            on_command: Arc::new(|_| Ok(CommandResponse::accepted())),
        }
    }

    fn with_command_handler(
        mut self,
        handler: impl Fn(&CommandRequest) -> ApiResult<CommandResponse> + Send + Sync + 'static,
    ) -> Self {
        self.on_command = Arc::new(handler);
        self
    }

    fn emit(&self, event_type: &str) {
        let event = ApiEvent {
            schema_id: zero_api::EVENT_SCHEMA_ID.to_owned(),
            event_id: format!("ev-{event_type}"),
            sequence: Some(1),
            event_type: event_type.to_owned(),
            occurred_at_unix_ms: 1_700_000_000_000,
            core_instance_id: Some("core-test-1".to_owned()),
            source_id: None,
            principal_key: None,
            labels: BTreeMap::new(),
            payload: serde_json::json!({ "ok": true }),
        };
        let mut subs = self.subscribers.lock().unwrap();
        subs.retain(|(filter, tx)| {
            if filter.event_types.is_empty()
                || filter.event_types.iter().any(|t| t == &event.event_type)
            {
                tx.send(event.clone()).is_ok()
            } else {
                true
            }
        });
    }
}

impl QueryService for MockControlService {
    fn query(&self, request: QueryRequest) -> ApiResult<QueryResponse> {
        match request {
            QueryRequest::Health(_) => Ok(QueryResponse::Health(HealthSnapshot {
                core_instance_id: "core-test-1".to_owned(),
                engine_build_id: "test-build".to_owned(),
                started_at_unix_ms: Some(1_700_000_000_000),
                healthy: true,
                ..Default::default()
            })),
            _ => Err(ApiError::new(
                ApiErrorCode::Unsupported,
                "unsupported mock query",
            )),
        }
    }
}

impl CommandService for MockControlService {
    fn execute(&self, request: CommandRequest) -> ApiResult<CommandResponse> {
        (self.on_command)(&request)
    }
}

struct MockEventStream {
    rx: Mutex<std_mpsc::Receiver<RawApiEvent>>,
}

impl EventStream for MockEventStream {
    fn recv(&self) -> Option<RawApiEvent> {
        self.rx.lock().unwrap().recv().ok()
    }

    fn try_recv(&self) -> Option<RawApiEvent> {
        self.rx.lock().unwrap().try_recv().ok()
    }

    fn recv_timeout(&self, timeout: Duration) -> EventStreamReceive {
        match self.rx.lock().unwrap().recv_timeout(timeout) {
            Ok(event) => EventStreamReceive::Event(Box::new(event)),
            Err(std_mpsc::RecvTimeoutError::Timeout) => EventStreamReceive::Timeout,
            Err(std_mpsc::RecvTimeoutError::Disconnected) => EventStreamReceive::Closed,
        }
    }
}

impl EventSource for MockControlService {
    type Stream = MockEventStream;

    fn subscribe(&self, filter: EventFilter) -> ApiResult<Self::Stream> {
        let (tx, rx) = std_mpsc::channel();
        self.subscribers.lock().unwrap().push((filter, tx));
        Ok(MockEventStream { rx: Mutex::new(rx) })
    }

    fn latest(&self, _limit: usize, _filter: EventFilter) -> ApiResult<Vec<RawApiEvent>> {
        Ok(Vec::new())
    }

    fn since(&self, sequence: u64, _limit: usize, _filter: EventFilter) -> ApiResult<EventReplay> {
        Ok(EventReplay {
            core_instance_id: "core-test-1".to_owned(),
            requested_after: sequence,
            actual_from: sequence,
            has_gap: false,
            events: Vec::new(),
        })
    }
}

fn test_budget() -> Arc<ControlBudget> {
    ControlBudget::new(ControlBudgetLimits::from_runtime(
        &zero_config::RuntimeOptionsConfig::default(),
    ))
}

fn base_connect_config(urls: Vec<String>) -> ControlConnectConfig {
    let mut headers = BTreeMap::new();
    headers.insert("X-Edge-Zone".to_owned(), "ap-east".to_owned());
    ControlConnectConfig {
        urls,
        api_key: Some("secret-token-42".to_owned()),
        api_key_env: None,
        source_id: Some("node-a".to_owned()),
        headers,
        detour: None,
        tls: None,
        allow_insecure: false,
        heartbeat_interval_ms: 5_000,
        heartbeat_timeout_ms: 2_000,
        connect_timeout_ms: 15_000,
        reconnect_initial_delay_ms: 30,
        reconnect_max_delay_ms: 100,
        auto_subscribe_events: None,
        announce_health_on_connect: false,
        permissions: None,
    }
}

#[tokio::test]
async fn ws_control_link_authenticates_multiplexes_fails_over_and_retires_cleanly() {
    // Bind and immediately drop a closed port to exercise multi-URL failover.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);

    let live_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let live_addr = live_listener.local_addr().unwrap();

    let captured_headers = Arc::new(std::sync::Mutex::new(BTreeMap::<String, String>::new()));
    let captured_clone = captured_headers.clone();

    let service = MockControlService::new();
    let emit_service = service.clone();

    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

    let server_task = tokio::spawn(async move {
        let (stream, _) = live_listener.accept().await.unwrap();
        #[allow(clippy::result_large_err)]
        let ws =
            tokio_tungstenite::accept_hdr_async(stream, move |req: &Request, resp: Response| {
                let mut map = captured_clone.lock().unwrap();
                for (name, value) in req.headers() {
                    if let Ok(text) = value.to_str() {
                        map.insert(name.as_str().to_ascii_lowercase(), text.to_owned());
                    }
                }
                Ok(resp)
            })
            .await
            .unwrap();
        let (mut tx, mut rx) = ws.split();

        // 1. Ping
        tx.send(Message::Text(r#"{"type":"ping","id":"p-1"}"#.to_owned()))
            .await
            .unwrap();
        let pong_raw = match rx.next().await.unwrap().unwrap() {
            Message::Text(t) => t,
            other => panic!("expected text pong, got {other:?}"),
        };
        let pong: RawResponse = serde_json::from_str(&pong_raw).unwrap();
        assert!(pong.ok);
        assert_eq!(pong.id, Some(serde_json::json!("p-1")));
        assert_eq!(pong.result, Some(serde_json::json!("pong")));
        assert_eq!(pong.api_id.as_deref(), Some(zero_api::API_ID));
        assert_eq!(pong.version.as_deref(), Some(zero_api::KERNEL_VERSION));

        // 2. Query + Command concurrently
        tx.send(Message::Text(
            r#"{"type":"query","id":10,"request":{"health":{}}}"#.to_owned(),
        ))
        .await
        .unwrap();
        tx.send(Message::Text(
            r#"{"type":"command","id":11,"method":"mode.set","params":{"mode":"rule"}}"#.to_owned(),
        ))
        .await
        .unwrap();

        let mut responses = BTreeMap::new();
        for _ in 0..2 {
            let text = match rx.next().await.unwrap().unwrap() {
                Message::Text(t) => t,
                other => panic!("expected text response, got {other:?}"),
            };
            let parsed: RawResponse = serde_json::from_str(&text).unwrap();
            let id = parsed.id.as_ref().unwrap().as_u64().unwrap();
            responses.insert(id, parsed);
        }
        assert!(responses[&10].ok);
        assert_eq!(
            responses[&10].result.as_ref().unwrap()["health"]["core_instance_id"],
            "core-test-1"
        );
        assert!(responses[&11].ok);
        assert_eq!(responses[&11].result.as_ref().unwrap()["accepted"], true);

        // 3. Subscribe and receive live zero.event.v2 event
        tx.send(Message::Text(
            r#"{"type":"subscribe","id":"sub-1","events":["config.changed"]}"#.to_owned(),
        ))
        .await
        .unwrap();
        let sub_ack: RawResponse = match rx.next().await.unwrap().unwrap() {
            Message::Text(t) => serde_json::from_str(&t).unwrap(),
            other => panic!("expected subscribe ack, got {other:?}"),
        };
        assert!(sub_ack.ok);
        assert_eq!(sub_ack.id, Some(serde_json::json!("sub-1")));

        emit_service.emit("config.changed");
        let event_json: serde_json::Value = match rx.next().await.unwrap().unwrap() {
            Message::Text(t) => serde_json::from_str(&t).unwrap(),
            other => panic!("expected event frame, got {other:?}"),
        };
        assert_eq!(event_json["schema_id"], zero_api::EVENT_SCHEMA_ID);
        assert_eq!(event_json["event_type"], "config.changed");

        let _ = done_tx.send(());

        // Verify client sends clean WebSocket Close frame on shutdown.
        let mut saw_close = false;
        while let Some(Ok(msg)) = rx.next().await {
            if matches!(msg, Message::Close(_)) {
                saw_close = true;
                break;
            }
        }
        assert!(
            saw_close,
            "client must send WebSocket Close frame on shutdown"
        );
    });

    let config = base_connect_config(vec![
        format!("ws://{dead_addr}/dead"),
        format!("ws://{live_addr}/zero/control"),
    ]);
    let budget = test_budget();
    let transports = ControlLinkTransports::new().with_transport(Arc::new(WsControlLinkTransport));
    let link = prepare_control_link(
        Some(&config),
        ControlLinkOptions::new("core-test-1", transports),
        Arc::new(SystemControlLinkDialer),
        budget.clone(),
    )
    .unwrap();
    link.start(service).await.unwrap();

    tokio::time::timeout(Duration::from_secs(5), done_rx)
        .await
        .expect("server assertions timed out")
        .unwrap();

    let headers = captured_headers.lock().unwrap().clone();
    assert_eq!(
        headers.get("authorization").map(String::as_str),
        Some("Bearer secret-token-42")
    );
    assert_eq!(
        headers.get("x-zero-api-id").map(String::as_str),
        Some(zero_api::API_ID)
    );
    assert_eq!(
        headers.get("x-zero-version").map(String::as_str),
        Some(zero_api::KERNEL_VERSION)
    );
    assert_eq!(
        headers.get("x-zero-core-instance-id").map(String::as_str),
        Some("core-test-1")
    );
    assert_eq!(
        headers.get("x-zero-source-id").map(String::as_str),
        Some("node-a")
    );
    assert_eq!(
        headers.get("x-edge-zone").map(String::as_str),
        Some("ap-east")
    );

    budget.close_admission();
    link.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server close wait timed out")
        .unwrap();
    assert!(link.retirement_complete());
    budget
        .confirm_released()
        .expect("all control budget permits must be released after shutdown");
}

#[tokio::test]
async fn ws_control_link_supports_wss_custom_ca_and_live_reconfigure_during_command() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.signing_key.serialize_pem();
    let tmp = tempfile::tempdir().unwrap();
    let ca_path = tmp.path().join("ca.pem");
    std::fs::write(&ca_path, &cert_pem).unwrap();

    let server_tls = {
        let provider = rustls::crypto::ring::default_provider();
        let certs: Vec<_> = rustls_pemfile::certs(&mut cert_pem.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
        let key = rustls_pemfile::private_key(&mut key_pem.as_bytes())
            .unwrap()
            .unwrap();
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
    };

    let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr1 = listener1.local_addr().unwrap();
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();

    let mut cfg1 = base_connect_config(vec![format!("wss://127.0.0.1:{}/one", addr1.port())]);
    cfg1.tls = Some(ControlConnectTlsConfig {
        ca_cert_path: Some(ca_path.to_string_lossy().into_owned()),
        client_cert_path: None,
        client_key_path: None,
        server_name: Some("localhost".to_owned()),
    });

    let cfg2 = base_connect_config(vec![format!("ws://{addr2}/two")]);

    let budget = test_budget();
    let transports = ControlLinkTransports::new().with_transport(Arc::new(WsControlLinkTransport));
    let link = prepare_control_link(
        Some(&cfg1),
        ControlLinkOptions::new("core-wss-1", transports),
        Arc::new(SystemControlLinkDialer),
        budget.clone(),
    )
    .unwrap();

    // Simulate a `config.apply` command sent over connection #1 that reconfigures
    // the very same control link to connection #2 without deadlocking.
    let link_for_cmd = link.clone();
    let cfg2_clone = cfg2.clone();
    let service = MockControlService::new().with_command_handler(move |cmd| {
        if matches!(cmd, CommandRequest::ConfigApply(_)) {
            let prepared = link_for_cmd
                .prepare_reconfigure(Some(&cfg2_clone), None)
                .map_err(|e| ApiError::new(ApiErrorCode::Internal, e.to_string()))?;
            link_for_cmd.apply_prepared(prepared);
        }
        Ok(CommandResponse::accepted())
    });

    link.start(service).await.unwrap();

    let server1 = tokio::spawn(async move {
        let (tcp, _) = listener1.accept().await.unwrap();
        let tls = server_tls.accept(tcp).await.unwrap();
        let ws = tokio_tungstenite::accept_async(tls).await.unwrap();
        let (mut tx, mut rx) = ws.split();
        tx.send(Message::Text(
            r#"{"type":"command","id":"reconf-1","method":"config.apply","params":{"config":{}}}"#
                .to_owned(),
        ))
        .await
        .unwrap();
        let reply: RawResponse = match rx.next().await.unwrap().unwrap() {
            Message::Text(t) => serde_json::from_str(&t).unwrap(),
            other => panic!("expected config.apply response on link 1, got {other:?}"),
        };
        assert!(reply.ok);
        assert_eq!(reply.id, Some(serde_json::json!("reconf-1")));
    });

    let server2 = tokio::spawn(async move {
        let (tcp, _) = listener2.accept().await.unwrap();
        let ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        let (mut tx, mut rx) = ws.split();
        tx.send(Message::Text(
            r#"{"type":"ping","id":"after-move"}"#.to_owned(),
        ))
        .await
        .unwrap();
        let pong: RawResponse = match rx.next().await.unwrap().unwrap() {
            Message::Text(t) => serde_json::from_str(&t).unwrap(),
            other => panic!("expected pong on link 2, got {other:?}"),
        };
        assert!(pong.ok);
        assert_eq!(pong.id, Some(serde_json::json!("after-move")));
    });

    tokio::time::timeout(Duration::from_secs(5), async {
        server1.await.unwrap();
        server2.await.unwrap();
    })
    .await
    .expect("reconfigure across wss -> ws must complete without deadlock");

    budget.close_admission();
    link.shutdown().await.unwrap();
    assert!(link.retirement_complete());
    budget.confirm_released().unwrap();
}

#[tokio::test]
async fn control_link_status_tracks_lifecycle_traffic_disconnect_and_shutdown() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("ws://{addr}/ctrl");
    let cfg = base_connect_config(vec![url.clone()]);

    let budget = test_budget();
    let transports = ControlLinkTransports::new().with_transport(Arc::new(WsControlLinkTransport));
    let link = prepare_control_link(
        None,
        ControlLinkOptions::new("core-status-1", transports),
        Arc::new(SystemControlLinkDialer),
        budget.clone(),
    )
    .unwrap();
    assert_eq!(link.status().phase, ControlLinkPhase::Disabled);

    let service = MockControlService::new();
    let service_for_emit = service.clone();
    link.start(service).await.unwrap();

    // Activate via reconfigure and verify Connecting -> Connected + query/command/event counters.
    let prepared = link.prepare_reconfigure(Some(&cfg), None).unwrap();
    link.apply_prepared(prepared);

    let (tcp, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .expect("accept ws")
        .unwrap();
    let ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
    let (mut tx, mut rx) = ws.split();

    tx.send(Message::Text(
        r#"{"type":"query","id":"q1","request":{"type":"health"}}"#.to_owned(),
    ))
    .await
    .unwrap();
    let _ = rx.next().await.unwrap().unwrap();

    tx.send(Message::Text(
        r#"{"type":"command","id":"c1","method":"mode.set","params":{"mode":"direct"}}"#.to_owned(),
    ))
    .await
    .unwrap();
    let _ = rx.next().await.unwrap().unwrap();

    tx.send(Message::Text(
        r#"{"type":"subscribe","id":"s1","events":["flow.completed"]}"#.to_owned(),
    ))
    .await
    .unwrap();
    let _ = rx.next().await.unwrap().unwrap();

    service_for_emit.emit("flow.completed");
    let _ = tokio::time::timeout(Duration::from_secs(3), rx.next())
        .await
        .expect("forwarded event")
        .unwrap()
        .unwrap();

    let live = link.status();
    assert_eq!(live.phase, ControlLinkPhase::Connected);
    assert_eq!(live.configured_endpoints, 1);
    assert_eq!(live.connected_url.as_deref(), Some(url.as_str()));
    assert_eq!(live.active_scheme.as_deref(), Some("ws"));
    assert_eq!(live.successful_connects, 1);
    assert_eq!(live.reconfigurations, 1);
    assert_eq!(live.queries_handled, 1);
    assert_eq!(live.commands_handled, 1);
    assert!(live.events_forwarded >= 1);
    assert!(live.active_subscription);
    assert!(live.connected_since_unix_ms.is_some());

    // Close peer to trigger disconnect + backoff observation.
    drop(tx);
    drop(rx);
    drop(listener);
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let snap = link.status();
            if snap.disconnects >= 1 && snap.last_error.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("disconnect status observed");

    budget.close_admission();
    link.shutdown().await.unwrap();
    let final_status = link.status();
    assert_eq!(final_status.phase, ControlLinkPhase::Stopped);
    assert!(!final_status.active_subscription);
    assert!(final_status.connected_url.is_none());
    assert!(link.retirement_complete());
    budget.confirm_released().unwrap();
}

#[tokio::test]
async fn ws_control_link_proactively_announces_health_and_auto_subscribes_across_reconnect() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let service = MockControlService::new();
    let emit_service = service.clone();

    let mut cfg = base_connect_config(vec![format!("ws://{addr}/proactive")]);
    cfg.announce_health_on_connect = true;
    cfg.auto_subscribe_events = Some(vec!["config.changed".to_owned()]);

    let budget = test_budget();
    let transports = ControlLinkTransports::new().with_transport(Arc::new(WsControlLinkTransport));
    let link = prepare_control_link(
        Some(&cfg),
        ControlLinkOptions::new("core-proactive-1", transports),
        Arc::new(SystemControlLinkDialer),
        budget.clone(),
    )
    .unwrap();
    link.start(service).await.unwrap();

    // Connection #1: verify proactive Health frame (id: null) + auto-subscribed event filtering.
    let (stream1, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("accept conn 1")
        .unwrap();
    let ws1 = tokio_tungstenite::accept_async(stream1).await.unwrap();
    let (mut tx1, mut rx1) = ws1.split();

    let hello1_raw = match tokio::time::timeout(Duration::from_secs(3), rx1.next())
        .await
        .expect("proactive health 1")
        .unwrap()
        .unwrap()
    {
        Message::Text(text) => text,
        other => panic!("expected proactive health text frame, got {other:?}"),
    };
    let hello1: RawResponse = serde_json::from_str(&hello1_raw).unwrap();
    assert!(hello1.ok);
    assert_eq!(hello1.id, None);
    assert_eq!(
        hello1.result.as_ref().unwrap()["health"]["core_instance_id"],
        "core-test-1"
    );
    assert!(link.status().active_subscription);

    // Non-subscribed event must be ignored; subscribed event must arrive proactively.
    emit_service.emit("flow.completed");
    emit_service.emit("config.changed");
    let ev1_raw = match tokio::time::timeout(Duration::from_secs(3), rx1.next())
        .await
        .expect("auto-subscribed event 1")
        .unwrap()
        .unwrap()
    {
        Message::Text(text) => text,
        other => panic!("expected event frame 1, got {other:?}"),
    };
    let ev1: serde_json::Value = serde_json::from_str(&ev1_raw).unwrap();
    assert_eq!(ev1["schema_id"], zero_api::EVENT_SCHEMA_ID);
    assert_eq!(ev1["event_type"], "config.changed");

    // Drop connection #1 to force reconnect; verify proactive health + auto-subscribe recover.
    let _ = tx1.send(Message::Close(None)).await;
    drop(tx1);
    drop(rx1);

    let (stream2, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("accept conn 2 after reconnect")
        .unwrap();
    let ws2 = tokio_tungstenite::accept_async(stream2).await.unwrap();
    let (_tx2, mut rx2) = ws2.split();

    let hello2_raw = match tokio::time::timeout(Duration::from_secs(3), rx2.next())
        .await
        .expect("proactive health 2")
        .unwrap()
        .unwrap()
    {
        Message::Text(text) => text,
        other => panic!("expected proactive health text frame 2, got {other:?}"),
    };
    let hello2: RawResponse = serde_json::from_str(&hello2_raw).unwrap();
    assert!(hello2.ok);
    assert_eq!(hello2.id, None);
    assert_eq!(
        hello2.result.as_ref().unwrap()["health"]["core_instance_id"],
        "core-test-1"
    );

    emit_service.emit("config.changed");
    let ev2_raw = match tokio::time::timeout(Duration::from_secs(3), rx2.next())
        .await
        .expect("auto-subscribed event 2")
        .unwrap()
        .unwrap()
    {
        Message::Text(text) => text,
        other => panic!("expected event frame 2, got {other:?}"),
    };
    let ev2: serde_json::Value = serde_json::from_str(&ev2_raw).unwrap();
    assert_eq!(ev2["event_type"], "config.changed");

    let snap = link.status();
    assert_eq!(snap.phase, ControlLinkPhase::Connected);
    assert!(snap.successful_connects >= 2);
    assert!(snap.events_forwarded >= 2);
    assert!(snap.active_subscription);

    budget.close_admission();
    link.shutdown().await.unwrap();
    assert!(link.retirement_complete());
    budget.confirm_released().unwrap();
}

#[tokio::test]
async fn wss_control_link_reloads_rotated_mtls_client_cert_on_trigger_reconnect_and_fails_closed() {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, Issuer, KeyPair, KeyUsagePurpose,
    };

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "Control Link Test CA");
    ca_params.distinguished_name = ca_dn;
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let server_key = KeyPair::generate().unwrap();
    let mut server_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server_cert = server_params.signed_by(&server_key, &issuer).unwrap();

    let issue_client = |cn: &str| {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        params.distinguished_name = dn;
        let cert = params.signed_by(&key, &issuer).unwrap();
        (cert, key)
    };
    let (client_v1, client_key_v1) = issue_client("node-v1");
    let (client_v2, client_key_v2) = issue_client("node-v2");

    let tmp = tempfile::tempdir().unwrap();
    let ca_path = tmp.path().join("ca.pem");
    let client_cert_path = tmp.path().join("client.pem");
    let client_key_path = tmp.path().join("client.key");
    std::fs::write(&ca_path, ca_cert.pem()).unwrap();
    std::fs::write(&client_cert_path, client_v1.pem()).unwrap();
    std::fs::write(&client_key_path, client_key_v1.serialize_pem()).unwrap();

    let server_tls = {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut client_roots = rustls::RootCertStore::empty();
        client_roots.add(ca_cert.der().clone()).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_roots),
            provider.clone(),
        )
        .build()
        .unwrap();
        let key = rustls_pemfile::private_key(&mut server_key.serialize_pem().as_bytes())
            .unwrap()
            .unwrap();
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![server_cert.der().clone()], key)
            .unwrap();
        tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let mut cfg = base_connect_config(vec![format!("wss://127.0.0.1:{}/mtls", addr.port())]);
    cfg.tls = Some(ControlConnectTlsConfig {
        ca_cert_path: Some("ca.pem".to_owned()),
        client_cert_path: Some("client.pem".to_owned()),
        client_key_path: Some("client.key".to_owned()),
        server_name: Some("localhost".to_owned()),
    });

    let budget = test_budget();
    let transports = ControlLinkTransports::new().with_transport(Arc::new(WsControlLinkTransport));
    let link = prepare_control_link(
        Some(&cfg),
        ControlLinkOptions::new("core-mtls-rotate", transports)
            .with_source_dir(Some(tmp.path().to_path_buf())),
        Arc::new(SystemControlLinkDialer),
        budget.clone(),
    )
    .unwrap();
    link.start(MockControlService::new()).await.unwrap();

    let accept_and_read_peer_der = || async {
        let (tcp, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
            .await
            .expect("accept mTLS conn")
            .unwrap();
        let tls = server_tls.accept(tcp).await.expect("mTLS accept");
        let leaf_der = tls
            .get_ref()
            .1
            .peer_certificates()
            .expect("peer client cert")[0]
            .as_ref()
            .to_vec();
        let ws = tokio_tungstenite::accept_async(tls).await.unwrap();
        (leaf_der, ws)
    };

    // 1. Initial connection presents client_v1.
    let (peer1, ws1) = accept_and_read_peer_der().await;
    assert_eq!(peer1, client_v1.der().as_ref());

    // 2. Rotate client cert/key on disk to client_v2 and trigger immediate reconnect.
    std::fs::write(&client_cert_path, client_v2.pem()).unwrap();
    std::fs::write(&client_key_path, client_key_v2.serialize_pem()).unwrap();
    link.trigger_reconnect();
    drop(ws1);

    let (peer2, ws2) = accept_and_read_peer_der().await;
    assert_eq!(peer2, client_v2.der().as_ref());

    // 3. Corrupt client cert on disk; trigger_reconnect fails closed and retains client_v2.
    std::fs::write(&client_cert_path, "corrupted pem material").unwrap();
    link.trigger_reconnect();
    drop(ws2);

    let (peer3, _ws3) = accept_and_read_peer_der().await;
    assert_eq!(peer3, client_v2.der().as_ref());

    budget.close_admission();
    link.shutdown().await.unwrap();
    assert!(link.retirement_complete());
    budget.confirm_released().unwrap();
}

#[tokio::test]
async fn reverse_wss_maintenance_handoff_recovers_after_reconnect_and_rejects_plaintext_ws() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    // 1. Plaintext ws:// must NEVER authorize maintenance even with --maintenance-dir.
    let tmp = tempfile::tempdir().unwrap();
    let maint_dir = tmp.path().join("maint");
    std::fs::create_dir_all(&maint_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&maint_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let plain_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain_addr = plain_listener.local_addr().unwrap();
    let plain_url = format!("ws://127.0.0.1:{}/ctrl", plain_addr.port());
    let mut plain_cfg = base_connect_config(vec![plain_url.clone()]);
    plain_cfg.api_key = Some("node-secret".to_owned());
    plain_cfg.source_id = Some("node-7".to_owned());

    let budget = test_budget();
    let transports = ControlLinkTransports::new().with_transport(Arc::new(WsControlLinkTransport));
    let plain_link = prepare_control_link(
        Some(&plain_cfg),
        ControlLinkOptions::new("core-maint-plain", transports)
            .with_maintenance_dir(Some(maint_dir.clone())),
        Arc::new(SystemControlLinkDialer),
        budget.clone(),
    )
    .unwrap();
    plain_link.start(MockControlService::new()).await.unwrap();

    let (plain_tcp, _) = tokio::time::timeout(Duration::from_secs(3), plain_listener.accept())
        .await
        .expect("accept plain ws")
        .unwrap();
    let mut plain_ws = tokio_tungstenite::accept_async(plain_tcp).await.unwrap();
    plain_ws
        .send(Message::Text(
            serde_json::json!({
                "type": "command",
                "id": 1,
                "method": "maintenance.notify",
                "params": {"operation_id": "42", "kind": "kernel_update"}
            })
            .to_string(),
        ))
        .await
        .unwrap();
    let plain_resp_raw = match tokio::time::timeout(Duration::from_secs(3), plain_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
    {
        Message::Text(t) => t,
        other => panic!("expected text frame, got {other:?}"),
    };
    let plain_resp: RawResponse = serde_json::from_str(&plain_resp_raw).unwrap();
    assert!(!plain_resp.ok);
    assert_eq!(plain_resp.id, Some(serde_json::json!(1)));
    assert_eq!(plain_resp.error.unwrap().code, "permission_denied");
    drop(plain_ws);
    plain_link.shutdown().await.unwrap();

    // 2. Verified wss:// with matching binding.json succeeds and recovers across reconnect.
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(vec!["zero-maint-ca".to_owned()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

    let srv_key = rcgen::KeyPair::generate().unwrap();
    let srv_params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

    let ca_pem_path = tmp.path().join("ca.pem");
    std::fs::write(&ca_pem_path, ca_cert.pem()).unwrap();

    let server_tls = tokio_rustls::TlsAcceptor::from(Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![srv_cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::try_from(srv_key.serialize_der()).unwrap(),
            )
            .unwrap(),
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let wss_url = format!("wss://127.0.0.1:{}/api/zero/control/ws", addr.port());

    let binding_path = maint_dir.join("binding.json");
    std::fs::write(
        &binding_path,
        serde_json::json!({"url": wss_url, "source_id": "node-7"}).to_string(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&binding_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let mut cfg = base_connect_config(vec![wss_url]);
    cfg.api_key = Some("node-secret".to_owned());
    cfg.source_id = Some("node-7".to_owned());
    cfg.tls = Some(ControlConnectTlsConfig {
        ca_cert_path: Some("ca.pem".to_owned()),
        client_cert_path: None,
        client_key_path: None,
        server_name: Some("localhost".to_owned()),
    });

    let transports = ControlLinkTransports::new().with_transport(Arc::new(WsControlLinkTransport));
    let link = prepare_control_link(
        Some(&cfg),
        ControlLinkOptions::new("core-maint-wss", transports)
            .with_source_dir(Some(tmp.path().to_path_buf()))
            .with_maintenance_dir(Some(maint_dir.clone())),
        Arc::new(SystemControlLinkDialer),
        budget.clone(),
    )
    .unwrap();
    link.start(MockControlService::new()).await.unwrap();

    // Session 1: notify 42 -> accepted, duplicate=false.
    let (tcp1, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("accept wss 1")
        .unwrap();
    let tls1 = server_tls.accept(tcp1).await.unwrap();
    let mut ws1 = tokio_tungstenite::accept_async(tls1).await.unwrap();

    ws1.send(Message::Text(
        serde_json::json!({
            "type": "command",
            "id": 2,
            "method": "maintenance.notify",
            "params": {"operation_id": "42", "kind": "kernel_update"}
        })
        .to_string(),
    ))
    .await
    .unwrap();
    let raw_ack = match tokio::time::timeout(Duration::from_secs(3), ws1.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
    {
        Message::Text(t) => t,
        other => panic!("expected text frame, got {other:?}"),
    };
    let parsed: RawResponse = serde_json::from_str(&raw_ack).unwrap();
    assert!(parsed.ok);
    assert_eq!(parsed.id, Some(serde_json::json!(2)));
    assert_eq!(parsed.version.as_deref(), Some(zero_api::KERNEL_VERSION));
    let result = parsed.result.unwrap();
    assert_eq!(result["accepted"], true);
    assert_eq!(result["result"]["operation_id"], "42");
    assert_eq!(result["result"]["kind"], "kernel_update");
    assert_eq!(result["result"]["state"], "accepted");
    assert_eq!(result["result"]["duplicate"], false);

    // Verify exact request.json contents on disk.
    let req_on_disk: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(maint_dir.join("request.json")).unwrap())
            .unwrap();
    assert_eq!(
        req_on_disk,
        serde_json::json!({"operation_id": "42", "kind": "kernel_update"})
    );

    // Simulate executor writing receipt.json while the reverse WSS link drops.
    let receipt_path = maint_dir.join("receipt.json");
    std::fs::write(
        &receipt_path,
        serde_json::json!({"operation_id": "42", "kind": "kernel_update", "state": "succeeded"})
            .to_string(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&receipt_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    drop(ws1);

    // Session 2: reconnects automatically; query maintenance.status -> flat contract snapshot.
    let (tcp2, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("accept wss 2")
        .unwrap();
    let tls2 = server_tls.accept(tcp2).await.unwrap();
    let mut ws2 = tokio_tungstenite::accept_async(tls2).await.unwrap();

    ws2.send(Message::Text(
        serde_json::json!({
            "type": "query",
            "id": 3,
            "request": {"maintenance.status": {"operation_id": "42"}}
        })
        .to_string(),
    ))
    .await
    .unwrap();
    let raw_status = match tokio::time::timeout(Duration::from_secs(3), ws2.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
    {
        Message::Text(t) => t,
        other => panic!("expected text frame, got {other:?}"),
    };
    let parsed: RawResponse = serde_json::from_str(&raw_status).unwrap();
    assert!(parsed.ok);
    assert_eq!(parsed.id, Some(serde_json::json!(3)));
    assert_eq!(
        parsed.result.unwrap(),
        serde_json::json!({
            "maintenance.status": {
                "operation_id": "42",
                "kind": "kernel_update",
                "state": "succeeded"
            }
        })
    );

    drop(ws2);
    budget.close_admission();
    link.shutdown().await.unwrap();
    assert!(link.retirement_complete());
    budget.confirm_released().unwrap();
}
