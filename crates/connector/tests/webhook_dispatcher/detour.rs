use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::AsyncWriteExt as _;
use zero_api::{event_type, ApiEvent, EventFilter, EventSource, EventStream, RawApiEvent};
use zero_config::{ApiConfig, EventDispatcherConfig, EventSinkConfig};
use zero_connector::{
    resume_event_dispatcher_with_network, spawn_event_dispatcher_with_network,
    DetourConnectFailureKind, EventDispatcherNetwork, EventDispatcherOptions,
    EventSinkDetourConnectFuture, EventSinkDetourError, EventSinkDetourRoute,
    EventSinkDetourStream, EventSinkTcpConnectFuture, EventSinkTcpDialer, EventSinkTcpStream,
};

use super::{
    read_async_http_request, request_body, sequenced_event, temp_path,
    unreserved_dispatcher_config, wait_for_sink_failures, wait_for_sink_pending,
    wait_for_sink_status, StaticEventSource,
};

#[derive(Clone)]
struct LiveEventSource {
    tx: Arc<Mutex<Vec<RawApiEvent>>>,
    queue: Arc<Mutex<std::collections::VecDeque<RawApiEvent>>>,
}

impl LiveEventSource {
    fn new() -> Self {
        Self {
            tx: Arc::new(Mutex::new(Vec::new())),
            queue: Arc::new(Mutex::new(std::collections::VecDeque::new())),
        }
    }

    fn push(&self, event: RawApiEvent) {
        self.tx.lock().expect("live events").push(event.clone());
        self.queue.lock().expect("live queue").push_back(event);
    }
}

struct LiveEventStream {
    queue: Arc<Mutex<std::collections::VecDeque<RawApiEvent>>>,
}

impl EventStream for LiveEventStream {
    fn recv(&self) -> Option<RawApiEvent> {
        self.try_recv()
    }

    fn try_recv(&self) -> Option<RawApiEvent> {
        self.queue.lock().expect("live queue").pop_front()
    }
}

impl EventSource for LiveEventSource {
    type Stream = LiveEventStream;

    fn subscribe(&self, _filter: EventFilter) -> zero_api::ApiResult<Self::Stream> {
        Ok(LiveEventStream {
            queue: self.queue.clone(),
        })
    }

    fn latest(&self, limit: usize, _filter: EventFilter) -> zero_api::ApiResult<Vec<RawApiEvent>> {
        Ok(self
            .tx
            .lock()
            .expect("live events")
            .iter()
            .take(limit)
            .cloned()
            .collect())
    }

    fn since(
        &self,
        sequence: u64,
        limit: usize,
        _filter: EventFilter,
    ) -> zero_api::ApiResult<zero_api::EventReplay> {
        let events: Vec<_> = self
            .tx
            .lock()
            .expect("live events")
            .iter()
            .filter(|event| event.sequence.is_some_and(|v| v > sequence))
            .take(limit)
            .cloned()
            .collect();
        let actual_from = events
            .first()
            .and_then(|event| event.sequence)
            .unwrap_or_else(|| sequence.saturating_add(1));
        Ok(zero_api::EventReplay {
            core_instance_id: "test-core".to_owned(),
            requested_after: sequence,
            actual_from,
            has_gap: false,
            events,
        })
    }
}

#[derive(Clone)]
struct RouteEntry {
    leaf: String,
    target: SocketAddr,
    online: bool,
    failure_kind: DetourConnectFailureKind,
    poolable: bool,
}

/// Controllable dialer that records direct vs detour dials, supports live
/// group switching and simulated proxy outages / recoveries.
struct ControllableDialer {
    direct_target: SocketAddr,
    direct_calls: Arc<AtomicUsize>,
    detour_calls: Arc<Mutex<Vec<(String, String)>>>,
    routes: Arc<Mutex<BTreeMap<String, RouteEntry>>>,
    fail_direct: Arc<AtomicBool>,
    fail_spawn_event_task: Arc<AtomicBool>,
    fail_prepare_request: Arc<AtomicBool>,
    detour_ready: tokio::sync::watch::Sender<bool>,
}

impl ControllableDialer {
    fn new(direct_target: SocketAddr) -> Self {
        let (detour_ready, _) = tokio::sync::watch::channel(true);
        Self {
            direct_target,
            direct_calls: Arc::new(AtomicUsize::new(0)),
            detour_calls: Arc::new(Mutex::new(Vec::new())),
            routes: Arc::new(Mutex::new(BTreeMap::new())),
            fail_direct: Arc::new(AtomicBool::new(false)),
            fail_spawn_event_task: Arc::new(AtomicBool::new(false)),
            fail_prepare_request: Arc::new(AtomicBool::new(false)),
            detour_ready,
        }
    }

    fn set_detour_ready(&self, ready: bool) {
        self.detour_ready.send_replace(ready);
    }

    fn set_route(&self, detour: &str, leaf: &str, target: SocketAddr, online: bool) {
        self.set_route_with_failure(
            detour,
            leaf,
            target,
            online,
            DetourConnectFailureKind::NetworkConnect,
        );
    }

    fn set_route_with_failure(
        &self,
        detour: &str,
        leaf: &str,
        target: SocketAddr,
        online: bool,
        failure_kind: DetourConnectFailureKind,
    ) {
        self.routes.lock().expect("routes").insert(
            detour.to_owned(),
            RouteEntry {
                leaf: leaf.to_owned(),
                target,
                online,
                failure_kind,
                poolable: true,
            },
        );
    }

    fn set_non_poolable_route_with_failure(
        &self,
        detour: &str,
        leaf: &str,
        target: SocketAddr,
        online: bool,
        failure_kind: DetourConnectFailureKind,
    ) {
        self.routes.lock().expect("routes").insert(
            detour.to_owned(),
            RouteEntry {
                leaf: leaf.to_owned(),
                target,
                online,
                failure_kind,
                poolable: false,
            },
        );
    }

    fn direct_count(&self) -> usize {
        self.direct_calls.load(Ordering::Acquire)
    }

    fn detour_history(&self) -> Vec<(String, String)> {
        self.detour_calls.lock().expect("detour calls").clone()
    }
}

impl EventSinkTcpDialer for ControllableDialer {
    fn prepare_request(
        &self,
        _deadline: tokio::time::Instant,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + '_>> {
        let fail = self.fail_prepare_request.load(Ordering::Acquire);
        Box::pin(async move {
            if fail {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "event network preparation rejected",
                ));
            }
            Ok(())
        })
    }

    fn spawn_event_task(
        &self,
        task: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'static>>,
    ) -> io::Result<()> {
        if self.fail_spawn_event_task.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "event task budget exhausted",
            ));
        }
        tokio::spawn(task);
        Ok(())
    }

    fn connect(&self, _host: String, _port: u16) -> EventSinkTcpConnectFuture {
        let target = self.direct_target;
        let calls = self.direct_calls.clone();
        let fail_direct = self.fail_direct.load(Ordering::Acquire);
        Box::pin(async move {
            calls.fetch_add(1, Ordering::AcqRel);
            if fail_direct {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "direct underlay blocked",
                ));
            }
            let stream = tokio::net::TcpStream::connect(target).await?;
            Ok(Box::new(stream) as Box<dyn EventSinkTcpStream>)
        })
    }

    fn connect_detour(
        &self,
        _host: String,
        _port: u16,
        detour: String,
        _deadline: tokio::time::Instant,
    ) -> EventSinkDetourConnectFuture {
        let route = self.routes.lock().expect("routes").get(&detour).cloned();
        let calls = self.detour_calls.clone();
        Box::pin(async move {
            let Some(RouteEntry {
                leaf,
                target,
                online,
                failure_kind,
                poolable: _,
            }) = route
            else {
                return Err(EventSinkDetourError::local_or_config(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("unknown detour `{detour}`"),
                )));
            };
            calls
                .lock()
                .expect("detour calls")
                .push((detour, leaf.clone()));
            if !online {
                let err = io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("proxy `{leaf}` unreachable with Bearer top-secret-proxy-token-999"),
                );
                return Err(match failure_kind {
                    DetourConnectFailureKind::NetworkConnect => {
                        EventSinkDetourError::network_connect(err)
                    }
                    DetourConnectFailureKind::Rejected => EventSinkDetourError::rejected(err),
                    DetourConnectFailureKind::LocalOrConfig => {
                        EventSinkDetourError::local_or_config(err)
                    }
                });
            }
            let stream = tokio::net::TcpStream::connect(target)
                .await
                .map_err(EventSinkDetourError::network_connect)?;
            Ok(EventSinkDetourStream {
                stream: Box::new(stream) as Box<dyn EventSinkTcpStream>,
                actual_egress: leaf,
                is_direct: false,
            })
        })
    }

    fn detour_route(&self, detour: &str) -> Option<EventSinkDetourRoute> {
        self.routes
            .lock()
            .expect("routes")
            .get(detour)
            .map(|entry| {
                let route_key = format!(
                    "pool={}:leaf:{}@{}",
                    u8::from(entry.poolable),
                    entry.leaf,
                    entry.target
                );
                EventSinkDetourRoute {
                    route_key,
                    poolable: entry.poolable,
                }
            })
    }

    fn detour_route_key(&self, detour: &str) -> Option<String> {
        self.routes
            .lock()
            .expect("routes")
            .get(detour)
            .filter(|entry| entry.poolable)
            .map(|entry| format!("leaf:{}@{}", entry.leaf, entry.target))
    }

    fn detour_ready(&self) -> bool {
        *self.detour_ready.borrow()
    }

    fn wait_detour_ready(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        let mut rx = self.detour_ready.subscribe();
        Box::pin(async move {
            while !*rx.borrow_and_update() {
                if rx.changed().await.is_err() {
                    return;
                }
            }
        })
    }
}

async fn spawn_multi_tls_https_server(
    responses: Vec<Option<&'static [u8]>>,
) -> (
    SocketAddr,
    tokio::task::JoinHandle<Result<Vec<String>, String>>,
) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("generate self-signed cert");
    let cert = certified.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("TLS versions")
    .with_no_client_auth()
    .with_single_cert(vec![cert], key.into())
    .expect("TLS cert");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind HTTPS server");
    let addr = listener.local_addr().expect("HTTPS server addr");
    let handle = tokio::spawn(async move {
        let mut received = Vec::new();
        for response in responses {
            let (tcp, _) = listener
                .accept()
                .await
                .map_err(|e| format!("accept tcp: {e}"))?;
            let mut stream = acceptor
                .accept(tcp)
                .await
                .map_err(|e| format!("accept tls: {e}"))?;
            let req = read_async_http_request(&mut stream).await?;
            received.push(req);
            if let Some(resp) = response {
                stream
                    .write_all(resp)
                    .await
                    .map_err(|e| format!("write resp: {e}"))?;
            }
            // Drop stream cleanly (or abruptly when response is None for lost-ACK simulation).
        }
        Ok(received)
    });
    (addr, handle)
}

#[tokio::test]
async fn multi_receiver_independent_routes_and_live_group_switch() {
    const OK_CLOSE: &[u8] =
        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    let (direct_addr, direct_srv) = spawn_multi_tls_https_server(vec![Some(OK_CLOSE)]).await;
    let (proxy_a_addr, proxy_a_srv) = spawn_multi_tls_https_server(vec![Some(OK_CLOSE)]).await;
    let (proxy_b_addr, proxy_b_srv) = spawn_multi_tls_https_server(vec![Some(OK_CLOSE)]).await;

    let dialer = Arc::new(ControllableDialer::new(direct_addr));
    dialer.set_route("management-pool", "hk-node-1", proxy_a_addr, true);

    let source = LiveEventSource::new();
    let api = ApiConfig {
        event_sinks: vec![
            EventSinkConfig::Webhook {
                tag: "direct-sink".to_owned(),
                url: format!("https://localhost:{}/events", direct_addr.port()),
                events: vec![event_type::FLOW_COMPLETED.to_owned()],
                source_id: Some("edge-multi".to_owned()),
                headers: BTreeMap::new(),
                allow_insecure: true,
                detour: None,
                fallback_direct: false,
            },
            EventSinkConfig::Webhook {
                tag: "pooled-sink".to_owned(),
                url: format!("https://localhost:{}/events", proxy_a_addr.port()),
                events: vec![event_type::ENGINE_WARNING.to_owned()],
                source_id: Some("edge-multi".to_owned()),
                headers: BTreeMap::new(),
                allow_insecure: true,
                detour: Some("management-pool".to_owned()),
                fallback_direct: false,
            },
        ],
        dispatcher: unreserved_dispatcher_config(),
        ..Default::default()
    };

    let dispatcher = spawn_event_dispatcher_with_network(
        source.clone(),
        api,
        None,
        EventDispatcherOptions {
            poll_interval: Duration::from_millis(10),
            max_retry_attempts: 2,
        },
        EventDispatcherNetwork::new(dialer.clone()),
    )
    .expect("spawn multi-route dispatcher")
    .expect("dispatcher handle");
    let status = dispatcher.status_handle();

    // Before any event: unknown egress & duration, verified zero backlog.
    let initial_pooled =
        wait_for_sink_status(&status, "pooled-sink", |s| s.backlog.is_some()).await;
    let initial_egress = initial_pooled
        .egress
        .as_ref()
        .expect("webhook egress status");
    assert_eq!(
        initial_egress.configured_target.as_deref(),
        Some("management-pool")
    );
    assert!(!initial_egress.fallback_direct);
    assert_eq!(initial_egress.actual_egress, None);
    assert_eq!(initial_egress.fallback_active, None);
    assert_eq!(initial_pooled.last_delivery_duration_ms, None);
    assert_eq!(initial_pooled.last_success_at_unix_ms, None);
    let initial_backlog = initial_pooled.backlog.expect("observed zero backlog");
    assert_eq!(initial_backlog.unacked_count, 0);
    assert_eq!(initial_backlog.oldest_unacked_at_unix_ms, None);

    // Send event 1 to direct-sink and event 2 to pooled-sink (currently hk-node-1).
    source.push(sequenced_event("ev-direct", event_type::FLOW_COMPLETED, 1));
    source.push(sequenced_event("ev-pool-1", event_type::ENGINE_WARNING, 2));

    let direct_done =
        wait_for_sink_status(&status, "direct-sink", |s| s.total_delivered == 1).await;
    let pool_1_done =
        wait_for_sink_status(&status, "pooled-sink", |s| s.total_delivered == 1).await;
    assert_eq!(
        direct_done
            .egress
            .as_ref()
            .and_then(|e| e.actual_egress.as_deref()),
        Some("direct")
    );
    assert_eq!(
        direct_done.egress.as_ref().and_then(|e| e.fallback_active),
        Some(false)
    );
    assert!(direct_done.last_delivery_duration_ms.is_some());
    assert!(direct_done.last_success_at_unix_ms.is_some());
    assert_eq!(
        pool_1_done
            .egress
            .as_ref()
            .and_then(|e| e.actual_egress.as_deref()),
        Some("hk-node-1")
    );
    assert_eq!(
        pool_1_done.egress.as_ref().and_then(|e| e.fallback_active),
        Some(false)
    );

    // Live group switch: management-pool switches from hk-node-1 -> jp-node-2.
    dialer.set_route("management-pool", "jp-node-2", proxy_b_addr, true);
    source.push(sequenced_event("ev-pool-2", event_type::ENGINE_WARNING, 3));

    let pool_2_done =
        wait_for_sink_status(&status, "pooled-sink", |s| s.total_delivered == 2).await;
    assert_eq!(
        pool_2_done
            .egress
            .as_ref()
            .and_then(|e| e.actual_egress.as_deref()),
        Some("jp-node-2")
    );
    assert_eq!(
        pool_2_done.egress.as_ref().and_then(|e| e.fallback_active),
        Some(false)
    );

    dispatcher.shutdown().await;

    let direct_reqs = direct_srv.await.unwrap().unwrap();
    let a_reqs = proxy_a_srv.await.unwrap().unwrap();
    let b_reqs = proxy_b_srv.await.unwrap().unwrap();
    assert!(request_body(&direct_reqs[0]).contains("ev-direct"));
    assert!(request_body(&a_reqs[0]).contains("ev-pool-1"));
    assert!(request_body(&b_reqs[0]).contains("ev-pool-2"));
    assert_eq!(dialer.direct_count(), 1);
    assert_eq!(
        dialer.detour_history(),
        vec![
            ("management-pool".to_owned(), "hk-node-1".to_owned()),
            ("management-pool".to_owned(), "jp-node-2".to_owned()),
        ]
    );
}

#[tokio::test]
async fn forbidden_fallback_never_dials_direct_and_sanitizes_errors() {
    let (direct_addr, _direct_srv) = spawn_multi_tls_https_server(vec![]).await;
    let dialer = Arc::new(ControllableDialer::new(direct_addr));
    dialer.set_route("fixed-proxy", "hk-1", direct_addr, false);

    let api = ApiConfig {
        event_sinks: vec![EventSinkConfig::Webhook {
            tag: "strict-sink".to_owned(),
            url: format!("https://localhost:{}/events", direct_addr.port()),
            events: vec![event_type::FLOW_COMPLETED.to_owned()],
            source_id: None,
            headers: BTreeMap::new(),
            allow_insecure: true,
            detour: Some("fixed-proxy".to_owned()),
            fallback_direct: false,
        }],
        dispatcher: EventDispatcherConfig {
            retry_initial_delay_ms: 50,
            retry_max_delay_ms: 100,
            ..unreserved_dispatcher_config()
        },
        ..Default::default()
    };

    let dispatcher = spawn_event_dispatcher_with_network(
        StaticEventSource {
            events: Arc::new(Mutex::new(vec![sequenced_event(
                "ev-strict-1",
                event_type::FLOW_COMPLETED,
                1,
            )])),
        },
        api,
        None,
        EventDispatcherOptions {
            poll_interval: Duration::from_millis(10),
            max_retry_attempts: 2,
        },
        EventDispatcherNetwork::new(dialer.clone()),
    )
    .expect("spawn strict dispatcher")
    .expect("dispatcher handle");

    wait_for_sink_failures(&dispatcher.status_handle(), "strict-sink", 2).await;
    let st = dispatcher
        .sink_status()
        .into_iter()
        .find(|s| s.name == "strict-sink")
        .expect("strict sink status");
    dispatcher.shutdown().await;

    assert_eq!(
        dialer.direct_count(),
        0,
        "fixed proxy failure with fallback_direct=false must make zero direct requests"
    );
    let egress = st.egress.as_ref().expect("egress status");
    assert_eq!(egress.configured_target.as_deref(), Some("fixed-proxy"));
    assert!(!egress.fallback_direct);
    assert_eq!(egress.actual_egress, None);
    assert_eq!(egress.fallback_active, Some(false));
    let err = st.last_error.as_deref().expect("sanitized error");
    assert!(
        !err.contains("top-secret-proxy-token-999"),
        "bearer secret leaked in last_error: {err}"
    );
    assert!(
        err.contains("[REDACTED]"),
        "expected redaction marker: {err}"
    );
}

#[tokio::test]
async fn explicit_fallback_direct_falls_back_on_dial_failure_and_switches_back_after_recovery() {
    const OK_CLOSE: &[u8] =
        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    let (direct_addr, direct_srv) =
        spawn_multi_tls_https_server(vec![Some(OK_CLOSE), Some(OK_CLOSE)]).await;
    let (proxy_addr, proxy_srv) = spawn_multi_tls_https_server(vec![Some(OK_CLOSE)]).await;

    let dialer = Arc::new(ControllableDialer::new(direct_addr));
    dialer.set_route("hk-proxy", "hk-1", proxy_addr, false);

    let source = LiveEventSource::new();
    let api = ApiConfig {
        event_sinks: vec![EventSinkConfig::Webhook {
            tag: "fallback-sink".to_owned(),
            url: format!("https://localhost:{}/events", proxy_addr.port()),
            events: vec![event_type::FLOW_COMPLETED.to_owned()],
            source_id: None,
            headers: BTreeMap::new(),
            allow_insecure: true,
            detour: Some("hk-proxy".to_owned()),
            fallback_direct: true,
        }],
        dispatcher: EventDispatcherConfig {
            retry_initial_delay_ms: 80,
            retry_max_delay_ms: 200,
            webhook_timeout_ms: 2_000,
            ..unreserved_dispatcher_config()
        },
        ..Default::default()
    };

    let dispatcher = spawn_event_dispatcher_with_network(
        source.clone(),
        api,
        None,
        EventDispatcherOptions {
            poll_interval: Duration::from_millis(10),
            max_retry_attempts: 2,
        },
        EventDispatcherNetwork::new(dialer.clone()),
    )
    .expect("spawn fallback dispatcher")
    .expect("dispatcher handle");
    let status = dispatcher.status_handle();

    // Event 1: proxy down -> falls back to direct within original timeout budget.
    source.push(sequenced_event("ev-fb-1", event_type::FLOW_COMPLETED, 1));
    let st1 = wait_for_sink_status(&status, "fallback-sink", |s| s.total_delivered == 1).await;
    let eg1 = st1.egress.as_ref().expect("egress 1");
    assert_eq!(eg1.actual_egress.as_deref(), Some("direct"));
    assert_eq!(eg1.fallback_active, Some(true));
    assert_eq!(dialer.detour_history().len(), 1);
    assert_eq!(dialer.direct_count(), 1);

    // Event 2 immediately during cooldown: uses direct without hammering dead proxy.
    source.push(sequenced_event("ev-fb-2", event_type::FLOW_COMPLETED, 2));
    let st2 = wait_for_sink_status(&status, "fallback-sink", |s| s.total_delivered == 2).await;
    assert_eq!(
        st2.egress.as_ref().and_then(|e| e.fallback_active),
        Some(true)
    );
    assert_eq!(dialer.detour_history().len(), 1);

    // Proxy recovers; wait for detour backoff to expire.
    dialer.set_route("hk-proxy", "hk-1", proxy_addr, true);
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Event 3: switches back to hk-1 proxy!
    source.push(sequenced_event(
        "ev-recovered-3",
        event_type::FLOW_COMPLETED,
        3,
    ));
    let st3 = wait_for_sink_status(&status, "fallback-sink", |s| s.total_delivered == 3).await;
    let eg3 = st3.egress.as_ref().expect("egress 3");
    assert_eq!(eg3.actual_egress.as_deref(), Some("hk-1"));
    assert_eq!(eg3.fallback_active, Some(false));

    dispatcher.shutdown().await;
    let direct_reqs = direct_srv.await.unwrap().unwrap();
    let proxy_reqs = proxy_srv.await.unwrap().unwrap();
    assert_eq!(direct_reqs.len(), 2);
    assert_eq!(proxy_reqs.len(), 1);
    assert!(request_body(&proxy_reqs[0]).contains("ev-recovered-3"));
}

#[tokio::test]
async fn tls_cert_auth_and_http_failures_never_trigger_direct_fallback() {
    // 1. Untrusted TLS certificate (`allow_insecure: false`) with `fallback_direct: true`
    let (direct_addr, _direct_srv) = spawn_multi_tls_https_server(vec![]).await;
    let (tls_proxy_addr, tls_srv) = spawn_multi_tls_https_server(vec![None]).await;
    let dialer = Arc::new(ControllableDialer::new(direct_addr));
    dialer.set_route("hk-proxy", "hk-1", tls_proxy_addr, true);

    let tls_dispatcher = spawn_event_dispatcher_with_network(
        StaticEventSource {
            events: Arc::new(Mutex::new(vec![sequenced_event(
                "ev-tls-fail",
                event_type::FLOW_COMPLETED,
                1,
            )])),
        },
        ApiConfig {
            event_sinks: vec![EventSinkConfig::Webhook {
                tag: "tls-sink".to_owned(),
                url: format!("https://localhost:{}/events", tls_proxy_addr.port()),
                events: vec![event_type::FLOW_COMPLETED.to_owned()],
                source_id: None,
                headers: BTreeMap::new(),
                allow_insecure: false,
                detour: Some("hk-proxy".to_owned()),
                fallback_direct: true,
            }],
            dispatcher: unreserved_dispatcher_config(),
            ..Default::default()
        },
        None,
        EventDispatcherOptions {
            poll_interval: Duration::from_millis(10),
            max_retry_attempts: 1,
        },
        EventDispatcherNetwork::new(dialer.clone()),
    )
    .expect("spawn tls failure dispatcher")
    .expect("dispatcher handle");

    wait_for_sink_failures(&tls_dispatcher.status_handle(), "tls-sink", 1).await;
    let tls_status = tls_dispatcher
        .sink_status()
        .into_iter()
        .find(|s| s.name == "tls-sink")
        .expect("tls sink status");
    tls_dispatcher.shutdown().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), tls_srv).await;

    assert_eq!(
        dialer.direct_count(),
        0,
        "TLS certificate failure must never fall back to direct"
    );
    assert_eq!(
        tls_status
            .egress
            .as_ref()
            .and_then(|e| e.actual_egress.as_deref()),
        Some("hk-1")
    );
    assert_eq!(
        tls_status.egress.as_ref().and_then(|e| e.fallback_active),
        Some(false)
    );

    // 2. HTTP 401 auth failure and HTTP 503 server error with `fallback_direct: true`
    const UNAUTHORIZED: &[u8] =
        b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    const UNAVAILABLE: &[u8] =
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    let (http_proxy_addr, http_srv) =
        spawn_multi_tls_https_server(vec![Some(UNAUTHORIZED), Some(UNAVAILABLE)]).await;
    let http_dialer = Arc::new(ControllableDialer::new(direct_addr));
    http_dialer.set_route("hk-proxy", "hk-1", http_proxy_addr, true);

    let http_dispatcher = spawn_event_dispatcher_with_network(
        StaticEventSource {
            events: Arc::new(Mutex::new(vec![
                sequenced_event("ev-401", event_type::FLOW_COMPLETED, 1),
                sequenced_event("ev-503", event_type::FLOW_COMPLETED, 2),
            ])),
        },
        ApiConfig {
            event_sinks: vec![EventSinkConfig::Webhook {
                tag: "http-sink".to_owned(),
                url: format!("https://localhost:{}/events", http_proxy_addr.port()),
                events: vec![event_type::FLOW_COMPLETED.to_owned()],
                source_id: None,
                headers: BTreeMap::from([(
                    "authorization".to_owned(),
                    "Bearer super-secret-auth-header".to_owned(),
                )]),
                allow_insecure: true,
                detour: Some("hk-proxy".to_owned()),
                fallback_direct: true,
            }],
            dispatcher: EventDispatcherConfig {
                retry_initial_delay_ms: 5_000,
                retry_max_delay_ms: 5_000,
                ..unreserved_dispatcher_config()
            },
            ..Default::default()
        },
        None,
        EventDispatcherOptions {
            poll_interval: Duration::from_millis(10),
            max_retry_attempts: 1,
        },
        EventDispatcherNetwork::new(http_dialer.clone()),
    )
    .expect("spawn http failure dispatcher")
    .expect("dispatcher handle");

    wait_for_sink_failures(&http_dispatcher.status_handle(), "http-sink", 2).await;
    let http_status = http_dispatcher
        .sink_status()
        .into_iter()
        .find(|s| s.name == "http-sink")
        .expect("http sink status");
    http_dispatcher.shutdown().await;

    let reqs = http_srv.await.unwrap().unwrap();
    assert_eq!(reqs.len(), 2);
    assert_eq!(
        http_dialer.direct_count(),
        0,
        "HTTP 401/503 must never fall back to direct"
    );
    assert_eq!(
        http_status.egress.as_ref().and_then(|e| e.fallback_active),
        Some(false)
    );
    assert!(!http_status
        .last_error
        .as_deref()
        .unwrap_or_default()
        .contains("super-secret-auth-header"));
}

#[tokio::test]
async fn lost_ack_retries_with_same_event_id_and_preserves_oldest_backlog_across_restart() {
    const OK_CLOSE: &[u8] =
        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    let dir = tempfile::tempdir().expect("outbox dir");
    let outbox_path = dir.path().join("outbox.jsonl");
    let dead_letter_path = dir.path().join("dead-letter.jsonl");

    // Receiver accepts both initial POSTs then drops connection before sending
    // HTTP ACK (None), then after restart accepts both retried POSTs with 204 OK.
    let (proxy_addr, proxy_srv) =
        spawn_multi_tls_https_server(vec![None, None, Some(OK_CLOSE), Some(OK_CLOSE)]).await;
    let dialer = Arc::new(ControllableDialer::new(proxy_addr));
    dialer.set_route("hk-proxy", "hk-1", proxy_addr, true);

    let mut ev1 = ApiEvent::new(
        "same-id-001",
        event_type::FLOW_COMPLETED,
        1_760_000_001_000,
        serde_json::json!({ "bytes": 100 }),
    );
    ev1.sequence = Some(1);
    let mut ev2 = ApiEvent::new(
        "same-id-002",
        event_type::FLOW_COMPLETED,
        1_760_000_005_000,
        serde_json::json!({ "bytes": 200 }),
    );
    ev2.sequence = Some(2);

    let api = ApiConfig {
        event_sinks: vec![EventSinkConfig::Webhook {
            tag: "durable-sink".to_owned(),
            url: format!("https://localhost:{}/events", proxy_addr.port()),
            events: vec![event_type::FLOW_COMPLETED.to_owned()],
            source_id: Some("edge-dedup".to_owned()),
            headers: BTreeMap::new(),
            allow_insecure: true,
            detour: Some("hk-proxy".to_owned()),
            fallback_direct: true,
        }],
        outbox_path: Some(outbox_path.display().to_string()),
        dead_letter_path: Some(dead_letter_path.display().to_string()),
        dispatcher: EventDispatcherConfig {
            retry_initial_delay_ms: 5_000,
            retry_max_delay_ms: 5_000,
            ..unreserved_dispatcher_config()
        },
        ..Default::default()
    };

    // First process: ev1 is sent over hk-1, receiver accepts POST but drops before ACK.
    let first = spawn_event_dispatcher_with_network(
        StaticEventSource {
            events: Arc::new(Mutex::new(vec![ev1, ev2])),
        },
        api.clone(),
        None,
        EventDispatcherOptions {
            poll_interval: Duration::from_millis(10),
            max_retry_attempts: 5,
        },
        EventDispatcherNetwork::new(dialer.clone()),
    )
    .expect("spawn first durable dispatcher")
    .expect("first handle");

    // Wait until both events fail due to dropped ACKs and remain backlogged in outbox.
    let st_before_restart = wait_for_sink_status(&first.status_handle(), "durable-sink", |s| {
        s.total_failed == 2 && s.backlog.is_some_and(|b| b.unacked_count == 2)
    })
    .await;
    let backlog_before = st_before_restart.backlog.expect("backlog before restart");
    assert_eq!(backlog_before.unacked_count, 2);
    assert_eq!(
        backlog_before.oldest_unacked_at_unix_ms,
        Some(1_760_000_001_000)
    );
    assert_eq!(
        dialer.direct_count(),
        0,
        "lost ACK after request sent must never fall back to direct"
    );
    first.shutdown().await;

    // Second process (simulated restart): replays outbox, retries same-id-001 + same-id-002.
    let second = spawn_event_dispatcher_with_network(
        StaticEventSource {
            events: Arc::new(Mutex::new(Vec::new())),
        },
        api,
        None,
        EventDispatcherOptions {
            poll_interval: Duration::from_millis(10),
            max_retry_attempts: 5,
        },
        EventDispatcherNetwork::new(dialer.clone()),
    )
    .expect("spawn restarted dispatcher")
    .expect("second handle");

    wait_for_sink_pending(&second.status_handle(), "durable-sink", 0).await;
    let st_after = wait_for_sink_status(&second.status_handle(), "durable-sink", |s| {
        s.backlog
            .is_some_and(|b| b.unacked_count == 0 && b.oldest_unacked_at_unix_ms.is_none())
    })
    .await;
    second.shutdown().await;

    assert_eq!(st_after.total_delivered, 2);
    assert_eq!(dialer.direct_count(), 0);

    let reqs = proxy_srv.await.unwrap().unwrap();
    assert_eq!(reqs.len(), 4);
    let ids: Vec<String> = reqs
        .iter()
        .map(|req| {
            serde_json::from_str::<serde_json::Value>(request_body(req)).expect("json")["event_id"]
                .as_str()
                .expect("event_id")
                .to_owned()
        })
        .collect();
    assert_eq!(
        ids.iter().filter(|id| id.as_str() == "same-id-001").count(),
        2,
        "lost-ACK event must be retried with identical event_id for receiver dedup: {ids:?}"
    );
    assert_eq!(
        ids.iter().filter(|id| id.as_str() == "same-id-002").count(),
        2,
        "second lost-ACK event must be retried with identical event_id for receiver dedup: {ids:?}"
    );
    let dead_letter = std::fs::read_to_string(&dead_letter_path).unwrap_or_default();
    assert!(
        dead_letter.trim().is_empty(),
        "no events should be dead-lettered: {dead_letter}"
    );
}

#[tokio::test]
async fn rejected_and_local_detour_failures_never_fallback_direct() {
    let (direct_addr, _direct_srv) = spawn_multi_tls_https_server(vec![]).await;
    let dialer = Arc::new(ControllableDialer::new(direct_addr));
    dialer.set_route_with_failure(
        "auth-rejected-proxy",
        "hk-auth",
        direct_addr,
        false,
        DetourConnectFailureKind::Rejected,
    );
    dialer.set_route_with_failure(
        "local-config-proxy",
        "hk-local",
        direct_addr,
        false,
        DetourConnectFailureKind::LocalOrConfig,
    );

    let api = ApiConfig {
        event_sinks: vec![
            EventSinkConfig::Webhook {
                tag: "rejected-sink".to_owned(),
                url: format!("https://localhost:{}/events", direct_addr.port()),
                events: vec![event_type::FLOW_COMPLETED.to_owned()],
                source_id: None,
                headers: BTreeMap::new(),
                allow_insecure: true,
                detour: Some("auth-rejected-proxy".to_owned()),
                fallback_direct: true,
            },
            EventSinkConfig::Webhook {
                tag: "local-sink".to_owned(),
                url: format!("https://localhost:{}/events", direct_addr.port()),
                events: vec![event_type::FLOW_COMPLETED.to_owned()],
                source_id: None,
                headers: BTreeMap::new(),
                allow_insecure: true,
                detour: Some("local-config-proxy".to_owned()),
                fallback_direct: true,
            },
        ],
        dispatcher: EventDispatcherConfig {
            retry_initial_delay_ms: 50,
            retry_max_delay_ms: 100,
            ..unreserved_dispatcher_config()
        },
        ..Default::default()
    };

    let dispatcher = spawn_event_dispatcher_with_network(
        StaticEventSource {
            events: Arc::new(Mutex::new(vec![sequenced_event(
                "ev-no-bypass",
                event_type::FLOW_COMPLETED,
                1,
            )])),
        },
        api,
        None,
        EventDispatcherOptions {
            poll_interval: Duration::from_millis(10),
            max_retry_attempts: 2,
        },
        EventDispatcherNetwork::new(dialer.clone()),
    )
    .expect("spawn dispatcher")
    .expect("dispatcher handle");

    wait_for_sink_failures(&dispatcher.status_handle(), "rejected-sink", 2).await;
    wait_for_sink_failures(&dispatcher.status_handle(), "local-sink", 2).await;
    let statuses = dispatcher.sink_status();
    dispatcher.shutdown().await;

    assert_eq!(
        dialer.direct_count(),
        0,
        "Rejected and LocalOrConfig detour failures must never trigger direct fallback"
    );
    for sink_name in ["rejected-sink", "local-sink"] {
        let st = statuses
            .iter()
            .find(|s| s.name == sink_name)
            .expect("sink status");
        assert_eq!(st.total_delivered, 0);
        let egress = st.egress.as_ref().expect("egress status");
        assert_eq!(egress.actual_egress, None);
        assert_eq!(egress.fallback_active, Some(false));
    }
}

#[tokio::test]
async fn unattempted_task_admission_and_prepare_failures_report_unknown_egress() {
    const OK_CLOSE: &[u8] =
        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    // 1. First attempt fails in spawn_event_task (budget exhausted): connect never runs,
    //    and actual_egress / fallback_active must stay None (never fabricated as "direct").
    let (direct_addr, _direct_srv) = spawn_multi_tls_https_server(vec![]).await;
    let first_dialer = Arc::new(ControllableDialer::new(direct_addr));
    first_dialer
        .fail_spawn_event_task
        .store(true, Ordering::Release);

    let first_dispatcher = spawn_event_dispatcher_with_network(
        StaticEventSource {
            events: Arc::new(Mutex::new(vec![sequenced_event(
                "ev-budget-first",
                event_type::FLOW_COMPLETED,
                1,
            )])),
        },
        ApiConfig {
            event_sinks: vec![EventSinkConfig::Webhook {
                tag: "direct-budget".to_owned(),
                url: format!("https://localhost:{}/events", direct_addr.port()),
                events: vec![event_type::FLOW_COMPLETED.to_owned()],
                source_id: None,
                headers: BTreeMap::new(),
                allow_insecure: true,
                detour: None,
                fallback_direct: false,
            }],
            dispatcher: unreserved_dispatcher_config(),
            ..Default::default()
        },
        None,
        EventDispatcherOptions {
            poll_interval: Duration::from_millis(10),
            max_retry_attempts: 1,
        },
        EventDispatcherNetwork::new(first_dialer.clone()),
    )
    .expect("spawn budget dispatcher")
    .expect("dispatcher handle");

    wait_for_sink_failures(&first_dispatcher.status_handle(), "direct-budget", 1).await;
    let st_first = first_dispatcher
        .sink_status()
        .into_iter()
        .find(|s| s.name == "direct-budget")
        .expect("direct-budget status");
    first_dispatcher.shutdown().await;

    assert_eq!(
        first_dialer.direct_count(),
        0,
        "connect must never be invoked when spawn_event_task fails"
    );
    let eg_first = st_first.egress.as_ref().expect("egress status");
    assert_eq!(
        eg_first.actual_egress, None,
        "unattempted task admission failure must report unknown actual_egress, not direct"
    );
    assert_eq!(
        eg_first.fallback_active, None,
        "unattempted task admission failure must report unknown fallback_active"
    );
    assert!(
        st_first.last_delivery_duration_ms.is_some(),
        "whole-attempt duration must be recorded on task admission failure (may be 0 ms)"
    );
    let serialized_first = serde_json::to_value(&st_first).expect("serialize admission failure");
    assert!(
        serialized_first.get("last_delivery_duration_ms").is_some(),
        "serialized admission failure must include last_delivery_duration_ms"
    );
    assert!(serialized_first["egress"].get("actual_egress").is_none());
    assert!(serialized_first["egress"].get("fallback_active").is_none());

    // 2. Prior successful delivery followed by spawn_event_task / prepare_request failures
    //    must clear actual_egress & fallback_active to None instead of carrying over stale egress.
    let (ok_addr, ok_srv) = spawn_multi_tls_https_server(vec![Some(OK_CLOSE)]).await;
    let second_dialer = Arc::new(ControllableDialer::new(ok_addr));
    second_dialer.set_route("hk-proxy", "hk-1", ok_addr, true);
    let source = LiveEventSource::new();

    let second_dispatcher = spawn_event_dispatcher_with_network(
        source.clone(),
        ApiConfig {
            event_sinks: vec![EventSinkConfig::Webhook {
                tag: "detour-prep".to_owned(),
                url: format!("https://localhost:{}/events", ok_addr.port()),
                events: vec![event_type::FLOW_COMPLETED.to_owned()],
                source_id: None,
                headers: BTreeMap::new(),
                allow_insecure: true,
                detour: Some("hk-proxy".to_owned()),
                fallback_direct: false,
            }],
            dispatcher: unreserved_dispatcher_config(),
            ..Default::default()
        },
        None,
        EventDispatcherOptions {
            poll_interval: Duration::from_millis(10),
            max_retry_attempts: 1,
        },
        EventDispatcherNetwork::new(second_dialer.clone()),
    )
    .expect("spawn prep dispatcher")
    .expect("dispatcher handle");
    let status = second_dispatcher.status_handle();

    source.push(sequenced_event("ev-ok-1", event_type::FLOW_COMPLETED, 1));
    let st_ok = wait_for_sink_status(&status, "detour-prep", |s| s.total_delivered == 1).await;
    assert_eq!(
        st_ok
            .egress
            .as_ref()
            .and_then(|e| e.actual_egress.as_deref()),
        Some("hk-1")
    );

    second_dialer
        .fail_prepare_request
        .store(true, Ordering::Release);
    source.push(sequenced_event(
        "ev-prep-fail-2",
        event_type::FLOW_COMPLETED,
        2,
    ));
    wait_for_sink_failures(&status, "detour-prep", 1).await;
    let st_prep = second_dispatcher
        .sink_status()
        .into_iter()
        .find(|s| s.name == "detour-prep")
        .expect("detour-prep status");
    let eg_prep = st_prep.egress.as_ref().expect("egress after prep failure");
    assert_eq!(
        eg_prep.actual_egress, None,
        "prepare_request failure must report unknown actual_egress, not stale hk-1"
    );
    assert_eq!(eg_prep.fallback_active, None);

    second_dialer
        .fail_prepare_request
        .store(false, Ordering::Release);
    second_dialer
        .fail_spawn_event_task
        .store(true, Ordering::Release);
    source.push(sequenced_event(
        "ev-spawn-fail-3",
        event_type::FLOW_COMPLETED,
        3,
    ));
    wait_for_sink_failures(&status, "detour-prep", 2).await;
    let st_spawn = second_dispatcher
        .sink_status()
        .into_iter()
        .find(|s| s.name == "detour-prep")
        .expect("detour-prep status");
    let eg_spawn = st_spawn
        .egress
        .as_ref()
        .expect("egress after spawn failure");
    assert_eq!(eg_spawn.actual_egress, None);
    assert_eq!(eg_spawn.fallback_active, None);

    second_dispatcher.shutdown().await;
    let _ = ok_srv.await.unwrap().unwrap();
}

async fn spawn_gated_http_server(
    expected_requests: usize,
) -> (
    SocketAddr,
    tokio::sync::mpsc::UnboundedReceiver<String>,
    tokio::sync::mpsc::UnboundedSender<&'static [u8]>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind gated HTTP server");
    let addr = listener.local_addr().expect("gated HTTP addr");
    let (seen_tx, seen_rx) = tokio::sync::mpsc::unbounded_channel();
    let (reply_tx, mut reply_rx) = tokio::sync::mpsc::unbounded_channel::<&'static [u8]>();
    let task = tokio::spawn(async move {
        for _ in 0..expected_requests {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let Ok(request) = read_async_http_request(&mut stream).await else {
                continue;
            };
            let body = request_body(&request).to_owned();
            let _ = seen_tx.send(body);
            if let Some(response) = reply_rx.recv().await {
                if !response.is_empty() {
                    let _ = stream.write_all(response).await;
                    let _ = stream.shutdown().await;
                }
            }
        }
    });
    (addr, seen_rx, reply_tx, task)
}

#[tokio::test]
async fn outbox_enabled_backlog_merges_volatile_continuation_and_samples_without_double_counting() {
    const OK_204: &[u8] =
        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    const ERR_500: &[u8] =
        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    let outbox_path = temp_path("zero-connector-r3-backlog-merge.jsonl");
    let _ = std::fs::remove_file(&outbox_path);

    let make_event = |id: &str, kind: &str, seq: u64, ts: u64| {
        let mut ev = sequenced_event(id, kind, seq);
        ev.occurred_at_unix_ms = ts;
        ev
    };

    // 1. Hot-reload transition from no-outbox -> empty outbox with an in-flight flow.completed:
    //    continuation carries the !uses_outbox delivery across reload; while in-flight before 204,
    //    backlog must remain (1, 1760000000001) while durable_pending stays 0.
    let (addr1, mut seen1, reply1, srv1) = spawn_gated_http_server(1).await;
    let source = LiveEventSource::new();
    let api_no_outbox = ApiConfig {
        event_sinks: vec![EventSinkConfig::Webhook {
            tag: "receiver".to_owned(),
            url: format!("http://{addr1}/events"),
            events: vec![
                event_type::FLOW_COMPLETED.to_owned(),
                event_type::DEVICE_LOAD_SAMPLED.to_owned(),
            ],
            source_id: None,
            headers: BTreeMap::new(),
            allow_insecure: true,
            detour: None,
            fallback_direct: false,
        }],
        outbox_path: None,
        dispatcher: unreserved_dispatcher_config(),
        ..Default::default()
    };

    let first = spawn_event_dispatcher_with_network(
        source.clone(),
        api_no_outbox,
        None,
        EventDispatcherOptions {
            poll_interval: Duration::from_millis(10),
            max_retry_attempts: 3,
        },
        EventDispatcherNetwork::system(),
    )
    .expect("spawn no-outbox dispatcher")
    .expect("first handle");

    source.push(make_event(
        "r3-fact",
        event_type::FLOW_COMPLETED,
        1,
        1_760_000_000_001,
    ));
    let body1 = tokio::time::timeout(Duration::from_secs(3), seen1.recv())
        .await
        .expect("receive first POST")
        .expect("first POST body");
    let ev1: RawApiEvent = serde_json::from_str(&body1).expect("parse first POST");
    assert_eq!(ev1.event_id, "r3-fact");

    let st_before =
        wait_for_sink_status(&first.status_handle(), "receiver", |s| s.delivery.in_flight).await;
    assert_eq!(st_before.pending, 1);
    assert_eq!(st_before.total_delivered, 0);
    assert_eq!(st_before.delivery.durable_pending, 0);
    let bl_before = st_before.backlog.expect("backlog before reload");
    assert_eq!(bl_before.unacked_count, 1);
    assert_eq!(bl_before.oldest_unacked_at_unix_ms, Some(1_760_000_000_001));

    let continuation = tokio::time::timeout(Duration::from_secs(2), first.shutdown_for_reload())
        .await
        .expect("shutdown_for_reload timeout")
        .expect("continuation");
    let _ = reply1.send(b"");
    let _ = srv1.await;

    // Resume with an empty outbox enabled on a second gated server (handles 5 total requests across parts 1, 2, 3, 4).
    let (addr2, mut seen2, reply2, srv2) = spawn_gated_http_server(5).await;
    let api_with_outbox = ApiConfig {
        event_sinks: vec![EventSinkConfig::Webhook {
            tag: "receiver".to_owned(),
            url: format!("http://{addr2}/events"),
            events: vec![
                event_type::FLOW_COMPLETED.to_owned(),
                event_type::DEVICE_LOAD_SAMPLED.to_owned(),
            ],
            source_id: None,
            headers: BTreeMap::new(),
            allow_insecure: true,
            detour: None,
            fallback_direct: false,
        }],
        outbox_path: Some(outbox_path.display().to_string()),
        dispatcher: EventDispatcherConfig {
            retry_initial_delay_ms: 80,
            retry_max_delay_ms: 80,
            ..unreserved_dispatcher_config()
        },
        ..Default::default()
    };

    let second = resume_event_dispatcher_with_network(
        source.clone(),
        api_with_outbox,
        None,
        EventDispatcherOptions {
            poll_interval: Duration::from_millis(10),
            max_retry_attempts: 3,
        },
        EventDispatcherNetwork::system(),
        continuation,
    )
    .expect("resume with outbox")
    .expect("second handle");
    let status = second.status_handle();

    let body2 = tokio::time::timeout(Duration::from_secs(3), seen2.recv())
        .await
        .expect("receive redelivered POST")
        .expect("redelivered POST body");
    let ev2: RawApiEvent = serde_json::from_str(&body2).expect("parse redelivered POST");
    assert_eq!(ev2.event_id, "r3-fact");

    let st_after_reload = wait_for_sink_status(&status, "receiver", |s| {
        s.delivery.in_flight
            && s.backlog
                .is_some_and(|b| b.unacked_count == 1 && b.oldest_unacked_at_unix_ms.is_some())
    })
    .await;
    assert_eq!(st_after_reload.total_delivered, 0);
    assert_eq!(
        st_after_reload.delivery.durable_pending, 0,
        "inherited non-outbox fact must not inflate durable_pending"
    );
    assert_eq!(
        st_after_reload.pending, 0,
        "legacy outbox pending keeps durable-only semantics while backlog merges volatile continuation"
    );
    let bl_after_reload = st_after_reload.backlog.expect("backlog after reload");
    assert_eq!(bl_after_reload.unacked_count, 1);
    assert_eq!(
        bl_after_reload.oldest_unacked_at_unix_ms,
        Some(1_760_000_000_001)
    );

    reply2.send(OK_204).expect("release r3-fact 204");
    let st_cleared = wait_for_sink_status(&status, "receiver", |s| {
        s.total_delivered == 1 && s.backlog.is_some_and(|b| b.unacked_count == 0)
    })
    .await;
    let bl_cleared = st_cleared.backlog.expect("backlog cleared");
    assert_eq!(bl_cleared.unacked_count, 0);
    assert_eq!(bl_cleared.oldest_unacked_at_unix_ms, None);
    assert_eq!(st_cleared.delivery.durable_pending, 0);

    // 2. Discardable sample (`stats.device_load_sampled`) with outbox enabled:
    //    must remain unpersisted (durable_pending == 0) while reporting backlog=(1, ts) in-flight.
    source.push(make_event(
        "r3-sample-1",
        event_type::DEVICE_LOAD_SAMPLED,
        2,
        1_760_000_000_001,
    ));
    let body_sample = tokio::time::timeout(Duration::from_secs(3), seen2.recv())
        .await
        .expect("receive sample POST")
        .expect("sample POST body");
    let ev_sample: RawApiEvent = serde_json::from_str(&body_sample).expect("parse sample POST");
    assert_eq!(ev_sample.event_id, "r3-sample-1");

    let st_sample = wait_for_sink_status(&status, "receiver", |s| s.delivery.in_flight).await;
    assert_eq!(
        st_sample.delivery.durable_pending, 0,
        "discardable sample must not be persisted to outbox"
    );
    assert_eq!(
        st_sample.pending, 0,
        "legacy outbox pending stays durable-only while backlog includes volatile in-flight sample"
    );
    let bl_sample = st_sample.backlog.expect("sample backlog");
    assert_eq!(bl_sample.unacked_count, 1);
    assert_eq!(bl_sample.oldest_unacked_at_unix_ms, Some(1_760_000_000_001));

    reply2.send(OK_204).expect("release sample 204");
    wait_for_sink_status(&status, "receiver", |s| {
        s.total_delivered == 2 && s.backlog.is_some_and(|b| b.unacked_count == 0)
    })
    .await;

    // 3. Combined durable in-flight (uses_outbox=true, ts=50) + queued volatile sample
    //    (uses_outbox=false, ts=10): total backlog must be 2 (no double-counting of the
    //    in-flight durable item), oldest must be min(50, 10) = 10, and durable_pending must be 1.
    source.push(make_event(
        "r3-durable-3",
        event_type::FLOW_COMPLETED,
        3,
        1_760_000_000_050,
    ));
    let body_durable = tokio::time::timeout(Duration::from_secs(3), seen2.recv())
        .await
        .expect("receive durable POST")
        .expect("durable POST body");
    let ev_durable: RawApiEvent = serde_json::from_str(&body_durable).expect("parse durable POST");
    assert_eq!(ev_durable.event_id, "r3-durable-3");

    let st_durable_only = wait_for_sink_status(&status, "receiver", |s| {
        s.delivery.in_flight && s.delivery.durable_pending == 1
    })
    .await;
    assert_eq!(
        st_durable_only.pending, 1,
        "in-flight durable record must not be double counted"
    );
    assert_eq!(
        st_durable_only
            .backlog
            .expect("durable backlog")
            .unacked_count,
        1
    );

    // Emit older volatile sample while durable item occupies the single sink worker.
    source.push(make_event(
        "r3-sample-queued",
        event_type::DEVICE_LOAD_SAMPLED,
        4,
        1_760_000_000_010,
    ));
    let st_mixed = wait_for_sink_status(&status, "receiver", |s| {
        s.backlog.is_some_and(|b| b.unacked_count == 2)
    })
    .await;
    assert!(st_mixed.delivery.in_flight);
    assert_eq!(
        st_mixed.delivery.durable_pending, 1,
        "durable_pending must report pure disk index count"
    );
    assert_eq!(
        st_mixed.pending, 1,
        "legacy outbox pending stays durable-only"
    );
    let bl_mixed = st_mixed.backlog.expect("mixed backlog");
    assert_eq!(bl_mixed.unacked_count, 2);
    assert_eq!(
        bl_mixed.oldest_unacked_at_unix_ms,
        Some(1_760_000_000_010),
        "oldest_unacked_at_unix_ms must take minimum across disk outbox and volatile memory items"
    );

    // Fail the durable item once with HTTP 500 so it enters pending retry queue (uses_outbox=true,
    // retry_pending=1) while the queued sample moves into in_flight -> still no double counting!
    reply2.send(ERR_500).expect("return 500 for durable item");
    let body_sample2 = tokio::time::timeout(Duration::from_secs(3), seen2.recv())
        .await
        .expect("receive queued sample POST")
        .expect("queued sample POST body");
    let ev_sample2: RawApiEvent =
        serde_json::from_str(&body_sample2).expect("parse queued sample POST");
    assert_eq!(ev_sample2.event_id, "r3-sample-queued");

    let st_retry_and_sample = wait_for_sink_status(&status, "receiver", |s| {
        s.delivery.in_flight && s.delivery.retry_pending == 1
    })
    .await;
    assert_eq!(st_retry_and_sample.delivery.durable_pending, 1);
    assert_eq!(st_retry_and_sample.pending, 1);
    assert_eq!(
        st_retry_and_sample
            .backlog
            .expect("retry+sample backlog")
            .unacked_count,
        2,
        "retry-pending durable record plus in-flight volatile sample must count as 2 without double counting"
    );

    // Acknowledge queued sample, then acknowledge retried durable item.
    reply2.send(OK_204).expect("release queued sample 204");
    let body_retry = tokio::time::timeout(Duration::from_secs(3), seen2.recv())
        .await
        .expect("receive retried durable POST")
        .expect("retried durable POST body");
    let ev_retry: RawApiEvent = serde_json::from_str(&body_retry).expect("parse retried POST");
    assert_eq!(ev_retry.event_id, "r3-durable-3");
    reply2.send(OK_204).expect("release retried durable 204");

    let st_done = wait_for_sink_status(&status, "receiver", |s| {
        s.total_delivered == 4 && s.pending == 0 && s.backlog.is_some_and(|b| b.unacked_count == 0)
    })
    .await;
    let bl_done = st_done.backlog.expect("final backlog");
    assert_eq!(bl_done.unacked_count, 0);
    assert_eq!(bl_done.oldest_unacked_at_unix_ms, None);
    assert_eq!(st_done.delivery.durable_pending, 0);

    second.shutdown().await;
    let _ = srv2.await;
    let _ = std::fs::remove_file(&outbox_path);
}

#[tokio::test]
async fn non_poolable_route_switch_resets_fallback_cooldown_while_same_route_preserves_backoff_and_skips_pooling(
) {
    const OK_204: &[u8] = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n";
    let (direct_addr, direct_srv) =
        spawn_multi_tls_https_server(vec![Some(OK_204), Some(OK_204)]).await;
    let (proxy_addr, proxy_srv) =
        spawn_multi_tls_https_server(vec![Some(OK_204), Some(OK_204)]).await;

    let dialer = Arc::new(ControllableDialer::new(direct_addr));
    // Initial non-poolable pool is offline (network failure -> direct fallback allowed).
    dialer.set_non_poolable_route_with_failure(
        "pick",
        "pool-offline",
        proxy_addr,
        false,
        DetourConnectFailureKind::NetworkConnect,
    );
    let source = LiveEventSource::new();

    let api = ApiConfig {
        event_sinks: vec![EventSinkConfig::Webhook {
            tag: "pool-switch".to_owned(),
            url: "https://localhost:443/events".to_owned(),
            events: vec![event_type::ENGINE_WARNING.to_owned()],
            source_id: None,
            headers: BTreeMap::new(),
            allow_insecure: true,
            detour: Some("pick".to_owned()),
            fallback_direct: true,
        }],
        dispatcher: EventDispatcherConfig {
            webhook_timeout_ms: 3_000,
            retry_initial_delay_ms: 30_000,
            retry_max_delay_ms: 30_000,
            max_retry_attempts: 1,
            ..unreserved_dispatcher_config()
        },
        ..ApiConfig::default()
    };

    let dispatcher = spawn_event_dispatcher_with_network(
        source.clone(),
        api,
        None,
        EventDispatcherOptions::default(),
        EventDispatcherNetwork::new(dialer.clone()),
    )
    .expect("spawn dispatcher")
    .expect("dispatcher enabled");
    let status = dispatcher.status_handle();

    // 1. Offline non-poolable pool fails -> falls back to direct and enters 30s cooldown.
    source.push(sequenced_event("np-1", event_type::ENGINE_WARNING, 1));
    let st1 = wait_for_sink_status(&status, "pool-switch", |s| s.total_delivered == 1).await;
    assert_eq!(
        dialer.detour_history(),
        vec![("pick".to_owned(), "pool-offline".to_owned())]
    );
    assert_eq!(dialer.direct_count(), 1);
    assert_eq!(
        st1.egress.as_ref().and_then(|e| e.actual_egress.as_deref()),
        Some("direct")
    );
    assert_eq!(
        st1.egress.as_ref().and_then(|e| e.fallback_active),
        Some(true)
    );

    // 2. Staying on the same non-poolable pool during 30s cooldown keeps direct backoff.
    source.push(sequenced_event("np-2", event_type::ENGINE_WARNING, 2));
    let st2 = wait_for_sink_status(&status, "pool-switch", |s| s.total_delivered == 2).await;
    assert_eq!(
        dialer.detour_history().len(),
        1,
        "unchanged non-poolable route must preserve fallback cooldown"
    );
    assert_eq!(
        st2.egress.as_ref().and_then(|e| e.fallback_active),
        Some(true)
    );

    // 3. Switching to another non-poolable pool (`pool-refused`) during cooldown MUST clear
    //    the old cooldown, probe the new pool, and fail closed on auth/policy rejection.
    dialer.set_non_poolable_route_with_failure(
        "pick",
        "pool-refused",
        proxy_addr,
        false,
        DetourConnectFailureKind::Rejected,
    );
    source.push(sequenced_event("np-3", event_type::ENGINE_WARNING, 3));
    let st3 = wait_for_sink_status(&status, "pool-switch", |s| s.total_failed == 1).await;
    assert_eq!(
        dialer.detour_history(),
        vec![
            ("pick".to_owned(), "pool-offline".to_owned()),
            ("pick".to_owned(), "pool-refused".to_owned()),
        ],
        "switching between non-poolable pools must reset old fallback cooldown"
    );
    assert_eq!(
        st3.total_delivered, 2,
        "rejected pool must fail closed with no direct fallback"
    );
    assert_eq!(
        st3.egress.as_ref().and_then(|e| e.fallback_active),
        Some(false)
    );

    // 4. Switching to a healthy non-poolable pool (`pool-online`) delivers over proxy, and a
    //    second delivery on `pool-online` dials freshly (no keep-alive pooling).
    dialer.set_non_poolable_route_with_failure(
        "pick",
        "pool-online",
        proxy_addr,
        true,
        DetourConnectFailureKind::NetworkConnect,
    );
    source.push(sequenced_event("np-4", event_type::ENGINE_WARNING, 4));
    let st4 = wait_for_sink_status(&status, "pool-switch", |s| s.total_delivered == 3).await;
    assert_eq!(
        st4.egress.as_ref().and_then(|e| e.actual_egress.as_deref()),
        Some("pool-online")
    );
    assert_eq!(
        st4.egress.as_ref().and_then(|e| e.fallback_active),
        Some(false)
    );

    source.push(sequenced_event("np-5", event_type::ENGINE_WARNING, 5));
    let _st5 = wait_for_sink_status(&status, "pool-switch", |s| s.total_delivered == 4).await;
    assert_eq!(
        dialer.detour_history(),
        vec![
            ("pick".to_owned(), "pool-offline".to_owned()),
            ("pick".to_owned(), "pool-refused".to_owned()),
            ("pick".to_owned(), "pool-online".to_owned()),
            ("pick".to_owned(), "pool-online".to_owned()),
        ],
        "non-poolable pool must dial fresh on each delivery rather than reusing keep-alive"
    );

    dispatcher.shutdown().await;
    let direct_reqs = direct_srv
        .await
        .expect("direct server join")
        .expect("direct reqs");
    let proxy_reqs = proxy_srv
        .await
        .expect("proxy server join")
        .expect("proxy reqs");
    assert_eq!(direct_reqs.len(), 2);
    assert_eq!(proxy_reqs.len(), 2);
}

#[tokio::test]
async fn detour_readiness_waits_without_burning_finite_retries_blocking_direct_or_hanging_shutdown()
{
    const OK_CLOSE: &[u8] =
        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    // Proxy HTTPS receiver drops connection on POST #1 (lost ACK) and returns 204 on POST #2.
    let (proxy_addr, proxy_srv) = spawn_multi_tls_https_server(vec![None, Some(OK_CLOSE)]).await;
    let (direct_addr, direct_srv) = spawn_multi_tls_https_server(vec![Some(OK_CLOSE)]).await;
    let dialer = Arc::new(ControllableDialer::new(direct_addr));
    dialer.set_route("pick", "primary", proxy_addr, true);

    let outbox_path = temp_path("detour-ready-outbox.jsonl");
    let dead_letter_path = temp_path("detour-ready-deadletter.jsonl");

    let api = ApiConfig {
        event_sinks: vec![
            EventSinkConfig::Webhook {
                tag: "detour-finite".to_owned(),
                url: format!("https://localhost:{}/api/zero/events", proxy_addr.port()),
                events: vec![event_type::FLOW_COMPLETED.to_owned()],
                source_id: None,
                headers: BTreeMap::new(),
                allow_insecure: true,
                detour: Some("pick".to_owned()),
                fallback_direct: false,
            },
            EventSinkConfig::Webhook {
                tag: "direct-unblocked".to_owned(),
                url: format!("https://localhost:{}/api/zero/events", direct_addr.port()),
                events: vec![event_type::ENGINE_WARNING.to_owned()],
                source_id: None,
                headers: BTreeMap::new(),
                allow_insecure: true,
                detour: None,
                fallback_direct: false,
            },
        ],
        outbox_path: Some(outbox_path.display().to_string()),
        dead_letter_path: Some(dead_letter_path.display().to_string()),
        dispatcher: EventDispatcherConfig {
            max_retry_attempts: 1,
            exhausted_delivery_policy: zero_config::ExhaustedDeliveryPolicy::DeadLetter,
            retry_initial_delay_ms: 15_000,
            retry_max_delay_ms: 15_000,
            webhook_timeout_ms: 3_000,
            ..unreserved_dispatcher_config()
        },
        ..Default::default()
    };

    // Process 1: first flow.completed POST reaches receiver, ACK is lost, backlog=1, attempts=1.
    let first = spawn_event_dispatcher_with_network(
        StaticEventSource {
            events: Arc::new(Mutex::new(vec![sequenced_event(
                "same-id-finite-1",
                event_type::FLOW_COMPLETED,
                1,
            )])),
        },
        api.clone(),
        None,
        EventDispatcherOptions {
            poll_interval: Duration::from_millis(20),
            max_retry_attempts: 0,
        },
        EventDispatcherNetwork::new(dialer.clone()),
    )
    .expect("spawn first dispatcher")
    .expect("first handle");

    let st1 = wait_for_sink_status(&first.status_handle(), "detour-finite", |s| {
        s.total_failed == 1 && s.backlog.is_some_and(|b| b.unacked_count == 1)
    })
    .await;
    assert_eq!(st1.total_delivered, 0);
    first.shutdown().await;
    assert_eq!(dialer.detour_history().len(), 1);

    // Process 2 starts while proxy components are NOT ready yet (`detour_ready = false`).
    dialer.set_detour_ready(false);
    let second = spawn_event_dispatcher_with_network(
        StaticEventSource {
            events: Arc::new(Mutex::new(vec![sequenced_event(
                "direct-while-unready",
                event_type::ENGINE_WARNING,
                2,
            )])),
        },
        api.clone(),
        None,
        EventDispatcherOptions {
            poll_interval: Duration::from_millis(20),
            max_retry_attempts: 0,
        },
        EventDispatcherNetwork::new(dialer.clone()),
    )
    .expect("spawn second dispatcher")
    .expect("second handle");

    // Direct webhook delivers immediately even while detour readiness is false.
    let direct_st = wait_for_sink_status(&second.status_handle(), "direct-unblocked", |s| {
        s.total_delivered == 1
    })
    .await;
    assert_eq!(direct_st.total_failed, 0);

    // Hold unready for 150ms: detour must NOT attempt, fail, or dead-letter the recovered item.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let waiting_st = second
        .sink_status()
        .into_iter()
        .find(|s| s.name == "detour-finite")
        .expect("detour-finite status");
    assert_eq!(waiting_st.total_failed, 0);
    assert_eq!(waiting_st.total_delivered, 0);
    assert_eq!(waiting_st.backlog.map(|b| b.unacked_count), Some(1));
    assert_eq!(dialer.detour_history().len(), 1);
    assert!(std::fs::read_to_string(&dead_letter_path)
        .unwrap_or_default()
        .trim()
        .is_empty());

    // Proxy startup publication completes -> recovered original ID delivers immediately.
    dialer.set_detour_ready(true);
    let delivered_st = wait_for_sink_status(&second.status_handle(), "detour-finite", |s| {
        s.total_delivered == 1 && s.backlog.is_some_and(|b| b.unacked_count == 0)
    })
    .await;
    assert_eq!(delivered_st.total_failed, 0);
    assert_eq!(
        delivered_st
            .egress
            .as_ref()
            .and_then(|e| e.actual_egress.as_deref()),
        Some("primary")
    );
    assert_eq!(
        delivered_st.egress.as_ref().and_then(|e| e.fallback_active),
        Some(false)
    );
    second.shutdown().await;

    let proxy_reqs = proxy_srv.await.unwrap().unwrap();
    assert_eq!(proxy_reqs.len(), 2);
    for req in &proxy_reqs {
        let body: serde_json::Value =
            serde_json::from_str(request_body(req)).expect("valid webhook JSON");
        assert_eq!(body["event_id"], "same-id-finite-1");
    }
    let direct_reqs = direct_srv.await.unwrap().unwrap();
    assert_eq!(direct_reqs.len(), 1);
    assert!(std::fs::read_to_string(&dead_letter_path)
        .unwrap_or_default()
        .trim()
        .is_empty());

    // Phase 3: Shutdown while detour is still unready exits promptly without dead-lettering
    // and preserves outbox durable items; volatile (no-outbox) detour shutdown also does not hang.
    dialer.set_detour_ready(false);
    let third = spawn_event_dispatcher_with_network(
        StaticEventSource {
            events: Arc::new(Mutex::new(vec![sequenced_event(
                "unready-shutdown-durable",
                event_type::FLOW_COMPLETED,
                3,
            )])),
        },
        api.clone(),
        None,
        EventDispatcherOptions {
            poll_interval: Duration::from_millis(20),
            max_retry_attempts: 0,
        },
        EventDispatcherNetwork::new(dialer.clone()),
    )
    .expect("spawn third dispatcher")
    .expect("third handle");
    let _ = wait_for_sink_status(&third.status_handle(), "detour-finite", |s| {
        s.backlog.is_some_and(|b| b.unacked_count == 1)
    })
    .await;
    tokio::time::timeout(Duration::from_secs(3), third.shutdown())
        .await
        .expect("shutdown while detour unready must not hang");
    assert!(std::fs::read_to_string(&dead_letter_path)
        .unwrap_or_default()
        .trim()
        .is_empty());

    let volatile_api = ApiConfig {
        event_sinks: vec![EventSinkConfig::Webhook {
            tag: "detour-volatile".to_owned(),
            url: format!("https://localhost:{}/api/zero/events", proxy_addr.port()),
            events: vec![event_type::FLOW_COMPLETED.to_owned()],
            source_id: None,
            headers: BTreeMap::new(),
            allow_insecure: true,
            detour: Some("pick".to_owned()),
            fallback_direct: false,
        }],
        outbox_path: None,
        dead_letter_path: None,
        dispatcher: unreserved_dispatcher_config(),
        ..Default::default()
    };
    let volatile = spawn_event_dispatcher_with_network(
        StaticEventSource {
            events: Arc::new(Mutex::new(vec![sequenced_event(
                "unready-shutdown-volatile",
                event_type::FLOW_COMPLETED,
                4,
            )])),
        },
        volatile_api,
        None,
        EventDispatcherOptions {
            poll_interval: Duration::from_millis(20),
            max_retry_attempts: 1,
        },
        EventDispatcherNetwork::new(dialer.clone()),
    )
    .expect("spawn volatile dispatcher")
    .expect("volatile handle");
    tokio::time::sleep(Duration::from_millis(50)).await;
    tokio::time::timeout(Duration::from_secs(3), volatile.shutdown())
        .await
        .expect("volatile detour shutdown while unready must not hang");

    // Phase 4: Once detour_ready is true, real proxy connect failures still strictly enforce
    // max_retry_attempts=1 + dead_letter with zero retry relaxation and zero direct bypass.
    dialer.set_route("pick", "primary", proxy_addr, false);
    dialer.set_detour_ready(true);
    let fourth = spawn_event_dispatcher_with_network(
        StaticEventSource {
            events: Arc::new(Mutex::new(Vec::new())),
        },
        api,
        None,
        EventDispatcherOptions {
            poll_interval: Duration::from_millis(20),
            max_retry_attempts: 0,
        },
        EventDispatcherNetwork::new(dialer.clone()),
    )
    .expect("spawn fourth dispatcher")
    .expect("fourth handle");
    // Outbox has "unready-shutdown-durable" with attempts=0: attempt 1 fails (attempts=1),
    // wait 15s? Use a fresh 1-attempt event with fast retry to verify terminal dead-letter.
    let _ = wait_for_sink_status(&fourth.status_handle(), "detour-finite", |s| {
        s.total_failed == 1
    })
    .await;
    fourth.shutdown().await;

    // Restart with the now-attempts=1 item while proxy is truly offline: must dead-letter immediately!
    let fifth = spawn_event_dispatcher_with_network(
        StaticEventSource {
            events: Arc::new(Mutex::new(Vec::new())),
        },
        ApiConfig {
            event_sinks: vec![EventSinkConfig::Webhook {
                tag: "detour-finite".to_owned(),
                url: format!("https://localhost:{}/api/zero/events", proxy_addr.port()),
                events: vec![event_type::FLOW_COMPLETED.to_owned()],
                source_id: None,
                headers: BTreeMap::new(),
                allow_insecure: true,
                detour: Some("pick".to_owned()),
                fallback_direct: false,
            }],
            outbox_path: Some(outbox_path.display().to_string()),
            dead_letter_path: Some(dead_letter_path.display().to_string()),
            dispatcher: EventDispatcherConfig {
                max_retry_attempts: 1,
                exhausted_delivery_policy: zero_config::ExhaustedDeliveryPolicy::DeadLetter,
                retry_initial_delay_ms: 15_000,
                retry_max_delay_ms: 15_000,
                webhook_timeout_ms: 3_000,
                ..unreserved_dispatcher_config()
            },
            ..Default::default()
        },
        None,
        EventDispatcherOptions {
            poll_interval: Duration::from_millis(20),
            max_retry_attempts: 0,
        },
        EventDispatcherNetwork::new(dialer.clone()),
    )
    .expect("spawn fifth dispatcher")
    .expect("fifth handle");
    let exhausted_st = wait_for_sink_status(&fifth.status_handle(), "detour-finite", |s| {
        s.total_failed == 1 && s.backlog.is_some_and(|b| b.unacked_count == 0)
    })
    .await;
    assert_eq!(exhausted_st.total_delivered, 0);
    fifth.shutdown().await;
    assert_eq!(
        dialer.direct_count(),
        1,
        "only the direct-unblocked sink may dial direct; detour must never bypass"
    );
    let dead_letter = std::fs::read_to_string(&dead_letter_path).unwrap_or_default();
    assert!(
        dead_letter.contains("unready-shutdown-durable"),
        "real proxy failure after readiness must still obey max_retry_attempts=1 dead-letter: {dead_letter}"
    );
}

#[cfg(feature = "sink-jsonl")]
#[tokio::test]
async fn no_outbox_tight_budget_dual_sink_shutdown_and_reload_handoff_preserve_semantics() {
    const OK_CLOSE: &[u8] =
        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    // Part 1: Final shutdown drain with no outbox, tight 512B budget, both sink orders.
    // Once proxy readiness transitions false (proxy stopped), the unready detour webhook
    // must terminally fail into dead_letter without bypassing detour or starving JSONL.
    for webhook_first in [true, false] {
        let (proxy_addr, _proxy_srv) = spawn_multi_tls_https_server(vec![]).await;
        let (direct_addr, _direct_srv) = spawn_multi_tls_https_server(vec![]).await;
        let dialer = Arc::new(ControllableDialer::new(direct_addr));
        dialer.set_route("pick", "primary", proxy_addr, true);

        let dir = tempfile::tempdir().expect("tempdir");
        let jsonl_path = dir.path().join("audit.jsonl");
        let dead_letter_path = dir.path().join("dead-letter.jsonl");

        let webhook_sink = EventSinkConfig::Webhook {
            tag: "detour-stop".to_owned(),
            url: format!("https://localhost:{}/api/zero/events", proxy_addr.port()),
            events: vec![event_type::ENGINE_STOPPED.to_owned()],
            source_id: None,
            headers: BTreeMap::new(),
            allow_insecure: true,
            detour: Some("pick".to_owned()),
            fallback_direct: false,
        };
        let jsonl_sink = EventSinkConfig::JsonLines {
            tag: "audit-stop".to_owned(),
            path: jsonl_path.display().to_string(),
            events: vec![event_type::ENGINE_STOPPED.to_owned()],
            source_id: None,
            max_bytes: None,
            max_files: None,
        };
        let sinks = if webhook_first {
            vec![webhook_sink, jsonl_sink]
        } else {
            vec![jsonl_sink, webhook_sink]
        };

        let api = ApiConfig {
            event_sinks: sinks,
            outbox_path: None,
            dead_letter_path: Some(dead_letter_path.display().to_string()),
            dispatcher: EventDispatcherConfig {
                max_in_memory_delivery_bytes: 512,
                max_retry_attempts: 1,
                exhausted_delivery_policy: zero_config::ExhaustedDeliveryPolicy::DeadLetter,
                retry_initial_delay_ms: 100,
                retry_max_delay_ms: 100,
                webhook_timeout_ms: 3_000,
                ..unreserved_dispatcher_config()
            },
            ..Default::default()
        };

        let source = LiveEventSource::new();
        let dispatcher = spawn_event_dispatcher_with_network(
            source.clone(),
            api,
            None,
            EventDispatcherOptions {
                poll_interval: Duration::from_millis(20),
                max_retry_attempts: 0,
            },
            EventDispatcherNetwork::new(dialer.clone()),
        )
        .expect("spawn dual-sink dispatcher")
        .expect("dual-sink handle");

        // Simulate proxy shutdown: orchestration_ready -> false, then terminal engine.stopped.
        // Pad the event to ~460 serialized bytes so 1 sink fits in the 512B budget while
        // the 2nd sink is guaranteed to block in `blocked_events` (`admission.rs:117-122`).
        dialer.set_detour_ready(false);
        let event_id = if webhook_first {
            "stop-wh-first"
        } else {
            "stop-jsonl-first"
        };
        let mut terminal = sequenced_event(event_id, event_type::ENGINE_STOPPED, 1);
        terminal.payload = serde_json::json!({ "padding": "x".repeat(320) });
        source.push(terminal);

        if webhook_first {
            // Confirm webhook actually reserved the 512B budget and blocked JSONL before shutdown.
            let _ = wait_for_sink_status(&dispatcher.status_handle(), "detour-stop", |s| {
                s.backlog.is_some_and(|b| b.unacked_count == 1)
            })
            .await;
            assert!(
                std::fs::read_to_string(&jsonl_path)
                    .unwrap_or_default()
                    .trim()
                    .is_empty(),
                "before shutdown, unready webhook must hold the 512B budget so JSONL stays blocked"
            );
        }

        tokio::time::timeout(Duration::from_secs(3), dispatcher.shutdown())
            .await
            .expect("no-outbox dual-sink shutdown must not hang");

        assert_eq!(
            dialer.direct_count(),
            0,
            "shutdown drain must never bypass detour via direct (webhook_first={webhook_first})"
        );
        assert!(
            dialer.detour_history().is_empty(),
            "stopped detour must not attempt dials (webhook_first={webhook_first})"
        );

        let audit_lines: Vec<serde_json::Value> = std::fs::read_to_string(&jsonl_path)
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("valid audit json"))
            .collect();
        let dl_lines: Vec<serde_json::Value> = std::fs::read_to_string(&dead_letter_path)
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("valid dead letter json"))
            .collect();
        assert_eq!(audit_lines.len(), 1);
        assert_eq!(dl_lines.len(), 1);
        assert_eq!(audit_lines[0]["event_id"], event_id);
        assert_eq!(dl_lines[0]["original_event"]["event_id"], event_id);
    }

    // Part 2: Reload handoff with no outbox, tight 512B budget, and unready detour
    // must NOT dead-letter; replacement dispatcher delivers both sinks once ready.
    let (proxy_addr, proxy_srv) = spawn_multi_tls_https_server(vec![Some(OK_CLOSE)]).await;
    let (direct_addr, _direct_srv) = spawn_multi_tls_https_server(vec![]).await;
    let dialer = Arc::new(ControllableDialer::new(direct_addr));
    dialer.set_route("pick", "primary", proxy_addr, true);
    dialer.set_detour_ready(false);

    let dir = tempfile::tempdir().expect("tempdir");
    let jsonl_path = dir.path().join("handoff-audit.jsonl");
    let dead_letter_path = dir.path().join("handoff-dead-letter.jsonl");

    let api = ApiConfig {
        event_sinks: vec![
            EventSinkConfig::Webhook {
                tag: "detour-handoff".to_owned(),
                url: format!("https://localhost:{}/api/zero/events", proxy_addr.port()),
                events: vec![event_type::FLOW_COMPLETED.to_owned()],
                source_id: None,
                headers: BTreeMap::new(),
                allow_insecure: true,
                detour: Some("pick".to_owned()),
                fallback_direct: false,
            },
            EventSinkConfig::JsonLines {
                tag: "audit-handoff".to_owned(),
                path: jsonl_path.display().to_string(),
                events: vec![event_type::FLOW_COMPLETED.to_owned()],
                source_id: None,
                max_bytes: None,
                max_files: None,
            },
        ],
        outbox_path: None,
        dead_letter_path: Some(dead_letter_path.display().to_string()),
        dispatcher: EventDispatcherConfig {
            max_in_memory_delivery_bytes: 512,
            max_retry_attempts: 1,
            exhausted_delivery_policy: zero_config::ExhaustedDeliveryPolicy::DeadLetter,
            retry_initial_delay_ms: 100,
            retry_max_delay_ms: 100,
            webhook_timeout_ms: 3_000,
            ..unreserved_dispatcher_config()
        },
        ..Default::default()
    };

    let source = LiveEventSource::new();
    let first = spawn_event_dispatcher_with_network(
        source.clone(),
        api.clone(),
        None,
        EventDispatcherOptions {
            poll_interval: Duration::from_millis(20),
            max_retry_attempts: 0,
        },
        EventDispatcherNetwork::new(dialer.clone()),
    )
    .expect("spawn handoff dispatcher")
    .expect("handoff handle");

    let mut handoff_event =
        sequenced_event("handoff-tight-budget-1", event_type::FLOW_COMPLETED, 1);
    handoff_event.payload = serde_json::json!({ "padding": "y".repeat(320) });
    source.push(handoff_event);
    let _ = wait_for_sink_status(&first.status_handle(), "detour-handoff", |s| {
        s.backlog.is_some_and(|b| b.unacked_count == 1)
    })
    .await;
    assert!(
        std::fs::read_to_string(&jsonl_path)
            .unwrap_or_default()
            .trim()
            .is_empty(),
        "tight 512B budget must keep audit-handoff in blocked_events across reload handoff"
    );

    let continuation = tokio::time::timeout(Duration::from_secs(3), first.shutdown_for_reload())
        .await
        .expect("reload handoff must not hang")
        .expect("reload continuation");
    assert!(
        std::fs::read_to_string(&dead_letter_path)
            .unwrap_or_default()
            .trim()
            .is_empty(),
        "reload handoff must never dead-letter deferred unready deliveries"
    );

    let second = resume_event_dispatcher_with_network(
        source,
        api,
        None,
        EventDispatcherOptions {
            poll_interval: Duration::from_millis(20),
            max_retry_attempts: 0,
        },
        EventDispatcherNetwork::new(dialer.clone()),
        continuation,
    )
    .expect("resume handoff dispatcher")
    .expect("resumed handle");

    dialer.set_detour_ready(true);
    let _ = wait_for_sink_status(&second.status_handle(), "detour-handoff", |s| {
        s.total_delivered == 1
    })
    .await;
    let _ = wait_for_sink_status(&second.status_handle(), "audit-handoff", |s| {
        s.total_delivered == 1
    })
    .await;
    second.shutdown().await;

    let proxy_reqs = proxy_srv.await.unwrap().unwrap();
    assert_eq!(proxy_reqs.len(), 1);
    let posted: serde_json::Value =
        serde_json::from_str(request_body(&proxy_reqs[0])).expect("valid posted json");
    assert_eq!(posted["event_id"], "handoff-tight-budget-1");

    let audit = std::fs::read_to_string(&jsonl_path).unwrap_or_default();
    assert!(audit.contains("handoff-tight-budget-1"));
    assert!(std::fs::read_to_string(&dead_letter_path)
        .unwrap_or_default()
        .trim()
        .is_empty());
}
