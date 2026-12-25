mod config;
mod connection;
mod routing;

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http::header::{HeaderMap, CONTENT_TYPE};
use http::{Method, Request, Uri};
use http_body_util::Full;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use tower_service::Service;
use zero_api::{ApiResult, PublishResult, RawApiEvent, SinkEgressStatus};

use crate::network::{EventDispatcherNetwork, EventSinkTcpDialer};
use crate::registry::AsyncDeliverySink;
use config::{
    build_tls_config, default_port, format_error_chain, invalid_uri, is_retryable_status,
    parse_headers, parse_webhook_uri, request_failure,
};
use connection::{fallback_connect_direct, EventSinkConnection};
use routing::{
    detour_attempt_deadline, AttemptObservation, CachedHttpClient, DialMode, SharedAttemptSlot,
    WebhookRoutingState,
};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_DETOUR_BACKOFF_INITIAL: Duration = Duration::from_secs(4);
const DEFAULT_DETOUR_BACKOFF_MAX: Duration = Duration::from_secs(64);
const JSON_CONTENT_TYPE: &str = "application/json";

type WebhookHttpClient = Client<HttpsConnector<EgressHttpConnector>, Full<Bytes>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WebhookEventSinkConfig {
    url: String,
    headers: BTreeMap<String, String>,
    timeout: Duration,
    allow_insecure: bool,
    detour: Option<String>,
    fallback_direct: bool,
    detour_backoff_initial: Duration,
    detour_backoff_max: Duration,
}

impl WebhookEventSinkConfig {
    pub(crate) fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            headers: BTreeMap::new(),
            timeout: DEFAULT_TIMEOUT,
            allow_insecure: false,
            detour: None,
            fallback_direct: false,
            detour_backoff_initial: DEFAULT_DETOUR_BACKOFF_INITIAL,
            detour_backoff_max: DEFAULT_DETOUR_BACKOFF_MAX,
        }
    }

    pub(crate) fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(name.into(), value.into());
        self
    }

    pub(crate) fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub(crate) fn with_allow_insecure(mut self, allow: bool) -> Self {
        self.allow_insecure = allow;
        self
    }

    pub(crate) fn with_detour(mut self, detour: Option<String>) -> Self {
        self.detour = detour;
        self
    }

    pub(crate) fn with_fallback_direct(mut self, fallback_direct: bool) -> Self {
        self.fallback_direct = fallback_direct;
        self
    }

    pub(crate) fn with_detour_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.detour_backoff_initial = initial;
        self.detour_backoff_max = max.max(initial);
        self
    }
}

#[derive(Clone)]
pub(crate) struct WebhookEventSink {
    tls: rustls::ClientConfig,
    uri: Uri,
    headers: HeaderMap,
    timeout: Duration,
    dialer: Arc<dyn EventSinkTcpDialer>,
    detour: Option<String>,
    fallback_direct: bool,
    detour_backoff_initial: Duration,
    detour_backoff_max: Duration,
    routing: Arc<Mutex<WebhookRoutingState>>,
}

impl std::fmt::Debug for WebhookEventSink {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WebhookEventSink")
            .field("uri", &self.uri)
            .field("timeout", &self.timeout)
            .field("detour", &self.detour)
            .field("fallback_direct", &self.fallback_direct)
            .finish_non_exhaustive()
    }
}

impl WebhookEventSink {
    pub(crate) fn with_config(
        config: WebhookEventSinkConfig,
        network: &EventDispatcherNetwork,
    ) -> ApiResult<Self> {
        let uri = parse_webhook_uri(&config.url)?;
        let headers = parse_headers(&config.headers)?;
        let tls = build_tls_config(config.allow_insecure)?;
        let dialer = network.dialer();

        Ok(Self {
            tls,
            uri,
            headers,
            timeout: config.timeout,
            dialer,
            detour: config.detour,
            fallback_direct: config.fallback_direct,
            detour_backoff_initial: config.detour_backoff_initial,
            detour_backoff_max: config.detour_backoff_max,
            routing: Arc::new(Mutex::new(WebhookRoutingState::new())),
        })
    }

    fn build_http_client(&self, mode: DialMode, route_key: Option<String>) -> CachedHttpClient {
        let attempt_slot: SharedAttemptSlot = Arc::new(Mutex::new(None));
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(self.tls.clone())
            .https_or_http()
            .enable_http1()
            .wrap_connector(EgressHttpConnector::new(
                self.dialer.clone(),
                mode,
                attempt_slot.clone(),
            ));
        let client = Client::builder(EventExecutor(self.dialer.clone())).build(connector);
        CachedHttpClient {
            client,
            attempt_slot,
            route_key,
            actual_egress: None,
        }
    }

    fn request(&self, event: &RawApiEvent) -> Result<Request<Full<Bytes>>, String> {
        let body = crate::encoding::to_vec(event)
            .map_err(|error| format!("serialize webhook event: {error}"))?;
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(self.uri.clone())
            .header(CONTENT_TYPE, JSON_CONTENT_TYPE)
            .body(Full::new(Bytes::from(body)))
            .map_err(|error| format!("build webhook request: {error}"))?;
        request.headers_mut().extend(self.headers.clone());
        Ok(request)
    }

    fn select_client(
        &self,
        now: tokio::time::Instant,
        deadline: tokio::time::Instant,
    ) -> (
        WebhookHttpClient,
        Arc<Mutex<AttemptObservation>>,
        AttemptSelection,
    ) {
        let observation = AttemptObservation::new(deadline);
        let Some(detour_tag) = self.detour.as_deref() else {
            let mut state = self.routing.lock().expect("webhook routing state");
            let cached = state
                .primary_client
                .get_or_insert_with(|| self.build_http_client(DialMode::Direct, None));
            *cached.attempt_slot.lock().expect("attempt slot") = Some(observation.clone());
            let prior_egress = cached.actual_egress.clone();
            return (
                cached.client.clone(),
                observation,
                AttemptSelection::Direct { prior_egress },
            );
        };

        let route = self.dialer.detour_route(detour_tag);
        let poolable = route.as_ref().is_some_and(|route| route.poolable);
        let pool_key = route
            .as_ref()
            .filter(|route| route.poolable)
            .map(|route| route.route_key.clone());
        let mut state = self.routing.lock().expect("webhook routing state");
        if route != state.last_route {
            state.reset_for_route_change(route);
        }

        if state.in_fallback_cooldown(self.fallback_direct, now) {
            state.primary_client = None;
            let cached = state
                .fallback_client
                .get_or_insert_with(|| self.build_http_client(DialMode::FallbackDirect, None));
            *cached.attempt_slot.lock().expect("attempt slot") = Some(observation.clone());
            let prior_egress = cached.actual_egress.clone();
            return (
                cached.client.clone(),
                observation,
                AttemptSelection::FallbackCooldown { prior_egress },
            );
        }

        state.fallback_client = None;
        let can_reuse = poolable
            && pool_key.is_some()
            && state
                .primary_client
                .as_ref()
                .is_some_and(|cached| cached.route_key == pool_key);
        if !can_reuse {
            state.primary_client = Some(self.build_http_client(
                DialMode::Detour {
                    target: detour_tag.to_owned(),
                    fallback_direct: self.fallback_direct,
                },
                pool_key,
            ));
        }
        let cached = state
            .primary_client
            .as_mut()
            .expect("detour client installed");
        *cached.attempt_slot.lock().expect("attempt slot") = Some(observation.clone());
        let prior_egress = cached.actual_egress.clone();
        (
            cached.client.clone(),
            observation,
            AttemptSelection::Detour {
                poolable,
                prior_egress,
            },
        )
    }

    fn record_unattempted_failure(&self) {
        let mut state = self.routing.lock().expect("webhook routing state");
        state.actual_egress = None;
        state.fallback_active = None;
    }

    fn abort_unstarted_attempt(&self, selection: AttemptSelection) {
        let mut state = self.routing.lock().expect("webhook routing state");
        state.actual_egress = None;
        state.fallback_active = None;
        match selection {
            AttemptSelection::Direct { .. } | AttemptSelection::Detour { .. } => {
                state.primary_client = None;
            }
            AttemptSelection::FallbackCooldown { .. } => {
                state.fallback_client = None;
            }
        }
    }

    fn finish_attempt(
        &self,
        selection: AttemptSelection,
        observation: &Arc<Mutex<AttemptObservation>>,
        transport_error: bool,
    ) {
        let obs = observation.lock().expect("attempt observation");
        let mut state = self.routing.lock().expect("webhook routing state");
        match selection {
            AttemptSelection::Direct { prior_egress } => {
                if obs.dial_called {
                    state.actual_egress = obs.actual_egress.clone();
                    state.fallback_active = Some(false);
                    if transport_error {
                        state.primary_client = None;
                    } else if let Some(cached) = state.primary_client.as_mut() {
                        cached.actual_egress = obs.actual_egress.clone();
                    }
                } else if !transport_error && prior_egress.is_some() {
                    state.actual_egress = prior_egress;
                    state.fallback_active = Some(false);
                } else {
                    state.actual_egress = None;
                    state.fallback_active = None;
                    state.primary_client = None;
                }
            }
            AttemptSelection::FallbackCooldown { prior_egress } => {
                if obs.dial_called {
                    state.actual_egress = obs.actual_egress.clone();
                    state.fallback_active = Some(true);
                    if transport_error {
                        state.fallback_client = None;
                    } else if let Some(cached) = state.fallback_client.as_mut() {
                        cached.actual_egress = obs.actual_egress.clone();
                    }
                } else if !transport_error && prior_egress.is_some() {
                    state.actual_egress = prior_egress;
                    state.fallback_active = Some(true);
                } else {
                    state.actual_egress = None;
                    state.fallback_active = None;
                    state.fallback_client = None;
                }
            }
            AttemptSelection::Detour {
                poolable,
                prior_egress,
            } => {
                if obs.used_fallback {
                    if obs.actual_egress.is_some() {
                        state.enter_fallback_cooldown(
                            tokio::time::Instant::now(),
                            self.detour_backoff_initial,
                            self.detour_backoff_max,
                        );
                    } else {
                        state.primary_client = None;
                    }
                    state.actual_egress = obs.actual_egress.clone();
                    state.fallback_active = Some(true);
                } else if obs.dial_called {
                    if obs.actual_egress.is_some() {
                        state.clear_fallback_cooldown();
                        state.actual_egress = obs.actual_egress.clone();
                        state.fallback_active = Some(false);
                        if !poolable || transport_error {
                            state.primary_client = None;
                        } else if let Some(cached) = state.primary_client.as_mut() {
                            cached.actual_egress = obs.actual_egress.clone();
                        }
                    } else {
                        state.primary_client = None;
                        state.actual_egress = None;
                        state.fallback_active = Some(false);
                    }
                } else if !transport_error && prior_egress.is_some() {
                    state.clear_fallback_cooldown();
                    state.actual_egress = prior_egress;
                    state.fallback_active = Some(false);
                    if !poolable {
                        state.primary_client = None;
                    }
                } else {
                    state.actual_egress = None;
                    state.fallback_active = None;
                    state.primary_client = None;
                }
            }
        }
    }
}

enum AttemptSelection {
    Direct {
        prior_egress: Option<String>,
    },
    FallbackCooldown {
        prior_egress: Option<String>,
    },
    Detour {
        poolable: bool,
        prior_egress: Option<String>,
    },
}

#[async_trait]
impl AsyncDeliverySink for WebhookEventSink {
    async fn publish(&self, event: Arc<RawApiEvent>) -> ApiResult<PublishResult> {
        let request = match self.request(&event) {
            Ok(request) => request,
            Err(error) => {
                self.record_unattempted_failure();
                return Ok(request_failure(error));
            }
        };

        let now = tokio::time::Instant::now();
        let deadline = now + self.timeout;
        if let Err(error) = self.dialer.prepare_request(deadline).await {
            self.record_unattempted_failure();
            return Ok(request_failure(format!(
                "webhook network preparation: {error}"
            )));
        }
        let (client, observation, selection) = self.select_client(now, deadline);
        let timeout = self.timeout;
        let (mut result_tx, result_rx) = tokio::sync::oneshot::channel();
        let task = Box::pin(async move {
            let request = async move {
                match tokio::time::timeout_at(deadline, client.request(request)).await {
                    Ok(Ok(response)) => {
                        let status = response.status();
                        let publish = if status.is_success() {
                            PublishResult::delivered()
                        } else {
                            PublishResult {
                                delivered: false,
                                retryable: is_retryable_status(status),
                                message: Some(format!("webhook returned HTTP {}", status.as_u16())),
                            }
                        };
                        (Ok(publish), false)
                    }
                    Ok(Err(error)) => (
                        Ok(request_failure(format_error_chain(
                            "webhook request failed",
                            &error,
                        ))),
                        true,
                    ),
                    Err(_) => (
                        Ok(request_failure(format!(
                            "webhook request failed: request timed out after {} ms",
                            timeout.as_millis()
                        ))),
                        true,
                    ),
                }
            };
            tokio::select! {
                biased;
                _ = result_tx.closed() => {},
                result = request => { let _ = result_tx.send(result); }
            }
        });
        if let Err(error) = self.dialer.spawn_event_task(task) {
            self.abort_unstarted_attempt(selection);
            return Ok(request_failure(format!("webhook task admission: {error}")));
        }
        let (result, transport_error) = tokio::select! {
            result = result_rx => result.unwrap_or_else(|_| (Ok(request_failure("webhook owned request stopped")), true)),
            _ = self.dialer.drive_event_tasks() => (Ok(request_failure("webhook task supervisor stopped")), true),
        };
        self.finish_attempt(selection, &observation, transport_error);
        result
    }

    fn supports_cancellation(&self) -> bool {
        true
    }

    fn egress_status(&self) -> Option<SinkEgressStatus> {
        Some(
            self.routing
                .lock()
                .expect("webhook routing state")
                .status(self.detour.as_deref(), self.fallback_direct),
        )
    }

    fn is_delivery_ready(&self) -> bool {
        self.detour.is_none() || self.dialer.detour_ready()
    }

    async fn wait_delivery_ready(&self) {
        if self.detour.is_some() {
            self.dialer.wait_detour_ready().await;
        }
    }
}

#[derive(Clone)]
struct EventExecutor(Arc<dyn EventSinkTcpDialer>);
impl<F> hyper::rt::Executor<F> for EventExecutor
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, future: F) {
        if let Err(error) = self.0.spawn_event_task(Box::pin(async move {
            let _ = future.await;
        })) {
            tracing::warn!(%error, "webhook HTTP driver admission rejected");
        }
    }
}

#[derive(Clone)]
struct EgressHttpConnector {
    dialer: Arc<dyn EventSinkTcpDialer>,
    mode: DialMode,
    attempt_slot: SharedAttemptSlot,
}

impl EgressHttpConnector {
    fn new(
        dialer: Arc<dyn EventSinkTcpDialer>,
        mode: DialMode,
        attempt_slot: SharedAttemptSlot,
    ) -> Self {
        Self {
            dialer,
            mode,
            attempt_slot,
        }
    }
}

impl Service<Uri> for EgressHttpConnector {
    type Response = EventSinkConnection;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<EventSinkConnection>> + Send>>;

    fn poll_ready(&mut self, _context: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let dialer = self.dialer.clone();
        let mode = self.mode.clone();
        let observation = self.attempt_slot.lock().expect("attempt slot").clone();
        let host = match uri.host() {
            Some(host) => host.to_owned(),
            None => return Box::pin(async { Err(invalid_uri("webhook URI has no host")) }),
        };
        let port = match uri.port_u16().or_else(|| default_port(&uri)) {
            Some(port) => port,
            None => return Box::pin(async { Err(invalid_uri("webhook URI has no usable port")) }),
        };
        Box::pin(async move {
            let deadline = observation
                .as_ref()
                .map(|obs| obs.lock().expect("attempt observation").deadline)
                .unwrap_or_else(|| tokio::time::Instant::now() + DEFAULT_TIMEOUT);
            match mode {
                DialMode::Direct | DialMode::FallbackDirect => {
                    let is_fallback = matches!(mode, DialMode::FallbackDirect);
                    match tokio::time::timeout_at(deadline, dialer.connect(host, port)).await {
                        Ok(Ok(stream)) => {
                            if let Some(obs) = &observation {
                                obs.lock()
                                    .expect("attempt observation")
                                    .record_connected("direct".to_owned(), is_fallback);
                            }
                            Ok(EventSinkConnection::new(stream))
                        }
                        Ok(Err(error)) => {
                            if let Some(obs) = &observation {
                                obs.lock()
                                    .expect("attempt observation")
                                    .record_dial_failed(is_fallback);
                            }
                            Err(error)
                        }
                        Err(_) => {
                            if let Some(obs) = &observation {
                                obs.lock()
                                    .expect("attempt observation")
                                    .record_dial_failed(is_fallback);
                            }
                            Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "webhook direct connect timed out",
                            ))
                        }
                    }
                }
                DialMode::Detour {
                    target,
                    fallback_direct,
                } => {
                    let now = tokio::time::Instant::now();
                    let detour_deadline = detour_attempt_deadline(now, deadline, fallback_direct);
                    // Let `connect_detour` enforce `detour_deadline` internally so that
                    // candidate groups which already observed a non-fallbackable failure
                    // (e.g. proxy auth rejection) before a later candidate stalls can
                    // return that rejection rather than being raced and dropped by an
                    // identical outer timer. Keep `deadline` as the outer safety bound.
                    let detour_result = tokio::time::timeout_at(
                        deadline,
                        dialer.connect_detour(host.clone(), port, target.clone(), detour_deadline),
                    )
                    .await;
                    match detour_result {
                        Ok(Ok(connected)) => {
                            if let Some(obs) = &observation {
                                obs.lock()
                                    .expect("attempt observation")
                                    .record_connected(connected.actual_egress, false);
                            }
                            Ok(EventSinkConnection::new(connected.stream))
                        }
                        Ok(Err(detour_error)) => {
                            if !fallback_direct
                                || !detour_error.allows_direct_fallback()
                                || tokio::time::Instant::now() >= deadline
                            {
                                if let Some(obs) = &observation {
                                    obs.lock()
                                        .expect("attempt observation")
                                        .record_dial_failed(false);
                                }
                                return Err(detour_error.into_io_error());
                            }
                            fallback_connect_direct(
                                &dialer,
                                &observation,
                                host,
                                port,
                                &target,
                                detour_error.into_io_error(),
                                deadline,
                            )
                            .await
                        }
                        Err(_) => {
                            let detour_error = io::Error::new(
                                io::ErrorKind::TimedOut,
                                format!("detour `{target}` connect timed out"),
                            );
                            if !fallback_direct || tokio::time::Instant::now() >= deadline {
                                if let Some(obs) = &observation {
                                    obs.lock()
                                        .expect("attempt observation")
                                        .record_dial_failed(false);
                                }
                                return Err(detour_error);
                            }
                            fallback_connect_direct(
                                &dialer,
                                &observation,
                                host,
                                port,
                                &target,
                                detour_error,
                                deadline,
                            )
                            .await
                        }
                    }
                }
            }
        })
    }
}
