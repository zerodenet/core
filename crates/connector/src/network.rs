use std::error::Error;
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
pub use zero_platform_tokio::contract::network::EventNetworkLimits;

use tokio::io::{AsyncRead, AsyncWrite};

pub trait EventSinkTcpStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T> EventSinkTcpStream for T where T: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

pub type EventSinkTcpConnectFuture =
    Pin<Box<dyn Future<Output = io::Result<Box<dyn EventSinkTcpStream>>> + Send + 'static>>;

/// Result of dialing a webhook transport stream through a configured detour.
pub struct EventSinkDetourStream {
    pub stream: Box<dyn EventSinkTcpStream>,
    /// Actual resolved outbound/endpoint/relay tag (e.g. `"hk-node-1"` or `"direct"`).
    pub actual_egress: String,
    /// True when the configured detour itself resolved to a direct outbound.
    pub is_direct: bool,
}

/// Side-effect-free route identity for a configured detour target, separating
/// route-change detection from HTTP keep-alive connection pooling eligibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventSinkDetourRoute {
    /// Unambiguous fingerprint of the active route selection tree (including
    /// config generation, `selector` / `url_test` active members, and
    /// candidate pools such as `fallback` / `load_balance` without advancing
    /// round-robin cursors). Any change resets fallback cooldown and cached
    /// clients.
    pub route_key: String,
    /// Whether HTTP keep-alive connections may be reused across requests while
    /// `route_key` remains unchanged. True only for deterministic paths; false
    /// for candidate pools (`fallback`, `load_balance`).
    pub poolable: bool,
}

impl EventSinkDetourRoute {
    pub fn poolable(route_key: impl Into<String>) -> Self {
        Self {
            route_key: route_key.into(),
            poolable: true,
        }
    }

    pub fn non_poolable(route_key: impl Into<String>) -> Self {
        Self {
            route_key: route_key.into(),
            poolable: false,
        }
    }
}

/// Structured failure stage/class for dialing a webhook through a detour.
///
/// Only explicit network-level establishment failures (`NetworkConnect`) may
/// trigger `fallback_direct = true`. Proxy authentication, TLS certificate
/// verification, protocol/policy rejections, and local/config failures must
/// never silently bypass the detour via direct egress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetourConnectFailureKind {
    /// Network-level connect failure to the detour proxy/tunnel (DNS/TCP dial
    /// failure or proxy connect/handshake stall timeout).
    NetworkConnect,
    /// Proxy authentication, TLS certificate verification, protocol/policy
    /// rejection, or `block` outbound.
    Rejected,
    /// Configuration, missing target, stale plan, cancellation, capacity, or
    /// local runtime preparation failure.
    LocalOrConfig,
}

/// Structured detour dial error preserving failure classification across
/// [`EventSinkTcpDialer::connect_detour`].
#[derive(Debug)]
pub struct EventSinkDetourError {
    kind: DetourConnectFailureKind,
    error: io::Error,
}

impl EventSinkDetourError {
    pub fn network_connect(error: io::Error) -> Self {
        Self {
            kind: DetourConnectFailureKind::NetworkConnect,
            error,
        }
    }

    pub fn rejected(error: io::Error) -> Self {
        Self {
            kind: DetourConnectFailureKind::Rejected,
            error,
        }
    }

    pub fn local_or_config(error: io::Error) -> Self {
        Self {
            kind: DetourConnectFailureKind::LocalOrConfig,
            error,
        }
    }

    pub fn kind(&self) -> DetourConnectFailureKind {
        self.kind
    }

    pub fn allows_direct_fallback(&self) -> bool {
        matches!(self.kind, DetourConnectFailureKind::NetworkConnect)
    }

    pub fn into_io_error(self) -> io::Error {
        self.error
    }
}

impl fmt::Display for EventSinkDetourError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.error, f)
    }
}

impl Error for EventSinkDetourError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.error)
    }
}

pub type EventSinkDetourConnectFuture = Pin<
    Box<dyn Future<Output = Result<EventSinkDetourStream, EventSinkDetourError>> + Send + 'static>,
>;

/// Narrow network boundary used by event delivery transports.
///
/// The standalone connector crate can use [`EventDispatcherNetwork::system`].
/// The Zero application injects its shared TUN underlay-aware dialer instead so
/// webhook sockets cannot re-enter the data plane.
pub trait EventSinkTcpDialer: Send + Sync + 'static {
    fn connect(&self, host: String, port: u16) -> EventSinkTcpConnectFuture;

    /// Dial `host:port` through the configured `detour` target (`outbound`,
    /// `endpoint`, or `outbound_group`) within `deadline`.
    fn connect_detour(
        &self,
        _host: String,
        _port: u16,
        detour: String,
        _deadline: tokio::time::Instant,
    ) -> EventSinkDetourConnectFuture {
        Box::pin(async move {
            Err(EventSinkDetourError::local_or_config(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("event sink dialer does not support detour `{detour}`"),
            )))
        })
    }

    /// Lightweight, side-effect-free route state for `detour`, separating
    /// route-change detection (`route_key`) from HTTP keep-alive connection
    /// reuse (`poolable`).
    ///
    /// Changing values reset fallback cooldown and cached HTTP clients even
    /// when `poolable` is `false` (for `fallback` / `load_balance` pools).
    /// Returning `None` means the dialer does not expose route identity and
    /// disables keep-alive pooling.
    fn detour_route(&self, detour: &str) -> Option<EventSinkDetourRoute> {
        self.detour_route_key(detour)
            .map(EventSinkDetourRoute::poolable)
    }

    /// Lightweight, side-effect-free fingerprint of the active deterministic
    /// route selected for `detour`. Prefer overriding [`Self::detour_route`]
    /// when non-poolable candidate pools must still be tracked for switches.
    fn detour_route_key(&self, _detour: &str) -> Option<String> {
        None
    }

    /// Returns `true` when the backing proxy runtime is currently ready to
    /// accept detour dials (outbound components and devices committed).
    /// Standalone or mock dialers without a separate proxy startup phase
    /// default to `true`.
    fn detour_ready(&self) -> bool {
        true
    }

    /// Resolves once [`Self::detour_ready`] becomes `true` (or its readiness
    /// channel closes). Standalone or mock dialers default to immediately ready.
    fn wait_detour_ready(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(std::future::ready(()))
    }

    /// Concrete application owners install only cold metadata after their
    /// previous actual Epoch retired. Bounds grant no native IO or task rights.
    fn configure_limits(&self, _limits: EventNetworkLimits) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "standalone network has no original budget owner",
        ))
    }
    /// Positive original native/user/Scope retirement; an error/EOF/Drop is not
    /// proof. A dialer without retained originals cannot supply this fact.
    fn retirement_complete(&self) -> bool {
        false
    }

    /// Application owners reject a new generation until the original one closed.
    fn begin_generation(&self) -> io::Result<()> {
        Ok(())
    }
    fn retire_generation(
        &self,
        _deadline: tokio::time::Instant,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "standalone event network has no original close authority",
            ))
        })
    }
    fn prepare_request(
        &self,
        _deadline: tokio::time::Instant,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }
    /// The application overrides this with its retained original TaskScope.
    fn spawn_event_task(
        &self,
        task: Pin<Box<dyn Future<Output = ()> + Send + 'static>>,
    ) -> io::Result<()> {
        tokio::spawn(task);
        Ok(())
    }
    /// Driven by the dispatcher caller, outside the tasks being supervised.
    fn drive_event_tasks(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(std::future::pending())
    }
}

#[derive(Clone)]
pub struct EventDispatcherNetwork {
    #[cfg_attr(not(feature = "webhook"), allow(dead_code))]
    dialer: Arc<dyn EventSinkTcpDialer>,
}

impl EventDispatcherNetwork {
    pub fn new(dialer: Arc<dyn EventSinkTcpDialer>) -> Self {
        Self { dialer }
    }

    pub fn configure_limits(&self, limits: EventNetworkLimits) -> io::Result<()> {
        self.dialer.configure_limits(limits)
    }
    pub fn retirement_complete(&self) -> bool {
        self.dialer.retirement_complete()
    }
    pub fn begin_generation(&self) -> io::Result<()> {
        self.dialer.begin_generation()
    }

    pub async fn retire_generation(&self, deadline: tokio::time::Instant) -> io::Result<()> {
        self.dialer.retire_generation(deadline).await
    }

    /// Explicit system-route network for standalone embedding and tests.
    ///
    /// The Zero binary does not use this path: it injects the proxy's shared
    /// egress authority with `EventDispatcherNetwork::new`.
    pub fn system() -> Self {
        Self::new(Arc::new(SystemEventSinkTcpDialer))
    }

    #[cfg(feature = "webhook")]
    pub(crate) fn dialer(&self) -> Arc<dyn EventSinkTcpDialer> {
        self.dialer.clone()
    }
}

impl std::fmt::Debug for EventDispatcherNetwork {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EventDispatcherNetwork")
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct SystemEventSinkTcpDialer;

impl EventSinkTcpDialer for SystemEventSinkTcpDialer {
    fn connect(&self, host: String, port: u16) -> EventSinkTcpConnectFuture {
        Box::pin(async move {
            let stream = tokio::net::TcpStream::connect((host.as_str(), port)).await?;
            Ok(Box::new(stream) as Box<dyn EventSinkTcpStream>)
        })
    }
}
