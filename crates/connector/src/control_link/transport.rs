use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use zero_config::{ControlConnectEndpoint, ControlConnectScheme, ControlConnectTlsConfig};

use super::ControlLinkDialer;

/// Standard connection metadata sent during outbound control-link establishment.
#[derive(Debug, Clone)]
pub struct ControlConnectMetadata {
    pub bearer_token: Option<String>,
    pub core_instance_id: String,
    pub source_id: Option<String>,
    pub extra_headers: BTreeMap<String, String>,
    pub heartbeat_interval: Duration,
    pub heartbeat_timeout: Duration,
}

/// Frames exchanged over a control-link transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlLinkFrame {
    /// UTF-8 JSON payload (`ControlRequest`, `ApiResponse`, or `ApiEvent`).
    Text(String),
    /// Transport-level keepalive ping.
    Ping(Vec<u8>),
    /// Transport-level keepalive pong.
    Pong(Vec<u8>),
    /// Clean peer close.
    Closed,
}

pub type ControlLinkFuture<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

/// Outbound write half of an active control-link connection.
pub trait ControlLinkWriter: Send + 'static {
    fn send_text<'a>(&'a mut self, payload: String) -> ControlLinkFuture<'a, ()>;
    fn send_ping<'a>(&'a mut self, payload: Vec<u8>) -> ControlLinkFuture<'a, ()>;
    fn send_pong<'a>(&'a mut self, payload: Vec<u8>) -> ControlLinkFuture<'a, ()>;
    fn close<'a>(&'a mut self) -> ControlLinkFuture<'a, ()>;
}

/// Inbound read half of an active control-link connection.
pub trait ControlLinkReader: Send + 'static {
    fn next_frame<'a>(&'a mut self) -> ControlLinkFuture<'a, ControlLinkFrame>;
}

/// Split full-duplex control-link connection returned by a transport.
pub struct ControlLinkConnection {
    pub writer: Box<dyn ControlLinkWriter>,
    pub reader: Box<dyn ControlLinkReader>,
    /// True when the underlying transport natively enforces HTTP/2 or frame
    /// keepalive pings/timeouts so the session loop should not issue duplicate
    /// application-driven `send_ping` probes.
    pub transport_keepalive: bool,
}

/// Pluggable outbound transport adapter (e.g. WebSocket or gRPC bidirectional
/// stream).
pub trait ControlLinkTransport: Send + Sync + 'static {
    fn supports(&self, scheme: ControlConnectScheme) -> bool;

    fn connect<'a>(
        &'a self,
        endpoint: &'a ControlConnectEndpoint,
        metadata: &'a ControlConnectMetadata,
        detour: Option<&'a str>,
        tls: Option<&'a ControlConnectTlsConfig>,
        tls_client: Option<Arc<rustls::ClientConfig>>,
        dialer: &'a Arc<dyn ControlLinkDialer>,
    ) -> ControlLinkFuture<'a, ControlLinkConnection>;
}

/// Registry of available outbound control-link transports.
#[derive(Clone, Default)]
pub struct ControlLinkTransports {
    transports: Vec<Arc<dyn ControlLinkTransport>>,
}

impl ControlLinkTransports {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_transport(mut self, transport: Arc<dyn ControlLinkTransport>) -> Self {
        self.transports.push(transport);
        self
    }

    pub fn for_scheme(
        &self,
        scheme: ControlConnectScheme,
    ) -> Option<Arc<dyn ControlLinkTransport>> {
        self.transports
            .iter()
            .find(|transport| transport.supports(scheme))
            .cloned()
    }
}
