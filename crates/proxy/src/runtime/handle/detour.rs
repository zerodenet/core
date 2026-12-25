//! Outbound TCP dialing and deterministic route fingerprinting for control
//! and management sinks routed through [`ProxyHandle`].

use std::error::Error;
use std::fmt::{self, Write as _};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use zero_platform_tokio::contract::{Reason, Stage};

use super::ProxyHandle;

/// Established outbound TCP stream and its resolved route identity.
pub struct ConnectedOutboundTcp {
    pub stream: Pin<Box<dyn zero_platform_tokio::contract::stream::StreamIo>>,
    pub outbound_tag: String,
    pub is_direct: bool,
}

/// Side-effect-free detour route identity separating route-change detection
/// from HTTP keep-alive connection pooling eligibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetourRouteState {
    pub route_key: String,
    pub poolable: bool,
}

/// Structured failure classification for [`ProxyHandle::connect_outbound_tcp_with_deadline`].
///
/// Only explicit network-level establishment failures (`NetworkConnect`) are
/// eligible for explicit direct fallback. Proxy authentication, certificate,
/// protocol/policy rejections, and local/config failures fail closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundTcpFailureKind {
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

/// Structured error returned by [`ProxyHandle::connect_outbound_tcp_with_deadline`].
#[derive(Debug)]
pub struct OutboundTcpConnectError {
    kind: OutboundTcpFailureKind,
    error: io::Error,
}

impl OutboundTcpConnectError {
    pub(crate) fn network_connect(error: io::Error) -> Self {
        Self {
            kind: OutboundTcpFailureKind::NetworkConnect,
            error,
        }
    }

    pub(crate) fn rejected(error: io::Error) -> Self {
        Self {
            kind: OutboundTcpFailureKind::Rejected,
            error,
        }
    }

    pub(crate) fn local_or_config(error: io::Error) -> Self {
        Self {
            kind: OutboundTcpFailureKind::LocalOrConfig,
            error,
        }
    }

    pub fn kind(&self) -> OutboundTcpFailureKind {
        self.kind
    }

    pub fn allows_direct_fallback(&self) -> bool {
        matches!(self.kind, OutboundTcpFailureKind::NetworkConnect)
    }

    pub fn into_io_error(self) -> io::Error {
        self.error
    }
}

impl fmt::Display for OutboundTcpConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.error, f)
    }
}

impl Error for OutboundTcpConnectError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.error)
    }
}

impl ProxyHandle {
    /// Dial a TCP stream to `host:port` through the specified route target
    /// (`outbound`, `endpoint`, or `outbound_group`), or directly through Zero's
    /// TUN underlay-safe egress and DNS/hosts resolver when `target_tag` is `None`.
    pub async fn connect_outbound_tcp(
        &self,
        target_tag: Option<&str>,
        host: &str,
        port: u16,
    ) -> io::Result<Pin<Box<dyn zero_platform_tokio::contract::stream::StreamIo>>> {
        self.connect_outbound_tcp_with_deadline(
            target_tag,
            host,
            port,
            tokio::time::Instant::now() + std::time::Duration::from_secs(15),
        )
        .await
        .map(|connected| connected.stream)
        .map_err(OutboundTcpConnectError::into_io_error)
    }

    /// Dial a TCP stream to `host:port` through `target_tag` (or underlay-safe
    /// direct egress when `None`) within `deadline`, returning both the stream
    /// and the resolved leaf outbound identity, or a structured failure class.
    pub async fn connect_outbound_tcp_with_deadline(
        &self,
        target_tag: Option<&str>,
        host: &str,
        port: u16,
        deadline: tokio::time::Instant,
    ) -> Result<ConnectedOutboundTcp, OutboundTcpConnectError> {
        let Some(tag) = target_tag else {
            let stream =
                tokio::time::timeout_at(deadline, self.connect_direct_underlay_tcp(host, port))
                    .await
                    .map_err(|_| {
                        OutboundTcpConnectError::network_connect(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("direct underlay connect to `{host}:{port}` timed out"),
                        ))
                    })?
                    .map_err(OutboundTcpConnectError::network_connect)?;
            return Ok(ConnectedOutboundTcp {
                stream,
                outbound_tag: "direct".to_owned(),
                is_direct: true,
            });
        };

        let address = match zero_core::address::parse_ip_literal(host) {
            Some(std::net::IpAddr::V4(v4)) => zero_core::Address::Ipv4(v4.octets()),
            Some(std::net::IpAddr::V6(v6)) => zero_core::Address::Ipv6(v6.octets()),
            None => zero_core::Address::Domain(host.to_owned()),
        };
        let snapshot = self.proxy.engine().runtime_snapshot();
        let target_id = snapshot.plan().target_id(tag).ok_or_else(|| {
            OutboundTcpConnectError::local_or_config(io::Error::new(
                io::ErrorKind::NotFound,
                format!("detour target `{tag}` was not found"),
            ))
        })?;
        let (resolved, _plan) = self
            .proxy
            .engine()
            .resolve_target_id_in_snapshot(&snapshot, target_id)
            .ok_or_else(|| {
                OutboundTcpConnectError::local_or_config(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("failed to resolve detour target `{tag}`"),
                ))
            })?;
        let services = self
            .proxy
            .tcp_runtime_services_for_snapshot(snapshot)
            .with_service_invocation(crate::component::direct_bridge::ServiceInvocation {
                deadline,
                caller: None,
                purpose: zero_core::request::ServicePurpose::BackgroundControl,
            });
        let session = zero_core::Session::new(
            0,
            address,
            port,
            zero_core::Network::Tcp,
            zero_core::ProtocolType::UNKNOWN,
        );
        // Retain any non-fallbackable failure (proxy auth/cert/policy rejection
        // or local/config fault) observed across candidate groups (`fallback`,
        // `load_balance`) so subsequent candidate network errors or timeouts
        // cannot overwrite it and trigger an unintended direct fallback.
        // If a later legitimate candidate succeeds, this record is discarded.
        let non_fallback_failure: Arc<Mutex<Option<OutboundTcpConnectError>>> =
            Arc::new(Mutex::new(None));

        let outbound = tokio::time::timeout_at(
            deadline,
            crate::runtime::tcp_dispatch::dispatch_tcp_outbound_with_recorder(
                services,
                &session,
                resolved,
                zero_engine::RouteMode::Auto,
                crate::runtime::tcp_dispatch::TcpDispatchIntent::DiagnosticProbe,
                Some(non_fallback_failure.clone()),
            ),
        )
        .await
        .map_err(|_| {
            if let Some(recorded) = non_fallback_failure
                .lock()
                .expect("detour non-fallback failure lock")
                .take()
            {
                return recorded;
            }
            OutboundTcpConnectError::network_connect(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("detour `{tag}` connect to `{host}:{port}` timed out"),
            ))
        })?
        .map_err(|failure| {
            if let Some(recorded) = non_fallback_failure
                .lock()
                .expect("detour non-fallback failure lock")
                .take()
            {
                return recorded;
            }
            let kind = classify_outbound_connect_failure(&failure);
            let io_error = io_error_from_dispatch_failure(&failure);
            OutboundTcpConnectError {
                kind,
                error: io_error,
            }
        })?;
        let extracted = crate::transport::extract_tcp_stream(outbound).map_err(|error| {
            if crate::transport::is_block_error(&error) {
                OutboundTcpConnectError::rejected(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("detour `{tag}` rejected connection by block policy"),
                ))
            } else {
                OutboundTcpConnectError::local_or_config(io::Error::other(error.to_string()))
            }
        })?;
        Ok(ConnectedOutboundTcp {
            stream: extracted.upstream,
            outbound_tag: extracted.outbound_tag,
            is_direct: extracted.is_direct,
        })
    }

    /// Return a side-effect-free route identity for `target_tag`, separating
    /// route-change detection (`route_key`) from HTTP keep-alive reuse
    /// (`poolable`).
    ///
    /// Unlike [`Self::detour_route_key`], this also fingerprints `fallback`
    /// and `load_balance` candidate pools (and any `selector` / `url_test`
    /// groups switching into, out of, or nested inside them) with
    /// `poolable = false` and without advancing round-robin cursors or
    /// consuming randomness.
    pub fn detour_route_state(&self, target_tag: &str) -> Option<DetourRouteState> {
        let engine = self.proxy.engine();
        let snapshot = engine.runtime_snapshot();
        let target_id = snapshot.plan().target_id(target_tag)?;
        let resolved = engine.resolve_target_route_in_snapshot(&snapshot, target_id)?;
        let route_key = encode_detour_route_state(engine.config_generation(), &resolved, |id| {
            engine.target_tag_in_snapshot(&snapshot, id)
        })?;
        Some(DetourRouteState {
            route_key,
            poolable: resolved.poolable,
        })
    }

    /// Return a side-effect-free fingerprint of the active route for
    /// `target_tag`, changing whenever config reloads or any selector/url_test
    /// group (including groups nested inside a `relay` chain) switches.
    /// Returns `None` whenever the effective path cannot be reliably
    /// determined from snapshot state (`load_balance`, `fallback`, cycles, or
    /// missing targets), disabling HTTP keep-alive connection reuse.
    pub fn detour_route_key(&self, target_tag: &str) -> Option<String> {
        let engine = self.proxy.engine();
        let snapshot = engine.runtime_snapshot();
        let target_id = snapshot.plan().target_id(target_tag)?;
        let path = engine.resolve_deterministic_target_path_in_snapshot(&snapshot, target_id)?;
        let mut tags = Vec::with_capacity(path.len());
        for id in path {
            tags.push(engine.target_tag_in_snapshot(&snapshot, id)?);
        }
        Some(encode_detour_route_key(engine.config_generation(), &tags))
    }

    /// Returns `true` after proxy startup publication has committed outbound
    /// components and devices, and returns `false` before startup completes or
    /// once shutdown has begun.
    pub fn is_orchestration_ready(&self) -> bool {
        *self.proxy.orchestration_ready.borrow()
    }

    /// Subscribe to proxy orchestration readiness transitions.
    pub fn subscribe_orchestration_ready(&self) -> tokio::sync::watch::Receiver<bool> {
        self.proxy.orchestration_ready.subscribe()
    }

    async fn connect_direct_underlay_tcp(
        &self,
        host: &str,
        port: u16,
    ) -> io::Result<Pin<Box<dyn zero_platform_tokio::contract::stream::StreamIo>>> {
        let candidates: Vec<std::net::SocketAddr> =
            if let Some(ip) = zero_core::address::parse_ip_literal(host) {
                vec![std::net::SocketAddr::new(ip, port)]
            } else {
                let resolved = self.proxy.resolver.resolve_node(host).await?;
                resolved
                    .into_iter()
                    .map(|ip| {
                        let std_ip = match ip {
                            zero_traits::IpAddress::V4(octets) => {
                                std::net::IpAddr::V4(std::net::Ipv4Addr::from(octets))
                            }
                            zero_traits::IpAddress::V6(octets) => {
                                std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets))
                            }
                        };
                        std::net::SocketAddr::new(std_ip, port)
                    })
                    .collect()
            };
        if candidates.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no addresses resolved for control-link host `{host}`"),
            ));
        }

        let mut last_error = None;
        for addr in candidates {
            let selection = self.proxy.egress_interface.select_for_peer(addr);
            if let Err(error) = selection.ensure_connectable() {
                last_error = Some(error);
                continue;
            }
            match zero_platform_tokio::TokioSocket::connect_addr_on(addr, selection.interface())
                .await
            {
                Ok(socket) => return Ok(Box::pin(socket)),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            io::Error::other(format!("failed to connect control-link `{host}:{port}`"))
        }))
    }
}

pub(crate) fn record_non_fallback_detour_failure(
    recorded: &Mutex<Option<OutboundTcpConnectError>>,
    failure: &crate::transport::TcpOutboundFailure,
) {
    let kind = classify_outbound_connect_failure(failure);
    if matches!(kind, OutboundTcpFailureKind::NetworkConnect) {
        return;
    }
    let mut guard = recorded.lock().expect("detour non-fallback failure lock");
    let should_record = match guard.as_ref() {
        None => true,
        Some(existing) => {
            existing.kind() == OutboundTcpFailureKind::LocalOrConfig
                && kind == OutboundTcpFailureKind::Rejected
        }
    };
    if should_record {
        *guard = Some(OutboundTcpConnectError {
            kind,
            error: io_error_from_dispatch_failure(failure),
        });
    }
}

fn encode_detour_route_key(generation: u64, tags: &[String]) -> String {
    let mut encoded = format!("gen={generation};len={}", tags.len());
    for tag in tags {
        let _ = write!(encoded, ";{}:{tag}", tag.len());
    }
    encoded
}

fn encode_detour_route_state(
    generation: u64,
    route: &zero_engine::ResolvedTargetRoute,
    mut tag_for: impl FnMut(zero_engine::TargetId) -> Option<String>,
) -> Option<String> {
    let mut encoded = format!(
        "gen={generation};pool={};len={}",
        u8::from(route.poolable),
        route.nodes.len()
    );
    for node in &route.nodes {
        let (kind, id, arity) = match *node {
            zero_engine::ResolvedTargetRouteNode::Outbound(id) => ("o", id, None),
            zero_engine::ResolvedTargetRouteNode::Selector(id) => ("s", id, None),
            zero_engine::ResolvedTargetRouteNode::UrlTest(id) => ("u", id, None),
            zero_engine::ResolvedTargetRouteNode::Relay { id, hops } => ("r", id, Some(hops)),
            zero_engine::ResolvedTargetRouteNode::Fallback { id, candidates } => {
                ("f", id, Some(candidates))
            }
            zero_engine::ResolvedTargetRouteNode::LoadBalance { id, candidates } => {
                ("l", id, Some(candidates))
            }
        };
        let tag = tag_for(id)?;
        match arity {
            Some(count) => {
                let _ = write!(encoded, ";{kind}({count}):{}:{tag}", tag.len());
            }
            None => {
                let _ = write!(encoded, ";{kind}:{}:{tag}", tag.len());
            }
        }
    }
    Some(encoded)
}

fn classify_outbound_connect_failure(
    failure: &crate::transport::TcpOutboundFailure,
) -> OutboundTcpFailureKind {
    if crate::transport::is_block_error(&failure.error) {
        return OutboundTcpFailureKind::Rejected;
    }
    if has_quic_crypto_or_close_rejection(&failure.error) {
        return OutboundTcpFailureKind::Rejected;
    }
    if let Some(channel) = crate::transport::channel_failure(&failure.error) {
        return match (channel.stage, channel.reason) {
            (Stage::Dial, Reason::Io | Reason::Timeout) => OutboundTcpFailureKind::NetworkConnect,
            // A proxy that accepted TCP/UDP and stalled without replying until
            // the attempt deadline is treated as an unreachable connect stall.
            (Stage::Handshake, Reason::Timeout) => OutboundTcpFailureKind::NetworkConnect,
            // Active proxy auth rejections (e.g. SOCKS5 01 01, HTTP 407/403),
            // policy denials, TLS certificate failures, or handshake rejections
            // must never silently bypass the detour via direct egress.
            (Stage::Handshake, Reason::Protocol | Reason::Io) => OutboundTcpFailureKind::Rejected,
            (Stage::Validate | Stage::Prepare, _)
            | (
                _,
                Reason::InvalidConfig
                | Reason::Unsupported
                | Reason::StalePlan
                | Reason::Revoked
                | Reason::Cancelled
                | Reason::Capacity
                | Reason::Internal,
            ) => OutboundTcpFailureKind::LocalOrConfig,
            _ => OutboundTcpFailureKind::LocalOrConfig,
        };
    }

    match failure.stage {
        "connect_socket"
        | "connect_timeout"
        | "resolve_direct_target"
        | "resolve_node"
        | "resolve_upstream" => OutboundTcpFailureKind::NetworkConnect,
        _ => OutboundTcpFailureKind::LocalOrConfig,
    }
}

fn io_error_from_dispatch_failure(failure: &crate::transport::TcpOutboundFailure) -> io::Error {
    let kind = crate::transport::channel_failure(&failure.error)
        .map(|channel| match channel.reason {
            Reason::Timeout => io::ErrorKind::TimedOut,
            Reason::Protocol => io::ErrorKind::PermissionDenied,
            Reason::InvalidConfig => io::ErrorKind::InvalidInput,
            Reason::Cancelled | Reason::Revoked | Reason::StalePlan => io::ErrorKind::Interrupted,
            Reason::Capacity => io::ErrorKind::WouldBlock,
            _ => io::ErrorKind::Other,
        })
        .unwrap_or(io::ErrorKind::Other);
    io::Error::new(kind, failure.error.to_string())
}

fn has_quic_crypto_or_close_rejection(error: &(dyn Error + 'static)) -> bool {
    #[cfg(any(
        feature = "transport_quic",
        feature = "quic_packet_path",
        feature = "dns"
    ))]
    {
        let mut current = Some(error);
        while let Some(err) = current {
            if let Some(conn_err) = err.downcast_ref::<quinn::ConnectionError>() {
                match conn_err {
                    quinn::ConnectionError::TransportError(transport)
                        if (0x100..=0x1ff).contains(&u64::from(transport.code)) =>
                    {
                        return true;
                    }
                    quinn::ConnectionError::ApplicationClosed(_)
                    | quinn::ConnectionError::ConnectionClosed(_) => return true,
                    _ => {}
                }
            }
            if let Some(zero_engine::EngineError::Io(inner)) =
                err.downcast_ref::<zero_engine::EngineError>()
            {
                current = Some(inner);
                continue;
            }
            if let Some(zero_transport::RuntimeError::Io(inner)) =
                err.downcast_ref::<zero_transport::RuntimeError>()
            {
                current = Some(inner);
                continue;
            }
            if let Some(inner) = err.downcast_ref::<io::Error>().and_then(io::Error::get_ref) {
                current = Some(inner);
                continue;
            }
            current = err.source();
        }
    }
    #[cfg(not(any(
        feature = "transport_quic",
        feature = "quic_packet_path",
        feature = "dns"
    )))]
    let _ = error;
    false
}
