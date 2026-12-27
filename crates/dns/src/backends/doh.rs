use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex as StdMutex,
};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request};

const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_STALE_CONNECTION_RETRIES: usize = 1;

/// Read-only transport/pool telemetry snapshot for DoH connections.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DohPoolStats {
    pub connections_opened: u64,
    pub connections_reused: u64,
    /// Exact removals from the reusable cache, not native close receipts.
    /// Exclusive unbound detours contribute to opened but never enter this
    /// cache. Opened minus retired is therefore not a live connection count.
    pub connections_retired: u64,
    pub stale_retries: u64,
    pub stale_retry_recoveries: u64,
    pub transport_failures: u64,
    pub budget_rejections: u64,
    pub native_close_timeouts: u64,
}

#[derive(Default)]
struct DohPoolCounters {
    connections_opened: AtomicU64,
    connections_reused: AtomicU64,
    connections_retired: AtomicU64,
    stale_retries: AtomicU64,
    stale_retry_recoveries: AtomicU64,
    transport_failures: AtomicU64,
    budget_rejections: AtomicU64,
    native_close_timeouts: AtomicU64,
}

impl DohPoolCounters {
    fn snapshot(&self) -> DohPoolStats {
        DohPoolStats {
            connections_opened: self.connections_opened.load(Ordering::Relaxed),
            connections_reused: self.connections_reused.load(Ordering::Relaxed),
            connections_retired: self.connections_retired.load(Ordering::Relaxed),
            stale_retries: self.stale_retries.load(Ordering::Relaxed),
            stale_retry_recoveries: self.stale_retry_recoveries.load(Ordering::Relaxed),
            transport_failures: self.transport_failures.load(Ordering::Relaxed),
            budget_rejections: self.budget_rejections.load(Ordering::Relaxed),
            native_close_timeouts: self.native_close_timeouts.load(Ordering::Relaxed),
        }
    }
}

pub(crate) struct DohDnsResolver {
    port: u16,
    path: String,
    addrs: Vec<SocketAddr>,
    server_name: String,
    tls: Option<Arc<rustls::ClientConfig>>,
    egress: zero_platform_tokio::EgressInterfaceControl,
    clients: Arc<tokio::sync::Mutex<Vec<DohClient>>>,
    pub(crate) owner: Arc<owner::DriverOwner>,
    connect_lock: Arc<tokio::sync::Mutex<()>>,
    rebuilds: Arc<StdMutex<HashMap<client::ConnectionKey, Arc<client::PendingRebuild>>>>,
    stats: Arc<DohPoolCounters>,
    #[cfg(feature = "test-support")]
    test_io_started: std::sync::atomic::AtomicBool,
}

mod client;
mod native;
mod standalone;
pub(crate) use native::NativeCompletion;
pub(super) mod owner;
use client::DohClient;

impl DohDnsResolver {
    pub(crate) fn new(
        host: String,
        port: u16,
        path: String,
        bootstrap: Vec<std::net::IpAddr>,
        server_name: Option<String>,
        egress: zero_platform_tokio::EgressInterfaceControl,
    ) -> io::Result<Self> {
        Self::new_with_security(host, port, path, bootstrap, server_name, egress, true)
    }

    pub(crate) fn new_cleartext(
        host: String,
        port: u16,
        path: String,
        bootstrap: Vec<std::net::IpAddr>,
        egress: zero_platform_tokio::EgressInterfaceControl,
    ) -> io::Result<Self> {
        Self::new_with_security(host, port, path, bootstrap, None, egress, false)
    }

    fn new_with_security(
        host: String,
        port: u16,
        path: String,
        bootstrap: Vec<std::net::IpAddr>,
        server_name: Option<String>,
        egress: zero_platform_tokio::EgressInterfaceControl,
        secure: bool,
    ) -> io::Result<Self> {
        let ips = if bootstrap.is_empty() {
            host.parse().map(|ip| vec![ip]).unwrap_or_default()
        } else {
            bootstrap
        };
        if ips.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("DoH host `{host}` requires a bootstrap address"),
            ));
        }
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|error| io::Error::other(format!("DoH TLS protocol: {error}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let clients = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let connect_lock = Arc::new(tokio::sync::Mutex::new(()));
        let owner = Arc::new(owner::DriverOwner::new(
            clients.clone(),
            connect_lock.clone(),
            ips.len(),
        ));
        Ok(Self {
            addrs: ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect(),
            server_name: server_name.unwrap_or_else(|| host.clone()),
            port,
            path,
            tls: secure.then(|| Arc::new(tls)),
            egress,
            clients,
            owner,
            connect_lock,
            rebuilds: Arc::default(),
            stats: Arc::default(),
            #[cfg(feature = "test-support")]
            test_io_started: std::sync::atomic::AtomicBool::new(false),
        })
    }

    pub(crate) fn stats_snapshot(&self) -> DohPoolStats {
        self.stats.snapshot()
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn install_test_ca(
        &mut self,
        certificate: rustls::pki_types::CertificateDer<'static>,
    ) -> io::Result<()> {
        if self
            .test_io_started
            .load(std::sync::atomic::Ordering::Acquire)
            || !self.owner.resource_admission_open()
        {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "fixture CA installation requires an unused cold DoH backend",
            ));
        }
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate).map_err(io::Error::other)?;
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
        tls.alpn_protocols = vec![b"h2".to_vec()];
        self.tls = Some(Arc::new(tls));
        Ok(())
    }

    fn endpoint_addresses(&self) -> Vec<SocketAddr> {
        self.addrs.clone()
    }

    pub(crate) fn endpoint_labels(&self) -> Vec<String> {
        self.addrs.iter().map(ToString::to_string).collect()
    }

    pub(crate) fn request(&self, length: usize) -> io::Result<Request<()>> {
        Request::builder()
            .method(Method::POST)
            .uri(self.uri())
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .header("content-length", length)
            .body(())
            .map_err(|error| context_error("DoH request build failed", error))
    }

    fn uri(&self) -> String {
        let authority = if self.server_name.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{}]", self.server_name)
        } else {
            self.server_name.clone()
        };
        let scheme = if self.tls.is_some() { "https" } else { "http" };
        format!("{scheme}://{authority}:{}{}", self.port, self.path)
    }
}

#[derive(Debug)]
struct DohHttpStatusError {
    status: http::StatusCode,
}
impl std::fmt::Display for DohHttpStatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DoH server returned HTTP {}", self.status)
    }
}
impl std::error::Error for DohHttpStatusError {}

pub(super) async fn read_response(response: http::Response<h2::RecvStream>) -> io::Result<Vec<u8>> {
    if !response.status().is_success() {
        return Err(io::Error::other(DohHttpStatusError {
            status: response.status(),
        }));
    }
    let mut body = response.into_body();
    let mut response = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|error| context_error("DoH read failed", error))?;
        if response.len().saturating_add(chunk.len()) > crate::message::MAX_DNS_MESSAGE_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DoH response exceeds DNS message limit",
            ));
        }
        response.extend_from_slice(&chunk);
        body.flow_control()
            .release_capacity(chunk.len())
            .map_err(|error| context_error("DoH flow control failed", error))?;
    }
    Ok(response)
}

async fn read_native_response(
    response: http::Response<h2::RecvStream>,
) -> io::Result<crate::DnsWireResponse> {
    if !response.status().is_success() {
        return Err(io::Error::other(DohHttpStatusError {
            status: response.status(),
        }));
    }
    let mut body = response.into_body();
    let memory = crate::OwnedDnsQueryTasks::current_wire_memory();
    let mut response = crate::wire_memory::WireBuffer::new(0, memory.as_ref())?;
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|error| context_error("DoH read failed", error))?;
        if response.len().saturating_add(chunk.len()) > crate::message::MAX_DNS_MESSAGE_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DoH response exceeds DNS message limit",
            ));
        }
        response.extend(&chunk)?;
        body.flow_control()
            .release_capacity(chunk.len())
            .map_err(|error| context_error("DoH flow control failed", error))?;
    }
    response.freeze()
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "../../tests/doh_pool/mod.rs"]
mod pool_tests;

impl Drop for DohDnsResolver {
    fn drop(&mut self) {
        self.owner.retire();
    }
}

#[derive(Debug)]
struct DohError {
    context: &'static str,
    source: Box<dyn std::error::Error + Send + Sync>,
}
impl DohError {
    fn new(context: &'static str, source: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self {
            context,
            source: Box::new(source),
        }
    }
}
impl std::fmt::Display for DohError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.context, self.source)
    }
}
impl std::error::Error for DohError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.source.as_ref())
    }
}
fn context_error(
    context: &'static str,
    source: impl std::error::Error + Send + Sync + 'static,
) -> io::Error {
    io::Error::other(DohError::new(context, source))
}

fn is_http_status_error(error: &io::Error) -> bool {
    fn walk(err: &(dyn std::error::Error + 'static)) -> bool {
        if err.is::<DohHttpStatusError>() {
            return true;
        }
        err.source().is_some_and(walk)
    }
    error.get_ref().is_some_and(|err| walk(err))
}

fn is_retryable_stale_error(
    error: &io::Error,
    state: &client::ClientState,
    egress: &zero_platform_tokio::EgressInterfaceControl,
    initial_generation: u64,
    owner: &owner::DriverOwner,
) -> bool {
    if egress.generation() != initial_generation
        || state.is_binding_revoked()
        || owner.ensure_open().is_err()
        || is_http_status_error(error)
    {
        return false;
    }
    match error.kind() {
        io::ErrorKind::TimedOut
        | io::ErrorKind::WouldBlock
        | io::ErrorKind::NotConnected
        | io::ErrorKind::Interrupted
        | io::ErrorKind::InvalidData
        | io::ErrorKind::InvalidInput
        | io::ErrorKind::PermissionDenied
        | io::ErrorKind::Unsupported => return false,
        io::ErrorKind::BrokenPipe
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::UnexpectedEof => return true,
        _ => {}
    }
    fn has_h2_error(err: &(dyn std::error::Error + 'static)) -> bool {
        if err.is::<h2::Error>() {
            return true;
        }
        err.source().is_some_and(has_h2_error)
    }
    if error.get_ref().is_some_and(|err| has_h2_error(err)) {
        return true;
    }
    let msg = error.to_string();
    msg.contains("DoH connection was retired")
        || msg.contains("DoH actual driver/native custody is no longer retained")
        || msg.contains("broken pipe")
        || msg.contains("connection reset")
        || msg.contains("unexpected eof")
}
