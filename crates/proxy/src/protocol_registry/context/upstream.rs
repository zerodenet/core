#[cfg(all(test, feature = "udp-runtime"))]
#[path = "upstream/tests/legacy_datagram.rs"]
mod datagram;
#[cfg(test)]
#[path = "upstream/tests/legacy_root.rs"]
mod legacy_root;
pub(crate) mod packet_target;
#[cfg(test)]
use std::net::SocketAddr;
use std::sync::Arc;

use zero_dns::DnsSystem;
#[cfg(test)]
use zero_platform_tokio::contract::dns::{DnsQueryContext, DnsQueryRole, DnsRequest};
use zero_platform_tokio::contract::{dns::DnsService, ChannelError, Reason};
use zero_traits::IpAddress;

use crate::transport::DirectConnector;
#[cfg(feature = "tls-ech-runtime")]
mod ech;
#[cfg(feature = "tls-ech-runtime")]
use ech::RuntimeEchResolver;

/// Narrow network service exposed to protocol-owned connect/handshake code.
/// It deliberately carries no engine, configuration, health, or accounting registry
/// access. Optional prepared I/O observers only receive boundary facts.
#[derive(Clone)]
pub(crate) struct UpstreamConnectServices {
    #[cfg(feature = "raw-ip-runtime")]
    dns_wire: Option<zero_traits::packet_metadata::PacketMetadataCandidateIssuer>,
    pub(super) resolver: Arc<DnsSystem>,
    observer: Option<Arc<dyn zero_traits::IoObserver>>,
    dial_trace: Option<crate::transport::establishment::DialTrace>,
    pub(super) connector: DirectConnector,
    pub(super) egress_interface: zero_platform_tokio::EgressInterfaceControl,
    happy_eyeballs_delay: Option<std::time::Duration>,
    #[cfg(feature = "tls-ech-runtime")]
    ech_resolver: Arc<std::sync::OnceLock<Arc<dyn zero_transport::tls::ech::EchConfigResolver>>>,
}

impl UpstreamConnectServices {
    pub(crate) fn resolution_call(&self) -> zero_dns::DnsResolutionCall {
        self.resolver.resolution_call()
    }
    pub(crate) fn native_node_dns(&self) -> Arc<dyn DnsService> {
        self.resolver.native_node_service()
    }
    pub(crate) fn dns_generation(&self) -> zero_platform_tokio::contract::dns::DnsGeneration {
        self.resolver.generation()
    }
    pub(crate) fn network_generation(&self) -> u64 {
        self.egress_interface.generation()
    }
    pub(crate) fn network_updates(&self) -> tokio::sync::watch::Receiver<u64> {
        self.egress_interface.subscribe_generation()
    }
    pub(crate) async fn connect_direct_using<D: crate::transport::CandidateOpener>(
        &self,
        session: &zero_core::Session,
        policy: &zero_traits::DialPolicy,
        opener: &D,
    ) -> Result<
        crate::transport::DirectTcpConnection<D::Socket>,
        crate::transport::DirectTcpConnectFailure,
    > {
        self.connector
            .connect_using_with_delay(
                session,
                &self.resolver,
                &self.egress_interface,
                policy,
                self.happy_eyeballs_delay,
                opener,
            )
            .await
    }

    pub(crate) fn with_dial_trace(
        mut self,
        trace: crate::transport::establishment::DialTrace,
    ) -> Self {
        self.dial_trace = Some(trace);
        self
    }
    pub(crate) fn with_observer(
        mut self,
        observer: Option<Arc<dyn zero_traits::IoObserver>>,
    ) -> Self {
        self.observer = observer;
        self
    }
    pub(crate) fn observer(&self) -> Option<Arc<dyn zero_traits::IoObserver>> {
        self.observer.clone()
    }

    #[cfg(feature = "raw-ip-runtime")]
    pub(crate) fn select_egress_for_ip(
        &self,
        destination: std::net::IpAddr,
    ) -> std::io::Result<Option<zero_platform_tokio::EgressInterface>> {
        let selection = self
            .egress_interface
            .select_for_peer(std::net::SocketAddr::new(destination, 0));
        selection.ensure_connectable()?;
        Ok(selection.interface().cloned())
    }

    pub(super) fn new(
        resolver: Arc<DnsSystem>,
        connector: DirectConnector,
        egress_interface: zero_platform_tokio::EgressInterfaceControl,
        happy_eyeballs_delay: Option<std::time::Duration>,
    ) -> Self {
        #[cfg(feature = "tls-ech-runtime")]
        let ech_resolver = Arc::new(std::sync::OnceLock::new());
        Self {
            #[cfg(feature = "raw-ip-runtime")]
            dns_wire: None,
            resolver,
            observer: None,
            dial_trace: None,
            connector,
            egress_interface,
            happy_eyeballs_delay,
            #[cfg(feature = "tls-ech-runtime")]
            ech_resolver,
        }
    }

    pub(super) fn set_happy_eyeballs_delay(&mut self, delay: Option<std::time::Duration>) {
        self.happy_eyeballs_delay = delay;
    }

    pub(crate) async fn connect_inbound_target_using<D: crate::transport::CandidateOpener>(
        &self,
        server: &str,
        port: u16,
        opener: &D,
    ) -> Result<D::Socket, zero_transport::RuntimeError> {
        self.connector
            .connect_host_using_with_delay(
                server,
                port,
                self.resolver.as_ref(),
                &self.egress_interface,
                None,
                self.happy_eyeballs_delay,
                opener,
            )
            .await
    }

    #[cfg(test)]
    pub(crate) async fn connect_upstream_owned(
        &self,
        server: String,
        port: u16,
    ) -> Result<zero_platform_tokio::TokioSocket, zero_transport::RuntimeError> {
        self.connector
            .connect_host(
                &server,
                port,
                self.resolver.as_ref(),
                &self.egress_interface,
                self.dial_trace.as_ref(),
            )
            .await
            .map(|socket| socket.with_observer(self.observer.clone()))
            .inspect_err(|_| {
                if let Some(observer) = &self.observer {
                    observer.error();
                }
            })
    }

    #[cfg(test)]
    pub(crate) fn outbound_datagram_socket_factory(
        &self,
    ) -> zero_transport::OutboundDatagramSocketFactory {
        zero_transport::OutboundDatagramSocketFactory::new(self.egress_interface.clone())
            .with_observer(self.observer.clone())
            .with_host_resolver(Arc::new(NodeHostResolver {
                resolver: self.resolver.clone(),
            }))
    }

    pub(crate) fn egress_control(&self) -> zero_platform_tokio::EgressInterfaceControl {
        self.egress_interface.clone()
    }

    #[cfg(feature = "peer-raw-ip-runtime")]
    pub(crate) fn egress_generation(&self) -> u64 {
        self.egress_interface.generation()
    }

    #[cfg(feature = "raw-ip-runtime")]
    pub(crate) fn with_dns_wire_candidate(
        mut self,
        issuer: zero_traits::packet_metadata::PacketMetadataCandidateIssuer,
    ) -> Self {
        self.dns_wire = Some(issuer);
        self
    }
    #[cfg(feature = "peer-raw-ip-runtime")]
    pub(crate) async fn resolve_node_address(
        &self,
        address: &zero_core::Address,
        port: u16,
        error_message: &'static str,
    ) -> Result<std::net::SocketAddr, zero_engine::EngineError> {
        // Literal endpoints and already-resolved device recipes need no
        // Node provider or candidate source. Prepare only at this real DNS call.
        let allocation = if matches!(address, zero_core::Address::Domain(_)) {
            self.dns_wire
                .as_ref()
                .map(|issuer| self.resolver.prepare_node_wire_allocation(issuer))
                .transpose()?
                .flatten()
        } else {
            None
        };
        let resolution = self.connector.resolve_node_address(
            address,
            port,
            self.resolver.as_ref(),
            error_message,
        );
        match allocation {
            Some(allocation) => allocation.with_memory(resolution).await,
            None => resolution.await,
        }
        .map_err(Into::into)
    }

    #[cfg(feature = "tls-ech-runtime")]
    pub(crate) fn ech_resolver(&self) -> Arc<dyn zero_transport::tls::ech::EchConfigResolver> {
        self.ech_resolver
            .get_or_init(|| {
                Arc::new(RuntimeEchResolver::new(
                    self.resolver.clone(),
                    self.egress_interface.clone(),
                ))
            })
            .clone()
    }
    #[cfg(feature = "tls-ech-runtime")]
    pub(crate) fn with_original_ech_owner(
        mut self,
        owner: Arc<std::sync::OnceLock<Arc<dyn zero_transport::tls::ech::EchConfigResolver>>>,
    ) -> Self {
        self.ech_resolver = owner;
        self
    }
}

#[cfg(test)]
struct NodeHostResolver {
    resolver: Arc<dyn DnsService>,
}
#[cfg(test)]
impl std::fmt::Debug for NodeHostResolver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NodeHostResolver")
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
impl zero_transport::OutboundHostResolver for NodeHostResolver {
    fn resolve(&self, host: String, port: u16) -> zero_transport::OutboundHostResolveFuture {
        let resolver = self.resolver.clone();
        Box::pin(async move {
            resolver
                .resolve(
                    DnsRequest::new(host, DnsQueryRole::Node),
                    DnsQueryContext::default(),
                )
                .await
                .map(|answer| {
                    answer
                        .addresses
                        .into_iter()
                        .map(|address| SocketAddr::new(ip_address_to_std(address), port))
                        .collect()
                })
                .map_err(dns_error)
        })
    }
}

#[derive(Debug)]
#[cfg(test)]
struct LegacyDnsError(ChannelError);
#[cfg(test)]
impl std::fmt::Display for LegacyDnsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match std::error::Error::source(&self.0) {
            Some(source) => std::fmt::Display::fmt(source, f),
            None => std::fmt::Display::fmt(&self.0, f),
        }
    }
}
#[cfg(test)]
impl std::error::Error for LegacyDnsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}
#[cfg(test)]
fn dns_error(error: ChannelError) -> std::io::Error {
    let kind = match error.reason {
        Reason::Timeout => std::io::ErrorKind::TimedOut,
        Reason::Cancelled => std::io::ErrorKind::Interrupted,
        Reason::StalePlan | Reason::Revoked => std::io::ErrorKind::NotConnected,
        Reason::InvalidConfig => std::io::ErrorKind::InvalidInput,
        _ => std::error::Error::source(&error)
            .and_then(|source| source.downcast_ref::<std::io::Error>())
            .map(std::io::Error::kind)
            .unwrap_or(std::io::ErrorKind::Other),
    };
    std::io::Error::new(kind, LegacyDnsError(error))
}

fn ip_address_to_std(address: IpAddress) -> std::net::IpAddr {
    match address {
        IpAddress::V4(octets) => std::net::IpAddr::V4(std::net::Ipv4Addr::from(octets)),
        IpAddress::V6(octets) => std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets)),
    }
}
