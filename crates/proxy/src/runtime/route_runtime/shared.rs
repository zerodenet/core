use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::protocol_registry::TcpRuntimeServices;
use crate::runtime::tcp_ingress::TcpIngressRuntime;
#[cfg(feature = "udp-runtime")]
use crate::runtime::udp_ingress::UdpIngressRuntime;
use zero_core::{Address, Session};
use zero_engine::RouteTrace;
use zero_traits::IpAddress;

#[derive(Clone)]
pub(crate) struct SharedIngressRuntimeServices {
    tcp_services: TcpRuntimeServices,
    #[cfg(feature = "udp-runtime")]
    udp_runtime: UdpIngressRuntime,
}

impl SharedIngressRuntimeServices {
    pub(super) fn with_prepared_components(&self) -> Result<Self, zero_engine::EngineError> {
        let mut shared = self.clone();
        shared.tcp_services = self.tcp_services.with_prepared_components()?;
        #[cfg(feature = "udp-runtime")]
        {
            shared.udp_runtime = UdpIngressRuntime::new(shared.tcp_services.clone());
        }
        Ok(shared)
    }
    pub(super) fn with_inbound_instance(
        mut self,
        identity: zero_core::component::ComponentInstanceId,
    ) -> Self {
        self.tcp_services = self.tcp_services.with_inbound_instance(identity);
        #[cfg(feature = "udp-runtime")]
        {
            self.udp_runtime = UdpIngressRuntime::new(self.tcp_services.clone());
        }
        self
    }
    pub(in crate::runtime) fn configuration_publication(
        &self,
    ) -> zero_engine::ConfigurationPublication {
        self.tcp_services.snapshot().configuration_publication()
    }
    #[cfg(any(feature = "raw-ip-runtime", feature = "managed-stream-runtime"))]
    pub(super) fn source_dependencies_changed(
        &self,
        owners: &crate::runtime::inbound_owners::InboundOwnerRegistry,
        input: &zero_config::InboundConfig,
    ) -> Result<bool, zero_engine::EngineError> {
        let plan = self.tcp_services.components.as_ref().map_err(|error| {
            std::io::Error::other(crate::component::instance::retained(error.clone()))
        })?;
        owners.source_dependencies_changed(input, plan)
    }

    pub(super) fn config_handle(&self) -> std::sync::Arc<zero_config::RuntimeConfig> {
        self.tcp_services.snapshot().resource_config().clone()
    }

    pub(super) fn publish_inbound_terminal(
        &self,
        tag: &str,
        terminal: &crate::runtime::inbound_owners::InboundTerminal,
    ) {
        let mut received_client_fault = false;
        for joined in terminal.client_failures() {
            received_client_fault = true;
            tracing::debug!(inbound_tag = tag, task_id = joined.id().0,
                task_class = ?joined.class(), error = ?joined.result().err(),
                "accepted client rejection retained after inbound closure");
        }
        if !received_client_fault {
            if let Some(joined) = terminal.client_failure() {
                tracing::debug!(inbound_tag = tag, task_id = joined.id().0,
                    task_class = ?joined.class(), error = ?joined.result().err(),
                    "accepted client rejection retained after inbound closure");
            }
        }
        let Some(failure) = terminal.failure() else {
            return;
        };
        for source in terminal.native_bound_failures() {
            tracing::error!(inbound_tag = tag, component = terminal.identity().component.0,
                generation = terminal.identity().generation.0, error = ?source,
                reason = "inbound_native_close_fault_physically_closed",
                "supervisor retained original native close failure after confirmed inbound closure");
        }
        for task in terminal.task_failures() {
            tracing::error!(inbound_tag = tag, component = terminal.identity().component.0,
                generation = terminal.identity().generation.0, task_id = task.id.0,
                task_class = ?task.class, error = %task.source, reason = "inbound_fault_physically_closed",
                "supervisor retained original failed inbound task after physical closure");
        }
        for binding in self.tcp_services.config().endpoint_bindings() {
            if binding.inbound_tags.iter().any(|inbound| inbound == tag) {
                self.tcp_services.engine().record_endpoint_runtime_error(
                    &binding.endpoint_id,
                    &failure.to_string(),
                    true,
                );
            }
        }
        tracing::error!(inbound_tag = tag, component = terminal.identity().component.0,
            joined_tasks = terminal.joined_tasks(), closed_io_receipts = terminal.closed_io_receipts(), error = %failure,
            reason = "inbound_fault_physically_closed", "inbound fault handed to supervisor after confirmed shutdown");
    }
    pub(super) fn for_inbound(mut self, tag: String) -> Self {
        self.tcp_services = self.tcp_services.for_inbound(tag);
        #[cfg(feature = "udp-runtime")]
        {
            self.udp_runtime = UdpIngressRuntime::new(self.tcp_services.clone());
        }
        self
    }
    pub(super) fn endpoint_admission(&self) -> zero_engine::EndpointAdmission<'_> {
        zero_engine::EndpointAdmission::from_snapshot(self.tcp_services.snapshot())
    }

    #[cfg(feature = "raw-ip-runtime")]
    pub(crate) fn tcp_services(&self) -> &TcpRuntimeServices {
        &self.tcp_services
    }

    pub(crate) fn new(tcp_services: TcpRuntimeServices) -> Self {
        Self {
            tcp_services: tcp_services.clone(),
            #[cfg(feature = "udp-runtime")]
            udp_runtime: UdpIngressRuntime::new(tcp_services),
        }
    }

    pub(super) fn tcp_runtime(
        &self,
        inbound_tag: String,
        source_addr: Option<SocketAddr>,
    ) -> TcpIngressRuntime {
        TcpIngressRuntime::new(self.tcp_services.clone(), inbound_tag, source_addr)
    }

    pub(super) fn udp_enabled(&self) -> bool {
        self.tcp_services.config().runtime.udp.enabled
    }

    pub(super) fn with_current_snapshot(&self) -> Self {
        let tcp_services = self.tcp_services.with_current_snapshot();
        Self {
            tcp_services: tcp_services.clone(),
            #[cfg(feature = "udp-runtime")]
            udp_runtime: UdpIngressRuntime::new(tcp_services),
        }
    }

    #[cfg(feature = "udp-runtime")]
    pub(super) fn udp_runtime(&self) -> UdpIngressRuntime {
        self.udp_runtime.clone()
    }
}

pub(crate) async fn route_trace_for_session(
    services: &TcpRuntimeServices,
    session: &Session,
) -> RouteTrace {
    let source_ip = session
        .source_ip
        .as_ref()
        .and_then(|address| match address {
            Address::Ipv4(bytes) => Some(IpAddr::V4(Ipv4Addr::from(*bytes))),
            Address::Ipv6(bytes) => Some(IpAddr::V6(Ipv6Addr::from(*bytes))),
            Address::Domain(_) => None,
        });
    let network = match session.network {
        zero_core::Network::Tcp => "tcp",
        zero_core::Network::Udp => "udp",
    };
    let protocol = session.sniffed_protocol.or_else(|| {
        (session.protocol != zero_core::ProtocolType::UNKNOWN).then_some(session.protocol.as_str())
    });
    let mut context = zero_engine::RouteContext::new(session.effective_route_target())
        .with_sni(session.sni.as_deref())
        .with_inbound_tag(session.inbound_tag.as_deref())
        .with_port((session.port != 0).then_some(session.port))
        .with_source_ip(source_ip)
        .with_source_port(session.source_port)
        .with_network(Some(network))
        .with_protocol(protocol)
        .with_process_name(session.process_name.as_deref())
        .with_process_path(session.process_path.as_deref())
        .with_user(
            session
                .auth
                .as_ref()
                .and_then(|auth| auth.principal_key.as_deref()),
        );
    // Route-only sniffing and transparent real-IP reverse mapping retain a
    // dial address. Never use original_target: it may be a restored Fake-IP.
    if matches!(context.address, Address::Domain(_))
        && (session.route_target.is_some() || session.direct_target.is_some())
        && context.address.as_ip_literal().is_none()
    {
        context.retained_ip = session
            .effective_direct_target()
            .as_ip_literal()
            .filter(|ip| !services.resolver().fake_ip_contains(*ip));
    }
    if let Some(remote) = session.android_tun_remote {
        let local = source_ip
            .zip(session.source_port)
            .map(|(ip, port)| SocketAddr::new(ip, port));
        let protocol = match session.network {
            zero_core::Network::Tcp => 6,
            zero_core::Network::Udp => 17,
        };
        return route_with_owner(
            services,
            context,
            |domain| services.resolver().resolve_real(domain),
            local.map(|local| (protocol, local, remote)),
        )
        .await;
    }
    route_trace_for_context(services, context).await
}

/// Read-only route facts. Diagnostic requests have no business SessionId or
/// transport acquisition; real ingress still projects its own original Session.
pub(crate) async fn route_trace_for_target(
    services: &TcpRuntimeServices,
    route_target: &Address,
    sni: Option<&str>,
    inbound_tag: Option<&str>,
) -> RouteTrace {
    route_trace_for_context(
        services,
        zero_engine::RouteContext::new(route_target)
            .with_sni(sni)
            .with_inbound_tag(inbound_tag),
    )
    .await
}

async fn route_trace_for_context(
    services: &TcpRuntimeServices,
    context: zero_engine::RouteContext<'_>,
) -> RouteTrace {
    route_with_lookup(services, context, |domain| {
        services.resolver().resolve_real(domain)
    })
    .await
}

async fn route_with_lookup<'a, F>(
    services: &TcpRuntimeServices,
    context: zero_engine::RouteContext<'a>,
    lookup: impl FnOnce(&'a str) -> F,
) -> RouteTrace
where
    F: std::future::Future<Output = std::io::Result<Vec<IpAddress>>>,
{
    route_with_owner(services, context, lookup, None).await
}

// Evaluate on demand, then replay the same pure table with the verified owner.
// No DNS, outbound selection or session effects occur in the speculative pass.
async fn route_with_owner<'a, F>(
    services: &TcpRuntimeServices,
    context: zero_engine::RouteContext<'a>,
    lookup: impl FnOnce(&'a str) -> F,
    flow: Option<(u8, SocketAddr, SocketAddr)>,
) -> RouteTrace
where
    F: std::future::Future<Output = std::io::Result<Vec<IpAddress>>>,
{
    use std::sync::atomic::{AtomicBool, Ordering};
    let engine = services.engine();
    let snapshot = services.snapshot();
    let demand = AtomicBool::new(false);
    let mut facts = if flow.is_some() {
        context.probe_android_package(&demand)
    } else {
        context
    };
    let mut evaluation = engine.evaluate_route_context_in_snapshot(snapshot, facts, &[]);
    let package;
    if demand.load(Ordering::Relaxed) {
        package = lookup_package(services, flow).await;
        facts = context.with_android_package(package.as_deref());
        evaluation = engine.evaluate_route_context_in_snapshot(snapshot, facts, &[]);
    }
    let mut trace = evaluation.trace;
    if evaluation.needs_resolution {
        if let Address::Domain(domain) = context.address {
            if let Ok(resolved) = lookup(domain).await {
                let resolved_ips = resolved_route_ips(resolved);
                if !resolved_ips.is_empty() {
                    let attempted = demand.load(Ordering::Relaxed);
                    trace = engine.route_after_lookup_in_snapshot(snapshot, facts, &resolved_ips);
                    if !attempted && demand.load(Ordering::Relaxed) {
                        let package = lookup_package(services, flow).await;
                        trace = engine.route_after_lookup_in_snapshot(
                            snapshot,
                            context.with_android_package(package.as_deref()),
                            &resolved_ips,
                        );
                    }
                }
            }
        }
    }
    trace
}

async fn lookup_package(
    services: &TcpRuntimeServices,
    flow: Option<(u8, SocketAddr, SocketAddr)>,
) -> Option<String> {
    let (protocol, local, remote) = flow?;
    let protector = services.upstream().egress_control().socket_protector()?;
    tokio::time::timeout(
        std::time::Duration::from_millis(100),
        protector.tun_package_name(protocol, local, remote),
    )
    .await
    .ok()
    .flatten()
    .filter(|name| {
        !name.is_empty()
            && name.len() <= 4096
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
    })
}

fn resolved_route_ips(addresses: impl IntoIterator<Item = IpAddress>) -> Vec<IpAddr> {
    addresses
        .into_iter()
        .map(|address| match address {
            IpAddress::V4(bytes) => IpAddr::V4(Ipv4Addr::from(bytes)),
            IpAddress::V6(bytes) => IpAddr::V6(Ipv6Addr::from(bytes)),
        })
        .collect()
}

#[cfg(test)]
#[path = "shared/tests.rs"]
mod tests;
