#[cfg(feature = "raw-ip-runtime")]
use std::net::IpAddr;
use std::net::SocketAddr;

use crate::runtime::tcp_ingress::TcpIngressRuntime;
#[cfg(feature = "udp-runtime")]
use crate::runtime::udp_ingress::UdpIngressRuntime;

use super::super::SharedIngressRuntimeServices;

#[derive(Clone)]
pub(crate) struct InboundRouteRuntime {
    pub(in crate::runtime) resources:
        Option<std::sync::Weak<dyn zero_platform_tokio::contract::component::ResourceAccess>>,
    #[cfg(feature = "managed-datagram-runtime")]
    pub(in crate::runtime) continuity:
        Option<std::sync::Arc<super::source::DatagramContinuityHost>>,
    accepted_tasks: Option<zero_platform_tokio::AcceptedTasks>,
    #[cfg(all(
        test,
        feature = "managed-stream-runtime",
        feature = "managed-datagram-runtime"
    ))]
    pub(in crate::runtime) accepted_observer:
        Option<std::sync::Weak<crate::runtime::inbound_owners::Acquisition>>,
    #[cfg(feature = "managed-stream-runtime")]
    pub(in crate::runtime) service_sniffing: Option<crate::runtime::sniff::SniffingPolicy>,
    pub(super) connection: Option<zero_platform_tokio::contract::context::InboundConnectionFacts>,
    pub(super) tcp_runtime: TcpIngressRuntime,
    #[cfg(feature = "managed-datagram-runtime")]
    pub(super) peer_datagram: Option<super::source::PeerExecution>,
    #[cfg(feature = "udp-runtime")]
    pub(super) udp_runtime: UdpIngressRuntime,
}

impl InboundRouteRuntime {
    #[cfg(feature = "managed-stream-runtime")]
    pub(in crate::runtime) fn with_service_continuity(
        mut self,
        host: std::sync::Arc<super::source::DatagramContinuityHost>,
    ) -> Self {
        self.continuity = Some(host);
        self
    }
    #[cfg(feature = "managed-stream-runtime")]
    pub(in crate::runtime) fn with_service_sniffing(
        mut self,
        policy: Option<crate::runtime::sniff::SniffingPolicy>,
    ) -> Self {
        self.service_sniffing = policy;
        self
    }
    pub(super) fn effective_sniffing_policy(
        &self,
    ) -> Option<crate::runtime::sniff::SniffingPolicy> {
        #[cfg(feature = "managed-stream-runtime")]
        if let Some(policy) = self.service_sniffing.as_ref() {
            return Some(policy.clone());
        }
        let tag = self.tcp_runtime.inbound_tag();
        self.tcp_runtime
            .runtime_services()
            .config()
            .inbounds
            .iter()
            .find(|inbound| inbound.tag == tag && inbound.sniff)
            .map(|inbound| {
                crate::runtime::sniff::SniffingPolicy::for_inbound(
                    inbound.sniff_override_destination,
                )
            })
    }
    #[cfg(feature = "managed-stream-runtime")]
    pub(in crate::runtime) fn with_service_instance(
        mut self,
        identity: zero_core::component::ComponentInstanceId,
    ) -> Self {
        self.tcp_runtime = self.tcp_runtime.with_service_instance(identity);
        #[cfg(feature = "udp-runtime")]
        {
            self.udp_runtime = crate::runtime::udp_ingress::UdpIngressRuntime::new(
                self.tcp_runtime.runtime_services(),
            );
        }
        self
    }
    /// Installed only at the original accepted handler's first poll. This keeps
    /// task registration authority separate from the outbound caller identity.
    pub(in crate::runtime) fn with_accepted_tasks(
        mut self,
        tasks: zero_platform_tokio::AcceptedTasks,
    ) -> Result<Self, zero_platform_tokio::contract::ChannelError> {
        let caller = tasks.caller()?;
        self.tcp_runtime = self.tcp_runtime.with_accepted_caller(caller);
        self.accepted_tasks = Some(tasks);
        Ok(self)
    }
    pub(in crate::runtime) fn accepted_tasks(&self) -> Option<zero_platform_tokio::AcceptedTasks> {
        self.accepted_tasks.clone()
    }

    #[cfg(test)]
    pub(crate) fn accepted_caller(&self) -> Option<zero_platform_tokio::AcceptedCaller> {
        self.tcp_runtime.accepted_caller()
    }
    #[cfg(feature = "raw-ip-runtime")]
    pub(crate) fn with_caller_native(
        mut self,
        registration: crate::runtime::inbound_operation::raw_ip::native_obligations::NativeRegistration,
    ) -> Self {
        self.tcp_runtime = self.tcp_runtime.with_caller_native(registration);
        self
    }
    pub(crate) fn new(
        shared: SharedIngressRuntimeServices,
        inbound_tag: String,
        source_addr: Option<SocketAddr>,
    ) -> Self {
        let shared = shared.with_current_snapshot();
        let tcp_runtime = shared.tcp_runtime(inbound_tag, source_addr);
        Self {
            resources: None,
            #[cfg(feature = "managed-datagram-runtime")]
            continuity: None,
            accepted_tasks: None,
            #[cfg(all(
                test,
                feature = "managed-stream-runtime",
                feature = "managed-datagram-runtime"
            ))]
            accepted_observer: None,
            #[cfg(feature = "managed-stream-runtime")]
            service_sniffing: None,
            connection: None,
            #[cfg(feature = "managed-datagram-runtime")]
            peer_datagram: None,
            #[cfg(feature = "udp-runtime")]
            udp_runtime: shared.udp_runtime(),
            tcp_runtime,
        }
    }
}

#[derive(Clone)]
pub(crate) struct InboundRouteRuntimeFactory {
    pub(in crate::runtime) resources:
        Option<std::sync::Weak<dyn zero_platform_tokio::contract::component::ResourceAccess>>,
    #[cfg(feature = "managed-datagram-runtime")]
    pub(in crate::runtime) continuity:
        Option<std::sync::Arc<super::source::DatagramContinuityHost>>,
    pub(super) shared: SharedIngressRuntimeServices,
    pub(super) inbound_tag: String,
    #[cfg(feature = "raw-ip-runtime")]
    ip_routes: std::sync::Arc<std::sync::Mutex<zero_engine::IpRouteCache>>,
}

impl InboundRouteRuntimeFactory {
    pub(crate) fn with_inbound_instance(
        mut self,
        identity: zero_core::component::ComponentInstanceId,
    ) -> Self {
        self.shared = self.shared.with_inbound_instance(identity);
        self
    }
    pub(crate) fn new(shared: SharedIngressRuntimeServices, inbound_tag: String) -> Self {
        Self {
            resources: None,
            #[cfg(feature = "managed-datagram-runtime")]
            continuity: None,
            shared: shared.for_inbound(inbound_tag.clone()),
            inbound_tag,
            #[cfg(feature = "raw-ip-runtime")]
            ip_routes: Default::default(),
        }
    }

    #[cfg(feature = "raw-ip-runtime")]
    pub(crate) fn packet_route_target(
        &self,
        destination: IpAddr,
        protocol: Option<u8>,
    ) -> crate::inventory::PacketRouteTarget {
        // Packet classification only needs the live engine snapshot. Rebuilding
        // TCP/UDP execution services also prepares component plans, even though
        // none of those execution owners are consumed by this lookup.
        let services = self.shared.tcp_services();
        if services.ensure_configuration_committed().is_err() {
            return crate::inventory::PacketRouteTarget::Block;
        }
        if services.resolver().fake_ip_contains(destination) {
            // A synthetic DNS address is a logical target, never a native
            // packet destination. Restore it in the existing session path
            // before the engine chooses a rule and its outbound route mode.
            // Missing mappings retain that path's explicit failure handling.
            return match protocol {
                Some(zero_stack::packet::IPPROTO_TCP | zero_stack::packet::IPPROTO_UDP) => {
                    crate::inventory::PacketRouteTarget::Flow
                }
                _ => crate::inventory::PacketRouteTarget::Unsupported,
            };
        }
        let engine = services.engine();
        let snapshot = engine.runtime_snapshot();
        if snapshot.requires_flow_context()
            && matches!(
                protocol,
                Some(zero_stack::packet::IPPROTO_TCP | zero_stack::packet::IPPROTO_UDP)
            )
        {
            // Rules depend on L4/session/process/MAC/SNI facts unavailable to
            // destination-IP-only packet routing; defer TCP/UDP to Flow mode.
            return crate::inventory::PacketRouteTarget::Flow;
        }
        let trace = engine
            .evaluate_ip_route_cached_in_snapshot(
                &snapshot,
                destination,
                Some(&self.inbound_tag),
                &mut self
                    .ip_routes
                    .lock()
                    .unwrap_or_else(|error| error.into_inner()),
            )
            .trace;
        // Group scheduling, endpoint admission and executable capability
        // preparation remain live on every packet; a Flow pin is not a bypass.
        let Ok((resolved, _)) =
            engine.resolve_route_decision_in_snapshot(&snapshot, trace.decision)
        else {
            return crate::inventory::PacketRouteTarget::Unsupported;
        };
        let plan = services
            .protocols()
            .current_components(snapshot.resource_config());
        services.protocols().prepare_packet_route_target_admitted(
            snapshot.config(),
            resolved,
            protocol,
            trace.route_mode,
            &zero_engine::EndpointAdmission::from_snapshot(&snapshot),
            plan.as_deref(),
        )
    }

    #[cfg(feature = "raw-ip-runtime")]
    pub(crate) fn datagram_egress(&self) -> zero_platform_tokio::EgressInterfaceControl {
        self.shared.tcp_services().upstream().egress_control()
    }

    #[cfg(feature = "raw-ip-runtime")]
    pub(crate) fn icmp_egress(
        &self,
        destination: IpAddr,
    ) -> std::io::Result<Option<zero_platform_tokio::EgressInterface>> {
        self.shared
            .tcp_services()
            .upstream()
            .select_egress_for_ip(destination)
    }
}
