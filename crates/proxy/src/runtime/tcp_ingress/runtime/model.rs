use std::net::SocketAddr;
use std::time::Duration;

use crate::protocol_registry::TcpRuntimeServices;

#[derive(Clone)]
pub(crate) struct TcpIngressRuntime {
    pub(super) services: TcpRuntimeServices,
    pub(super) inbound_tag: String,
    pub(super) source_addr: Option<SocketAddr>,
    pub(super) local_addr: Option<SocketAddr>,
    caller_accepted: Option<zero_platform_tokio::AcceptedCaller>,
    #[cfg(feature = "raw-ip-runtime")]
    caller_native:
        Option<crate::runtime::inbound_operation::raw_ip::native_obligations::NativeRegistration>,
}

impl TcpIngressRuntime {
    #[cfg(feature = "managed-stream-runtime")]
    pub(in crate::runtime) fn with_service_instance(
        mut self,
        identity: zero_core::component::ComponentInstanceId,
    ) -> Self {
        self.services = self.services.with_inbound_instance(identity);
        self
    }
    pub(crate) fn new(
        services: TcpRuntimeServices,
        inbound_tag: String,
        source_addr: Option<SocketAddr>,
    ) -> Self {
        Self {
            services: services.for_inbound(inbound_tag.clone()),
            inbound_tag,
            source_addr,
            local_addr: None,
            caller_accepted: None,
            #[cfg(feature = "raw-ip-runtime")]
            caller_native: None,
        }
    }

    pub(crate) fn with_accepted_caller(
        mut self,
        caller: zero_platform_tokio::AcceptedCaller,
    ) -> Self {
        self.caller_accepted = Some(caller);
        self
    }
    pub(crate) fn accepted_caller(&self) -> Option<zero_platform_tokio::AcceptedCaller> {
        self.caller_accepted.clone()
    }
    #[cfg(feature = "raw-ip-runtime")]
    pub(crate) fn with_caller_native(
        mut self,
        registration: crate::runtime::inbound_operation::raw_ip::native_obligations::NativeRegistration,
    ) -> Self {
        self.caller_native = Some(registration);
        self
    }
    #[cfg(feature = "raw-ip-runtime")]
    pub(crate) fn caller_native(
        &self,
    ) -> Option<crate::runtime::inbound_operation::raw_ip::native_obligations::NativeRegistration>
    {
        self.caller_native.clone()
    }
    #[cfg(any(test, feature = "raw-ip-runtime"))]
    pub(crate) fn inbound_tag(&self) -> &str {
        &self.inbound_tag
    }

    pub(crate) fn with_source_addr(mut self, source: Option<SocketAddr>) -> Self {
        self.source_addr = source;
        self
    }

    pub(crate) fn with_local_addr(mut self, local: Option<SocketAddr>) -> Self {
        self.local_addr = local;
        self
    }
    pub(crate) fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }
    pub(crate) fn source_addr(&self) -> Option<SocketAddr> {
        self.source_addr
    }

    pub(crate) fn acquire_principal_device(
        &self,
        auth: Option<&zero_core::SessionAuth>,
    ) -> Result<Option<zero_engine::PrincipalDeviceRegistration>, zero_engine::EngineError> {
        let source_ip = self.source_addr.map(|addr| match addr.ip() {
            std::net::IpAddr::V4(ip) => zero_core::Address::Ipv4(ip.octets()),
            std::net::IpAddr::V6(ip) => zero_core::Address::Ipv6(ip.octets()),
        });
        self.services
            .engine()
            .acquire_principal_device(auth, source_ip.as_ref())
    }

    pub(crate) fn runtime_services(&self) -> TcpRuntimeServices {
        self.services.clone()
    }
    #[cfg(any(test, feature = "managed-stream-runtime", feature = "raw-ip-runtime"))]
    pub(crate) fn resolver(&self) -> &zero_dns::DnsSystem {
        self.services.resolver()
    }

    pub(crate) fn idle_timeout(&self) -> Duration {
        Duration::from_secs(
            self.services
                .config()
                .inbounds
                .iter()
                .find(|i| i.tag == self.inbound_tag)
                .and_then(|i| i.idle_timeout_secs)
                .unwrap_or(300),
        )
    }
}
