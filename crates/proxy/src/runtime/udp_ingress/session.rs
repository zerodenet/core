use zero_core::{Address, Session};
use zero_engine::{EngineError, SessionHandle};
use zero_traits::DnsResolver;

use super::model::UdpIngressRuntime;
use crate::runtime::tcp_ingress::apply_kernel_rate_limits_from_config;

impl UdpIngressRuntime {
    pub(crate) async fn resolve_local_dns(&self, domain: &str) {
        if self.tcp_services.ensure_configuration_committed().is_ok() {
            let _ = self.tcp_services.resolver().resolve(domain).await;
        }
    }

    #[cfg(test)]
    pub(crate) async fn prepare_udp_session(
        &self,
        session: &mut Session,
        inbound_tag: &str,
    ) -> Result<crate::component::business_demand::AdmittedBusinessDemand, EngineError> {
        let mut uncached = None;
        self.prepare_udp_session_with_cached_process(session, inbound_tag, &mut uncached)
            .await
    }

    pub(crate) async fn prepare_udp_session_with_cached_process(
        &self,
        session: &mut Session,
        inbound_tag: &str,
        cached_process: &mut Option<(
            std::net::SocketAddr,
            Option<zero_platform_tokio::LocalProcessInfo>,
        )>,
    ) -> Result<crate::component::business_demand::AdmittedBusinessDemand, EngineError> {
        #[cfg(feature = "raw-ip-runtime")]
        let phase = self
            .native()
            .map(|caller| caller.begin_session_admission())
            .transpose()
            .map_err(std::io::Error::other)?;
        self.tcp_services.ensure_configuration_committed()?;
        if session.inbound_local.is_none() {
            session.inbound_local = self.local_addr.map(|addr| {
                (
                    match addr.ip() {
                        std::net::IpAddr::V4(ip) => Address::Ipv4(ip.octets()),
                        std::net::IpAddr::V6(ip) => Address::Ipv6(ip.octets()),
                    },
                    addr.port(),
                )
            });
        }
        if session.source_ip.is_none() {
            if let Some(source_addr) = self.source_addr {
                session.source_ip = Some(match source_addr.ip() {
                    std::net::IpAddr::V4(ip) => zero_core::Address::Ipv4(ip.octets()),
                    std::net::IpAddr::V6(ip) => zero_core::Address::Ipv6(ip.octets()),
                });
                session.source_port = Some(source_addr.port());
            }
        }
        if session.source_mac.is_none() && self.tcp_services.snapshot().requires_source_mac() {
            if let Some(source_addr) = self.source_addr {
                session.source_mac = zero_platform_tokio::lookup_neighbor_mac(source_addr.ip());
            }
        }
        if session.process_id.is_none() {
            if let Some(source_addr) = self.source_addr {
                let info = match cached_process {
                    Some((cached_addr, cached_info)) if *cached_addr == source_addr => {
                        cached_info.clone()
                    }
                    _ => {
                        let resolved = self.lookup_local_process(source_addr).await?;
                        *cached_process = Some((source_addr, resolved.clone()));
                        resolved
                    }
                };
                if let Some(info) = info {
                    session.process_id = Some(info.pid);
                    session.process_uid = info.uid;
                    session.process_name = info.name;
                    session.process_path = info.path;
                }
            }
        }
        apply_kernel_rate_limits_from_config(self.tcp_services.config(), session, inbound_tag);
        let engine = self.tcp_services.engine();
        let admission = engine.prepare_session_admitted(session, inbound_tag)?;
        let admitted = crate::component::business_demand::AdmittedBusinessDemand::new(
            engine,
            zero_core::component::SessionId(session.id),
            admission,
        )?;
        #[cfg(feature = "raw-ip-runtime")]
        if let Some(phase) = phase {
            phase.admitted();
        }
        Ok(admitted)
    }

    pub(crate) fn track_session(&self, session_id: u64) -> SessionHandle {
        self.tcp_services.engine().track_session(session_id)
    }

    pub(crate) fn traffic_rate_limiters(
        &self,
        session: &Session,
    ) -> crate::runtime::principal_rate_limit::TrafficRateLimiters {
        self.tcp_services.traffic_rate_limiters(session)
    }

    pub(crate) async fn resolve_fake_ip_target(
        &self,
        session: &mut Session,
    ) -> Result<(), EngineError> {
        self.tcp_services.ensure_configuration_committed()?;
        crate::runtime::target::resolve_dns_target(self.tcp_services.resolver(), session).await
    }
}
