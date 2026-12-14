use std::io;
use std::net::{IpAddr, SocketAddr};

use zero_dns::DnsSystem;
use zero_platform_tokio::EgressInterfaceControl;
#[cfg(test)]
use zero_platform_tokio::TokioSocket;
use zero_transport::RuntimeError;

use super::{log_dial_failure, socket_addr_from_ip, DirectConnector};
use crate::transport::establishment::{DialObservation, DialTrace};
use crate::transport::failure::{attributed_error, is_local_network_error, TransportFailureOrigin};

impl DirectConnector {
    /// Keep DNS and local socket failures distinguishable from node failures.
    #[cfg(test)]
    pub(crate) async fn connect_host(
        &self,
        host: &str,
        port: u16,
        resolver: &DnsSystem,
        egress: &EgressInterfaceControl,
        trace: Option<&DialTrace>,
    ) -> Result<TokioSocket, RuntimeError> {
        self.connect_host_using_with_delay(
            host,
            port,
            resolver,
            egress,
            trace,
            Some(zero_platform_tokio::dial::DEFAULT_CONNECTION_ATTEMPT_DELAY),
            &super::super::direct_dial::candidate::LegacyCandidateOpener,
        )
        .await
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn connect_host_using_with_delay<D: crate::transport::CandidateOpener>(
        &self,
        host: &str,
        port: u16,
        resolver: &DnsSystem,
        egress: &EgressInterfaceControl,
        trace: Option<&DialTrace>,
        candidate_delay: Option<std::time::Duration>,
        opener: &D,
    ) -> Result<D::Socket, RuntimeError> {
        if port == 0 {
            return Err(zero_core::Error::Config("target port is required").into());
        }
        let candidates = match host.parse::<IpAddr>() {
            Ok(address) => vec![SocketAddr::new(address, port)],
            Err(_) => resolver
                .resolve_node(host)
                .await
                .map_err(|error| {
                    record_resolution_failure(trace);
                    attributed_error(
                        TransportFailureOrigin::NameResolution,
                        "failed to resolve upstream target",
                        error,
                    )
                })?
                .into_iter()
                .map(|address| socket_addr_from_ip(address, port))
                .collect(),
        };
        if candidates.is_empty() {
            record_resolution_failure(trace);
            return Err(attributed_error(
                TransportFailureOrigin::NameResolution,
                "failed to resolve upstream target",
                io::Error::new(io::ErrorKind::NotFound, "target resolved to no addresses"),
            )
            .into());
        }
        super::super::direct_dial::dial_tcp_candidates_with_delay(
            candidates,
            egress,
            &zero_traits::DialPolicy::default(),
            candidate_delay,
            opener,
        )
        .await
        .map(|success| {
            if let Some(trace) = trace {
                trace.record(DialObservation {
                    stage: "connected",
                    remote: Some(success.remote),
                    local: success.local_addr,
                    candidates: success.resolved_candidates,
                    attempts: success.attempts.iter().map(Into::into).collect(),
                    os_error: None,
                });
            }
            success.socket
        })
        .map_err(|failure| {
            if let Some(trace) = trace {
                trace.record(DialObservation {
                    stage: failure.stage,
                    remote: matches!(
                        failure.stage,
                        "connect_socket" | "connect_timeout" | "configure_socket"
                    )
                    .then_some(failure.remote),
                    local: failure.local_addr,
                    candidates: failure.resolved_candidates.clone(),
                    attempts: failure.attempts.iter().map(Into::into).collect(),
                    os_error: failure.error.raw_os_error(),
                });
            }
            log_dial_failure("upstream", &failure);
            let origin = if matches!(
                failure.stage,
                "select_egress" | "bind_interface" | "create_socket" | "configure_socket"
            ) || is_local_network_error(&failure.error)
            {
                TransportFailureOrigin::LocalNetwork
            } else {
                TransportFailureOrigin::Upstream
            };
            attributed_error(origin, failure.stage, failure.error).into()
        })
    }
}

fn record_resolution_failure(trace: Option<&DialTrace>) {
    if let Some(trace) = trace {
        trace.record(DialObservation {
            stage: "resolve_node",
            remote: None,
            local: None,
            candidates: Vec::new(),
            attempts: Vec::new(),
            os_error: None,
        });
    }
}
