use std::net::SocketAddr;
use std::sync::Arc;

use zero_core::{Error, Session};
use zero_dns::DnsSystem;
use zero_engine::FlowNetworkObservation;
use zero_platform_tokio::{EgressInterfaceControl, TokioSocket};

#[cfg(test)]
use super::direct_dial::candidate::LegacyCandidateOpener;
use super::direct_dial::{
    dial_tcp_candidates_with_delay, dial_tcp_fallback_with_delay, CandidateOpener, TcpDialFailure,
};
use candidates::{refresh_recovered_ipv4_candidates, RecoveredDirectCandidateRefresh};
use observation::{
    dial_failure_error, direct_network_observation, fallback_observation,
    log_address_family_fallback_result, log_dial_failure, DirectNetworkDialObservation,
};
use resolve::{direct_resolution_target, socket_addr_from_ip};

pub(super) mod candidates;
mod host;
mod observation;
mod policy;
mod resolve;
mod staged;

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct DirectConnector;

pub(crate) struct DirectTcpConnection<S = TokioSocket> {
    pub(crate) socket: S,
    pub(crate) remote: SocketAddr,
    pub(crate) local: Option<SocketAddr>,
    pub(crate) network: FlowNetworkObservation,
}

pub(crate) struct DirectTcpConnectFailure {
    pub(crate) stage: &'static str,
    pub(crate) error: Error,
    pub(crate) network: Box<FlowNetworkObservation>,
    /// Preserve the native source for standard channels while the legacy
    /// compatibility result retains its existing coarse Core error.
    pub(crate) source: Option<std::io::Error>,
}

#[derive(Debug, Clone)]
pub(crate) struct DirectTargetResolution {
    pub(crate) candidates: Vec<SocketAddr>,
    #[cfg(any(test, feature = "udp-runtime"))]
    udp_original_candidate: Option<SocketAddr>,
    recovered_candidate_refresh: Option<RecoveredDirectCandidateRefresh>,
    address_family_policy: &'static str,
    dial_policy: zero_traits::DialPolicy,
    fallback: Option<DirectAddressFamilyFallback>,
}

#[cfg(any(test, feature = "udp-runtime"))]
impl DirectTargetResolution {
    /// Keep connectionless transparent traffic on the client-selected
    /// endpoint. DNS-enriched alternatives exist so TCP can recover from a
    /// failed connect, but UDP has no equivalent failure signal that makes an
    /// automatic destination change safe.
    pub(crate) fn udp_candidates(&self) -> &[SocketAddr] {
        self.udp_original_candidate
            .as_ref()
            .map(std::slice::from_ref)
            .unwrap_or(&self.candidates)
    }
}

#[derive(Debug, Clone)]
struct DirectAddressFamilyFallback {
    trigger_egress_generation: u64,
    unavailable_reason: Option<String>,
    original_target: SocketAddr,
    domain: String,
    host_source: &'static str,
    reason: &'static str,
    preserve_original_ipv6: bool,
}

impl DirectConnector {
    pub(crate) fn validate(&self, session: &Session) -> Result<(), Error> {
        if session.port == 0 {
            return Err(Error::Config("target port is required"));
        }

        Ok(())
    }

    #[cfg(test)]
    pub(crate) async fn connect(
        &self,
        session: &Session,
        resolver: &Arc<DnsSystem>,
        egress: &EgressInterfaceControl,
    ) -> Result<DirectTcpConnection, DirectTcpConnectFailure> {
        self.connect_with_policy(
            session,
            resolver,
            egress,
            &zero_traits::DialPolicy::default(),
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn connect_with_policy(
        &self,
        session: &Session,
        resolver: &Arc<DnsSystem>,
        egress: &EgressInterfaceControl,
        policy: &zero_traits::DialPolicy,
    ) -> Result<DirectTcpConnection, DirectTcpConnectFailure> {
        self.connect_using(session, resolver, egress, policy, &LegacyCandidateOpener)
            .await
    }

    #[cfg(test)]
    pub(crate) async fn connect_using<D: CandidateOpener>(
        &self,
        session: &Session,
        resolver: &Arc<DnsSystem>,
        egress: &EgressInterfaceControl,
        policy: &zero_traits::DialPolicy,
        opener: &D,
    ) -> Result<DirectTcpConnection<D::Socket>, DirectTcpConnectFailure> {
        self.connect_using_with_delay(
            session,
            resolver,
            egress,
            policy,
            Some(zero_platform_tokio::dial::DEFAULT_CONNECTION_ATTEMPT_DELAY),
            opener,
        )
        .await
    }

    pub(crate) async fn connect_using_with_delay<D: CandidateOpener>(
        &self,
        session: &Session,
        resolver: &Arc<DnsSystem>,
        egress: &EgressInterfaceControl,
        policy: &zero_traits::DialPolicy,
        candidate_delay: Option<std::time::Duration>,
        opener: &D,
    ) -> Result<DirectTcpConnection<D::Socket>, DirectTcpConnectFailure> {
        // No second original is prepaid by the production controlled opener.
        // DNS can overlap its native connect, but another socket cannot.
        let stagger = candidate_delay.filter(|_| opener.can_overlap_direct_attempts());
        let resolved_and_dialed = if let Some(domain) =
            self.staged_domain(session, resolver, egress, policy, candidate_delay)
        {
            Box::pin(
                self.connect_staged(session, domain, resolver, egress, policy, stagger, opener),
            )
            .await
            .map(|(resolution, dial)| (resolution, Some(dial)))
        } else {
            self.resolve_target_addrs_using(
                session,
                resolver.as_ref(),
                egress,
                policy,
                Some(opener),
            )
            .await
            .map(|resolution| (resolution, None))
        };
        let (resolution, staged_dial) = match resolved_and_dialed {
            Ok(resolved) => resolved,
            Err(error) => {
                return Err(DirectTcpConnectFailure {
                    stage: "resolve_direct_target",
                    error,
                    source: None,
                    network: Box::new(self.resolution_failure_observation_with_policy(
                        session, resolver, egress, policy,
                    )),
                });
            }
        };

        let attempted = match staged_dial {
            Some(dial) => dial,
            None => {
                dial_tcp_candidates_with_delay(
                    resolution.candidates.clone(),
                    egress,
                    policy,
                    stagger,
                    opener,
                )
                .await
            }
        };
        let dial = match attempted {
            Ok(success) => Ok(success),
            Err(failure) => {
                Box::pin(self.retry_recovered_candidates(
                    session,
                    resolver,
                    egress,
                    &resolution,
                    failure,
                    stagger,
                    opener,
                ))
                .await
            }
        };

        match dial {
            Ok(success) => {
                let socket = success.socket;
                let local = opener.local(&socket, success.local_addr);
                let network = direct_network_observation(
                    &success.selection,
                    DirectNetworkDialObservation {
                        local,
                        remote: success.remote,
                        resolved_candidates: &success.resolved_candidates,
                        attempts: &success.attempts,
                        connect_stage: "connected",
                        interface_bound: success.selection.interface().is_some(),
                    },
                    &resolution,
                );
                if let Some(fallback) = resolution
                    .fallback
                    .as_ref()
                    .filter(|_| success.remote.is_ipv4())
                {
                    egress.record_ipv6_to_ipv4_fallback();
                    log_address_family_fallback_result(
                        "address_family_fallback_succeeded",
                        fallback,
                        "connected",
                        Some(success.remote),
                        None,
                    );
                }
                Ok(DirectTcpConnection {
                    socket,
                    remote: success.remote,
                    local,
                    network,
                })
            }
            Err(failure) => {
                log_dial_failure("direct", &failure);
                if let Some(fallback) = resolution.fallback.as_ref() {
                    log_address_family_fallback_result(
                        "address_family_fallback_failed",
                        fallback,
                        failure.stage,
                        Some(failure.remote),
                        Some(&failure.error),
                    );
                }
                let error = dial_failure_error(&failure, "failed to connect direct target");
                Err(DirectTcpConnectFailure {
                    stage: failure.stage,
                    network: Box::new(direct_network_observation(
                        &failure.selection,
                        DirectNetworkDialObservation {
                            local: failure.local_addr,
                            remote: failure.remote,
                            resolved_candidates: &failure.resolved_candidates,
                            attempts: &failure.attempts,
                            connect_stage: failure.stage,
                            interface_bound: failure.interface_bound,
                        },
                        &resolution,
                    )),
                    error,
                    source: Some(failure.error),
                })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn retry_recovered_candidates<D: CandidateOpener>(
        &self,
        session: &Session,
        resolver: &Arc<DnsSystem>,
        egress: &EgressInterfaceControl,
        resolution: &DirectTargetResolution,
        failure: Box<TcpDialFailure>,
        candidate_delay: Option<std::time::Duration>,
        opener: &D,
    ) -> Result<super::direct_dial::TcpDialSuccess<D::Socket>, Box<TcpDialFailure>> {
        let policy = &resolution.dial_policy;
        let Some(refresh) = resolution.recovered_candidate_refresh.as_ref() else {
            return Err(failure);
        };
        // Keep the original fresh-task-stack boundary. A controlled provider
        // may register this exact future in its canonical provider Scope. Other
        // Source service callers poll it inline in their actual original task.
        let refresh_work = {
            let refresh = refresh.clone();
            let resolver = Arc::clone(resolver);
            let port = session.port;
            let candidates = resolution.candidates.clone();
            let family = policy
                .effective_family()
                .unwrap_or(zero_traits::AddressFamily::Auto);
            Box::pin(async move {
                refresh_recovered_ipv4_candidates(
                    &refresh,
                    resolver.as_ref(),
                    port,
                    candidates,
                    family,
                )
                .await
            })
        };
        let candidates = match opener
            .refresh(
                refresh_work,
                super::direct_dial::candidate::CandidateRefresh::from_failure(&failure),
            )
            .await
        {
            Ok(Ok(candidates)) => candidates,
            Ok(Err(error)) => {
                tracing::debug!(
                    domain = refresh.domain,
                    host_source = refresh.host_source,
                    error = %error,
                    "trusted-domain candidate refresh failed; retaining original direct failure"
                );
                return Err(failure);
            }
            Err(error) => {
                tracing::warn!(
                    domain = refresh.domain,
                    host_source = refresh.host_source,
                    error = %error,
                    "trusted-domain candidate refresh continuation failed; retaining original direct failure"
                );
                return Err(failure);
            }
        };
        let additional_candidates = candidates
            .into_iter()
            .skip(resolution.candidates.len())
            .filter_map(|candidate| policy.normalize_peer(candidate).ok())
            .collect::<Vec<_>>();
        if additional_candidates.is_empty() {
            tracing::debug!(
                domain = refresh.domain,
                host_source = refresh.host_source,
                "trusted-domain candidate refresh returned no new direct endpoint"
            );
            return Err(failure);
        }
        tracing::debug!(
            domain = refresh.domain,
            host_source = refresh.host_source,
            candidate_count = resolution.candidates.len() + additional_candidates.len(),
            "original direct endpoint failed; retrying trusted DNS candidates"
        );
        dial_tcp_fallback_with_delay(
            failure,
            additional_candidates,
            egress,
            policy,
            candidate_delay,
            opener,
        )
        .await
    }

    #[cfg(test)]
    pub(crate) fn udp_network_observation(
        &self,
        resolution: &DirectTargetResolution,
        remote: SocketAddr,
        egress: &EgressInterfaceControl,
    ) -> FlowNetworkObservation {
        let selection = egress.select_for_peer(remote);
        direct_network_observation(
            &selection,
            DirectNetworkDialObservation {
                local: None,
                remote,
                resolved_candidates: &resolution.candidates,
                attempts: &[],
                connect_stage: "sent",
                interface_bound: selection.interface().is_some(),
            },
            resolution,
        )
    }

    pub(crate) fn resolution_failure_observation(
        &self,
        session: &Session,
        resolver: &DnsSystem,
        egress: &EgressInterfaceControl,
    ) -> FlowNetworkObservation {
        let (_, fallback) = direct_resolution_target(session, egress);
        FlowNetworkObservation {
            address_family_policy: Some(resolver.address_family_policy().as_str().to_owned()),
            address_family_fallback: fallback.as_ref().map(fallback_observation),
            connect_stage: Some("resolve_target".to_owned()),
            ..FlowNetworkObservation::default()
        }
    }
}
