//! Direct target DNS resolution, IPv6-to-IPv4 fallback planning, and candidate ordering.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use zero_core::{Address, Error, Session};
use zero_dns::DnsSystem;
#[cfg(any(test, feature = "udp-runtime"))]
use zero_platform_tokio::TokioSocket;
use zero_platform_tokio::{EgressBindingReason, EgressInterfaceControl};
use zero_traits::IpAddress;

use super::super::direct_dial::CandidateOpener;
#[cfg(any(test, feature = "udp-runtime"))]
use super::candidates::literal_direct_target;
use super::candidates::recovered_ipv4_candidate_refresh;
use super::observation::log_address_family_fallback_result;
use super::{policy, DirectAddressFamilyFallback, DirectConnector, DirectTargetResolution};

impl DirectConnector {
    #[cfg(test)]
    pub(crate) async fn resolve_target_addrs(
        &self,
        session: &Session,
        resolver: &DnsSystem,
        egress: &EgressInterfaceControl,
    ) -> Result<DirectTargetResolution, Error> {
        self.resolve_target_addrs_with_policy(
            session,
            resolver,
            egress,
            &zero_traits::DialPolicy::default(),
        )
        .await
    }

    #[cfg(any(test, feature = "udp-runtime"))]
    pub(crate) async fn resolve_target_addrs_with_policy(
        &self,
        session: &Session,
        resolver: &DnsSystem,
        egress: &EgressInterfaceControl,
        policy: &zero_traits::DialPolicy,
    ) -> Result<DirectTargetResolution, Error> {
        self.resolve_target_addrs_using::<TokioSocket>(session, resolver, egress, policy, None)
            .await
    }

    pub(crate) async fn resolve_target_addrs_using<S: Send>(
        &self,
        session: &Session,
        resolver: &DnsSystem,
        egress: &EgressInterfaceControl,
        policy: &zero_traits::DialPolicy,
        opener: Option<&dyn CandidateOpener<Socket = S>>,
    ) -> Result<DirectTargetResolution, Error> {
        policy
            .validate()
            .map_err(|_| Error::Config("invalid outbound dial policy"))?;
        self.validate(session)?;

        const MAX_DIRECT_RESOLUTION_GENERATION_ATTEMPTS: usize = 5;

        for attempt in 0..MAX_DIRECT_RESOLUTION_GENERATION_ATTEMPTS {
            let generation = egress.generation();
            let result = self
                .resolve_target_addrs_at_generation(session, resolver, egress, policy, opener)
                .await;
            let current_generation = egress.generation();
            if current_generation == generation {
                return result;
            }
            tracing::debug!(
                resolution_generation = generation,
                current_egress_generation = current_generation,
                retry = attempt + 1 < MAX_DIRECT_RESOLUTION_GENERATION_ATTEMPTS,
                "discarding direct resolution from an obsolete egress generation"
            );
        }

        Err(Error::Io(
            "TUN egress changed repeatedly during direct target resolution",
        ))
    }

    fn resolve_target_addrs_at_generation<'a, S: Send>(
        &'a self,
        session: &'a Session,
        resolver: &'a DnsSystem,
        egress: &'a EgressInterfaceControl,
        policy: &'a zero_traits::DialPolicy,
        opener: Option<&'a dyn CandidateOpener<Socket = S>>,
    ) -> zero_platform_tokio::contract::BoxFuture<'a, Result<DirectTargetResolution, Error>> {
        // DNS preparation must not enlarge every literal-IP UDP relay poll.
        // Keep the original resolver, generation check and caller custody.
        Box::pin(async move {
            let family = policy
                .effective_family()
                .map_err(|_| Error::Config("invalid outbound dial family"))?;
            let (target, fallback) = if family == zero_traits::AddressFamily::OnlyIpv6 {
                (session.effective_direct_target(), None)
            } else {
                direct_resolution_target(session, egress)
            };
            let work = Box::pin(self.resolve_target_addrs_at_generation_inner(
                session, resolver, policy, target, fallback,
            ));
            match opener.filter(|_| matches!(target, Address::Domain(_))) {
                Some(opener) => opener.resolve(resolver, work).await,
                None => work.await,
            }
        })
    }

    async fn resolve_target_addrs_at_generation_inner(
        &self,
        session: &Session,
        resolver: &DnsSystem,
        policy: &zero_traits::DialPolicy,
        target: &Address,
        fallback: Option<DirectAddressFamilyFallback>,
    ) -> Result<DirectTargetResolution, Error> {
        if let Some(fallback) = fallback.as_ref() {
            tracing::info!(
                event_type = "address_family_fallback_started",
                original_target = %fallback.original_target,
                domain = %fallback.domain,
                host_source = fallback.host_source,
                from_address_family = "ipv6",
                to_address_family = "ipv4",
                reason = fallback.reason,
                egress_generation = fallback.trigger_egress_generation,
                egress_unavailable_reason = fallback.unavailable_reason.as_deref(),
                "address-family fallback started"
            );
        }
        let candidates = if let Some(fallback) = fallback.as_ref() {
            let Address::Domain(domain) = target else {
                return Err(Error::Io(
                    "direct IPv6 fallback requires a trusted domain target",
                ));
            };
            let ipv4_candidates = match resolve_direct_ipv4_host_addresses(
                domain,
                session.port,
                resolver,
                "failed to resolve direct target",
            )
            .await
            {
                Ok(candidates) => candidates,
                Err(error) if !fallback.preserve_original_ipv6 => {
                    log_address_family_fallback_result(
                        "address_family_fallback_failed",
                        fallback,
                        "resolve_ipv4",
                        None,
                        Some(&error),
                    );
                    return Err(error);
                }
                Err(error) => {
                    tracing::debug!(
                        domain,
                        error = %error,
                        "IPv4 connectivity fallback resolution failed; retaining original IPv6 candidate"
                    );
                    Vec::new()
                }
            };
            if ipv4_candidates.is_empty() && !fallback.preserve_original_ipv6 {
                log_address_family_fallback_result(
                    "address_family_fallback_failed",
                    fallback,
                    "resolve_ipv4",
                    None,
                    None,
                );
                return Err(Error::Io(
                    "direct IPv6 fallback resolved to no IPv4 addresses",
                ));
            }
            if fallback.preserve_original_ipv6 {
                let mut candidates = vec![fallback.original_target];
                candidates.extend(ipv4_candidates);
                candidates
            } else {
                ipv4_candidates
            }
        } else {
            self.resolve_addresses_with_policy(target, session.port, resolver, policy)
                .await?
        };
        self.finish_resolution(session, resolver, policy, candidates, fallback)
    }

    pub(super) fn finish_resolution(
        &self,
        session: &Session,
        resolver: &DnsSystem,
        policy: &zero_traits::DialPolicy,
        candidates: Vec<SocketAddr>,
        fallback: Option<DirectAddressFamilyFallback>,
    ) -> Result<DirectTargetResolution, Error> {
        let candidates = policy::filter_candidates(candidates, policy)?;
        let recovered_candidate_refresh = recovered_ipv4_candidate_refresh(session, &candidates);
        #[cfg(any(test, feature = "udp-runtime"))]
        let udp_original_candidate = literal_direct_target(session)
            .and_then(|peer| policy.normalize_peer(peer).ok())
            .filter(|original| candidates.contains(original));
        Ok(DirectTargetResolution {
            candidates,
            #[cfg(any(test, feature = "udp-runtime"))]
            udp_original_candidate,
            recovered_candidate_refresh,
            address_family_policy: policy::family_name(policy, resolver),
            dial_policy: policy.clone(),
            fallback,
        })
    }

    #[cfg(feature = "peer-raw-ip-runtime")]
    pub(crate) async fn resolve_node_address(
        &self,
        address: &Address,
        port: u16,
        resolver: &DnsSystem,
        error_message: &'static str,
    ) -> Result<SocketAddr, Error> {
        match address {
            Address::Domain(domain) => {
                // Keep the native DNS operation's state out of every caller's
                // poll frame, including literal endpoint preparation. It still
                // runs under the same caller, deadline and allocation view.
                Box::pin(resolve_node_host_addresses(
                    domain,
                    port,
                    resolver,
                    error_message,
                ))
                .await
            }
            Address::Ipv4(bytes) => Ok(vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(*bytes)),
                port,
            )]),
            Address::Ipv6(bytes) => Ok(vec![SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(*bytes)),
                port,
            )]),
        }?
        .into_iter()
        .next()
        .ok_or(Error::Io("node resolved to no addresses"))
    }

    pub(crate) async fn resolve_addresses(
        &self,
        address: &Address,
        port: u16,
        resolver: &DnsSystem,
        error_message: &'static str,
    ) -> Result<Vec<SocketAddr>, Error> {
        match address {
            Address::Domain(domain) => {
                resolve_direct_host_addresses(domain, port, resolver, error_message).await
            }
            Address::Ipv4(bytes) => Ok(vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(*bytes)),
                port,
            )]),
            Address::Ipv6(bytes) => Ok(vec![SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(*bytes)),
                port,
            )]),
        }
    }
}

pub(super) fn direct_resolution_target<'a>(
    session: &'a Session,
    egress: &EgressInterfaceControl,
) -> (&'a Address, Option<DirectAddressFamilyFallback>) {
    let direct_target = session.effective_direct_target();
    let (Address::Domain(domain), Some(host_source)) =
        (&session.target, session.target_host_source)
    else {
        return (direct_target, None);
    };
    let original_ipv6 = match direct_target {
        Address::Ipv6(octets) => Some(*octets),
        Address::Domain(_) => match session.original_target.as_ref() {
            Some(Address::Ipv6(octets)) => Some(*octets),
            _ => None,
        },
        Address::Ipv4(_) => None,
    };
    let Some(original_ipv6) =
        original_ipv6.filter(|octets| Ipv6Addr::from(*octets).to_ipv4_mapped().is_none())
    else {
        return (direct_target, None);
    };
    let peer = SocketAddr::new(IpAddr::V6(Ipv6Addr::from(original_ipv6)), session.port);
    let selection = egress.select_for_peer(peer);
    let (reason, preserve_original_ipv6) =
        if selection.binding_reason() == EgressBindingReason::TunEgressUnavailable {
            ("tun_ipv6_egress_unavailable", false)
        } else if selection.tun_active() {
            ("ipv6_connect_failed", true)
        } else {
            return (direct_target, None);
        };

    (
        &session.target,
        Some(DirectAddressFamilyFallback {
            trigger_egress_generation: selection.generation(),
            unavailable_reason: selection.unavailable_reason().map(ToOwned::to_owned),
            original_target: peer,
            domain: domain.clone(),
            host_source: host_source.as_str(),
            reason,
            preserve_original_ipv6,
        }),
    )
}

pub(super) fn socket_addr_from_ip(ip: IpAddress, port: u16) -> SocketAddr {
    match ip {
        IpAddress::V4(bytes) => SocketAddr::new(IpAddr::V4(Ipv4Addr::from(bytes)), port),
        IpAddress::V6(bytes) => SocketAddr::new(IpAddr::V6(Ipv6Addr::from(bytes)), port),
    }
}

async fn resolve_direct_host_addresses(
    host: &str,
    port: u16,
    resolver: &DnsSystem,
    error_message: &'static str,
) -> Result<Vec<SocketAddr>, Error> {
    let resolved = resolver.resolve_direct(host).await.map_err(|error| {
        tracing::debug!(
            domain = host,
            role = "direct",
            error = %error,
            "real DNS resolution failed"
        );
        Error::Io(error_message)
    })?;
    resolved_socket_addresses(resolved, port)
}

async fn resolve_direct_ipv4_host_addresses(
    host: &str,
    port: u16,
    resolver: &DnsSystem,
    error_message: &'static str,
) -> Result<Vec<SocketAddr>, Error> {
    let resolved = resolver
        .resolve_direct_with_family(host, zero_traits::AddressFamily::OnlyIpv4)
        .await
        .map_err(|error| {
            tracing::debug!(
                domain = host,
                role = "direct",
                address_family = "ipv4",
                error = %error,
                "real DNS IPv4 fallback resolution failed"
            );
            Error::Io(error_message)
        })?;
    resolved_socket_addresses(resolved, port)
}

#[cfg(feature = "peer-raw-ip-runtime")]
async fn resolve_node_host_addresses(
    host: &str,
    port: u16,
    resolver: &DnsSystem,
    error_message: &'static str,
) -> Result<Vec<SocketAddr>, Error> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(address, port)]);
    }
    let resolved = resolver.resolve_node(host).await.map_err(|error| {
        tracing::debug!(
            domain = host,
            role = "node",
            error = %error,
            "real DNS resolution failed"
        );
        Error::Io(error_message)
    })?;
    resolved_socket_addresses(resolved, port)
}

fn resolved_socket_addresses(
    resolved: Vec<IpAddress>,
    port: u16,
) -> Result<Vec<SocketAddr>, Error> {
    if resolved.is_empty() {
        return Err(Error::Io("target resolved to no addresses"));
    }
    Ok(resolved
        .into_iter()
        .map(|ip| socket_addr_from_ip(ip, port))
        .collect())
}
