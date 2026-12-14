//! Early DNS candidates use the same controlled opener and dial history as a
//! completed lookup. Only the DNS waiter and native connect may overlap.
use super::*;
use crate::transport::direct_dial::{
    dial_tcp_candidates_with_input, CandidateEpoch, CandidateUpdates, TcpDialSuccess,
};
use std::time::Duration;
use zero_core::Address;
use zero_platform_tokio::contract::BoxFuture;
use zero_traits::AddressFamily;

type DialResult<S> = Result<TcpDialSuccess<S>, Box<TcpDialFailure>>;

impl DirectConnector {
    pub(super) fn staged_domain<'a>(
        &self,
        session: &'a Session,
        resolver: &DnsSystem,
        egress: &EgressInterfaceControl,
        policy: &zero_traits::DialPolicy,
        candidate_delay: Option<Duration>,
    ) -> Option<&'a str> {
        if !candidate_delay.is_some_and(|delay| !delay.is_zero())
            || policy.effective_family() != Ok(AddressFamily::Auto)
            || policy.validate().is_err()
            || self.validate(session).is_err()
            || !resolver.can_stage_direct_lookup()
        {
            return None;
        }
        if session.target_host_source.is_some()
            && matches!(session.original_target, Some(Address::Ipv6(_)))
        {
            // The existing trusted IPv6 preservation/recovery path makes
            // decisions about the captured destination, not just DNS order.
            return None;
        }
        match direct_resolution_target(session, egress) {
            (Address::Domain(domain), None) => Some(domain),
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn connect_staged<D: CandidateOpener>(
        &self,
        session: &Session,
        domain: &str,
        resolver: &DnsSystem,
        egress: &EgressInterfaceControl,
        policy: &zero_traits::DialPolicy,
        delay: Option<Duration>,
        opener: &D,
    ) -> Result<(DirectTargetResolution, DialResult<D::Socket>), Error> {
        let epoch = CandidateEpoch::capture(resolver, egress);
        let stale = Error::Io("Direct DNS or egress changed during connection establishment");
        let (send, mut receive) = tokio::sync::oneshot::channel();
        let to_resolution = |addresses: Vec<zero_traits::IpAddress>| {
            self.finish_resolution(
                session,
                resolver,
                policy,
                addresses
                    .into_iter()
                    .map(|ip| socket_addr_from_ip(ip, session.port))
                    .collect(),
                None,
            )
        };
        let work = async {
            let trace = resolver
                .resolve_direct_staged(domain, send)
                .await
                .map_err(|error| {
                    tracing::debug!(domain, %error, "Direct DNS resolution aborted");
                    Error::Io("failed to resolve direct target")
                })?;
            if let Some(code) = trace.error_code {
                tracing::debug!(domain, code, server = ?trace.selected_server, "Direct DNS resolution failed");
                return Err(Error::Io("failed to resolve direct target"));
            }
            to_resolution(trace.resolved_addresses)
        };
        let mut resolution = opener.resolve(resolver, Box::pin(work));
        let (initial, late): (_, Option<BoxFuture<'_, Vec<SocketAddr>>>) = tokio::select! { biased;
            result = &mut resolution => (result?, None),
            update = &mut receive => {
                let first = match update {
                    Ok(first) if first.is_current(resolver) => {
                        tracing::trace!(record_type = first.record_type.as_str(), server = ?first.selected_server,
                            fallback = first.fallback_used, cache_hit = first.cache_hit, "Direct DNS first family ready");
                        to_resolution(first.addresses).ok()
                    }
                    _ => None,
                };
                match first {
                    Some(initial) => {
                        let late: BoxFuture<'_, Vec<SocketAddr>> = Box::pin(async move {
                            resolution.await.map_or_else(|_| Vec::new(), |full| full.candidates)
                        });
                        (initial, Some(late))
                    }
                    None => (resolution.await?, None),
                }
            }
        };
        if !epoch.is_current(egress) {
            return Err(stale);
        }
        // Fence the pending connect immediately on a physical transition.
        // Configuration is rechecked separately before each open and publication.
        let mut updates = egress.subscribe_generation();
        if !epoch.is_current(egress) {
            return Err(stale);
        }
        let dial = tokio::select! { biased;
            _ = updates.changed() => return Err(stale),
            result = dial_tcp_candidates_with_input(
                initial.candidates.clone(), egress, policy, delay, opener,
                Some(CandidateUpdates { late, epoch }),
            ) => result,
        };
        if !epoch.is_current(egress) {
            return Err(stale);
        }
        Ok((initial, dial))
    }
}

#[cfg(all(test, feature = "dns"))]
mod tests;
