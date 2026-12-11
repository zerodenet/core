//! Per-business-resolution constraints. These never configure DNS transport sockets.

use std::io;
use std::net::IpAddr;
use std::sync::atomic::Ordering;

use zero_config::DnsAddressFamilyPolicy;
use zero_traits::{canonicalize_ip, AddressFamily, IpAddress};

use crate::coordinator::QueryScope;
use crate::{message, resolve_snapshot, DnsQueryRole, DnsSystem, ResolveSnapshot};

impl DnsSystem {
    /// Resolve a real Direct target with an optional per-call family constraint.
    ///
    /// `Auto` preserves the configured DNS address-family policy. A strict
    /// family overrides that default for this lookup only, retaining Direct's
    /// selected resolver and fallback chain. Built-in DNS sends only A or AAAA;
    /// a System backend uses the OS lookup and filters its returned candidates.
    /// DNS upstream sockets, node lookups, and intercepted queries are unchanged.
    pub async fn resolve_direct_with_family(
        &self,
        domain: &str,
        family: AddressFamily,
    ) -> io::Result<Vec<IpAddress>> {
        self.resolve_real_for_role_with_family(domain, DnsQueryRole::Direct, family)
            .await
    }

    pub(crate) async fn resolve_real_for_role_with_family(
        &self,
        domain: &str,
        role: DnsQueryRole,
        family: AddressFamily,
    ) -> io::Result<Vec<IpAddress>> {
        if family == AddressFamily::Auto {
            return self.resolve_real_for_role(domain, role).await;
        }
        let domain = message::normalize_domain(domain)?;
        let (snapshot, hosts, config_generation) = self.snapshot_with_hosts_and_generation();
        match snapshot {
            Some(mut snapshot) => {
                snapshot.ensure_query_role(role)?;
                snapshot.family = family;
                snapshot.policy.address_family = match family {
                    AddressFamily::OnlyIpv4 => DnsAddressFamilyPolicy::Ipv4Only,
                    AddressFamily::OnlyIpv6 => DnsAddressFamilyPolicy::Ipv6Only,
                    AddressFamily::Auto => unreachable!("automatic family returned above"),
                };
                resolve_snapshot(&domain, role, snapshot).await
            }
            None => {
                let (query_type, policy) = match family {
                    AddressFamily::OnlyIpv4 => (message::TYPE_A, DnsAddressFamilyPolicy::Ipv4Only),
                    AddressFamily::OnlyIpv6 => {
                        (message::TYPE_AAAA, DnsAddressFamilyPolicy::Ipv6Only)
                    }
                    AddressFamily::Auto => unreachable!("automatic family returned above"),
                };
                if !crate::localhost::is_localhost(&domain) {
                    if let Some(result) =
                        hosts.resolve_addresses(&domain, Some(query_type), policy, family)
                    {
                        return result;
                    }
                }
                self.resolve_system_type_with_family_coordinated(
                    &domain,
                    query_type,
                    role,
                    family,
                    config_generation,
                )
                .await
            }
        }
    }
}

impl ResolveSnapshot {
    pub(crate) fn ensure_query_role(&self, role: DnsQueryRole) -> io::Result<()> {
        if role != DnsQueryRole::Bootstrap {
            return Ok(());
        }
        let node = self.policy.node_server.as_deref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "bootstrap resolution requires an explicit node DNS server",
            )
        })?;
        for tag in std::iter::once(node)
            .chain(self.policy.node_fallback_servers.iter().map(String::as_str))
        {
            if self
                .servers
                .get(tag)
                .is_none_or(|server| server.detour.is_some())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "bootstrap DNS servers must be present and have no detour",
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn query_scope(&self, role: DnsQueryRole) -> QueryScope {
        QueryScope {
            role,
            family: self.family,
            config_generation: self.config_generation,
            egress_generation: self.egress_generation,
        }
    }

    pub(crate) fn is_current(&self) -> bool {
        self.egress_interface.generation() == self.egress_generation
            && self.current_config_generation.load(Ordering::Acquire) == self.config_generation
    }
}

pub(crate) fn filter_addresses(
    domain: &str,
    addresses: Vec<IpAddress>,
    family: AddressFamily,
) -> io::Result<Vec<IpAddress>> {
    // Automatic resolution preserves the resolver's original RR representation;
    // socket-level dialing canonicalizes candidates independently.
    if family == AddressFamily::Auto {
        return Ok(addresses);
    }
    let addresses: Vec<_> = addresses
        .into_iter()
        .map(
            |address| match canonicalize_ip(crate::ip_address_to_std(address)) {
                IpAddr::V4(ip) => IpAddress::V4(ip.octets()),
                IpAddr::V6(ip) => IpAddress::V6(ip.octets()),
            },
        )
        .filter(|address| family.allows(crate::ip_address_to_std(*address)))
        .collect();
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("DNS name `{domain}` has no addresses allowed by {family:?}"),
        ));
    }
    Ok(addresses)
}

#[cfg(test)]
mod tests;
