//! Static host-to-IP mapping table shared by configured and system DNS modes.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;

use zero_config::DnsAddressFamilyPolicy;
use zero_traits::{AddressFamily, IpAddress};

use crate::{family, message};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct StaticHosts {
    exact: BTreeMap<String, Vec<IpAddress>>,
    /// Wildcard subdomain entries stored without the leading `*.`, ordered
    /// longest-suffix-first so more specific wildcards take precedence.
    wildcards: Vec<(String, Vec<IpAddress>)>,
}

impl StaticHosts {
    pub(crate) fn from_map(entries: &BTreeMap<String, Vec<IpAddr>>) -> io::Result<Self> {
        let mut exact = BTreeMap::new();
        let mut wildcard_map = BTreeMap::new();
        for (pattern, addresses) in entries {
            let normalized = zero_config::normalize_host_pattern(pattern)
                .map_err(|reason| io::Error::new(io::ErrorKind::InvalidInput, reason))?;
            let mapped: Vec<IpAddress> = addresses
                .iter()
                .map(|address| match *address {
                    IpAddr::V4(v4) => IpAddress::V4(v4.octets()),
                    IpAddr::V6(v6) => IpAddress::V6(v6.octets()),
                })
                .collect();
            if let Some(suffix) = normalized.strip_prefix("*.") {
                wildcard_map.insert(suffix.to_owned(), mapped);
            } else {
                exact.insert(normalized, mapped);
            }
        }
        let mut wildcards: Vec<(String, Vec<IpAddress>)> = wildcard_map.into_iter().collect();
        wildcards.sort_by(|a, b| {
            Reverse(a.0.len())
                .cmp(&Reverse(b.0.len()))
                .then(a.0.cmp(&b.0))
        });
        Ok(Self { exact, wildcards })
    }

    pub(crate) fn lookup(&self, normalized_domain: &str) -> Option<&[IpAddress]> {
        if let Some(addresses) = self.exact.get(normalized_domain) {
            return Some(addresses.as_slice());
        }
        let domain_bytes = normalized_domain.as_bytes();
        for (suffix, addresses) in &self.wildcards {
            if normalized_domain.len() > suffix.len() + 1
                && normalized_domain.ends_with(suffix.as_str())
                && domain_bytes[normalized_domain.len() - suffix.len() - 1] == b'.'
            {
                return Some(addresses.as_slice());
            }
        }
        None
    }

    pub(crate) fn resolve_addresses(
        &self,
        normalized_domain: &str,
        query_type: Option<u16>,
        policy: DnsAddressFamilyPolicy,
        family: AddressFamily,
    ) -> Option<io::Result<Vec<IpAddress>>> {
        let host_ips = self.lookup(normalized_domain)?;
        let selected: Vec<IpAddress> = match query_type {
            Some(message::TYPE_A) => host_ips
                .iter()
                .copied()
                .filter(|ip| matches!(ip, IpAddress::V4(_)))
                .collect(),
            Some(message::TYPE_AAAA) => host_ips
                .iter()
                .copied()
                .filter(|ip| matches!(ip, IpAddress::V6(_)))
                .collect(),
            Some(_) => Vec::new(),
            None => match policy {
                DnsAddressFamilyPolicy::Ipv4Only => host_ips
                    .iter()
                    .copied()
                    .filter(|ip| matches!(ip, IpAddress::V4(_)))
                    .collect(),
                DnsAddressFamilyPolicy::Ipv6Only => host_ips
                    .iter()
                    .copied()
                    .filter(|ip| matches!(ip, IpAddress::V6(_)))
                    .collect(),
                DnsAddressFamilyPolicy::PreferIpv4 => {
                    let mut ordered: Vec<IpAddress> = host_ips
                        .iter()
                        .copied()
                        .filter(|ip| matches!(ip, IpAddress::V4(_)))
                        .collect();
                    ordered.extend(
                        host_ips
                            .iter()
                            .copied()
                            .filter(|ip| matches!(ip, IpAddress::V6(_))),
                    );
                    ordered
                }
                DnsAddressFamilyPolicy::PreferIpv6 => {
                    let mut ordered: Vec<IpAddress> = host_ips
                        .iter()
                        .copied()
                        .filter(|ip| matches!(ip, IpAddress::V6(_)))
                        .collect();
                    ordered.extend(
                        host_ips
                            .iter()
                            .copied()
                            .filter(|ip| matches!(ip, IpAddress::V4(_))),
                    );
                    ordered
                }
            },
        };
        let filtered = match family::filter_addresses(normalized_domain, selected, family) {
            Ok(addresses) => addresses,
            Err(error) => return Some(Err(error)),
        };
        if filtered.is_empty() {
            return Some(Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("DNS host `{normalized_domain}` has no matching address records"),
            )));
        }
        Some(Ok(filtered))
    }
}
