//! Tailscale MagicDNS resolution table and wire DNS query handler (`net/dns/resolver/tsdns`).

mod wire;

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::netmap::NetMap;
use crate::routes::{TAILSCALE_CGNAT_V4, TAILSCALE_ULA_V6};
use crate::tailcfg::{DnsResolver, Node};
use crate::validation::parse_cidr;

pub use wire::DnsError;

use wire::{
    build_response, parse_arpa_ip, parse_query, AnswerRdata, RCODE_NOERROR, RCODE_NOTIMP,
    RCODE_NXDOMAIN, TYPE_A, TYPE_AAAA, TYPE_AXFR, TYPE_HINFO, TYPE_NS, TYPE_PTR, TYPE_SOA,
};

/// Tailscale MagicDNS IPv4 service address (`100.100.100.100`).
pub const MAGIC_DNS_IPV4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);

/// Tailscale MagicDNS IPv6 service address (`fd7a:115c:a1e0::53`).
pub const MAGIC_DNS_IPV6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53);

const TAILSCALE_V6_ARPA_ZONE: &str = "0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa.";
const PEER_DNS_PROXY_MIN_CAP: u16 = 26;

/// Result of handling a single wire DNS query against [`MagicDnsTable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsDecision {
    /// Authoritative local DNS wire response (including NXDOMAIN / NOTIMP / empty NOERROR).
    Answered(Vec<u8>),
    /// Query is external and should be forwarded to these upstream resolvers.
    Forward(Vec<DnsResolver>),
}

/// Reports whether `ip` is one of the Tailscale MagicDNS service addresses.
pub fn is_magic_dns_address(ip: IpAddr) -> bool {
    ip == IpAddr::V4(MAGIC_DNS_IPV4) || ip == IpAddr::V6(MAGIC_DNS_IPV6)
}

/// Compiled MagicDNS host, reverse-PTR, split-DNS, and exit-node DoH table.
#[derive(Debug, Clone, Default)]
pub struct MagicDnsTable {
    hosts: HashMap<String, Vec<IpAddr>>,
    ptr_records: HashMap<IpAddr, String>,
    magic_dns_suffix: Option<String>,
    proxied: bool,
    domains: Vec<String>,
    routes: BTreeMap<String, Vec<DnsResolver>>,
    resolvers: Vec<DnsResolver>,
    fallback_resolvers: Vec<DnsResolver>,
    exit_node_resolvers: Vec<DnsResolver>,
}

impl MagicDnsTable {
    /// Builds a [`MagicDnsTable`] from the current [`NetMap`] and optional selected exit node ID.
    pub fn from_netmap(netmap: &NetMap, selected_exit_node_id: Option<i64>) -> Self {
        let self_addrs = netmap.self_addresses();
        let self_has_v4 = self_addrs.iter().any(IpAddr::is_ipv4);
        let self_has_v6 = self_addrs.iter().any(IpAddr::is_ipv6);
        let self_v6_only = self_has_v6 && !self_has_v4;
        let want_peer_aaaa = netmap
            .self_node()
            .is_some_and(node_wants_magicdns_peer_aaaa);

        let mut hosts: HashMap<String, Vec<IpAddr>> = HashMap::new();
        let mut ptr_records: HashMap<IpAddr, String> = HashMap::new();

        if let Some(self_node) = netmap.self_node() {
            add_node_records(
                self_node,
                self_v6_only,
                want_peer_aaaa,
                &mut hosts,
                &mut ptr_records,
            );
        }
        for peer in netmap.peers() {
            add_node_records(
                peer,
                self_v6_only,
                want_peer_aaaa,
                &mut hosts,
                &mut ptr_records,
            );
        }

        let mut proxied = false;
        let mut domains = Vec::new();
        let mut routes = BTreeMap::new();
        let mut resolvers = Vec::new();
        let mut fallback_resolvers = Vec::new();

        if let Some(cfg) = netmap.dns_config() {
            proxied = cfg.proxied;
            domains = cfg
                .domains
                .iter()
                .map(|d| normalize_suffix(d))
                .filter(|d| !d.is_empty())
                .collect();
            for (suffix, list) in &cfg.routes {
                let norm = normalize_suffix(suffix);
                if !norm.is_empty() {
                    routes.insert(norm, list.clone());
                }
            }
            resolvers = cfg.resolvers.clone();
            fallback_resolvers = cfg.fallback_resolvers.clone();

            for record in &cfg.extra_records {
                add_extra_record(record, &mut hosts);
            }
        }

        let magic_dns_suffix = netmap
            .magic_dns_suffix()
            .map(|s| normalize_suffix(&s))
            .filter(|s| !s.is_empty());

        let exit_node_resolvers = selected_exit_node_id
            .and_then(|id| netmap.peer_by_id(id))
            .map(|peer| compute_exit_node_resolvers(peer, self_has_v4, self_has_v6))
            .unwrap_or_default();

        Self {
            hosts,
            ptr_records,
            magic_dns_suffix,
            proxied,
            domains,
            routes,
            resolvers,
            fallback_resolvers,
            exit_node_resolvers,
        }
    }

    /// Reports whether `ip` is one of the Tailscale MagicDNS service addresses.
    pub fn is_magic_dns_address(ip: IpAddr) -> bool {
        is_magic_dns_address(ip)
    }

    /// Returns the MagicDNS domain suffix without leading or trailing dots.
    pub fn magic_dns_suffix(&self) -> Option<&str> {
        self.magic_dns_suffix.as_deref()
    }

    /// Reports whether MagicDNS (`DNSConfig.Proxied`) is enabled.
    pub fn proxied(&self) -> bool {
        self.proxied
    }

    /// Returns the configured DNS search domains (no trailing dots).
    pub fn domains(&self) -> &[String] {
        &self.domains
    }

    /// Returns the split-DNS route table keyed by normalized suffix.
    pub fn routes(&self) -> &BTreeMap<String, Vec<DnsResolver>> {
        &self.routes
    }

    /// Returns the configured default upstream resolvers.
    pub fn resolvers(&self) -> &[DnsResolver] {
        &self.resolvers
    }

    /// Returns the active exit-node DNS resolvers (e.g. DoH `http://<ip>:<port>/dns-query`).
    pub fn exit_node_resolvers(&self) -> &[DnsResolver] {
        &self.exit_node_resolvers
    }

    /// Resolves an FQDN, bare hostname (with MagicDNS suffix), or search-domain name.
    pub fn resolve_name(&self, name: &str) -> Option<Vec<IpAddr>> {
        let trimmed = name.trim().trim_end_matches('.').to_ascii_lowercase();
        if trimmed.is_empty() {
            return None;
        }

        let exact = format!("{trimmed}.");
        if let Some(ips) = self.hosts.get(&exact) {
            return Some(ips.clone());
        }

        if let Some(suffix) = &self.magic_dns_suffix {
            let candidate = format!("{trimmed}.{suffix}.");
            if let Some(ips) = self.hosts.get(&candidate) {
                return Some(ips.clone());
            }
        }

        for domain in &self.domains {
            let candidate = format!("{trimmed}.{domain}.");
            if let Some(ips) = self.hosts.get(&candidate) {
                return Some(ips.clone());
            }
        }

        None
    }

    /// Resolves a Tailscale IP address to its canonical MagicDNS FQDN (with trailing dot).
    pub fn resolve_ptr(&self, ip: IpAddr) -> Option<&str> {
        self.ptr_records.get(&ip).map(String::as_str)
    }

    /// Evaluates a raw RFC 1035 wire DNS query and either returns an encoded
    /// local response or a list of upstream resolvers to forward to.
    pub fn handle_query(&self, query_wire: &[u8]) -> Result<DnsDecision, DnsError> {
        let query = parse_query(query_wire)?;

        if query.opcode != 0 {
            return Ok(DnsDecision::Answered(build_response(
                &query,
                RCODE_NOTIMP,
                &[],
            )));
        }

        if is_onion_name(&query.qname) {
            return Ok(DnsDecision::Answered(build_response(
                &query,
                RCODE_NXDOMAIN,
                &[],
            )));
        }

        if matches!(query.qtype, TYPE_NS | TYPE_SOA | TYPE_HINFO | TYPE_AXFR) {
            return Ok(DnsDecision::Answered(build_response(
                &query,
                RCODE_NOTIMP,
                &[],
            )));
        }

        if query.qtype == TYPE_PTR && self.proxied && is_tailscale_arpa_zone(&query.qname) {
            if let Some(ip) = parse_arpa_ip(&query.qname) {
                if let Some(target) = self.resolve_ptr(ip) {
                    return Ok(DnsDecision::Answered(build_response(
                        &query,
                        RCODE_NOERROR,
                        &[AnswerRdata::Ptr(target)],
                    )));
                }
            }
            return Ok(DnsDecision::Answered(build_response(
                &query,
                RCODE_NXDOMAIN,
                &[],
            )));
        }

        if let Some(ips) = self.hosts.get(&query.qname) {
            let mut answers = Vec::new();
            match query.qtype {
                TYPE_A => {
                    for ip in ips {
                        if let IpAddr::V4(v4) = ip {
                            answers.push(AnswerRdata::A(*v4));
                        }
                    }
                }
                TYPE_AAAA => {
                    for ip in ips {
                        if let IpAddr::V6(v6) = ip {
                            answers.push(AnswerRdata::Aaaa(*v6));
                        }
                    }
                }
                _ => {}
            }
            return Ok(DnsDecision::Answered(build_response(
                &query,
                RCODE_NOERROR,
                &answers,
            )));
        }

        if self.proxied && self.is_in_magic_suffix(&query.qname) {
            return Ok(DnsDecision::Answered(build_response(
                &query,
                RCODE_NXDOMAIN,
                &[],
            )));
        }

        if let Some(route_resolvers) = self.match_split_route(&query.qname) {
            if route_resolvers.is_empty() {
                return Ok(DnsDecision::Answered(build_response(
                    &query,
                    RCODE_NXDOMAIN,
                    &[],
                )));
            }
            return Ok(DnsDecision::Forward(route_resolvers.to_vec()));
        }

        Ok(DnsDecision::Forward(self.default_forward_resolvers()))
    }

    fn is_in_magic_suffix(&self, qname: &str) -> bool {
        let Some(suffix) = &self.magic_dns_suffix else {
            return false;
        };
        name_matches_suffix(qname, suffix)
    }

    fn match_split_route(&self, qname: &str) -> Option<&[DnsResolver]> {
        let mut best: Option<(usize, &[DnsResolver])> = None;
        for (suffix, resolvers) in &self.routes {
            if name_matches_suffix(qname, suffix) {
                let len = suffix.len();
                if best.is_none_or(|(best_len, _)| len > best_len) {
                    best = Some((len, resolvers.as_slice()));
                }
            }
        }
        best.map(|(_, r)| r)
    }

    fn default_forward_resolvers(&self) -> Vec<DnsResolver> {
        if !self.exit_node_resolvers.is_empty() {
            let override_resolvers: Vec<DnsResolver> = self
                .resolvers
                .iter()
                .filter(|r| r.use_with_exit_node)
                .cloned()
                .collect();
            if !override_resolvers.is_empty() {
                return override_resolvers;
            }
            return self.exit_node_resolvers.clone();
        }
        if !self.resolvers.is_empty() {
            return self.resolvers.clone();
        }
        self.fallback_resolvers.clone()
    }
}

fn node_wants_magicdns_peer_aaaa(node: &Node) -> bool {
    node.cap_map.keys().any(|key| {
        key.eq_ignore_ascii_case("magicdns-peer-aaaa") || key.ends_with("/magicdns-peer-aaaa")
    })
}

fn add_node_records(
    node: &Node,
    self_v6_only: bool,
    want_peer_aaaa: bool,
    hosts: &mut HashMap<String, Vec<IpAddr>>,
    ptr_records: &mut HashMap<IpAddr, String>,
) {
    let fqdn = normalize_fqdn(&node.name);
    if fqdn.is_empty() {
        return;
    }

    let parsed: Vec<IpAddr> = node
        .addresses
        .iter()
        .filter_map(|raw| parse_ip_or_cidr(raw))
        .collect();
    let node_has_v4 = parsed.iter().any(IpAddr::is_ipv4);

    let entry = hosts.entry(fqdn.clone()).or_default();
    for ip in parsed {
        if TAILSCALE_CGNAT_V4.contains(ip) || TAILSCALE_ULA_V6.contains(ip) {
            ptr_records.entry(ip).or_insert_with(|| fqdn.clone());
        }

        if self_v6_only {
            if ip.is_ipv6() && !entry.contains(&ip) {
                entry.push(ip);
            }
            continue;
        }
        if ip.is_ipv6() && node_has_v4 && !want_peer_aaaa {
            continue;
        }
        if !entry.contains(&ip) {
            entry.push(ip);
        }
    }
}

fn add_extra_record(record: &crate::tailcfg::DnsRecord, hosts: &mut HashMap<String, Vec<IpAddr>>) {
    let fqdn = normalize_fqdn(&record.name);
    if fqdn.is_empty() {
        return;
    }
    let ip = match record.record_type.as_str() {
        "" => record.value.parse::<IpAddr>().ok(),
        ty if ty.eq_ignore_ascii_case("A") => record.value.parse::<Ipv4Addr>().ok().map(IpAddr::V4),
        ty if ty.eq_ignore_ascii_case("AAAA") => {
            record.value.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
        }
        _ => None,
    };
    if let Some(ip) = ip {
        let entry = hosts.entry(fqdn).or_default();
        if !entry.contains(&ip) {
            entry.push(ip);
        }
    }
}

fn compute_exit_node_resolvers(
    exit_node: &Node,
    self_has_v4: bool,
    self_has_v6: bool,
) -> Vec<DnsResolver> {
    if exit_node.is_wireguard_only && !exit_node.exit_node_dns_resolvers.is_empty() {
        return exit_node.exit_node_dns_resolvers.clone();
    }

    let services = exit_node
        .hostinfo
        .as_ref()
        .map(|h| h.services.as_slice())
        .unwrap_or(&[]);

    let has_dns_proxy_service = services
        .iter()
        .any(|s| s.proto == "peerapi-dns-proxy" && s.port >= 1);
    if exit_node.cap < PEER_DNS_PROXY_MIN_CAP && !has_dns_proxy_service {
        return Vec::new();
    }

    let peerapi4_port = services
        .iter()
        .find(|s| s.proto == "peerapi4" && s.port >= 1)
        .map(|s| s.port);
    let peerapi6_port = services
        .iter()
        .find(|s| s.proto == "peerapi6" && s.port >= 1)
        .map(|s| s.port);

    let addrs: Vec<IpAddr> = exit_node
        .addresses
        .iter()
        .filter_map(|raw| parse_ip_or_cidr(raw))
        .collect();
    let exit_v4 = addrs.iter().find_map(|ip| match ip {
        IpAddr::V4(v4) => Some(*v4),
        IpAddr::V6(_) => None,
    });
    let exit_v6 = addrs.iter().find_map(|ip| match ip {
        IpAddr::V6(v6) => Some(*v6),
        IpAddr::V4(_) => None,
    });

    let url = if self_has_v4 {
        peerapi4_port
            .zip(exit_v4)
            .map(|(port, ip)| format!("http://{ip}:{port}/dns-query"))
            .or_else(|| {
                peerapi6_port
                    .zip(exit_v6)
                    .map(|(port, ip)| format!("http://[{ip}]:{port}/dns-query"))
            })
    } else if self_has_v6 {
        peerapi6_port
            .zip(exit_v6)
            .map(|(port, ip)| format!("http://[{ip}]:{port}/dns-query"))
            .or_else(|| {
                peerapi4_port
                    .zip(exit_v4)
                    .map(|(port, ip)| format!("http://{ip}:{port}/dns-query"))
            })
    } else {
        peerapi4_port
            .zip(exit_v4)
            .map(|(port, ip)| format!("http://{ip}:{port}/dns-query"))
            .or_else(|| {
                peerapi6_port
                    .zip(exit_v6)
                    .map(|(port, ip)| format!("http://[{ip}]:{port}/dns-query"))
            })
    };

    url.map(|addr| {
        vec![DnsResolver {
            addr,
            bootstrap_resolution: Vec::new(),
            use_with_exit_node: false,
        }]
    })
    .unwrap_or_default()
}

fn normalize_fqdn(name: &str) -> String {
    let trimmed = name.trim().trim_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}.")
    }
}

fn normalize_suffix(name: &str) -> String {
    name.trim().trim_matches('.').to_ascii_lowercase()
}

fn name_matches_suffix(qname: &str, suffix: &str) -> bool {
    let trimmed_q = qname.trim_end_matches('.');
    if trimmed_q == suffix {
        return true;
    }
    trimmed_q
        .strip_suffix(suffix)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

fn is_onion_name(qname: &str) -> bool {
    qname == "onion." || qname.ends_with(".onion.")
}

fn is_tailscale_arpa_zone(qname: &str) -> bool {
    if qname == TAILSCALE_V6_ARPA_ZONE || qname.ends_with(&format!(".{TAILSCALE_V6_ARPA_ZONE}")) {
        return true;
    }
    if let Some(prefix) = qname.strip_suffix(".100.in-addr.arpa.") {
        if let Some(second_octet) = prefix.rsplit('.').next() {
            if let Ok(octet) = second_octet.parse::<u8>() {
                return (64..=127).contains(&octet);
            }
        }
    }
    false
}

fn parse_ip_or_cidr(raw: &str) -> Option<IpAddr> {
    parse_cidr(raw)
        .map(|prefix| prefix.address)
        .ok()
        .or_else(|| raw.parse::<IpAddr>().ok())
}
