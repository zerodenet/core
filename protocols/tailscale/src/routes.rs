//! Exit node and subnet route selection (`net/routemanager`, `net/tsaddr`).
//!
//! Computes per-peer WireGuard `AllowedIPs` and exit-node selection purely on
//! the client side from the current [`NetMap`] and local [`RouteOptions`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use wireguard::validation::IpNetwork;

use crate::key::NodePublic;
use crate::netmap::NetMap;
use crate::tailcfg::Node;
use crate::validation::{parse_cidr, IpPrefix};

/// Tailscale IPv4 CGNAT address space (`100.64.0.0/10`).
pub const TAILSCALE_CGNAT_V4: IpPrefix = IpPrefix {
    address: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)),
    prefix_len: 10,
};

/// Tailscale IPv6 ULA address space (`fd7a:115c:a1e0::/48`).
pub const TAILSCALE_ULA_V6: IpPrefix = IpPrefix {
    address: IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0)),
    prefix_len: 48,
};

/// Reports whether `prefix` is a default exit route (`0.0.0.0/0` or `::/0`).
pub fn is_exit_route(prefix: IpPrefix) -> bool {
    prefix.prefix_len == 0 && prefix.address.is_unspecified()
}

/// Client-side routing preferences applied to a [`NetMap`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteOptions {
    /// Optional exit node selector (StableID, FQDN, hostname label, or Tailscale IP).
    pub exit_node: Option<String>,
    /// Whether to install peers' advertised non-exit subnet routes.
    pub accept_routes: bool,
}

/// Computed routing entry for a single eligible peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerRouteEntry {
    pub node_id: i64,
    pub node_key: NodePublic,
    pub allowed_ips: Vec<IpNetwork>,
    pub is_exit_node: bool,
    pub self_v4_masq: Option<Ipv4Addr>,
    pub self_v6_masq: Option<Ipv6Addr>,
}

/// Complete client-side peer routing plan derived from a [`NetMap`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoutePlan {
    pub peers: Vec<PeerRouteEntry>,
    pub selected_exit_node: Option<i64>,
    pub selected_exit_node_stable_id: Option<String>,
    /// True when an exit node was requested but no eligible peer matched;
    /// callers must fail closed (blackhole non-tailnet traffic) rather than leak.
    pub blackhole_exit: bool,
}

impl RoutePlan {
    /// Derives the peer route plan and exit-node selection from `netmap`.
    pub fn from_netmap(netmap: &NetMap, options: &RouteOptions) -> Self {
        let eligible: Vec<&Node> = netmap
            .peers()
            .filter(|peer| is_peer_eligible(peer))
            .collect();

        let requested_exit = options
            .exit_node
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let selected_peer = requested_exit.and_then(|selector| {
            eligible.iter().copied().find(|peer| {
                peer_offers_exit_route(peer) && peer_matches_exit_selector(peer, selector)
            })
        });

        let selected_exit_node = selected_peer.map(|peer| peer.id);
        let selected_exit_node_stable_id = selected_peer
            .map(|peer| peer.stable_id.as_str())
            .filter(|id| !id.is_empty())
            .map(str::to_string);
        let blackhole_exit = requested_exit.is_some() && selected_exit_node.is_none();

        let mut peers = Vec::with_capacity(eligible.len());
        for peer in eligible {
            let is_exit_node = selected_exit_node == Some(peer.id);
            let allowed_ips = build_peer_allowed_ips(peer, options.accept_routes, is_exit_node);
            let self_v4_masq = peer
                .self_node_v4_masq_addr_for_this_peer
                .as_deref()
                .and_then(parse_v4_addr);
            let self_v6_masq = peer
                .self_node_v6_masq_addr_for_this_peer
                .as_deref()
                .and_then(parse_v6_addr);

            peers.push(PeerRouteEntry {
                node_id: peer.id,
                node_key: peer.key,
                allowed_ips,
                is_exit_node,
                self_v4_masq,
                self_v6_masq,
            });
        }

        Self {
            peers,
            selected_exit_node,
            selected_exit_node_stable_id,
            blackhole_exit,
        }
    }
}

fn is_peer_eligible(peer: &Node) -> bool {
    if peer.expired || peer.key.is_zero() {
        return false;
    }
    if peer.is_wireguard_only {
        return true;
    }
    let has_disco = peer.disco_key.is_some_and(|key| !key.is_zero());
    has_disco || peer.home_derp != 0
}

fn peer_offers_exit_route(peer: &Node) -> bool {
    peer.allowed_ips
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter_map(|raw| parse_prefix_or_ip(raw))
        .any(|prefix| is_exit_route(prefix.canonical()))
}

fn peer_matches_exit_selector(peer: &Node, selector: &str) -> bool {
    if !peer.stable_id.is_empty() && peer.stable_id == selector {
        return true;
    }

    let trimmed_selector = selector.trim_end_matches('.');
    let trimmed_name = peer.name.trim_end_matches('.');
    if !trimmed_name.is_empty() && !trimmed_selector.is_empty() {
        if trimmed_name.eq_ignore_ascii_case(trimmed_selector) {
            return true;
        }
        if let Some(first_label) = trimmed_name.split('.').next() {
            if !first_label.is_empty() && first_label.eq_ignore_ascii_case(trimmed_selector) {
                return true;
            }
        }
    }

    if let Ok(target_ip) = selector.parse::<IpAddr>() {
        for raw in &peer.addresses {
            if let Some(prefix) = parse_prefix_or_ip(raw) {
                if prefix.address == target_ip {
                    return true;
                }
            }
        }
    }

    false
}

fn build_peer_allowed_ips(
    peer: &Node,
    accept_routes: bool,
    is_selected_exit: bool,
) -> Vec<IpNetwork> {
    let mut result = Vec::new();

    for raw in &peer.addresses {
        if let Some(prefix) = parse_prefix_or_ip(raw) {
            push_unique_network(&mut result, prefix_to_network(prefix));
        }
    }

    for raw in peer.allowed_ips.as_deref().unwrap_or(&[]) {
        let Some(prefix) = parse_prefix_or_ip(raw) else {
            continue;
        };
        let canonical = prefix.canonical();
        if is_exit_route(canonical) {
            if is_selected_exit {
                push_unique_network(&mut result, prefix_to_network(canonical));
            }
        } else if accept_routes {
            push_unique_network(&mut result, prefix_to_network(canonical));
        }
    }

    result
}

fn push_unique_network(list: &mut Vec<IpNetwork>, network: IpNetwork) {
    if !list.iter().any(|existing| {
        existing.prefix_len() == network.prefix_len()
            && existing.network_address() == network.network_address()
    }) {
        list.push(network);
    }
}

fn prefix_to_network(prefix: IpPrefix) -> IpNetwork {
    let canonical = prefix.canonical();
    IpNetwork::new(canonical.address, canonical.prefix_len)
        .expect("validated IpPrefix has valid prefix length")
}

fn parse_prefix_or_ip(raw: &str) -> Option<IpPrefix> {
    if let Ok(prefix) = parse_cidr(raw) {
        return Some(prefix);
    }
    let ip: IpAddr = raw.parse().ok()?;
    let prefix_len = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    Some(IpPrefix {
        address: ip,
        prefix_len,
    })
}

fn parse_v4_addr(raw: &str) -> Option<Ipv4Addr> {
    if let Ok(ip) = raw.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    match parse_cidr(raw).ok()?.address {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(_) => None,
    }
}

fn parse_v6_addr(raw: &str) -> Option<Ipv6Addr> {
    if let Ok(ip) = raw.parse::<Ipv6Addr>() {
        return Some(ip);
    }
    match parse_cidr(raw).ok()?.address {
        IpAddr::V6(ip) => Some(ip),
        IpAddr::V4(_) => None,
    }
}
