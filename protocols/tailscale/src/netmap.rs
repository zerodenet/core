//! Incremental Tailscale network map (`NetMap`) state and delta application.
//!
//! Follows Tailscale v1.106.4 delta semantics (`control/controlclient/map.go`).

use std::collections::btree_map::Values;
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::key::NodePublic;
use crate::tailcfg::{
    parse_legacy_derp_region, DerpMap, DnsConfig, FilterRule, MapResponse, Node, PeerChange,
    PingRequest,
};
use crate::validation::parse_cidr;

/// Errors returned while applying a [`MapResponse`] to a [`NetMap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetMapError {
    /// The first non-keepalive map message did not contain a self `Node`.
    MissingSelfNode,
}

impl fmt::Display for NetMapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSelfNode => {
                f.write_str("first non-keepalive MapResponse must include self Node")
            }
        }
    }
}

impl std::error::Error for NetMapError {}

/// Summary of state changes produced by [`NetMap::apply`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetMapDelta {
    pub self_changed: bool,
    pub peers_changed: bool,
    pub derp_map_changed: bool,
    pub dns_changed: bool,
    pub filter_changed: bool,
    pub ping_request: Option<PingRequest>,
}

/// Accumulated tailnet state built from streaming [`MapResponse`] deltas.
#[derive(Debug, Clone, Default)]
pub struct NetMap {
    self_node: Option<Node>,
    peers: BTreeMap<i64, Node>,
    derp_map: DerpMap,
    dns_config: Option<DnsConfig>,
    domain: String,
    packet_filters: BTreeMap<String, Vec<FilterRule>>,
    has_packet_filter: bool,
}

impl NetMap {
    /// Creates an empty network map awaiting its initial self node.
    pub fn new() -> Self {
        Self::default()
    }

    /// Applies one [`MapResponse`] message in exact v1.106.4 delta order.
    pub fn apply(&mut self, resp: MapResponse) -> Result<NetMapDelta, NetMapError> {
        if resp.keep_alive {
            return Ok(NetMapDelta {
                ping_request: resp.ping_request,
                ..NetMapDelta::default()
            });
        }

        if self.self_node.is_none() && resp.node.is_none() {
            return Err(NetMapError::MissingSelfNode);
        }

        let mut delta = NetMapDelta {
            ping_request: resp.ping_request,
            ..NetMapDelta::default()
        };

        if let Some(mut node) = resp.node {
            normalize_node(&mut node);
            self.self_node = Some(node);
            delta.self_changed = true;
        }

        if let Some(domain) = resp.domain {
            if !domain.is_empty() && self.domain != domain {
                self.domain = domain;
            }
        }

        if let Some(incoming_derp) = resp.derp_map {
            merge_derp_map(&mut self.derp_map, incoming_derp);
            delta.derp_map_changed = true;
        }

        if apply_peer_deltas(
            &mut self.peers,
            resp.peers,
            resp.peers_removed,
            resp.peers_changed,
            resp.peer_seen_change,
            resp.online_change,
            resp.peers_changed_patch,
        ) {
            delta.peers_changed = true;
        }

        if let Some(dns_config) = resp.dns_config {
            self.dns_config = Some(dns_config);
            delta.dns_changed = true;
        }

        if let Some(rules) = resp.packet_filter {
            self.packet_filters.insert("base".to_string(), rules);
            self.has_packet_filter = true;
            delta.filter_changed = true;
        }

        if let Some(filters) = resp.packet_filters {
            apply_packet_filters(&mut self.packet_filters, filters);
            self.has_packet_filter = true;
            delta.filter_changed = true;
        }

        Ok(delta)
    }

    /// Returns the local node record once received.
    pub fn self_node(&self) -> Option<&Node> {
        self.self_node.as_ref()
    }

    /// Returns all parsed IP addresses assigned to the local node.
    pub fn self_addresses(&self) -> Vec<IpAddr> {
        let Some(node) = &self.self_node else {
            return Vec::new();
        };
        node.addresses
            .iter()
            .filter_map(|entry| {
                parse_cidr(entry)
                    .map(|prefix| prefix.address)
                    .ok()
                    .or_else(|| entry.parse::<IpAddr>().ok())
            })
            .collect()
    }

    /// Iterates over all known peers ordered by node ID.
    pub fn peers(&self) -> Values<'_, i64, Node> {
        self.peers.values()
    }

    /// Looks up a peer by its WireGuard/node public key.
    pub fn peer_by_key(&self, key: &NodePublic) -> Option<&Node> {
        self.peers.values().find(|peer| &peer.key == key)
    }

    /// Looks up a peer by its numeric node ID.
    pub fn peer_by_id(&self, id: i64) -> Option<&Node> {
        self.peers.get(&id)
    }

    /// Returns the current merged DERP map.
    pub fn derp_map(&self) -> &DerpMap {
        &self.derp_map
    }

    /// Returns the current DNS configuration, if received.
    pub fn dns_config(&self) -> Option<&DnsConfig> {
        self.dns_config.as_ref()
    }

    /// Returns the tailnet domain name (empty if not received).
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Returns the effective packet filter rules sorted by filter key.
    ///
    /// Returns `None` if no filter has ever been received, or `Some(empty)`
    /// when a filter was received and cleared/empty (which means deny all).
    pub fn effective_packet_filter(&self) -> Option<Vec<&FilterRule>> {
        if !self.has_packet_filter {
            return None;
        }
        let rules = self.packet_filters.values().flatten().collect();
        Some(rules)
    }

    /// Returns the MagicDNS suffix derived from the self node's FQDN
    /// (`Node.Name` minus its first label and trailing dot).
    pub fn magic_dns_suffix(&self) -> Option<String> {
        if let Some(node) = &self.self_node {
            let trimmed = node.name.trim_matches('.');
            if let Some((_, rest)) = trimmed.split_once('.') {
                if !rest.is_empty() {
                    return Some(rest.to_string());
                }
            }
        }
        let fallback = self.domain.trim_matches('.');
        if !fallback.is_empty() {
            Some(fallback.to_string())
        } else {
            None
        }
    }
}

fn normalize_node(node: &mut Node) {
    if node.home_derp == 0 {
        if let Some(region) = parse_legacy_derp_region(&node.derp) {
            node.home_derp = region;
        }
    }
    if node.unsigned_peer_api_only || node.allowed_ips.is_none() {
        node.allowed_ips = Some(node.addresses.clone());
    }
}

fn merge_derp_map(current: &mut DerpMap, incoming: DerpMap) {
    if let Some(home_params) = incoming.home_params {
        current.home_params = Some(home_params);
    }
    if let Some(regions) = incoming.regions {
        let filtered = regions
            .into_iter()
            .filter_map(|(id, region)| region.map(|r| (id, Some(r))))
            .collect();
        current.regions = Some(filtered);
    }
    current.omit_default_regions = incoming.omit_default_regions;
}

fn apply_peer_deltas(
    peers: &mut BTreeMap<i64, Node>,
    full_peers: Option<Vec<Node>>,
    peers_removed: Vec<i64>,
    peers_changed: Vec<Node>,
    peer_seen_change: BTreeMap<i64, bool>,
    online_change: BTreeMap<i64, bool>,
    peers_changed_patch: Vec<PeerChange>,
) -> bool {
    if let Some(full) = full_peers.filter(|list| !list.is_empty()) {
        peers.clear();
        for mut peer in full {
            normalize_node(&mut peer);
            peers.insert(peer.id, peer);
        }
        return true;
    }

    let mut changed = false;

    for id in peers_removed {
        if peers.remove(&id).is_some() {
            changed = true;
        }
    }

    for mut peer in peers_changed {
        normalize_node(&mut peer);
        peers.insert(peer.id, peer);
        changed = true;
    }

    for (id, seen) in peer_seen_change {
        if let Some(peer) = peers.get_mut(&id) {
            peer.last_seen = if seen { Some(utc_now_rfc3339()) } else { None };
            changed = true;
        }
    }

    for (id, online) in online_change {
        if let Some(peer) = peers.get_mut(&id) {
            peer.online = Some(online);
            changed = true;
        }
    }

    for patch in peers_changed_patch {
        if let Some(peer) = peers.get_mut(&patch.node_id) {
            apply_peer_patch(peer, patch);
            changed = true;
        }
    }

    changed
}

fn apply_peer_patch(peer: &mut Node, patch: PeerChange) {
    if patch.derp_region != 0 {
        peer.home_derp = patch.derp_region;
    }
    if patch.cap != 0 {
        peer.cap = patch.cap;
    }
    if let Some(endpoints) = patch.endpoints {
        peer.endpoints = endpoints;
    }
    if let Some(key) = patch.key {
        peer.key = key;
    }
    if let Some(disco_key) = patch.disco_key {
        peer.disco_key = Some(disco_key);
    }
    if let Some(online) = patch.online {
        peer.online = Some(online);
    }
    if let Some(last_seen) = patch.last_seen {
        peer.last_seen = Some(last_seen);
    }
    if let Some(key_expiry) = patch.key_expiry {
        peer.key_expiry = Some(key_expiry);
    }
    if let Some(cap_map) = patch.cap_map {
        peer.cap_map = cap_map;
    }
}

fn apply_packet_filters(
    current: &mut BTreeMap<String, Vec<FilterRule>>,
    incoming: BTreeMap<String, Option<Vec<FilterRule>>>,
) {
    if matches!(incoming.get("*"), Some(None)) {
        current.clear();
    }
    for (key, maybe_rules) in incoming {
        if key == "*" && maybe_rules.is_none() {
            continue;
        }
        match maybe_rules {
            Some(rules) => {
                current.insert(key, rules);
            }
            None => {
                current.remove(&key);
            }
        }
    }
}

fn utc_now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Howard Hinnant's civil-from-days algorithm (UTC Gregorian calendar).
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}
