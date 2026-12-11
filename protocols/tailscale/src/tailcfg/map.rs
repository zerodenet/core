//! Map poll request/response, node records, peer patches, and ping requests.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{
    deserialize_null_default, deserialize_null_map_vec, deserialize_optional_key,
    deserialize_optional_map_vec, DerpMap, DnsConfig, DnsResolver, FilterRule, Hostinfo,
};
use crate::key::{DiscoPublic, MachinePublic, NodePublic};

/// Unknown endpoint provenance (`tailcfg.EndpointUnknown`).
pub const ENDPOINT_TYPE_UNKNOWN: u32 = 0;
/// Local interface endpoint (`tailcfg.EndpointLocal`).
pub const ENDPOINT_TYPE_LOCAL: u32 = 1;
/// STUN-discovered endpoint (`tailcfg.EndpointSTUN`).
pub const ENDPOINT_TYPE_STUN: u32 = 2;
/// NAT-PMP/PCP/UPnP portmapped endpoint (`tailcfg.EndpointPortmapped`).
pub const ENDPOINT_TYPE_PORTMAPPED: u32 = 3;
/// STUN IP paired with local socket port (`tailcfg.EndpointSTUN4LocalPort`).
pub const ENDPOINT_TYPE_STUN4LOCALPORT: u32 = 4;
/// Explicitly configured endpoint (`tailcfg.EndpointExplicitConf`).
pub const ENDPOINT_TYPE_EXPLICITCONF: u32 = 5;

/// Synthetic IPv4 address used by legacy `Node.DERP` (`"127.3.3.40:<region>"`).
pub const DERP_MAGIC_IP: &str = "127.3.3.40";

/// Parses a legacy `Node.DERP` value like `"127.3.3.40:12"` into its region ID.
pub fn parse_legacy_derp_region(derp: &str) -> Option<u16> {
    let rest = derp.strip_prefix(DERP_MAGIC_IP)?.strip_prefix(':')?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let region: u16 = rest.parse().ok()?;
    (region != 0).then_some(region)
}

/// Request body for `POST /machine/map`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MapRequest {
    #[serde(rename = "Version", default)]
    pub version: u16,
    #[serde(
        rename = "Compress",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub compress: String,
    #[serde(rename = "KeepAlive", default)]
    pub keep_alive: bool,
    #[serde(rename = "NodeKey", default)]
    pub node_key: NodePublic,
    #[serde(rename = "DiscoKey", default)]
    pub disco_key: DiscoPublic,
    #[serde(rename = "Stream", default)]
    pub stream: bool,
    #[serde(rename = "OmitPeers", default)]
    pub omit_peers: bool,
    #[serde(rename = "Hostinfo", default, skip_serializing_if = "Option::is_none")]
    pub hostinfo: Option<Hostinfo>,
    #[serde(
        rename = "Endpoints",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub endpoints: Vec<String>,
    #[serde(
        rename = "EndpointTypes",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub endpoint_types: Vec<u32>,
}

/// One framed delta message from `POST /machine/map`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MapResponse {
    #[serde(rename = "KeepAlive", default)]
    pub keep_alive: bool,
    #[serde(rename = "Node", default)]
    pub node: Option<Node>,
    #[serde(rename = "DERPMap", default)]
    pub derp_map: Option<DerpMap>,
    #[serde(rename = "Peers", default)]
    pub peers: Option<Vec<Node>>,
    #[serde(
        rename = "PeersChanged",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub peers_changed: Vec<Node>,
    #[serde(
        rename = "PeersRemoved",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub peers_removed: Vec<i64>,
    #[serde(
        rename = "PeersChangedPatch",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub peers_changed_patch: Vec<PeerChange>,
    #[serde(
        rename = "PeerSeenChange",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub peer_seen_change: BTreeMap<i64, bool>,
    #[serde(
        rename = "OnlineChange",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub online_change: BTreeMap<i64, bool>,
    #[serde(rename = "DNSConfig", default)]
    pub dns_config: Option<DnsConfig>,
    #[serde(rename = "Domain", default)]
    pub domain: Option<String>,
    #[serde(rename = "PacketFilter", default)]
    pub packet_filter: Option<Vec<FilterRule>>,
    #[serde(rename = "PacketFilters", default)]
    pub packet_filters: Option<BTreeMap<String, Option<Vec<FilterRule>>>>,
    #[serde(rename = "PingRequest", default)]
    pub ping_request: Option<PingRequest>,
    #[serde(rename = "ControlTime", default)]
    pub control_time: Option<String>,
}

/// Self or peer node description in a map response (`tailcfg.Node`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Node {
    #[serde(rename = "ID", default)]
    pub id: i64,
    #[serde(
        rename = "StableID",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub stable_id: String,
    #[serde(
        rename = "Name",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub name: String,
    #[serde(rename = "User", default)]
    pub user: i64,
    #[serde(rename = "Key", default)]
    pub key: NodePublic,
    #[serde(rename = "KeyExpiry", default)]
    pub key_expiry: Option<String>,
    #[serde(
        rename = "Machine",
        default,
        deserialize_with = "deserialize_optional_key"
    )]
    pub machine: Option<MachinePublic>,
    #[serde(
        rename = "DiscoKey",
        default,
        deserialize_with = "deserialize_optional_key"
    )]
    pub disco_key: Option<DiscoPublic>,
    #[serde(
        rename = "Addresses",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub addresses: Vec<String>,
    #[serde(rename = "AllowedIPs", default)]
    pub allowed_ips: Option<Vec<String>>,
    #[serde(
        rename = "Endpoints",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub endpoints: Vec<String>,
    #[serde(
        rename = "DERP",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub derp: String,
    #[serde(rename = "HomeDERP", default)]
    pub home_derp: u16,
    #[serde(rename = "Hostinfo", default)]
    pub hostinfo: Option<Hostinfo>,
    #[serde(rename = "Cap", default)]
    pub cap: u16,
    #[serde(
        rename = "Tags",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub tags: Vec<String>,
    #[serde(
        rename = "PrimaryRoutes",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub primary_routes: Vec<String>,
    #[serde(rename = "Online", default)]
    pub online: Option<bool>,
    #[serde(rename = "LastSeen", default)]
    pub last_seen: Option<String>,
    #[serde(rename = "Expired", default)]
    pub expired: bool,
    #[serde(rename = "IsWireGuardOnly", default)]
    pub is_wireguard_only: bool,
    #[serde(rename = "IsJailed", default)]
    pub is_jailed: bool,
    #[serde(rename = "SelfNodeV4MasqAddrForThisPeer", default)]
    pub self_node_v4_masq_addr_for_this_peer: Option<String>,
    #[serde(rename = "SelfNodeV6MasqAddrForThisPeer", default)]
    pub self_node_v6_masq_addr_for_this_peer: Option<String>,
    #[serde(
        rename = "ExitNodeDNSResolvers",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub exit_node_dns_resolvers: Vec<DnsResolver>,
    #[serde(rename = "UnsignedPeerAPIOnly", default)]
    pub unsigned_peer_api_only: bool,
    #[serde(
        rename = "CapMap",
        default,
        deserialize_with = "deserialize_null_map_vec"
    )]
    pub cap_map: BTreeMap<String, Vec<serde_json::Value>>,
}

/// Incremental field-level patch applied to an existing peer (`tailcfg.PeerChange`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerChange {
    #[serde(rename = "NodeID", default)]
    pub node_id: i64,
    #[serde(rename = "Key", default, deserialize_with = "deserialize_optional_key")]
    pub key: Option<NodePublic>,
    #[serde(
        rename = "DiscoKey",
        default,
        deserialize_with = "deserialize_optional_key"
    )]
    pub disco_key: Option<DiscoPublic>,
    #[serde(rename = "Online", default)]
    pub online: Option<bool>,
    #[serde(rename = "Endpoints", default)]
    pub endpoints: Option<Vec<String>>,
    #[serde(rename = "DERPRegion", default)]
    pub derp_region: u16,
    #[serde(rename = "LastSeen", default)]
    pub last_seen: Option<String>,
    #[serde(rename = "KeyExpiry", default)]
    pub key_expiry: Option<String>,
    #[serde(rename = "KeySignature", default)]
    pub key_signature: Option<String>,
    #[serde(rename = "Cap", default)]
    pub cap: u16,
    #[serde(
        rename = "CapMap",
        default,
        deserialize_with = "deserialize_optional_map_vec"
    )]
    pub cap_map: Option<BTreeMap<String, Vec<serde_json::Value>>>,
}

/// Control-initiated liveness probe (`tailcfg.PingRequest`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PingRequest {
    #[serde(rename = "URL", default, deserialize_with = "deserialize_null_default")]
    pub url: String,
    #[serde(
        rename = "Data",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub data: String,
    #[serde(rename = "Log", default)]
    pub log: bool,
    #[serde(
        rename = "Types",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub types: String,
    #[serde(rename = "URLIsNoise", default)]
    pub url_is_noise: bool,
}
