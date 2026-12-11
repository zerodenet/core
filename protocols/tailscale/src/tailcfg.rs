//! Tailscale v1.106.4 control-plane JSON wire types (`tailcfg`).
//!
//! Field names match upstream Go JSON serialization. Missing fields and Go
//! `null` slices/maps deserialize cleanly into empty defaults, and unknown
//! server fields are ignored for forward compatibility.

mod map;
mod network;

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};

use crate::key::{ChallengePublic, MachinePublic, NlPublic, NodePublic};

pub use map::*;
pub use network::*;

/// Go's zero `time.Time` encoded as RFC 3339.
pub const ZERO_TIME: &str = "0001-01-01T00:00:00Z";

pub(crate) fn default_zero_time() -> String {
    ZERO_TIME.to_string()
}

pub(crate) fn is_false(value: &bool) -> bool {
    !*value
}

pub(crate) fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

pub(crate) fn deserialize_null_zero_time<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    Ok(opt.unwrap_or_else(default_zero_time))
}

pub(crate) fn deserialize_optional_key<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    T: FromStr,
    T::Err: std::fmt::Display,
    D: Deserializer<'de>,
{
    let opt = Option::<Cow<'de, str>>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(text) if text.is_empty() => Ok(None),
        Some(text) => text.parse().map(Some).map_err(serde::de::Error::custom),
    }
}

pub(crate) fn deserialize_null_map_vec<'de, D, K, V>(
    deserializer: D,
) -> Result<BTreeMap<K, Vec<V>>, D::Error>
where
    K: Ord + Deserialize<'de>,
    V: Deserialize<'de>,
    D: Deserializer<'de>,
{
    let opt = Option::<BTreeMap<K, Option<Vec<V>>>>::deserialize(deserializer)?;
    Ok(opt
        .unwrap_or_default()
        .into_iter()
        .map(|(k, v)| (k, v.unwrap_or_default()))
        .collect())
}

pub(crate) fn deserialize_optional_map_vec<'de, D, K, V>(
    deserializer: D,
) -> Result<Option<BTreeMap<K, Vec<V>>>, D::Error>
where
    K: Ord + Deserialize<'de>,
    V: Deserialize<'de>,
    D: Deserializer<'de>,
{
    let opt = Option::<BTreeMap<K, Option<Vec<V>>>>::deserialize(deserializer)?;
    Ok(opt.map(|map| {
        map.into_iter()
            .map(|(k, v)| (k, v.unwrap_or_default()))
            .collect()
    }))
}

/// Response from `GET /key?v={capver}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyResponse {
    #[serde(
        rename = "legacyPublicKey",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub legacy_public_key: Option<String>,
    #[serde(
        rename = "publicKey",
        default,
        deserialize_with = "deserialize_optional_key",
        skip_serializing_if = "Option::is_none"
    )]
    pub public_key: Option<MachinePublic>,
}

/// Optional server early payload transmitted before HTTP/2 on ts2021 streams.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EarlyNoise {
    #[serde(
        rename = "nodeKeyChallenge",
        default,
        deserialize_with = "deserialize_optional_key",
        skip_serializing_if = "Option::is_none"
    )]
    pub node_key_challenge: Option<ChallengePublic>,
}

/// Request body for `POST /machine/register`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegisterRequest {
    #[serde(rename = "Version", default)]
    pub version: u16,
    #[serde(rename = "NodeKey", default)]
    pub node_key: NodePublic,
    #[serde(
        rename = "OldNodeKey",
        default,
        deserialize_with = "deserialize_optional_key",
        skip_serializing_if = "Option::is_none"
    )]
    pub old_node_key: Option<NodePublic>,
    #[serde(rename = "NLKey", default)]
    pub nl_key: NlPublic,
    #[serde(rename = "Auth", default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<RegisterAuth>,
    #[serde(
        rename = "Expiry",
        default = "default_zero_time",
        deserialize_with = "deserialize_null_zero_time"
    )]
    pub expiry: String,
    #[serde(
        rename = "Followup",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub followup: String,
    #[serde(rename = "Hostinfo", default, skip_serializing_if = "Option::is_none")]
    pub hostinfo: Option<Hostinfo>,
    #[serde(rename = "Ephemeral", default)]
    pub ephemeral: bool,
    #[serde(rename = "Timestamp", default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
}

impl Default for RegisterRequest {
    fn default() -> Self {
        Self {
            version: 0,
            node_key: NodePublic::default(),
            old_node_key: None,
            nl_key: NlPublic::default(),
            auth: None,
            expiry: default_zero_time(),
            followup: String::new(),
            hostinfo: None,
            ephemeral: false,
            timestamp: None,
        }
    }
}

/// Authentication credentials nested in [`RegisterRequest`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterAuth {
    #[serde(
        rename = "AuthKey",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub auth_key: String,
}

/// Response body from `POST /machine/register`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterResponse {
    #[serde(rename = "NodeKeyExpired", default)]
    pub node_key_expired: bool,
    #[serde(rename = "MachineAuthorized", default)]
    pub machine_authorized: bool,
    #[serde(
        rename = "AuthURL",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub auth_url: String,
    #[serde(rename = "NodeKeySignature", default)]
    pub node_key_signature: Option<String>,
    #[serde(
        rename = "Error",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub error: String,
}

/// Node metadata advertised to control in registration and map polls.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Hostinfo {
    #[serde(
        rename = "IPNVersion",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub ipn_version: String,
    #[serde(
        rename = "BackendLogID",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub backend_log_id: String,
    #[serde(
        rename = "OS",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub os: String,
    #[serde(
        rename = "OSVersion",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub os_version: String,
    #[serde(
        rename = "Hostname",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub hostname: String,
    #[serde(
        rename = "Package",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub package: String,
    #[serde(rename = "Userspace", default, skip_serializing_if = "is_false")]
    pub userspace: bool,
    #[serde(rename = "NetInfo", default, skip_serializing_if = "Option::is_none")]
    pub net_info: Option<NetInfo>,
    #[serde(
        rename = "RoutableIPs",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub routable_ips: Vec<String>,
    #[serde(
        rename = "RequestTags",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub request_tags: Vec<String>,
    #[serde(
        rename = "Services",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub services: Vec<Service>,
    #[serde(
        rename = "ExitNodeID",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub exit_node_id: Option<String>,
}

/// Local network environment summary reported in [`Hostinfo`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NetInfo {
    #[serde(rename = "PreferredDERP", default)]
    pub preferred_derp: u16,
    #[serde(
        rename = "WorkingUDP",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub working_udp: Option<bool>,
    #[serde(
        rename = "WorkingIPv6",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub working_ipv6: Option<bool>,
    #[serde(
        rename = "MappingVariesByDestIP",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub mapping_varies_by_dest_ip: Option<bool>,
    #[serde(rename = "UPnP", default, skip_serializing_if = "Option::is_none")]
    pub upnp: Option<bool>,
    #[serde(rename = "PMP", default, skip_serializing_if = "Option::is_none")]
    pub pmp: Option<bool>,
    #[serde(rename = "PCP", default, skip_serializing_if = "Option::is_none")]
    pub pcp: Option<bool>,
    #[serde(
        rename = "DERPLatency",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub derp_latency: BTreeMap<String, f64>,
}

/// Advertised local service entry inside [`Hostinfo`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Service {
    #[serde(
        rename = "Proto",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub proto: String,
    #[serde(rename = "Port", default)]
    pub port: u16,
    #[serde(
        rename = "Description",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub description: String,
}
