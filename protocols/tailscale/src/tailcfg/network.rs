//! DERP map, MagicDNS configuration, and inbound packet filter wire types.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{deserialize_null_default, deserialize_null_map_vec, is_false};

/// Full or incremental DERP relay topology (`tailcfg.DERPMap`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DerpMap {
    #[serde(
        rename = "HomeParams",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub home_params: Option<HomeParams>,
    #[serde(rename = "Regions", default, skip_serializing_if = "Option::is_none")]
    pub regions: Option<BTreeMap<u16, Option<DerpRegion>>>,
    #[serde(
        rename = "omitDefaultRegions",
        default,
        skip_serializing_if = "is_false"
    )]
    pub omit_default_regions: bool,
}

/// Home DERP selection scoring adjustments (`tailcfg.DERPHomeParams`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HomeParams {
    #[serde(
        rename = "RegionScore",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub region_score: BTreeMap<u16, f64>,
}

/// A geographical DERP region containing one or more relay nodes.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DerpRegion {
    #[serde(rename = "RegionID", default)]
    pub region_id: u16,
    #[serde(
        rename = "RegionCode",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub region_code: String,
    #[serde(
        rename = "RegionName",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub region_name: String,
    #[serde(rename = "Latitude", default)]
    pub latitude: f64,
    #[serde(rename = "Longitude", default)]
    pub longitude: f64,
    #[serde(rename = "Avoid", default)]
    pub avoid: bool,
    #[serde(rename = "NoMeasureNoHome", default)]
    pub no_measure_no_home: bool,
    #[serde(
        rename = "Nodes",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub nodes: Vec<DerpNode>,
}

/// Individual DERP/STUN server inside a [`DerpRegion`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerpNode {
    #[serde(
        rename = "Name",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub name: String,
    #[serde(rename = "RegionID", default)]
    pub region_id: u16,
    #[serde(
        rename = "HostName",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub host_name: String,
    #[serde(
        rename = "CertName",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub cert_name: String,
    #[serde(
        rename = "IPv4",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub ipv4: String,
    #[serde(
        rename = "IPv6",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub ipv6: String,
    #[serde(rename = "STUNPort", default)]
    pub stun_port: i32,
    #[serde(rename = "STUNOnly", default)]
    pub stun_only: bool,
    #[serde(rename = "DERPPort", default)]
    pub derp_port: u16,
    #[serde(rename = "InsecureForTests", default)]
    pub insecure_for_tests: bool,
    #[serde(
        rename = "STUNTestIP",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub stun_test_ip: String,
    #[serde(rename = "CanPort80", default)]
    pub can_port80: bool,
}

impl DerpNode {
    /// Returns the DERP HTTPS port, defaulting `0` to `443`.
    pub fn effective_derp_port(&self) -> u16 {
        if self.derp_port == 0 {
            443
        } else {
            self.derp_port
        }
    }

    /// Returns the STUN UDP port (`0` -> `3478`, negative -> disabled).
    pub fn effective_stun_port(&self) -> Option<u16> {
        if self.stun_port < 0 {
            None
        } else if self.stun_port == 0 {
            Some(3478)
        } else {
            u16::try_from(self.stun_port).ok()
        }
    }
}

/// Tailnet DNS resolver and MagicDNS configuration (`tailcfg.DNSConfig`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsConfig {
    #[serde(
        rename = "Resolvers",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub resolvers: Vec<DnsResolver>,
    #[serde(
        rename = "Routes",
        default,
        deserialize_with = "deserialize_null_map_vec"
    )]
    pub routes: BTreeMap<String, Vec<DnsResolver>>,
    #[serde(
        rename = "FallbackResolvers",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub fallback_resolvers: Vec<DnsResolver>,
    #[serde(
        rename = "Domains",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub domains: Vec<String>,
    #[serde(rename = "Proxied", default)]
    pub proxied: bool,
    #[serde(
        rename = "CertDomains",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub cert_domains: Vec<String>,
    #[serde(
        rename = "ExtraRecords",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub extra_records: Vec<DnsRecord>,
    #[serde(
        rename = "ExitNodeFilteredSet",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub exit_node_filtered_set: Vec<String>,
}

/// Upstream DNS resolver specification (`dnstype.Resolver`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsResolver {
    #[serde(
        rename = "Addr",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub addr: String,
    #[serde(
        rename = "BootstrapResolution",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub bootstrap_resolution: Vec<String>,
    #[serde(rename = "UseWithExitNode", default)]
    pub use_with_exit_node: bool,
}

/// Static MagicDNS extra record (`tailcfg.DNSRecord`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecord {
    #[serde(
        rename = "Name",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub name: String,
    #[serde(
        rename = "Type",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub record_type: String,
    #[serde(
        rename = "Value",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub value: String,
}

/// Inbound ACL packet filter rule (`tailcfg.FilterRule`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterRule {
    #[serde(
        rename = "SrcIPs",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub src_ips: Vec<String>,
    #[serde(
        rename = "DstPorts",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub dst_ports: Vec<NetPortRange>,
    #[serde(
        rename = "IPProto",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub ip_proto: Vec<i32>,
    #[serde(
        rename = "CapGrant",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub cap_grant: Vec<serde_json::Value>,
    #[serde(rename = "SrcBits", default, skip_serializing_if = "Option::is_none")]
    pub src_bits: Option<serde_json::Value>,
    #[serde(rename = "Bits", default, skip_serializing_if = "Option::is_none")]
    pub bits: Option<serde_json::Value>,
}

/// Destination IP/CIDR/range plus port range in a [`FilterRule`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetPortRange {
    #[serde(rename = "IP", default, deserialize_with = "deserialize_null_default")]
    pub ip: String,
    #[serde(rename = "Ports", default)]
    pub ports: PortRange,
}

/// Inclusive port range (`tailcfg.PortRange`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRange {
    #[serde(rename = "First", default)]
    pub first: u16,
    #[serde(rename = "Last", default)]
    pub last: u16,
}
