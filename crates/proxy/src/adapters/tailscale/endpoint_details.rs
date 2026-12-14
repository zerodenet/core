//! Streaming serializer for `zero.endpoint.tailscale.v1` endpoint details.

use std::net::IpAddr;

use serde::ser::{SerializeSeq, SerializeStruct};
use serde::{Serialize, Serializer};

use super::observation::{TailscaleObservationRows, TailscalePeerRow};

pub(crate) const SCHEMA_ID: &str = "zero.endpoint.tailscale.v1";
pub(crate) const SCHEMA_VERSION: u32 = 1;

pub(crate) struct Details<'a> {
    pub(crate) facts: &'a TailscaleObservationRows,
}

impl Serialize for Details<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let f = self.facts;
        let mut out = s.serialize_struct("TailscaleEndpointDetails", 15)?;
        out.serialize_field("phase", f.phase)?;
        out.serialize_field("self_node_key", &f.self_node_key)?;
        out.serialize_field("self_addresses", &Addresses(&f.self_addresses))?;
        out.serialize_field("home_derp", &f.home_derp)?;
        out.serialize_field("selected_exit_node", &f.selected_exit_node)?;
        out.serialize_field("magic_dns_suffix", &f.magic_dns_suffix)?;
        out.serialize_field("connected_derp_regions", &f.connected_derp_regions)?;
        out.serialize_field("derp_latencies_ms", &f.derp_latencies_ms)?;
        out.serialize_field("mapping_varies_by_dest_ip", &f.mapping_varies_by_dest_ip)?;
        out.serialize_field("working_ipv6", &f.working_ipv6)?;
        out.serialize_field("portmap_protocol", &f.portmap_protocol)?;
        out.serialize_field("portmap_external_addr", &f.portmap_external_addr)?;
        out.serialize_field("advertised_endpoints", &f.advertised_endpoints)?;
        out.serialize_field("last_error", &f.last_error)?;
        out.serialize_field("peers", &Peers(&f.peers))?;
        out.end()
    }
}

struct Addresses<'a>(&'a [IpAddr]);

impl Serialize for Addresses<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(Some(self.0.len()))?;
        for addr in self.0 {
            seq.serialize_element(&Displayed(addr))?;
        }
        seq.end()
    }
}

struct Displayed<'a>(&'a dyn std::fmt::Display);

impl Serialize for Displayed<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self.0)
    }
}

struct Peers<'a>(&'a [TailscalePeerRow]);

impl Serialize for Peers<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(Some(self.0.len()))?;
        for peer in self.0 {
            seq.serialize_element(&Peer(peer))?;
        }
        seq.end()
    }
}

struct Peer<'a>(&'a TailscalePeerRow);

impl Serialize for Peer<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut out = s.serialize_struct("TailscaleEndpointPeer", 8)?;
        out.serialize_field("public_key", &self.0.public_key)?;
        out.serialize_field("home_derp", &self.0.home_derp)?;
        out.serialize_field("effective_derp", &self.0.effective_derp)?;
        out.serialize_field("active_path", &self.0.active_path)?;
        out.serialize_field("best_addr", &self.0.best_addr)?;
        out.serialize_field("best_addr_latency_ms", &self.0.best_addr_latency_ms)?;
        out.serialize_field("trusted_direct", &self.0.trusted_direct)?;
        out.serialize_field("last_handshake_age_ms", &self.0.last_handshake_age_ms)?;
        out.end()
    }
}
