use super::*;
use serde::ser::{SerializeMap, SerializeSeq};

pub(super) struct Rows<'a>(pub(super) &'a ProxyHealthQuery<'a>);

impl Serialize for Rows<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut out = s.serialize_seq(Some(self.0.rows.len()))?;
        for row in &self.0.rows {
            out.serialize_element(&Row {
                tag: &self.0.snapshot.config().outbounds[row.outbound].tag,
                facts: &row.facts,
            })?;
        }
        out.end()
    }
}

struct Row<'a> {
    tag: &'a str,
    facts: &'a zero_api::OutboundDeviceHealthSnapshot,
}

impl Serialize for Row<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let facts = self.facts;
        let mut out = s.serialize_map(None)?;
        out.serialize_entry("tag", self.tag)?;
        out.serialize_entry("peer_index", &facts.peer_index)?;
        out.serialize_entry("state", &facts.state)?;
        if let Some(age) = facts.last_handshake_age_ms {
            out.serialize_entry("last_handshake_age_ms", &age)?;
        }
        if let Some(age) = facts.last_authenticated_packet_age_ms {
            out.serialize_entry("last_authenticated_packet_age_ms", &age)?;
        }
        out.serialize_entry(
            "endpoint_resolution_failed",
            &facts.endpoint_resolution_failed,
        )?;
        if let Some(diagnostics) = &facts.diagnostics {
            out.serialize_entry("diagnostics", diagnostics)?;
        }
        out.end()
    }
}

pub(super) fn control_link_workspace_bytes(status: &zero_api::ControlLinkStatus) -> usize {
    std::mem::size_of::<zero_api::ControlLinkStatus>()
        + status.connected_url.as_ref().map_or(0, String::len)
        + status.active_scheme.as_ref().map_or(0, String::len)
        + status.last_error.as_ref().map_or(0, String::len)
}
