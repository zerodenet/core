//! Resolve the entire selected service path before opening any carrier. Protocol
//! support is determined by actual registered slots, never protocol-name matches.
mod carrier;
mod datagram;
pub(crate) use datagram::ServiceDatagram;
mod roots;
pub(crate) use roots::{dns_roots_for, ServiceRoot};
mod selection;
use super::ProtocolInventory;
use crate::{
    component::{catalog::ComponentPlan, instance::ComponentSlot},
    protocol_registry::OutboundAdapterContext,
    transport::TcpOutboundFailure,
};
pub(crate) use selection::ServiceSelections;
use std::sync::Arc;
use zero_core::{request::Destination, Address};
use zero_engine::ResolvedOutbound;
use zero_platform_tokio::contract::dns::DnsQueryRole;

#[derive(Clone)]
pub(crate) struct ServiceNode {
    pub(crate) slot: Arc<ComponentSlot>,
    pub(crate) tag: Option<String>,
    /// None only for Direct, whose root endpoint is the requested destination.
    pub(crate) endpoint: Option<Destination>,
    pub(crate) wire_endpoint: Option<Destination>,
    pub(crate) role: DnsQueryRole,
    pub(crate) dial: zero_traits::DialPolicy,
}
pub(crate) enum ServicePlan {
    Single(ServiceNode),
    Relay(Vec<ServiceNode>),
    Fallback(Vec<ServiceNode>),
}

impl ProtocolInventory {
    #[cfg(any(test, feature = "managed-stream-runtime"))]
    pub(crate) fn background_nodes(
        &self,
        services: &crate::protocol_registry::TcpExecutionServices,
        binding: &zero_platform_tokio::contract::network::UpstreamBinding,
    ) -> Result<Vec<ServiceNode>, zero_platform_tokio::contract::ChannelError> {
        let invalid = || {
            crate::component::instance::invalid(
                zero_platform_tokio::contract::Reason::StalePlan,
                "background prefix no longer names the actual current roles",
            )
        };
        let components = services
            .components
            .as_ref()
            .map_err(|error| crate::component::instance::retained(error.clone()))?;
        let ctx = OutboundAdapterContext::new(services.config());
        binding
            .prefix
            .iter()
            .map(|role| {
                let tag = components.role_tag(*role).ok_or_else(invalid)?;
                let id = services
                    .snapshot()
                    .plan()
                    .target_id(tag)
                    .ok_or_else(invalid)?;
                let (resolved, _plan) = services
                    .engine()
                    .resolve_target_id_in_snapshot(services.snapshot(), id)
                    .ok_or_else(invalid)?;
                let ResolvedOutbound::Single(leaf) = resolved else {
                    return Err(invalid());
                };
                let node = self
                    .service_node(ctx, &leaf, components)
                    .map_err(|error| invalid().with_source(error.error))?
                    .ok_or_else(invalid)?;
                if node.slot.role_id() != *role
                    || (node.endpoint.is_none()
                        && node.slot.accepted_carrier_provider().is_none()
                        && !components.has_device_carrier_provider(*role)
                        && !components.has_preparing_node_carrier_provider(*role))
                {
                    return Err(invalid());
                }
                Ok(node)
            })
            .collect()
    }
    pub(crate) fn prepare_service_stream(
        &self,
        ctx: OutboundAdapterContext<'_>,
        resolved: &ResolvedOutbound<'_>,
        components: &ComponentPlan,
    ) -> Result<Option<ServicePlan>, TcpOutboundFailure> {
        let node = |leaf| self.service_node(ctx, leaf, components);
        match resolved {
            ResolvedOutbound::Single(leaf) => node(leaf).map(|node| node.map(ServicePlan::Single)),
            ResolvedOutbound::Relay { chain } => {
                let mut nodes = Vec::with_capacity(chain.len());
                for leaf in chain {
                    let Some(node) = node(leaf)? else {
                        return Ok(None);
                    };
                    if node.endpoint.is_none()
                        && (!nodes.is_empty()
                            || (node.slot.accepted_carrier_provider().is_none()
                                && !components.has_device_carrier_provider(node.slot.role_id())
                                && !components
                                    .has_preparing_node_carrier_provider(node.slot.role_id())))
                    {
                        return Ok(None);
                    }
                    nodes.push(node);
                }
                Ok(Some(ServicePlan::Relay(nodes)))
            }
            ResolvedOutbound::Fallback { candidates } => {
                let mut nodes = Vec::with_capacity(candidates.len());
                let mut failure = None;
                for leaf in candidates {
                    match node(leaf) {
                        Ok(Some(node)) => nodes.push(node),
                        Ok(None) => return Ok(None),
                        Err(error) => failure = Some(error),
                    }
                }
                if nodes.is_empty() {
                    match failure {
                        Some(error) => Err(error),
                        None => Ok(None),
                    }
                } else {
                    Ok(Some(ServicePlan::Fallback(nodes)))
                }
            }
        }
    }
}
pub(crate) fn endpoint(host: &str, port: u16) -> Destination {
    let address = match zero_core::address::parse_ip_literal(host) {
        Some(std::net::IpAddr::V4(ip)) => Address::Ipv4(ip.octets()),
        Some(std::net::IpAddr::V6(ip)) => Address::Ipv6(ip.octets()),
        None => Address::Domain(host.into()),
    };
    Destination::new(address, port)
}
