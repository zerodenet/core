//! Thin configuration projection into the protocol-owned ShadowTLS v3 inbound source.

use super::{inbound_user_refs, ShadowtlsAdapter};
use ::shadowtls::{
    component::{InboundOptions, ShadowTlsInboundListenerRequest, ShadowTlsStandardInbound},
    server::{
        HandshakeServerTarget, ServerHandshakeConfig, ShadowTlsInboundProfile,
        ShadowTlsInboundUserRef,
    },
};
use std::collections::HashMap;
use std::path::Path;
use zero_config::{ConfigError, InboundConfig, InboundProtocolConfig};
use zero_core::{request::Destination, Address};
use zero_platform_tokio::contract::{ChannelError, Impact, Reason, Stage};

use crate::component::RegistrationError;

impl ShadowtlsAdapter {
    pub(crate) fn inbound_options(
        &self,
        inbound: &InboundConfig,
        source_dir: Option<&Path>,
    ) -> Result<InboundOptions, RegistrationError> {
        let InboundProtocolConfig::Shadowtls {
            password,
            users,
            handshake,
            handshake_for_server_name,
            detour_server,
            detour_port,
            up_bps,
            down_bps,
            ..
        } = &inbound.protocol
        else {
            return Err(ConfigError::InvalidInbound(
                "ShadowTLS factory received another protocol".into(),
            )
            .into());
        };
        let user_refs = inbound_user_refs(password, users, *up_bps, *down_bps);
        let update = self.inbound_profiles.prepare(&inbound.tag, &user_refs);
        let initial_users = user_refs
            .iter()
            .copied()
            .map(ShadowTlsInboundUserRef::to_credential)
            .collect();
        let initial_profile = ShadowTlsInboundProfile::new(initial_users);
        let sni_overrides: HashMap<String, HandshakeServerTarget> = handshake_for_server_name
            .iter()
            .map(|(sni, target)| {
                (
                    sni.clone(),
                    HandshakeServerTarget::new(&target.server, target.port),
                )
            })
            .collect();
        let handshake_config = ServerHandshakeConfig::new(HandshakeServerTarget::new(
            &handshake.server,
            handshake.port,
        ))
        .with_sni_overrides(sni_overrides);
        let detour = destination(detour_server, *detour_port);
        let request =
            ShadowTlsInboundListenerRequest::new(initial_profile, handshake_config, detour);

        let endpoint =
            zero_core::address::socket_addr(&inbound.listen.address, inbound.listen.port);
        let listen = Destination::new(
            match endpoint.map(|endpoint| endpoint.ip()) {
                Some(std::net::IpAddr::V4(ip)) => Address::Ipv4(ip.octets()),
                Some(std::net::IpAddr::V6(ip)) => Address::Ipv6(ip.octets()),
                None => Address::Domain(inbound.listen.address.clone()),
            },
            inbound.listen.port,
        );
        let mut identity = serde_json::to_vec(inbound).map_err(|source| {
            ChannelError::new(Stage::Prepare, Reason::InvalidConfig, Impact::Component)
                .with_source(source)
        })?;
        if let Some(directory) = source_dir {
            identity.extend_from_slice(directory.as_os_str().as_encoded_bytes());
        }
        Ok(ShadowTlsStandardInbound::options(
            listen, request, update, &identity,
        ))
    }
}

fn destination(server: &str, port: u16) -> Destination {
    Destination::new(
        match zero_core::address::parse_ip_literal(server) {
            Some(std::net::IpAddr::V4(ip)) => Address::Ipv4(ip.octets()),
            Some(std::net::IpAddr::V6(ip)) => Address::Ipv6(ip.octets()),
            None => Address::Domain(server.to_owned()),
        },
        port,
    )
}
