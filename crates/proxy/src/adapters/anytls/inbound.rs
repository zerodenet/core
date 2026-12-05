//! Thin configuration projection into the protocol-owned AnyTLS inbound source.

use super::{inbound_user_refs, AnytlsAdapter};
use std::path::Path;
use zero_config::{ConfigError, InboundConfig, InboundProtocolConfig};
use zero_core::{request::Destination, Address};
use zero_platform_tokio::contract::{ChannelError, Impact, Reason, Stage};

use crate::component::RegistrationError;

impl AnytlsAdapter {
    pub(crate) fn inbound_options(
        &self,
        inbound: &InboundConfig,
        source_dir: Option<&Path>,
    ) -> Result<::anytls::component::InboundOptions, RegistrationError> {
        let InboundProtocolConfig::Anytls {
            password,
            users,
            padding_scheme,
            tls,
            up_bps,
            down_bps,
        } = &inbound.protocol
        else {
            return Err(ConfigError::InvalidInbound(
                "AnyTLS factory received another protocol".into(),
            )
            .into());
        };
        let Some(tls) = tls.as_deref() else {
            return Err(ConfigError::InvalidInbound(format!(
                "inbound `{}`: anytls inbound requires tls configuration",
                inbound.tag
            ))
            .into());
        };
        let user_refs = inbound_user_refs(password, users, *up_bps, *down_bps);
        let padding = ::anytls::component::build_inbound_padding(padding_scheme.as_deref())
            .map_err(|source| {
                ChannelError::new(Stage::Prepare, Reason::InvalidConfig, Impact::Component)
                    .with_source(source)
            })?;
        let update = self
            .inbound_profiles
            .prepare(&inbound.tag, &user_refs, padding.clone());
        let initial_users = user_refs
            .iter()
            .copied()
            .map(::anytls::server::AnytlsInboundUserRef::to_credential)
            .collect();
        let initial_profile = ::anytls::server::AnytlsInboundProfile::new(initial_users, padding);
        let request = ::anytls::component::AnytlsInboundListenerRequest::from_tls_profile(
            source_dir,
            tls,
            initial_profile,
        )
        .map_err(|source| {
            ChannelError::new(Stage::Prepare, Reason::InvalidConfig, Impact::Component)
                .with_source(source)
        })?;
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
        Ok(::anytls::component::AnytlsStandardInbound::options(
            listen, request, update, &identity,
        ))
    }
}
