//! Cold configuration projection for HTTP/HTTPS CONNECT outbound.

use std::{
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::Arc,
};
use zero_config::{ConfigError, OutboundConfig, OutboundProtocolConfig};
use zero_core::{request::Destination, Address};
use zero_transport::profile::OwnedClientTlsProfile;

use crate::component::{
    background::{stateless, BackgroundNetwork},
    RegistrationError, ResourcePreparation,
};

pub(crate) const LEGACY_CONNECT_STAGE: &str = "connect_upstream_http";

pub(crate) fn component_options(
    input: &OutboundConfig,
    source_dir: Option<&Path>,
) -> Result<::http::component::OutboundOptions, ConfigError> {
    let OutboundProtocolConfig::Http {
        server,
        port,
        username,
        password,
        headers,
        tls,
    } = &input.protocol
    else {
        return Err(ConfigError::InvalidOutbound(format!(
            "outbound `{}` is not HTTP",
            input.tag
        )));
    };
    let endpoint = destination(server, *port);
    let auth =
        ::http::component::BasicAuth::from_optional(username.as_deref(), password.as_deref())
            .map_err(|source| {
                ConfigError::InvalidOutbound(format!("outbound `{}`: {source}", input.tag))
            })?;
    let header_pairs = headers
        .iter()
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    let tls_profile = tls.as_ref().map(|cfg| {
        let mut profile = OwnedClientTlsProfile::from_profile(cfg.as_ref());
        if let Some(ca_path) = profile.ca_cert_path.as_deref() {
            let path = PathBuf::from(ca_path);
            if !path.is_absolute() {
                if let Some(dir) = source_dir {
                    profile.ca_cert_path = Some(dir.join(path).to_string_lossy().into_owned());
                }
            }
        }
        profile
    });
    ::http::component::OutboundOptions::new(
        endpoint,
        auth,
        header_pairs,
        tls_profile,
        input.dial.to_policy(),
    )
    .map_err(|source| ConfigError::InvalidOutbound(format!("outbound `{}`: {source}", input.tag)))
}

pub(crate) fn stateless_options(
    input: &OutboundConfig,
    resources: &mut ResourcePreparation<'_>,
    network: Arc<BackgroundNetwork>,
) -> Result<stateless::Options<::http::component::OutboundOptions>, RegistrationError> {
    let OutboundProtocolConfig::Http { server, port, .. } = &input.protocol else {
        return Err(
            ConfigError::InvalidOutbound(format!("outbound `{}` is not HTTP", input.tag)).into(),
        );
    };
    let inner = component_options(input, resources.source_dir())?;
    let limit = NonZeroUsize::new(
        resources
            .candidate()
            .map(|config| config.runtime.effective_native_stream_max_originals())
            .unwrap_or(256),
    )
    .filter(|limit| limit.get() <= 4096)
    .ok_or_else(|| {
        RegistrationError::Options(ConfigError::InvalidRuntime(
            "invalid HTTP stream original limit".into(),
        ))
    })?;
    let mut options = stateless::Options::new(
        inner,
        destination(server, *port),
        input.dial.to_policy(),
        limit,
    )
    .with_cleanup_network(network.clone());
    if resources.candidate().is_some() && zero_core::address::parse_ip_literal(server).is_none() {
        let dns = crate::component::native_dns::prepare_node(resources, network)?;
        options = options.with_node_dns(dns);
    }
    Ok(options)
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
