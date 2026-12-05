//! Cold configuration projection for ShadowTLS v3 outbound.

use std::{
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::Arc,
};
use zero_config::{ConfigError, OutboundConfig, OutboundProtocolConfig};
use zero_core::{request::Destination, Address};
use zero_platform_tokio::contract::{ChannelError, Impact, Reason, Stage};

use crate::component::{
    background::{stateless, BackgroundNetwork},
    RegistrationError, ResourcePreparation,
};

pub(crate) const LEGACY_CONNECT_STAGE: &str = "connect_upstream_shadowtls";

pub(crate) fn component_options(
    input: &OutboundConfig,
    source_dir: Option<&Path>,
    max_file_bytes: usize,
) -> Result<::shadowtls::component::OutboundOptions, RegistrationError> {
    let OutboundProtocolConfig::Shadowtls {
        server,
        port,
        password,
        sni,
        strict_mode,
        client_fingerprint,
        insecure,
        ca_cert_path,
        ..
    } = &input.protocol
    else {
        return Err(ConfigError::InvalidOutbound(format!(
            "outbound `{}` is not ShadowTLS",
            input.tag
        ))
        .into());
    };
    let endpoint = destination(server, *port);
    let fingerprint = client_fingerprint
        .as_deref()
        .map(|value| value.parse::<ztls::fingerprint::ClientHelloProfile>())
        .transpose()
        .map_err(|source| {
            ConfigError::InvalidOutbound(format!("outbound `{}`: {source}", input.tag))
        })?;
    let ca_cert_pem = match ca_cert_path.as_deref() {
        Some(raw) => {
            let path = PathBuf::from(raw);
            let resolved = if path.is_absolute() {
                path
            } else if let Some(dir) = source_dir {
                dir.join(path)
            } else {
                path
            };
            let bytes = zero_runtime::configuration::ConfigurationSource::read_preparation_file(
                &resolved,
                max_file_bytes,
            )
            .map_err(|source| {
                RegistrationError::Planning(
                    ChannelError::new(Stage::Prepare, Reason::Io, Impact::Component)
                        .with_source(source),
                )
            })?;
            Some(bytes)
        }
        None => None,
    };
    ::shadowtls::component::OutboundOptions::new(
        endpoint,
        password,
        sni,
        *strict_mode,
        fingerprint,
        *insecure,
        ca_cert_pem,
        input.dial.to_policy(),
    )
    .map_err(|source| {
        ConfigError::InvalidOutbound(format!("outbound `{}`: {source}", input.tag)).into()
    })
}

pub(crate) fn stateless_options(
    input: &OutboundConfig,
    resources: &mut ResourcePreparation<'_>,
    network: Arc<BackgroundNetwork>,
) -> Result<stateless::Options<::shadowtls::component::OutboundOptions>, RegistrationError> {
    let OutboundProtocolConfig::Shadowtls { server, port, .. } = &input.protocol else {
        return Err(ConfigError::InvalidOutbound(format!(
            "outbound `{}` is not ShadowTLS",
            input.tag
        ))
        .into());
    };
    let defaults = zero_config::RuntimeOptionsConfig::default();
    let max_file_bytes = resources
        .candidate()
        .map(|config| config.runtime.effective_file_read_max_bytes())
        .unwrap_or_else(|| defaults.effective_file_read_max_bytes());
    let inner = component_options(input, resources.source_dir(), max_file_bytes)?;
    let limit = NonZeroUsize::new(
        resources
            .candidate()
            .map(|config| config.runtime.effective_native_stream_max_originals())
            .unwrap_or(256),
    )
    .filter(|limit| limit.get() <= 4096)
    .ok_or_else(|| {
        RegistrationError::Options(ConfigError::InvalidRuntime(
            "invalid ShadowTLS stream original limit".into(),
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
