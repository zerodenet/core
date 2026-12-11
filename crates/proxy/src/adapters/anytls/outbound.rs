//! Cold configuration projection for AnyTLS outbound (`PoolFactory` + `PooledRoleFactory`).

use super::AnytlsAdapter;
use crate::component::{background::pool, RegistrationError, ResourcePreparation};
use std::{num::NonZeroUsize, path::Path, sync::Arc, time::Duration};
use zero_config::{ConfigError, OutboundConfig, OutboundProtocolConfig};
use zero_core::{component::NetworkGeneration, request::Destination, Address};
use zero_platform_tokio::contract::network::UpstreamBinding;
use zero_transport::profile::OwnedClientTlsProfile;

pub(crate) const LEGACY_CONNECT_STAGE: &str = "connect_upstream_anytls";

impl AnytlsAdapter {
    pub(crate) fn outbound_options(
        &self,
        input: &OutboundConfig,
        resources: &mut ResourcePreparation<'_>,
        factory: Option<Arc<pool::Factory>>,
    ) -> Result<::anytls::component::RoleOptions, RegistrationError> {
        let OutboundProtocolConfig::Anytls {
            server,
            port,
            password,
            idle_session_check_interval_secs,
            idle_session_timeout_secs,
            min_idle_session,
            tls,
        } = &input.protocol
        else {
            return Err(ConfigError::InvalidOutbound(format!(
                "outbound `{}` is not AnyTLS",
                input.tag
            ))
            .into());
        };

        let is_ip_literal = zero_core::address::parse_ip_literal(server).is_some();
        let endpoint = Destination::new(
            match zero_core::address::parse_ip_literal(server) {
                Some(std::net::IpAddr::V4(ip)) => Address::Ipv4(ip.octets()),
                Some(std::net::IpAddr::V6(ip)) => Address::Ipv6(ip.octets()),
                None => Address::Domain(server.clone()),
            },
            *port,
        );

        let tls_profile = match tls.as_deref() {
            Some(cfg) => OwnedClientTlsProfile::from_profile(cfg),
            None => OwnedClientTlsProfile {
                options: Default::default(),
                server_name: (!is_ip_literal).then(|| server.clone()),
                disable_sni: false,
                ca_cert_path: None,
                insecure: false,
                alpn: Vec::new(),
                client_fingerprint: None,
            },
        };
        let server_name = tls_profile
            .server_name
            .as_deref()
            .filter(|name| !name.is_empty())
            .unwrap_or(server)
            .to_owned();

        let check_interval = Duration::from_secs(
            idle_session_check_interval_secs
                .unwrap_or(::anytls::pool::DEFAULT_IDLE_SESSION_CHECK_INTERVAL.as_secs()),
        );
        let timeout = Duration::from_secs(
            idle_session_timeout_secs
                .unwrap_or(::anytls::pool::DEFAULT_IDLE_SESSION_TIMEOUT.as_secs()),
        );
        let timing = ::anytls::pool::PoolTimingPolicy::clamped(
            check_interval,
            timeout,
            min_idle_session.unwrap_or(0),
            false,
        );

        let limit = resources
            .candidate()
            .map(|c| c.runtime.effective_native_mux_max_carriers())
            .unwrap_or(4);
        let carriers = NonZeroUsize::new(limit)
            .filter(|n| n.get() <= 4096)
            .ok_or_else(|| {
                RegistrationError::Options(ConfigError::InvalidRuntime(
                    "invalid AnyTLS pool carrier limit".into(),
                ))
            })?;

        let binding = UpstreamBinding {
            prefix: vec![],
            dial: input.dial.to_policy(),
            network_generation: factory
                .as_ref()
                .map(|factory| factory.generation)
                .unwrap_or(NetworkGeneration(0)),
        };

        let options = ::anytls::component::OutboundOptions::new(
            &input.tag,
            endpoint,
            server_name,
            password,
            tls_profile,
            resources.source_dir().map(Path::to_path_buf),
            timing,
            binding,
            carriers,
            Duration::from_secs(5),
        )
        .map_err(|source| {
            ConfigError::InvalidOutbound(format!("outbound `{}`: {source}", input.tag))
        })?;

        let mut prepared = options.prepare(&self.session_pool).map_err(|source| {
            ConfigError::InvalidOutbound(format!("outbound `{}`: {source}", input.tag))
        })?;

        let owner = if let Some(factory) = factory {
            if resources.candidate().is_some() && !is_ip_literal {
                let node =
                    crate::component::native_dns::prepare_node(resources, factory.network.clone())?;
                prepared = prepared.with_node_dependency(node);
            }
            resources.share(
                "anytls.session_pool",
                factory,
                Arc::new(pool::Options {
                    pool: prepared.pool_options().clone(),
                    tag: input.tag.clone(),
                    wire_endpoint: Destination::new(Address::Domain(server.clone()), *port),
                }),
            )?
        } else {
            resources.share(
                "anytls.session_pool",
                Arc::new(::anytls::component::PoolFactory),
                prepared.pool_options().clone(),
            )?
        };

        Ok(prepared.bind(owner))
    }
}
