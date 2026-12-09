//! Standard built-in, SOCKS5, HTTP, and Mixed protocol registrations.
#[allow(unused_imports)]
use std::sync::Arc;

use super::{BackgroundNetwork, RegistrationBundle};

pub(super) fn register_socks5_and_http(
    bundle: &mut RegistrationBundle,
    node_network: Option<&Arc<BackgroundNetwork>>,
) {
    let _ = bundle;
    let _ = node_network;
    #[cfg(feature = "socks5")]
    {
        use zero_traits::ProtocolMetadata;

        use crate::adapters::socks5::Socks5Adapter;
        bundle
            .components
            .register_with_resources(
                ::socks5::Socks5Protocol.descriptor(),
                ::socks5::component::Factory,
                {
                    let network = node_network.cloned();
                    let native = network.is_some();
                    move |input, resources| {
                        let mut options = crate::adapters::socks5::component_options(input)
                            .map_err(crate::component::RegistrationError::Options)?;
                        if native {
                            let limit = resources
                                .candidate()
                                .map(|config| {
                                    config.runtime.effective_native_stream_max_originals()
                                })
                                .unwrap_or(256);
                            options = options
                                .with_carrier_limit(std::num::NonZeroUsize::new(limit).unwrap());
                            // A literal Stream does not consume Node DNS. The
                            // dynamic UDP BND resolver still uses the actual
                            // Host Node source and its query/issuer fences.
                            if resources.candidate().is_some()
                                && input.protocol.endpoint().is_some_and(|(host, _)| {
                                    zero_core::address::parse_ip_literal(host).is_none()
                                })
                            {
                                let dns = crate::component::native_dns::prepare_node(
                                    resources,
                                    network.clone().expect("actual Node provider"),
                                )?;
                                options = options.with_node_dns(dns);
                            }
                        }
                        Ok(options)
                    }
                },
            )
            .expect("unique SOCKS5 component registration");
        bundle
            .components
            .set_legacy_connect_stage("socks5", crate::adapters::socks5::LEGACY_CONNECT_STAGE);

        bundle
            .registry
            .inbounds
            .register_with_resources(
                ::socks5::Socks5Protocol.descriptor(),
                ::socks5::component::listener::InboundFactory,
                |input, resources| {
                    let defaults = zero_config::RuntimeOptionsConfig::default();
                    let runtime = resources
                        .candidate()
                        .map(|candidate| &candidate.runtime)
                        .unwrap_or(&defaults);
                    crate::adapters::socks5::inbound::component_options_in_runtime(input, runtime)
                        .map_err(Into::into)
                },
            )
            .expect("unique SOCKS5 inbound component registration");
        bundle.registry.register_standard_packet_carrier(
            Arc::new(Socks5Adapter),
            Socks5Adapter::cold_packet_path_projection,
        );
    }
    #[cfg(feature = "http")]
    {
        use zero_traits::ProtocolMetadata;

        use crate::adapters::http::HttpConnectAdapter;
        bundle
            .registry
            .inbounds
            .register_with_resources(
                ::http::HttpConnectProtocol.descriptor(),
                ::http::component::InboundFactory,
                |input, resources| {
                    let defaults = zero_config::RuntimeOptionsConfig::default();
                    let runtime = resources
                        .candidate()
                        .map(|candidate| &candidate.runtime)
                        .unwrap_or(&defaults);
                    crate::adapters::http::component_options_in_runtime(input, runtime)
                        .map_err(Into::into)
                },
            )
            .expect("unique HTTP inbound component registration");
        bundle
            .registry
            .register_standard_protocol(Arc::new(HttpConnectAdapter));
    }
}

pub(super) fn register_mixed(bundle: &mut RegistrationBundle) {
    let _ = bundle;
    #[cfg(feature = "mixed")]
    {
        use zero_traits::ProtocolMetadata;

        use crate::adapters::mixed::MixedAdapter;
        bundle
            .registry
            .inbounds
            .register_with_resources(
                MixedAdapter.descriptor(),
                crate::adapters::mixed::inbound::Factory,
                |input, resources| {
                    let defaults = zero_config::RuntimeOptionsConfig::default();
                    let runtime = resources
                        .candidate()
                        .map(|candidate| &candidate.runtime)
                        .unwrap_or(&defaults);
                    crate::adapters::mixed::inbound::component_options_in_runtime(input, runtime)
                        .map_err(Into::into)
                },
            )
            .expect("unique mixed inbound component registration");
        bundle
            .registry
            .register_standard_protocol(Arc::new(MixedAdapter));
    }
}
