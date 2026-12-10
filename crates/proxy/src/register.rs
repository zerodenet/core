//! Compiled protocol registration boundary.

mod packet_and_quic;
mod standard;
mod stream_protocols;

use std::sync::Arc;
use zero_traits::ProtocolMetadata;

use crate::component::background::BackgroundNetwork;
use crate::protocol_registry::ProtocolRegistry;

pub(super) struct RegistrationBundle {
    pub(super) registry: ProtocolRegistry,
    pub(super) components: crate::component::ComponentRegistry<zero_config::OutboundConfig>,
    pub(super) devices: crate::adapters::devices::Devices,
    pub(super) background: Option<Arc<crate::component::background::BackgroundNetwork>>,
    pub(super) node_network: Option<Arc<crate::component::background::BackgroundNetwork>>,
    #[cfg(feature = "browser-dialer-runtime")]
    pub(super) browser_registry:
        std::sync::LazyLock<zero_transport::browser_dialer::registry::Registry>,
}

pub(crate) fn compiled_registries() -> (
    ProtocolRegistry,
    crate::component::ComponentRegistry<zero_config::OutboundConfig>,
    Arc<crate::adapters::devices::Devices>,
) {
    compiled_registries_with_background(None)
}

pub(crate) fn compiled_registries_with_background(
    background: Option<Arc<BackgroundNetwork>>,
) -> (
    ProtocolRegistry,
    crate::component::ComponentRegistry<zero_config::OutboundConfig>,
    Arc<crate::adapters::devices::Devices>,
) {
    compiled_registries_with_network(background.clone(), background)
}

pub(crate) fn compiled_registries_with_network(
    background: Option<Arc<BackgroundNetwork>>,
    node_network: Option<Arc<BackgroundNetwork>>,
) -> (
    ProtocolRegistry,
    crate::component::ComponentRegistry<zero_config::OutboundConfig>,
    Arc<crate::adapters::devices::Devices>,
) {
    let device_network = node_network.as_ref().or(background.as_ref()).cloned();
    let direct_adapter = Arc::new(crate::adapters::direct::DirectAdapter::default());
    let mut components = crate::component::ComponentRegistry::default();
    components
        .register_with_resources(
            crate::adapters::direct::DirectAdapter::default().descriptor(),
            crate::component::DirectFactory,
            {
                let network = node_network.clone();
                let direct = direct_adapter.clone();
                move |input, resources| {
                    if let Some(network) = &network {
                        crate::component::native_dns::prepare(resources, network.clone())?;
                        crate::component::native_dns::prepare_node(resources, network.clone())?;
                    }
                    #[cfg(feature = "raw-ip-runtime")]
                    let options = direct.direct_options(input, resources)?;
                    #[cfg(not(feature = "raw-ip-runtime"))]
                    let options = {
                        let _ = &direct;
                        crate::adapters::direct::factory::decode(input)
                            .map_err(crate::component::RegistrationError::Options)?
                    };
                    Ok(options
                        .with_runtime_budgets(resources.candidate().map(|config| &config.runtime)))
                }
            },
        )
        .expect("unique built-in Direct registration");
    components
        .declare("socks5", "socks5")
        .expect("unique SOCKS5 declaration");
    components
        .declare("http", "http")
        .expect("unique HTTP declaration");
    components
        .declare("trojan", "trojan")
        .expect("unique Trojan declaration");
    components
        .declare("vmess", "vmess")
        .expect("unique VMess declaration");
    components
        .declare("vless", "vless")
        .expect("unique VLESS declaration");
    components
        .declare("anytls", "anytls")
        .expect("unique AnyTLS declaration");
    components
        .declare("tuic", "tuic")
        .expect("unique TUIC declaration");
    components
        .declare("masque", "masque")
        .expect("unique MASQUE declaration");
    components
        .declare("shadowtls", "shadowtls")
        .expect("unique ShadowTLS declaration");
    let mut registry = ProtocolRegistry::default();
    registry
        .inbounds
        .register_with_resources(
            crate::adapters::direct::DirectAdapter::default().descriptor(),
            crate::adapters::direct::inbound::Factory,
            |input, resources| {
                let defaults = zero_config::RuntimeOptionsConfig::default();
                let runtime = resources
                    .candidate()
                    .map(|candidate| &candidate.runtime)
                    .unwrap_or(&defaults);
                crate::adapters::direct::inbound::options_in_runtime(input, runtime)
                    .map_err(Into::into)
            },
        )
        .expect("unique built-in Direct inbound component registration");
    registry
        .inbounds
        .register_with_resources(
            crate::adapters::transparent::TproxyAdapter.descriptor(),
            crate::adapters::transparent::TproxyFactory,
            |input, resources| {
                let defaults = zero_config::RuntimeOptionsConfig::default();
                let runtime = resources
                    .candidate()
                    .map(|candidate| &candidate.runtime)
                    .unwrap_or(&defaults);
                crate::adapters::transparent::tproxy_options_in_runtime(input, runtime)
                    .map_err(Into::into)
            },
        )
        .expect("unique built-in TPROXY inbound component registration");
    registry
        .inbounds
        .register_with_resources(
            crate::adapters::transparent::RedirectAdapter.descriptor(),
            crate::adapters::transparent::RedirectFactory,
            |input, resources| {
                let defaults = zero_config::RuntimeOptionsConfig::default();
                let runtime = resources
                    .candidate()
                    .map(|candidate| &candidate.runtime)
                    .unwrap_or(&defaults);
                crate::adapters::transparent::redirect_options_in_runtime(input, runtime)
                    .map_err(Into::into)
            },
        )
        .expect("unique built-in REDIRECT inbound component registration");

    let mut bundle = RegistrationBundle {
        registry,
        components,
        devices: crate::adapters::devices::Devices::default(),
        background: background.clone(),
        node_network: node_network.clone(),
        // Cold and allocation-free until an individual compiled adapter requests it.
        #[cfg(feature = "browser-dialer-runtime")]
        browser_registry: std::sync::LazyLock::new(
            zero_transport::browser_dialer::registry::Registry::default,
        ),
    };
    let _ = (&bundle.background, &bundle.node_network);

    standard::register_socks5_and_http(&mut bundle, node_network.as_ref());
    stream_protocols::register_vless(&mut bundle, background.as_ref(), node_network.as_ref());
    packet_and_quic::register_hysteria2(&mut bundle, node_network.as_ref());
    packet_and_quic::register_tuic(&mut bundle);
    packet_and_quic::register_masque(&mut bundle);
    stream_protocols::register_shadowsocks_trojan_vmess(
        &mut bundle,
        background.as_ref(),
        node_network.as_ref(),
    );
    stream_protocols::register_anytls(&mut bundle);
    stream_protocols::register_shadowtls(&mut bundle);
    packet_and_quic::register_mieru_and_wireguard(&mut bundle, node_network.as_ref());
    packet_and_quic::register_tailscale(&mut bundle);
    standard::register_mixed(&mut bundle);

    #[cfg(feature = "udp-runtime")]
    {
        let adapter = direct_adapter.clone();
        #[cfg(feature = "raw-ip-runtime")]
        {
            bundle.devices.direct = Some(adapter.clone());
        }
        bundle.registry.register_standard_protocol(adapter);
    }
    #[cfg(not(feature = "udp-runtime"))]
    {
        bundle.registry.register_standard_protocol(direct_adapter);
    }
    bundle
        .registry
        .register_standard_protocol(Arc::new(crate::adapters::transparent::TproxyAdapter));
    bundle
        .registry
        .register_standard_protocol(Arc::new(crate::adapters::transparent::RedirectAdapter));
    // Every adapter must exist before the one actual Packet Root is injected.
    // The same network source contains only weak current services.
    bundle.devices.set_node_network(device_network.as_ref());
    (bundle.registry, bundle.components, Arc::new(bundle.devices))
}

#[cfg(test)]
pub(crate) fn component_registry(
) -> crate::component::ComponentRegistry<zero_config::OutboundConfig> {
    compiled_registries().1
}

#[cfg(test)]
pub(crate) fn protocol_registry() -> ProtocolRegistry {
    compiled_registries().0
}

pub(crate) fn compiled_protocol_features() -> Vec<String> {
    compiled_registries()
        .0
        .compiled_feature_names()
        .into_iter()
        .map(str::to_owned)
        .collect()
}
