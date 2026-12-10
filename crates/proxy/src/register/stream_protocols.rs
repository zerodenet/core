//! VLESS, Shadowsocks, Trojan, VMess, AnyTLS, and ShadowTLS protocol registrations.
#[allow(unused_imports)]
use std::sync::Arc;
#[allow(unused_imports)]
use zero_traits::ProtocolMetadata;

use super::{BackgroundNetwork, RegistrationBundle};

pub(super) fn register_vless(
    bundle: &mut RegistrationBundle,
    background: Option<&Arc<BackgroundNetwork>>,
    node_network: Option<&Arc<BackgroundNetwork>>,
) {
    let _ = bundle;
    let _ = node_network;
    let _ = background;
    #[cfg(feature = "vless")]
    {
        use zero_traits::ProtocolMetadata;

        use crate::adapters::vless::VlessAdapter;
        let mut adapter = VlessAdapter::default();
        adapter.set_browser_registry(bundle.browser_registry.clone());
        adapter.native_node_dns = node_network.is_some() || background.is_some();
        let adapter = Arc::new(adapter);
        if let Some(network) = background.cloned() {
            let factory = Arc::new(crate::component::background::pool::Factory::new(network));
            let projected = adapter.clone();
            let selected = adapter.clone();
            bundle
                .components
                .register_with_resources_where(
                    ::vless::metadata::VlessProtocol.descriptor(),
                    crate::adapters::vless::component::mux::Factory,
                    crate::adapters::vless::component::mux::eligible,
                    move |input, resources| {
                        let mut options =
                            projected.owned_mux_options(input, resources, factory.clone())?;
                        if crate::adapters::vless::component::mux::taskless_domain(input)
                            && resources.candidate().is_some()
                        {
                            let dns = crate::component::native_dns::prepare_node(
                                resources,
                                factory.network.clone(),
                            )?;
                            options.bind_node_dns(dns);
                        }
                        crate::adapters::vless::component::mux::declare_packet_path(
                            input, &options, resources,
                        )?;
                        Ok(options)
                    },
                )
                .expect("unique owned vless component registration");
            bundle
                .components
                .set_candidate_acceptance("vless", move |input, config| {
                    if crate::adapters::vless::component::grpc::eligible(input) {
                        crate::adapters::vless::component::grpc::selected(
                            input,
                            config,
                            selected.native_node_dns,
                        )
                    } else {
                        true
                    }
                });
        } else if let Some(network) = node_network.cloned() {
            let factory = Arc::new(crate::component::background::pool::Factory::new(network));
            let projected = adapter.clone();
            let selected = adapter.clone();
            bundle
                .components
                .register_with_resources_where(
                    ::vless::metadata::VlessProtocol.descriptor(),
                    crate::adapters::vless::component::mux::Factory,
                    crate::adapters::vless::component::mux::eligible,
                    move |input, resources| {
                        let mut options =
                            projected.production_mux_options(input, resources, factory.clone())?;
                        if crate::adapters::vless::component::mux::taskless_domain(input)
                            && resources.candidate().is_some()
                        {
                            let dns = crate::component::native_dns::prepare_node(
                                resources,
                                factory.network.clone(),
                            )?;
                            options.bind_node_dns(dns);
                        }
                        crate::adapters::vless::component::mux::declare_packet_path(
                            input, &options, resources,
                        )?;
                        Ok(options)
                    },
                )
                .expect("unique ordinary vless prefix registration");
            bundle
                .components
                .set_candidate_acceptance("vless", move |input, config| {
                    selected.production_selected(input, config, true)
                });
        } else {
            let projected = adapter.clone();
            bundle
                .components
                .register_where(
                    ::vless::metadata::VlessProtocol.descriptor(),
                    crate::adapters::vless::component::base::Factory,
                    crate::adapters::vless::component::base::eligible,
                    move |input| projected.base_options(input),
                )
                .expect("unique VLESS component registration");
        }
        bundle
            .components
            .set_legacy_connect_stage("vless", crate::adapters::vless::LEGACY_CONNECT_STAGE);
        let inbound_adapter = adapter.clone();
        bundle
            .registry
            .inbounds
            .register_with_resources(
                ::vless::metadata::VlessProtocol.descriptor(),
                ::vless::component::inbound::listener::Factory,
                move |input, resources| {
                    let defaults = zero_config::RuntimeOptionsConfig::default();
                    let runtime = resources
                        .candidate()
                        .map(|candidate| &candidate.runtime)
                        .unwrap_or(&defaults);
                    let options = match resources.candidate() {
                        Some(candidate) => inbound_adapter.inbound_options_in_runtime(
                            input,
                            resources.source_dir(),
                            &candidate.runtime,
                        ),
                        // Explicit primitive fixture preparation has no Proxy candidate.
                        None => inbound_adapter.inbound_options(input, resources.source_dir()),
                    }?;
                    let limits =
                        crate::adapters::source_budgets::limits(runtime, options.source_limits());
                    let tasks = runtime
                        .effective_inbound_max_tasks_per_carrier(options.work_task_limit().get());
                    options
                        .with_inbound_source_limits(limits)?
                        .with_tls_file_limit(
                            std::num::NonZeroUsize::new(
                                runtime.effective_tls_material_max_file_bytes(),
                            )
                            .unwrap(),
                        )?
                        .with_inbound_work_limits(
                            std::num::NonZeroUsize::new(tasks).unwrap(),
                            runtime.effective_inbound_max_resources_per_carrier(257),
                            std::num::NonZeroUsize::new(
                                runtime.effective_inbound_max_in_flight_requests(
                                    if matches!(
                                        &input.protocol,
                                        zero_config::InboundProtocolConfig::Vless {
                                            mkcp: Some(_),
                                            ..
                                        }
                                    ) {
                                        128
                                    } else {
                                        256
                                    },
                                ),
                            )
                            .unwrap(),
                        )
                        .map_err(crate::component::RegistrationError::Planning)
                },
            )
            .expect("unique standard VLESS inbound registration");
        bundle.registry.register_inbound_service(adapter.clone());
        bundle.registry.register_standard_protocol(adapter);
    }
}

pub(super) fn register_shadowsocks_trojan_vmess(
    bundle: &mut RegistrationBundle,
    background: Option<&Arc<BackgroundNetwork>>,
    node_network: Option<&Arc<BackgroundNetwork>>,
) {
    let _ = bundle;
    let _ = node_network;
    let _ = background;
    #[cfg(feature = "shadowsocks")]
    {
        use zero_traits::ProtocolMetadata;

        use crate::adapters::shadowsocks::ShadowsocksAdapter;
        let adapter = Arc::new(ShadowsocksAdapter::default());
        let inbound_adapter = adapter.clone();
        bundle
            .registry
            .inbounds
            .register_with_resources(
                ::shadowsocks::ShadowsocksProtocol.descriptor(),
                ::shadowsocks::component::inbound::listener::Factory,
                move |input, resources| {
                    inbound_adapter.inbound_options(
                        input,
                        &resources
                            .candidate()
                            .map(|config| config.runtime.clone())
                            .unwrap_or_default(),
                    )
                },
            )
            .expect("unique native Shadowsocks inbound registration");
        let component_adapter = adapter.clone();
        let replay_factory = Arc::new(::shadowsocks::component::ReplayFactory);
        let stream_network = node_network.cloned().or_else(|| background.cloned());
        let packet_network = stream_network.is_some();
        bundle
            .components
            .register_with_resources_where(
                ::shadowsocks::ShadowsocksProtocol.descriptor(),
                crate::adapters::shadowsocks::component::Factory,
                move |input| {
                    crate::adapters::shadowsocks::component::stream_input(input)
                        || (packet_network
                            && crate::adapters::shadowsocks::component::packet_input(input))
                },
                move |input, resources| {
                    component_adapter.component_options(
                        input,
                        resources,
                        replay_factory.clone(),
                        stream_network.clone(),
                    )
                },
            )
            .expect("unique Shadowsocks component registration");
        bundle
            .components
            .set_legacy_connect_stage("shadowsocks", "connect_upstream_shadowsocks");
        bundle.registry.register_standard_packet_carrier(
            adapter,
            ShadowsocksAdapter::cold_packet_path_projection,
        );
    }
    #[cfg(feature = "trojan")]
    {
        use zero_traits::ProtocolMetadata;

        use crate::adapters::trojan::TrojanAdapter;
        let mut adapter = TrojanAdapter::default();
        adapter.browser = bundle.browser_registry.clone();
        adapter.native_node_dns = node_network.is_some() || background.is_some();
        let adapter = Arc::new(adapter);
        if let Some(network) = background.cloned() {
            let factory = Arc::new(crate::component::background::pool::Factory::new(network));
            let projected = adapter.clone();
            bundle
                .components
                .register_with_resources_where(
                    ::trojan::metadata::TrojanProtocol.descriptor(),
                    crate::adapters::trojan::component::mux::Factory,
                    crate::adapters::trojan::component::mux::eligible,
                    move |input, resources| {
                        let mut options =
                            projected.owned_mux_options(input, resources, factory.clone())?;
                        if crate::adapters::trojan::component::mux::taskless_domain(input)
                            && resources.candidate().is_some()
                        {
                            let dns = crate::component::native_dns::prepare_node(
                                resources,
                                factory.network.clone(),
                            )?;
                            options.bind_node_dns(dns);
                        }
                        Ok(options)
                    },
                )
                .expect("unique owned trojan component registration");
        } else if let Some(network) = node_network.cloned() {
            let factory = Arc::new(crate::component::background::pool::Factory::new(network));
            let projected = adapter.clone();
            let selected = adapter.clone();
            bundle
                .components
                .register_with_resources_where(
                    ::trojan::metadata::TrojanProtocol.descriptor(),
                    crate::adapters::trojan::component::mux::Factory,
                    crate::adapters::trojan::component::mux::eligible,
                    move |input, resources| {
                        let mut options =
                            projected.production_mux_options(input, resources, factory.clone())?;
                        if crate::adapters::trojan::component::mux::taskless_domain(input)
                            && resources.candidate().is_some()
                        {
                            let dns = crate::component::native_dns::prepare_node(
                                resources,
                                factory.network.clone(),
                            )?;
                            options.bind_node_dns(dns);
                        }
                        Ok(options)
                    },
                )
                .expect("unique ordinary trojan prefix registration");
            bundle
                .components
                .set_candidate_acceptance("trojan", move |input, config| {
                    selected.production_selected(input, config, true)
                });
        } else {
            bundle
                .components
                .register_where(
                    ::trojan::metadata::TrojanProtocol.descriptor(),
                    ::trojan::component::Factory,
                    crate::adapters::trojan::native_input,
                    crate::adapters::trojan::component_options,
                )
                .expect("unique Trojan component registration");
        }
        bundle
            .components
            .set_legacy_connect_stage("trojan", crate::adapters::trojan::LEGACY_CONNECT_STAGE);
        let inbound = adapter.clone();
        bundle
            .registry
            .inbounds
            .register_with_resources(
                adapter.descriptor(),
                ::trojan::component::inbound::listener::Factory,
                move |input, resources| {
                    let defaults = zero_config::RuntimeOptionsConfig::default();
                    let runtime = resources
                        .candidate()
                        .map(|candidate| &candidate.runtime)
                        .unwrap_or(&defaults);
                    let options = inbound.inbound_options(input, resources.source_dir())?;
                    let limits =
                        crate::adapters::source_budgets::limits(runtime, options.source_limits());
                    options
                        .with_inbound_source_limits(limits)?
                        .with_tls_file_limit(
                            std::num::NonZeroUsize::new(
                                runtime.effective_tls_material_max_file_bytes(),
                            )
                            .unwrap(),
                        )?
                        .with_inbound_work_limits(
                            std::num::NonZeroUsize::new(
                                runtime.effective_inbound_max_tasks_per_carrier(516),
                            )
                            .unwrap(),
                            runtime.effective_inbound_max_resources_per_carrier(257),
                            std::num::NonZeroUsize::new(
                                runtime.effective_inbound_max_in_flight_requests(256),
                            )
                            .unwrap(),
                        )
                        .map_err(crate::component::RegistrationError::Planning)
                },
            )
            .expect("unique Trojan standard inbound registration");
        bundle.registry.register_standard_protocol(adapter);
    }
    #[cfg(feature = "vmess")]
    {
        use zero_traits::ProtocolMetadata;

        use crate::adapters::vmess::VmessAdapter;
        let mut adapter = VmessAdapter::default();
        adapter.browser = bundle.browser_registry.clone();
        adapter.native_node_dns = node_network.is_some() && background.is_none();
        let adapter = Arc::new(adapter);
        if let Some(network) = background.cloned() {
            let factory = Arc::new(crate::component::background::pool::Factory::new(network));
            let projected = adapter.clone();
            bundle
                .components
                .register_with_resources_where(
                    ::vmess::metadata::VmessProtocol.descriptor(),
                    crate::adapters::vmess::component::mux::Factory,
                    crate::adapters::vmess::component::mux::eligible,
                    move |input, resources| {
                        let mut options =
                            projected.owned_mux_options(input, resources, factory.clone())?;
                        if crate::adapters::vmess::component::grpc::taskless_domain(input)
                            && resources.candidate().is_some()
                        {
                            let dns = crate::component::native_dns::prepare_node(
                                resources,
                                factory.network.clone(),
                            )?;
                            options.bind_node_dns(dns);
                        }
                        Ok(options)
                    },
                )
                .expect("unique owned vmess component registration");
        } else {
            bundle
                .components
                .register_with_resources_where(
                    ::vmess::metadata::VmessProtocol.descriptor(),
                    crate::adapters::vmess::component::mux::Factory,
                    {
                        let native = node_network.is_some();
                        move |input| {
                            (if native {
                                crate::adapters::vmess::component::grpc::owned_eligible(input)
                            } else {
                                crate::adapters::vmess::component::grpc::eligible(input)
                            }) || crate::adapters::vmess::component::mux::eligible(input)
                        }
                    },
                    {
                        let adapter = adapter.clone();
                        let network = node_network.cloned();
                        let pool = network.clone().map(|network| {
                            Arc::new(crate::component::background::pool::Factory::new(network))
                        });
                        move |input, resources| {
                            if crate::adapters::browser::eligible(input) {
                                return adapter.browser_options(
                                    input,
                                    resources,
                                    network.clone().expect("selected actual Browser network"),
                                );
                            }
                            if crate::adapters::vmess::component::mux::has_mux(input) {
                                return adapter.production_mux_options(
                                    input,
                                    resources,
                                    pool.clone().expect("selected production MUX provider"),
                                );
                            }
                            let options = if let Some(network) = network.clone() {
                                adapter.owned_standard_options(input, resources, network)?
                            } else {
                                adapter
                                    .standard_options_for(input, resources.candidate())
                                    .map_err(crate::component::RegistrationError::Options)?
                            };
                            Ok(crate::adapters::vmess::component::mux::Options::Ordinary(
                                Arc::new(options),
                            ))
                        }
                    },
                )
                .expect("unique VMess component registration");
        }
        if background.is_none() {
            let native = node_network.is_some();
            let selector = adapter.clone();
            bundle
                .components
                .set_candidate_acceptance("vmess", move |input, config| {
                    selector.production_selected(input, config, native)
                });
        }
        bundle
            .components
            .set_legacy_connect_stage("vmess", crate::adapters::vmess::LEGACY_CONNECT_STAGE);
        let inbound_adapter = adapter.clone();
        bundle
            .registry
            .inbounds
            .register_with_resources(
                adapter.descriptor(),
                ::vmess::component::inbound::listener::Factory,
                move |inbound, resources| {
                    let defaults = zero_config::RuntimeOptionsConfig::default();
                    let runtime = resources
                        .candidate()
                        .map(|candidate| &candidate.runtime)
                        .unwrap_or(&defaults);
                    let options =
                        inbound_adapter.inbound_options(inbound, resources.source_dir())?;
                    let limits =
                        crate::adapters::source_budgets::limits(runtime, options.source_limits());
                    options
                        .with_inbound_source_limits(limits)?
                        .with_tls_file_limit(
                            std::num::NonZeroUsize::new(
                                runtime.effective_tls_material_max_file_bytes(),
                            )
                            .unwrap(),
                        )?
                        .with_inbound_work_limits(
                            std::num::NonZeroUsize::new(
                                runtime.effective_inbound_max_tasks_per_carrier(516),
                            )
                            .unwrap(),
                            runtime.effective_inbound_max_resources_per_carrier(257),
                            std::num::NonZeroUsize::new(
                                runtime.effective_inbound_max_in_flight_requests(256),
                            )
                            .unwrap(),
                        )
                        .map_err(crate::component::RegistrationError::Planning)
                },
            )
            .expect("unique standard VMess inbound registration");
        bundle.registry.register_standard_protocol(adapter);
    }
}

pub(super) fn register_anytls(bundle: &mut RegistrationBundle) {
    let _ = bundle;
    #[cfg(feature = "anytls")]
    {
        use crate::adapters::anytls::AnytlsAdapter;
        let adapter = Arc::new(AnytlsAdapter::default());
        let pool_factory = bundle
            .background
            .clone()
            .or_else(|| bundle.node_network.clone())
            .map(|network| Arc::new(crate::component::background::pool::Factory::new(network)));
        let outbound_adapter = adapter.clone();
        bundle
            .components
            .register_with_resources(
                ::anytls::AnytlsProtocol.descriptor(),
                ::anytls::component::RoleFactory,
                move |input, resources| {
                    outbound_adapter.outbound_options(input, resources, pool_factory.clone())
                },
            )
            .expect("unique AnyTLS outbound registration");
        bundle.components.set_legacy_connect_stage(
            "anytls",
            crate::adapters::anytls::outbound::LEGACY_CONNECT_STAGE,
        );
        let inbound_adapter = adapter.clone();
        bundle
            .registry
            .inbounds
            .register_with_resources(
                ::anytls::AnytlsProtocol.descriptor(),
                ::anytls::component::InboundFactory,
                move |input, resources| {
                    let defaults = zero_config::RuntimeOptionsConfig::default();
                    let runtime = resources
                        .candidate()
                        .map(|candidate| &candidate.runtime)
                        .unwrap_or(&defaults);
                    let options = inbound_adapter.inbound_options(input, resources.source_dir())?;
                    let limits =
                        crate::adapters::source_budgets::limits(runtime, options.source_limits());
                    options
                        .with_inbound_source_limits(limits)?
                        .with_tls_file_limit(
                            std::num::NonZeroUsize::new(
                                runtime.effective_tls_material_max_file_bytes(),
                            )
                            .unwrap(),
                        )?
                        .with_inbound_work_limits(
                            std::num::NonZeroUsize::new(
                                runtime.effective_inbound_max_tasks_per_carrier(516),
                            )
                            .unwrap(),
                            runtime.effective_inbound_max_resources_per_carrier(257),
                            std::num::NonZeroUsize::new(
                                runtime.effective_inbound_max_in_flight_requests(256),
                            )
                            .unwrap(),
                        )
                        .map_err(crate::component::RegistrationError::Planning)
                },
            )
            .expect("unique AnyTLS inbound registration");
        bundle.registry.register_standard_protocol(adapter);
    }
}

pub(super) fn register_shadowtls(bundle: &mut RegistrationBundle) {
    let _ = bundle;
    #[cfg(feature = "shadowtls")]
    {
        use crate::adapters::shadowtls::ShadowtlsAdapter;
        let adapter = Arc::new(ShadowtlsAdapter::default());
        if let Some(network) = bundle
            .node_network
            .clone()
            .or_else(|| bundle.background.clone())
        {
            bundle
                .components
                .register_with_resources(
                    ::shadowtls::ShadowTlsProtocol.descriptor(),
                    crate::component::background::stateless::Factory(
                        ::shadowtls::component::OutboundFactory,
                    ),
                    move |input, resources| {
                        crate::adapters::shadowtls::outbound::stateless_options(
                            input,
                            resources,
                            network.clone(),
                        )
                    },
                )
                .expect("unique ShadowTLS outbound component registration");
        } else {
            bundle
                .components
                .register_with_resources(
                    ::shadowtls::ShadowTlsProtocol.descriptor(),
                    ::shadowtls::component::OutboundFactory,
                    |input, resources| {
                        let defaults = zero_config::RuntimeOptionsConfig::default();
                        let max_file_bytes = resources
                            .candidate()
                            .map(|candidate| candidate.runtime.effective_file_read_max_bytes())
                            .unwrap_or_else(|| defaults.effective_file_read_max_bytes());
                        crate::adapters::shadowtls::outbound::component_options(
                            input,
                            resources.source_dir(),
                            max_file_bytes,
                        )
                    },
                )
                .expect("unique ShadowTLS outbound component registration");
        }
        bundle.components.set_legacy_connect_stage(
            "shadowtls",
            crate::adapters::shadowtls::outbound::LEGACY_CONNECT_STAGE,
        );
        let inbound_adapter = adapter.clone();
        bundle
            .registry
            .inbounds
            .register_with_resources(
                ::shadowtls::ShadowTlsProtocol.descriptor(),
                ::shadowtls::component::InboundFactory,
                move |input, resources| {
                    let defaults = zero_config::RuntimeOptionsConfig::default();
                    let runtime = resources
                        .candidate()
                        .map(|candidate| &candidate.runtime)
                        .unwrap_or(&defaults);
                    let options = inbound_adapter.inbound_options(input, resources.source_dir())?;
                    let limits =
                        crate::adapters::source_budgets::limits(runtime, options.source_limits());
                    options
                        .with_inbound_source_limits(limits)?
                        .with_inbound_work_limits(
                            std::num::NonZeroUsize::new(
                                runtime.effective_inbound_max_tasks_per_carrier(8),
                            )
                            .unwrap(),
                            runtime.effective_inbound_max_resources_per_carrier(8),
                            std::num::NonZeroUsize::new(
                                runtime.effective_inbound_max_in_flight_requests(256),
                            )
                            .unwrap(),
                        )
                        .map_err(crate::component::RegistrationError::Planning)
                },
            )
            .expect("unique ShadowTLS inbound registration");
        bundle.registry.register_standard_protocol(adapter);
    }
}
