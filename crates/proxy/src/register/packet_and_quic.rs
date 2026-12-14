//! Hysteria2, TUIC, MASQUE, Mieru, WireGuard, and Tailscale protocol registrations.
#[allow(unused_imports)]
use std::sync::Arc;
#[allow(unused_imports)]
use zero_traits::ProtocolMetadata;

use super::{BackgroundNetwork, RegistrationBundle};

pub(super) fn register_hysteria2(
    bundle: &mut RegistrationBundle,
    node_network: Option<&Arc<BackgroundNetwork>>,
) {
    let _ = bundle;
    let _ = node_network;
    #[cfg(feature = "hysteria2")]
    {
        use zero_traits::ProtocolMetadata;

        use crate::adapters::hysteria2::Hysteria2Adapter;
        let adapter = Arc::new(Hysteria2Adapter::default());
        let projected = adapter.clone();
        bundle
            .registry
            .inbounds
            .register_with_resources(
                ::hysteria2::Hysteria2Protocol.descriptor(),
                ::hysteria2::component::Factory,
                move |input, resources| {
                    let defaults = zero_config::RuntimeOptionsConfig::default();
                    let runtime = resources
                        .candidate()
                        .map(|candidate| &candidate.runtime)
                        .unwrap_or(&defaults);
                    let options = match resources.candidate() {
                        Some(candidate) => projected.inbound_options_in_runtime(
                            input,
                            resources.source_dir(),
                            &candidate.runtime,
                        ),
                        None => projected.inbound_options(input, resources.source_dir()),
                    }?;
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
                                runtime.effective_inbound_max_tasks_per_carrier(520),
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
            .expect("unique standard Hysteria2 inbound registration");
        if let Some(network) = node_network.cloned() {
            let factory = Arc::new(crate::adapters::hysteria2::outbound::Factory::new(network));
            let projected = adapter.clone();
            bundle
                .components
                .register_with_resources(
                    ::hysteria2::Hysteria2Protocol.descriptor(),
                    ::hysteria2::transport::owned::RoleFactory,
                    move |input, resources| {
                        let options =
                            projected.outbound_options(input, resources, factory.clone())?;
                        projected.declare_packet_path(input, &options, resources)?;
                        Ok(options)
                    },
                )
                .expect("unique standard Hysteria2 outbound registration");
            bundle
                .components
                .set_legacy_connect_stage("hysteria2", "connect_upstream_hysteria2");
        }
        bundle.registry.register_standard_protocol(adapter);
    }
}

pub(super) fn register_tuic(bundle: &mut RegistrationBundle) {
    let _ = bundle;
    #[cfg(feature = "tuic")]
    {
        use crate::adapters::tuic::TuicAdapter;
        let adapter = Arc::new(TuicAdapter::default());
        let projected = adapter.clone();
        bundle
            .registry
            .inbounds
            .register_with_resources(
                ::tuic::TuicProtocol.descriptor(),
                ::tuic::component::Factory,
                move |input, resources| {
                    let defaults = zero_config::RuntimeOptionsConfig::default();
                    let runtime = resources
                        .candidate()
                        .map(|candidate| &candidate.runtime)
                        .unwrap_or(&defaults);
                    let options = match resources.candidate() {
                        Some(candidate) => projected.inbound_options_in_runtime(
                            input,
                            resources.source_dir(),
                            &candidate.runtime,
                        ),
                        None => projected.inbound_options(input, resources.source_dir()),
                    }?;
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
                                runtime.effective_inbound_max_tasks_per_carrier(520),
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
            .expect("unique standard TUIC inbound registration");
        if let Some(network) = bundle
            .node_network
            .clone()
            .or_else(|| bundle.background.clone())
        {
            let factory = Arc::new(crate::adapters::tuic::outbound::Factory::new(network));
            let projected = adapter.clone();
            bundle
                .components
                .register_with_resources(
                    ::tuic::TuicProtocol.descriptor(),
                    ::tuic::outbound::RoleFactory,
                    move |input, resources| {
                        let options =
                            projected.outbound_options(input, resources, factory.clone())?;
                        projected.declare_packet_path(input, &options, resources)?;
                        Ok(options)
                    },
                )
                .expect("unique standard TUIC outbound registration");
            bundle.components.set_legacy_connect_stage(
                "tuic",
                crate::adapters::tuic::outbound::LEGACY_CONNECT_STAGE,
            );
        }
        bundle.registry.register_standard_protocol(adapter);
    }
}

pub(super) fn register_masque(bundle: &mut RegistrationBundle) {
    let _ = bundle;
    #[cfg(feature = "masque")]
    {
        use crate::adapters::masque::MasqueAdapter;
        let adapter = Arc::new(MasqueAdapter::default());
        let projected = adapter.clone();
        bundle
            .registry
            .inbounds
            .register_with_resources(
                ::masque::MasqueProtocol.descriptor(),
                ::masque::component::Factory,
                move |input, resources| {
                    let defaults = zero_config::RuntimeOptionsConfig::default();
                    let runtime = resources
                        .candidate()
                        .map(|candidate| &candidate.runtime)
                        .unwrap_or(&defaults);
                    let options = match resources.candidate() {
                        Some(candidate) => projected.inbound_options_in_runtime(
                            input,
                            resources.source_dir(),
                            &candidate.runtime,
                        ),
                        None => projected.inbound_options(input, resources.source_dir()),
                    }?;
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
                                runtime.effective_inbound_max_tasks_per_carrier(520),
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
            .expect("unique standard MASQUE inbound registration");
        if let Some(network) = bundle
            .node_network
            .clone()
            .or_else(|| bundle.background.clone())
        {
            let factory = Arc::new(crate::adapters::masque::outbound::Factory::new(network));
            let projected = adapter.clone();
            bundle
                .components
                .register_with_resources(
                    ::masque::MasqueProtocol.descriptor(),
                    ::masque::outbound::RoleFactory,
                    move |input, resources| {
                        let options =
                            projected.outbound_options(input, resources, factory.clone())?;
                        projected.declare_packet_path(input, &options, resources)?;
                        Ok(options)
                    },
                )
                .expect("unique standard MASQUE outbound registration");
            bundle.components.set_legacy_connect_stage(
                "masque",
                crate::adapters::masque::outbound::LEGACY_CONNECT_STAGE,
            );
        }
        bundle.registry.register_standard_protocol(adapter);
    }
}

pub(super) fn register_mieru_and_wireguard(
    bundle: &mut RegistrationBundle,
    node_network: Option<&Arc<BackgroundNetwork>>,
) {
    let _ = bundle;
    let _ = node_network;
    #[cfg(feature = "mieru")]
    {
        use zero_traits::ProtocolMetadata;

        use crate::adapters::mieru::MieruAdapter;
        let mut adapter = MieruAdapter::default();
        adapter.native_host = node_network.is_some();
        let adapter = Arc::new(adapter);
        bundle
            .registry
            .inbounds
            .register_with_resources(
                adapter.descriptor(),
                ::mieru::component::inbound::Factory,
                |input, resources| {
                    let defaults = zero_config::RuntimeOptionsConfig::default();
                    let runtime = resources
                        .candidate()
                        .map(|candidate| &candidate.runtime)
                        .unwrap_or(&defaults);
                    let options = crate::adapters::mieru::inbound::options(input)?;
                    let limits =
                        crate::adapters::source_budgets::limits(runtime, options.source_limits());
                    options
                        .with_inbound_source_limits(limits)?
                        .with_inbound_work_limits(
                            std::num::NonZeroUsize::new(
                                runtime.effective_inbound_max_tasks_per_carrier(514),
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
            .expect("unique standard Mieru inbound registration");
        if let Some(network) = node_network.cloned() {
            let factory = Arc::new(crate::adapters::mieru::component::Factory::new(network));
            let component_adapter = adapter.clone();
            bundle
                .components
                .register_with_resources(
                    ::mieru::MieruProtocol.descriptor(),
                    ::mieru::component::StreamFactory,
                    move |input, resources| {
                        component_adapter.component_options(input, resources, factory.clone())
                    },
                )
                .expect("unique Mieru component registration");
            bundle
                .components
                .set_candidate_acceptance("mieru", |_, candidate| {
                    crate::adapters::mieru::component::production_selected(candidate)
                });
        }
        bundle.registry.register_standard_protocol(adapter);
    }
    #[cfg(feature = "wireguard")]
    {
        use zero_traits::ProtocolMetadata;

        use crate::adapters::wireguard::WireguardAdapter;
        let adapter = Arc::new(WireguardAdapter::default());
        bundle.registry.register_endpoint_observer(adapter.clone());
        bundle
            .registry
            .register_endpoint_controller(adapter.clone());
        bundle.devices.wireguard = Some(adapter.clone());
        let inbound_adapter = adapter.clone();
        bundle
            .registry
            .inbounds
            .register_with_resources(
                adapter.descriptor(),
                crate::adapters::wireguard::inbound::cold::Factory,
                move |input, resources| {
                    Ok(inbound_adapter.inbound_options(input, resources.candidate())?)
                },
            )
            .expect("unique standard WireGuard inbound registration");
        let outbound_adapter = adapter.clone();
        // Freeze the actual prior protocol factories, including their existing
        // whole-config selectors. The WG selector must not recurse into itself.
        let outer_factories = bundle.components.clone();
        bundle
            .components
            .register_with_resources(
                adapter.descriptor(),
                crate::adapters::wireguard::lifecycle::LinkedOutboundFactory,
                move |input, resources| {
                    outbound_adapter
                        .linked_outbound_options(input, resources)
                        .map_err(crate::component::RegistrationError::from)
                },
            )
            .expect("unique canonical WireGuard outbound registration");
        bundle
            .components
            .set_candidate_acceptance("wireguard", move |outbound, candidate| {
                let Some(candidate) = candidate else {
                    return matches!(
                        outbound.protocol,
                        zero_config::OutboundProtocolConfig::Wireguard {
                            outer_udp_proxy: None,
                            ..
                        }
                    );
                };
                crate::adapters::wireguard::lifecycle::native_candidate_selected(
                    outbound,
                    candidate,
                    |member| {
                        outer_factories.has_factory_for_candidate(
                            member.protocol.protocol_name(),
                            member,
                            Some(candidate),
                        )
                    },
                )
            });
        bundle.registry.register_standard_protocol(adapter);
    }
}

pub(super) fn register_tailscale(bundle: &mut RegistrationBundle) {
    let _ = bundle;
    #[cfg(feature = "tailscale")]
    {
        use zero_traits::ProtocolMetadata;

        use crate::adapters::tailscale::TailscaleAdapter;
        let adapter = Arc::new(TailscaleAdapter::default());
        bundle.registry.register_endpoint_observer(adapter.clone());
        bundle
            .registry
            .register_endpoint_controller(adapter.clone());
        bundle.devices.tailscale = Some(adapter.clone());
        let outbound_adapter = adapter.clone();
        bundle
            .components
            .register_with_resources(
                adapter.descriptor(),
                crate::adapters::tailscale::component::Factory,
                move |input, resources| outbound_adapter.outbound_options(input, resources),
            )
            .expect("unique canonical Tailscale outbound registration");
        bundle.registry.register_standard_protocol(adapter);
    }
}
