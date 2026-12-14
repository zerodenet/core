use super::fixtures::{compiled_in_inbound_configs, inbound_protocol_name};

#[test]
fn builtin_fixed_tcp_selects_actual_standard_factory_and_rejects_old_preparation() {
    let proxy = crate::runtime::Proxy::new(
        zero_config::RuntimeConfig::parse(
            r#"{
        "inbounds":[{"tag":"entry", "listen":{"address":"localhost","port":0},
            "udp":{"enabled":false},"protocol":{"type":"direct","target":"example.org"}}],
        "route":{"final":{"type":"direct"}}
    }"#,
        )
        .unwrap(),
    )
    .unwrap();
    let input = proxy.engine().config().inbounds[0].clone();
    let prepared = proxy
        .protocols
        .prepare_inbound_bind(input.clone(), None)
        .unwrap()
        .unwrap();
    assert!(prepared
        .into_recipe()
        .spec()
        .roles
        .contains(&zero_platform_tokio::contract::component::RoleKind::Inbound));
    #[cfg(feature = "managed-datagram-runtime")]
    {
        let mut udp = input;
        udp.udp.enabled = true;
        let prepared = proxy
            .protocols
            .prepare_inbound_bind(udp.clone(), None)
            .unwrap()
            .unwrap();
        assert!(matches!(
            prepared.resources(),
            [
                zero_platform_tokio::contract::component::ResourceDeclaration::TcpListener { .. },
                zero_platform_tokio::contract::component::ResourceDeclaration::DatagramListener {
                    accepted: Some(_),
                    ..
                }
            ]
        ));
    }
}

#[test]
fn compiled_in_inbound_variants_have_exactly_one_registered_adapter() {
    let registry = crate::register::protocol_registry();

    for config in compiled_in_inbound_configs() {
        let claim_count = registry
            .entries
            .iter()
            .filter(|entry| entry.support.supports_inbound(&config))
            .count();
        assert_eq!(
            claim_count,
            1,
            "{} inbound config should be claimed by exactly one adapter",
            inbound_protocol_name(&config)
        );
        let executable = registry.inbounds.has_factory(config.protocol_name());
        assert!(
            executable,
            "{} inbound config should resolve through its actual source or remaining listener",
            inbound_protocol_name(&config)
        );
    }
}

#[test]
fn tproxy_and_redirect_register_and_enforce_platform_support() {
    let registry = crate::register::protocol_registry();
    let tproxy_cfg = zero_config::InboundConfig {
        tag: "tproxy-in".to_owned(),
        listen: zero_config::ListenConfig {
            address: "127.0.0.1".to_owned(),
            port: 12345,
        },
        protocol: zero_config::InboundProtocolConfig::Tproxy {
            network: zero_config::TransparentNetwork::Both,
        },
        udp: Default::default(),
        idle_timeout_secs: None,
        sniff: false,
        sniff_override_destination: true,
    };
    let redirect_cfg = zero_config::InboundConfig {
        tag: "redirect-in".to_owned(),
        listen: zero_config::ListenConfig {
            address: "127.0.0.1".to_owned(),
            port: 12346,
        },
        protocol: zero_config::InboundProtocolConfig::Redirect,
        udp: Default::default(),
        idle_timeout_secs: None,
        sniff: false,
        sniff_override_destination: true,
    };

    assert!(registry.inbounds.has_factory("tproxy"));
    assert!(registry.inbounds.has_factory("redirect"));

    #[cfg(not(target_os = "linux"))]
    {
        let err = registry
            .validate_inbounds(std::slice::from_ref(&tproxy_cfg))
            .expect_err("tproxy must return Unsupported on non-Linux");
        assert!(
            matches!(err, zero_engine::EngineError::Io(ref io) if io.kind() == std::io::ErrorKind::Unsupported),
            "expected Unsupported IO error for tproxy on non-Linux, got: {err:?}"
        );

        let err = registry
            .validate_inbounds(std::slice::from_ref(&redirect_cfg))
            .expect_err("redirect must return Unsupported on non-Linux");
        assert!(
            matches!(err, zero_engine::EngineError::Io(ref io) if io.kind() == std::io::ErrorKind::Unsupported),
            "expected Unsupported IO error for redirect on non-Linux, got: {err:?}"
        );
    }

    #[cfg(target_os = "linux")]
    {
        if cfg!(feature = "managed-datagram-runtime") {
            registry
                .validate_inbounds(&[tproxy_cfg])
                .expect("tproxy should validate on Linux when managed-datagram-runtime is enabled");
        } else {
            let err = registry
                .validate_inbounds(std::slice::from_ref(&tproxy_cfg))
                .expect_err("tproxy UDP should require managed-datagram-runtime on Linux");
            assert!(matches!(
                err,
                zero_engine::EngineError::CompiledFeatureDisabled { .. }
            ));
            let mut tcp_only = tproxy_cfg;
            tcp_only.udp.enabled = false;
            registry
                .validate_inbounds(&[tcp_only])
                .expect("tproxy TCP-only should validate on Linux");
        }
        registry
            .validate_inbounds(&[redirect_cfg])
            .expect("redirect should validate on Linux");
    }
}
