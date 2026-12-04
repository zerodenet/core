//! Windows hosted ExistingWindows (`DirectPacketDeviceBackend::Wintun`) assembly tests.
use super::*;
use std::time::Duration;

fn configuration(interface: &str) -> zero_config::RuntimeConfig {
    zero_config::RuntimeConfig::parse(
        &serde_json::json!({
            "runtime": {
                "network": {
                    "direct_packet_device": {
                        "backend": "wintun",
                        "interface": interface,
                        "router_addresses": ["10.66.0.1"]
                    }
                }
            },
            "route": {
                "final": { "type": "direct" },
                "final_mode": "packet"
            }
        })
        .to_string(),
    )
    .unwrap()
}

#[test]
fn wintun_direct_packet_device_declares_existing_windows_native_provider_with_two_tasks() {
    let config = configuration("ZeroHostSessionTest");
    let device_cfg = config
        .runtime
        .network
        .direct_packet_device
        .clone()
        .expect("direct_packet_device parsed");
    let options = Options::new(
        device_cfg,
        1500,
        crate::runtime::raw_ip::RawIpStackOptions::from_config(
            &config.runtime.network.udp_receive_queue,
        ),
    )
    .expect("cold Wintun packet options");
    assert_eq!(options.spec.task_limit, std::num::NonZeroUsize::new(2));
    assert_eq!(options.spec.roles, vec![RoleKind::Packet]);
    assert_eq!(options.spec.resources.len(), 1);
    match &options.spec.resources[0] {
        ResourceDeclaration::ControlledPacketDevice { name, binding } => {
            assert_eq!(name.as_ref(), NATIVE_NAME);
            match binding {
                PacketDeviceBinding::ExistingWindows {
                    interface,
                    addresses,
                    mtu,
                } => {
                    assert_eq!(interface.as_ref(), "ZeroHostSessionTest");
                    assert_eq!(
                        addresses,
                        &vec!["10.66.0.1".parse::<std::net::IpAddr>().unwrap()]
                    );
                    assert_eq!(*mtu, 1500);
                }
                other => panic!("expected ExistingWindows binding, got {other:?}"),
            }
        }
        other => panic!("expected ControlledPacketDevice declaration, got {other:?}"),
    }
}

#[tokio::test]
async fn ordinary_direct_wintun_missing_interface_fails_cold_start_without_publishing_packet() {
    let proxy = crate::Proxy::new(configuration("ZeroMissingHostWintunTest")).unwrap();
    assert!(!*proxy.orchestration_readiness().borrow());
    let _error = tokio::time::timeout(
        Duration::from_secs(5),
        proxy.run_until(std::future::pending()),
    )
    .await
    .expect("cold Wintun failure must settle within timeout")
    .expect_err("invalid ExistingWindows interface must fail startup");
    assert!(
        !*proxy.orchestration_readiness().borrow(),
        "failed Windows native provider cannot publish Ready"
    );
    if let Some(plan) = proxy.protocols.current_components(&proxy.engine().config()) {
        assert!(
            !plan.has_packet_provider(plan.direct(None).unwrap().role_id()),
            "failed Windows native provider cannot authorize Packet"
        );
    }
}
