use super::*;
use zero_config::{InboundConfig, RuntimeConfig};

fn direct_config(udp_enabled: bool, runtime: serde_json::Value) -> RuntimeConfig {
    RuntimeConfig::parse(
        &serde_json::json!({
            "inbounds": [{
                "tag": "direct-in",
                "listen": { "address": "127.0.0.1", "port": 18080 },
                "udp": { "enabled": udp_enabled },
                "protocol": { "type": "direct", "target": "127.0.0.1", "port": 18081 }
            }],
            "route": { "final": { "type": "direct" } },
            "runtime": runtime
        })
        .to_string(),
    )
    .unwrap()
}

#[test]
fn direct_inbound_applies_and_classifies_source_and_work_budgets() {
    let base = direct_config(true, serde_json::json!({}));
    let tightened = direct_config(
        true,
        serde_json::json!({
            "inbound_max_accepted_sockets": 64,
            "inbound_max_bind_attempts": 7,
            "inbound_max_tasks_per_carrier": 3,
            "inbound_max_resources_per_carrier": 4,
            "inbound_max_datagram_peers": 128,
            "inbound_max_packets_per_peer": 16,
            "inbound_max_pending_sends": 9
        }),
    );
    let inbound: &InboundConfig = &base.inbounds[0];
    assert!(crate::adapters::source_budgets::source_changed(
        inbound, &base, &tightened
    ));
    assert!(
        crate::adapters::inbound_work_budgets::inbound_work_source_changed(
            inbound, &base, &tightened
        )
    );
    let spec_base = Factory.describe(&options_in_runtime(inbound, &base.runtime).unwrap());
    let spec_tight = Factory.describe(&options_in_runtime(inbound, &tightened.runtime).unwrap());
    assert_ne!(spec_base.static_identity, spec_tight.static_identity);
    match &spec_tight.resources[0] {
        ResourceDeclaration::TcpListener {
            accepted: Some(accepted),
            max_bind_attempts,
            ..
        } => {
            assert_eq!(accepted.max_sockets.get(), 64);
            assert_eq!(accepted.max_tasks_per_socket.get(), 3);
            assert_eq!(accepted.max_resources_per_socket, 4);
            assert_eq!(max_bind_attempts.get(), 7);
        }
        other => panic!("expected TcpListener declaration, got {other:?}"),
    }
    #[cfg(feature = "managed-datagram-runtime")]
    match &spec_tight.resources[1] {
        ResourceDeclaration::DatagramListener {
            accepted: Some(peers),
            max_bind_attempts,
            max_pending_sends,
            ..
        } => {
            assert_eq!(peers.max_peers.get(), 128);
            assert_eq!(peers.packets_per_peer.get(), 16);
            assert_eq!(peers.max_tasks_per_peer.get(), 3);
            assert_eq!(peers.max_resources_per_peer, 4);
            assert_eq!(max_bind_attempts.get(), 7);
            assert_eq!(max_pending_sends.get(), 9);
        }
        other => panic!("expected DatagramListener declaration, got {other:?}"),
    }
}

#[test]
fn direct_tcp_only_inbound_ignores_udp_only_source_budget_changes() {
    let base = direct_config(false, serde_json::json!({}));
    let udp_only = direct_config(
        false,
        serde_json::json!({
            "inbound_max_datagram_peers": 64,
            "inbound_max_packets_per_peer": 8,
            "inbound_max_pending_sends": 4
        }),
    );
    let inbound = &base.inbounds[0];
    assert!(!crate::adapters::source_budgets::source_changed(
        inbound, &base, &udp_only
    ));
}
