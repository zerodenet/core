use base64::{engine::general_purpose::STANDARD, Engine as _};
use wireguard::x25519::{PublicKey, StaticSecret};
use zero_config::OutboundConfig;
use zero_traits::ProtocolMetadata;

use super::{udp::WireguardRawIpPlan, WireguardAdapter};
use crate::runtime::raw_ip::{RawIpOutboundPlan, SharedRawIpDevice};
use zero_platform_tokio::TokioDatagramSocket;

mod raw_ip;

fn outbound(private: u8) -> OutboundConfig {
    let peer_public = STANDARD.encode(PublicKey::from(&StaticSecret::from([2; 32])).as_bytes());
    serde_json::from_value(serde_json::json!({
        "tag": "wg",
        "protocol": {
            "type": "wireguard",
            "private_key": STANDARD.encode([private; 32]),
            "addresses": ["10.0.0.1/32"],
            "mtu": 1420,
            "peers": [{
                "public_key": peer_public,
                "endpoint": "127.0.0.1:51820",
                "allowed_ips": ["0.0.0.0/0"]
            }]
        }
    }))
    .unwrap()
}

#[test]
fn wireguard_outbound_selects_its_actual_standard_factory() {
    let config = zero_config::RuntimeConfig::parse(
        &serde_json::json!({
            "outbounds":[outbound(1)],
            "route":{"final":{"type":"route","outbound":"wg"}}
        })
        .to_string(),
    )
    .unwrap();
    let (_, factories, _) = crate::register::compiled_registries();
    assert!(factories.has_factory_for("wireguard", &config.outbounds[0]));
}

#[test]
fn wireguard_capabilities_report_current_endpoint_limits() {
    let descriptor = WireguardAdapter::default().descriptor();
    assert!(descriptor
        .limitations
        .contains(&"opaque_outer_carrier_has_no_observed_source_for_roaming"));
    assert!(!descriptor
        .limitations
        .contains(&"link_or_unlink_running_endpoint_requires_restart"));
}

#[tokio::test]
async fn wireguard_device_shutdown_releases_protocol_profile() {
    let outbound = outbound(1);
    let plan = WireguardRawIpPlan::from_protocol(&outbound.protocol).unwrap();
    let weak = plan.profile_weak();
    let tunnel = plan.build_tunnel(0).unwrap();
    let socket = TokioDatagramSocket::bind_addr("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let device = SharedRawIpDevice::start(
        plan.local_addresses(),
        plan.mtu(),
        "127.0.0.1:51820".parse().unwrap(),
        socket,
        tunnel,
    )
    .unwrap();
    device.wait_ready().await.unwrap();
    drop(plan);
    assert!(weak.upgrade().is_some());
    device.close_now();
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while weak.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("closed device releases protocol profile");
}

#[test]
fn wireguard_health_reports_configured_peer_before_device_start() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use zero_api::{QueryRequest, QueryResponse, QueryService};
    use zero_config::RuntimeConfig;
    use zero_engine::EngineHandle;

    use crate::runtime::{Proxy, ProxyHandle};
    use wireguard::x25519::{PublicKey, StaticSecret};
    let public_key = STANDARD.encode(PublicKey::from(&StaticSecret::from([2; 32])).as_bytes());
    let config = RuntimeConfig::parse(
        &serde_json::json!({
            "outbounds": [{
                "tag": "wg",
                "protocol": {
                    "type": "wireguard",
                    "private_key": STANDARD.encode([1; 32]),
                    "addresses": ["10.0.0.1/32"],
                    "mtu": 1420,
                    "peers": [{
                        "public_key": public_key,
                        "endpoint": "127.0.0.1:51820",
                        "allowed_ips": ["0.0.0.0/0"]
                    }]
                }
            }],
            "route": {"rules": [], "final": {"type": "direct"}}
        })
        .to_string(),
    )
    .expect("parse config");
    let proxy = Proxy::new(config).expect("build proxy");
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy);
    let response = handle
        .query(QueryRequest::Health(Default::default()))
        .expect("query health");
    let QueryResponse::Health(health) = response else {
        panic!("expected health response")
    };
    assert_eq!(health.outbound_devices.len(), 1);
    assert_eq!(health.outbound_devices[0].tag, "wg");
    assert_eq!(
        health.outbound_devices[0].state,
        zero_api::OutboundDeviceHealthState::NotStarted
    );
}

#[tokio::test]
async fn shared_endpoint_health_stays_degraded_when_any_peer_exhausts_without_prior_handshake() {
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::{mpsc, watch, OnceCell};
    use zero_api::{EndpointHealthState, OutboundDeviceHealthState, OutboundDeviceTimerPhase};
    use zero_config::RuntimeConfig;
    use zero_runtime::configuration::{ControlBudget, ControlBudgetLimits, ControlCharge};

    use crate::protocol_registry::EndpointObservationCapability;
    use crate::runtime::raw_ip::timer::PeerTimerSnapshot;

    let peer0_pub = STANDARD.encode(PublicKey::from(&StaticSecret::from([21; 32])).as_bytes());
    let peer1_pub = STANDARD.encode(PublicKey::from(&StaticSecret::from([22; 32])).as_bytes());
    let config = RuntimeConfig::parse(
        &serde_json::json!({
            "endpoints": [{
                "tag": "shared-wg",
                "directions": { "inbound": true, "outbound": true },
                "listen": { "address": "127.0.0.1", "port": 0 },
                "protocol": {
                    "type": "wireguard",
                    "private_key": STANDARD.encode([20; 32]),
                    "addresses": ["10.0.0.1/32"],
                    "mtu": 1420,
                    "peers": [
                        {
                            "public_key": peer0_pub,
                            "endpoint": "127.0.0.1:51821",
                            "allowed_ips": ["10.0.0.2/32"],
                            "keepalive_secs": 20
                        },
                        {
                            "public_key": peer1_pub,
                            "endpoint": "127.0.0.1:51822",
                            "allowed_ips": ["10.0.0.3/32"],
                            "keepalive_secs": 20
                        }
                    ]
                }
            }],
            "route": { "rules": [], "final": { "type": "direct" } }
        })
        .to_string(),
    )
    .expect("parse shared endpoint config");

    let binding = config
        .endpoint_bindings()
        .into_iter()
        .find(|b| b.tag == "shared-wg")
        .expect("canonical endpoint binding");
    let outbound = config
        .outbounds
        .iter()
        .find(|o| binding.outbound_tags.contains(&o.tag))
        .expect("derived outbound");
    let identity = super::protocol_identity(&outbound.protocol).expect("wireguard identity");

    let (tx0, _rx0) = mpsc::channel(4);
    let (_ep0, ep0_rx) = watch::channel(tx0);
    let dev0 =
        SharedRawIpDevice::start_on_endpoint(vec!["10.0.0.1".parse().unwrap()], 1420, 0, ep0_rx)
            .unwrap();
    let (tx1, _rx1) = mpsc::channel(4);
    let (_ep1, ep1_rx) = watch::channel(tx1);
    let dev1 =
        SharedRawIpDevice::start_on_endpoint(vec!["10.0.0.1".parse().unwrap()], 1420, 1, ep1_rx)
            .unwrap();

    let adapter = WireguardAdapter::default();
    let mut staged = adapter.pool.begin_stage();
    for (idx, dev) in [(0usize, dev0.clone()), (1usize, dev1.clone())] {
        let cell = Arc::new(OnceCell::new());
        cell.set(dev).ok().expect("empty cell");
        staged
            .insert(outbound.tag.clone(), idx, identity, 0, cell, true)
            .unwrap();
    }
    let _ = adapter.pool.publish(staged);

    // Peer 1 is healthy/reachable; Peer 0 starts cleanly in initial AwaitingHandshake.
    dev1.observe_outer_tx();
    dev1.observe_authenticated_rx();
    dev1.observe_handshake(Some(Duration::from_secs(1)));
    dev1.observe_authenticated_packet();
    dev1.observe_timer_state(
        PeerTimerSnapshot {
            phase: OutboundDeviceTimerPhase::Active,
            reason: "authenticated_handshake_response",
            consecutive_failed_rounds: 0,
            backoff_active: false,
            next_probe_in: None,
        },
        false,
    );
    dev0.observe_timer_state(
        PeerTimerSnapshot {
            phase: OutboundDeviceTimerPhase::Active,
            reason: "initial",
            consecutive_failed_rounds: 0,
            backoff_active: false,
            next_probe_in: None,
        },
        false,
    );

    let budget = ControlBudget::new(ControlBudgetLimits::from_runtime(&Default::default()));
    let query_both = || {
        let observed = adapter
            .observe_endpoint(&binding, &config)
            .expect("observe_endpoint");
        let mut permit = budget.reserve(ControlCharge::ResponseBytes(0)).unwrap();
        let rows = adapter
            .control_endpoint_rows(&binding, &config, &mut permit)
            .expect("control_endpoint_rows");
        assert_eq!(observed.health, rows.health);
        (observed, rows)
    };

    // Before exhaustion: Peer 0 is AwaitingHandshake, Peer 1 is Reachable => endpoint Healthy.
    let (_, rows) = query_both();
    assert_eq!(rows.health, EndpointHealthState::Healthy);
    assert_eq!(
        rows.peers[0].health.as_ref().unwrap().state,
        OutboundDeviceHealthState::AwaitingHandshake
    );
    assert_eq!(
        rows.peers[1].health.as_ref().unwrap().state,
        OutboundDeviceHealthState::Reachable
    );

    // Peer 0 exhausts its initial handshake attempts without ever completing a handshake.
    dev0.observe_outer_tx();
    dev0.observe_timer_state(
        PeerTimerSnapshot {
            phase: OutboundDeviceTimerPhase::KeepaliveProbing,
            reason: "rekey_attempts_exhausted",
            consecutive_failed_rounds: 2,
            backoff_active: true,
            next_probe_in: Some(Duration::from_secs(10)),
        },
        true,
    );
    let (_, rows) = query_both();
    assert_eq!(rows.health, EndpointHealthState::Degraded);
    let p0 = rows.peers[0].health.as_ref().unwrap();
    assert_eq!(p0.state, OutboundDeviceHealthState::Degraded);
    let diag0 = p0.diagnostics.expect("peer 0 diagnostics");
    assert_eq!(
        diag0.timer_phase,
        Some(OutboundDeviceTimerPhase::KeepaliveProbing)
    );
    assert_eq!(diag0.consecutive_failed_rounds, Some(2));
    assert_eq!(diag0.backoff_active, Some(true));
    assert!(diag0.next_probe_in_ms.is_some());
    assert_eq!(diag0.outer_tx_packets, Some(1));
    assert!(diag0.last_outer_tx_age_ms.is_some());
    assert_eq!(diag0.authenticated_rx_packets, Some(0));

    // Peer 0 re-enters Retrying due to outbound demand without authenticated recovery: stays Degraded.
    dev0.observe_timer_state(
        PeerTimerSnapshot {
            phase: OutboundDeviceTimerPhase::Retrying,
            reason: "outbound_demand_revived",
            consecutive_failed_rounds: 1,
            backoff_active: false,
            next_probe_in: None,
        },
        true,
    );
    let (_, rows) = query_both();
    assert_eq!(rows.health, EndpointHealthState::Degraded);
    assert_eq!(
        rows.peers[0].health.as_ref().unwrap().state,
        OutboundDeviceHealthState::Degraded
    );

    // Peer 0 completes authenticated handshake recovery => both query paths return Healthy.
    dev0.observe_authenticated_rx();
    dev0.observe_handshake(Some(Duration::from_millis(5)));
    dev0.observe_timer_state(
        PeerTimerSnapshot {
            phase: OutboundDeviceTimerPhase::Active,
            reason: "authenticated_handshake_response_revived",
            consecutive_failed_rounds: 0,
            backoff_active: false,
            next_probe_in: None,
        },
        false,
    );
    let (_, rows) = query_both();
    assert_eq!(rows.health, EndpointHealthState::Healthy);
    let p0 = rows.peers[0].health.as_ref().unwrap();
    assert_eq!(p0.state, OutboundDeviceHealthState::RecentlyHandshaken);
    let diag0 = p0.diagnostics.expect("peer 0 recovered diagnostics");
    assert_eq!(diag0.timer_phase, Some(OutboundDeviceTimerPhase::Active));
    assert_eq!(diag0.consecutive_failed_rounds, Some(0));
    assert_eq!(diag0.backoff_active, Some(false));
    assert_eq!(diag0.authenticated_rx_packets, Some(1));

    dev0.close_now();
    dev1.close_now();
    dev0.wait_workers_stopped().await.unwrap();
    dev1.wait_workers_stopped().await.unwrap();
}

#[tokio::test]
async fn shared_endpoint_cold_and_warm_traffic_first_exhaustion_aligns_queries_without_preset_degraded(
) {
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::{mpsc, watch, OnceCell};
    use zero_api::{EndpointHealthState, OutboundDeviceHealthState, OutboundDeviceTimerPhase};
    use zero_config::RuntimeConfig;
    use zero_runtime::configuration::{ControlBudget, ControlBudgetLimits, ControlCharge};

    use crate::protocol_registry::EndpointObservationCapability;
    use crate::runtime::raw_ip::timer::{observe_shared, PeerRecovery, PeerTimerSnapshot};

    for warm in [false, true] {
        let peer0_pub = STANDARD.encode(PublicKey::from(&StaticSecret::from([31; 32])).as_bytes());
        let peer1_pub = STANDARD.encode(PublicKey::from(&StaticSecret::from([32; 32])).as_bytes());
        let config = RuntimeConfig::parse(
            &serde_json::json!({
                "endpoints": [{
                    "tag": "shared-wg-r2",
                    "directions": { "inbound": true, "outbound": true },
                    "listen": { "address": "127.0.0.1", "port": 0 },
                    "protocol": {
                        "type": "wireguard",
                        "private_key": STANDARD.encode([30; 32]),
                        "addresses": ["10.0.0.1/32"],
                        "mtu": 1420,
                        "peers": [
                            {
                                "public_key": peer0_pub,
                                "endpoint": "127.0.0.1:51831",
                                "allowed_ips": ["10.0.0.2/32"],
                                "keepalive_secs": 20
                            },
                            {
                                "public_key": peer1_pub,
                                "endpoint": "127.0.0.1:51832",
                                "allowed_ips": ["10.0.0.3/32"],
                                "keepalive_secs": 20
                            }
                        ]
                    }
                }],
                "route": { "rules": [], "final": { "type": "direct" } }
            })
            .to_string(),
        )
        .expect("parse shared endpoint config");

        let binding = config
            .endpoint_bindings()
            .into_iter()
            .find(|b| b.tag == "shared-wg-r2")
            .expect("canonical endpoint binding");
        let outbound = config
            .outbounds
            .iter()
            .find(|o| binding.outbound_tags.contains(&o.tag))
            .expect("derived outbound");
        let identity = super::protocol_identity(&outbound.protocol).expect("wireguard identity");

        let (tx0, _rx0) = mpsc::channel(4);
        let (_ep0, ep0_rx) = watch::channel(tx0);
        let dev0 = SharedRawIpDevice::start_on_endpoint(
            vec!["10.0.0.1".parse().unwrap()],
            1420,
            0,
            ep0_rx,
        )
        .unwrap();
        let (tx1, _rx1) = mpsc::channel(4);
        let (_ep1, ep1_rx) = watch::channel(tx1);
        let dev1 = SharedRawIpDevice::start_on_endpoint(
            vec!["10.0.0.1".parse().unwrap()],
            1420,
            1,
            ep1_rx,
        )
        .unwrap();

        let adapter = WireguardAdapter::default();
        let mut staged = adapter.pool.begin_stage();
        for (idx, dev) in [(0usize, dev0.clone()), (1usize, dev1.clone())] {
            let cell = Arc::new(OnceCell::new());
            cell.set(dev).ok().expect("empty cell");
            staged
                .insert(outbound.tag.clone(), idx, identity, 0, cell, true)
                .unwrap();
        }
        let _ = adapter.pool.publish(staged);

        // Drive both peers strictly through the production observe_shared -> observe_timer_state chain
        // (never pre-setting degraded = true).
        let mut slots = [(0u64, PeerRecovery::default()); 2];
        let ids = |i| Some([101, 202][i]);
        let devices = [dev0.clone(), dev1.clone()];
        let apply = |slots: &mut [(u64, PeerRecovery); 2],
                     peer: usize,
                     snapshot: PeerTimerSnapshot,
                     seed: bool| {
            let observed = observe_shared(
                slots,
                peer,
                ids,
                snapshot.phase_str(),
                snapshot.reason,
                snapshot.consecutive_failed_rounds,
                seed,
            );
            devices[peer].observe_timer_state(snapshot, slots[peer].1.is_degraded());
            observed
        };

        // Seed both peers and mark sibling Peer 1 healthy/reachable.
        assert_eq!(
            apply(
                &mut slots,
                0,
                PeerTimerSnapshot {
                    phase: OutboundDeviceTimerPhase::Active,
                    reason: "initial",
                    consecutive_failed_rounds: 0,
                    backoff_active: false,
                    next_probe_in: None,
                },
                true,
            ),
            None
        );
        assert_eq!(
            apply(
                &mut slots,
                1,
                PeerTimerSnapshot {
                    phase: OutboundDeviceTimerPhase::Active,
                    reason: "authenticated_handshake_response",
                    consecutive_failed_rounds: 0,
                    backoff_active: false,
                    next_probe_in: None,
                },
                true,
            ),
            None
        );
        dev1.observe_outer_tx();
        dev1.observe_authenticated_rx();
        dev1.observe_handshake(Some(Duration::from_secs(1)));
        dev1.observe_authenticated_packet();
        if warm {
            dev0.observe_handshake(Some(Duration::from_secs(107)));
            dev0.observe_authenticated_packet();
        }

        let budget = ControlBudget::new(ControlBudgetLimits::from_runtime(&Default::default()));
        let query_both = || {
            let observed = adapter
                .observe_endpoint(&binding, &config)
                .expect("observe_endpoint");
            let mut permit = budget.reserve(ControlCharge::ResponseBytes(0)).unwrap();
            let rows = adapter
                .control_endpoint_rows(&binding, &config, &mut permit)
                .expect("control_endpoint_rows");
            assert_eq!(observed.health, rows.health);
            (observed, rows)
        };

        // Normal first retry round (failures=0): no false degradation.
        let entered_retry = apply(
            &mut slots,
            0,
            PeerTimerSnapshot {
                phase: OutboundDeviceTimerPhase::Retrying,
                reason: if warm {
                    "unanswered_outbound_data"
                } else {
                    "outbound_demand"
                },
                consecutive_failed_rounds: 0,
                backoff_active: false,
                next_probe_in: None,
            },
            false,
        )
        .expect("Active -> Retrying transition");
        assert!(!entered_retry.newly_degraded);
        assert_eq!(entered_retry.recovery_health, None);
        let (_, rows) = query_both();
        assert_eq!(rows.health, EndpointHealthState::Healthy);
        assert_eq!(
            rows.peers[0].health.as_ref().unwrap().state,
            if warm {
                OutboundDeviceHealthState::Reachable
            } else {
                OutboundDeviceHealthState::AwaitingHandshake
            }
        );

        // Traffic-first exhaustion without intermediate tick: same-phase Retrying -> Retrying,
        // reason=outbound_demand_revived, consecutive_failed_rounds=1.
        dev0.observe_outer_tx();
        let degraded = apply(
            &mut slots,
            0,
            PeerTimerSnapshot {
                phase: OutboundDeviceTimerPhase::Retrying,
                reason: "outbound_demand_revived",
                consecutive_failed_rounds: 1,
                backoff_active: false,
                next_probe_in: None,
            },
            false,
        )
        .expect("same-phase exhaustion must surface degradation edge");
        assert!(degraded.newly_degraded);
        assert_eq!(degraded.recovery_health, None);

        let (_, rows) = query_both();
        assert_eq!(
            rows.health,
            EndpointHealthState::Degraded,
            "shared endpoint must report Degraded even with reachable sibling (warm={warm})"
        );
        assert_eq!(
            rows.peers[0].health.as_ref().unwrap().state,
            OutboundDeviceHealthState::Degraded
        );

        // Repeated Retrying while already degraded is deduplicated and keeps endpoint Degraded.
        assert_eq!(
            apply(
                &mut slots,
                0,
                PeerTimerSnapshot {
                    phase: OutboundDeviceTimerPhase::Retrying,
                    reason: "rekey_timeout_retry",
                    consecutive_failed_rounds: 1,
                    backoff_active: false,
                    next_probe_in: None,
                },
                false,
            ),
            None
        );
        let (_, rows) = query_both();
        assert_eq!(rows.health, EndpointHealthState::Degraded);

        // Authenticated handshake recovery emits Healthy once and restores both query paths.
        dev0.observe_authenticated_rx();
        dev0.observe_handshake(Some(Duration::from_millis(5)));
        let recovered = apply(
            &mut slots,
            0,
            PeerTimerSnapshot {
                phase: OutboundDeviceTimerPhase::Active,
                reason: "authenticated_handshake_response",
                consecutive_failed_rounds: 0,
                backoff_active: false,
                next_probe_in: None,
            },
            false,
        )
        .expect("authenticated revival must surface recovery edge");
        assert!(!recovered.newly_degraded);
        assert_eq!(
            recovered.recovery_health,
            Some(EndpointHealthState::Healthy)
        );
        assert_eq!(
            apply(
                &mut slots,
                0,
                PeerTimerSnapshot {
                    phase: OutboundDeviceTimerPhase::Active,
                    reason: "authenticated_handshake_response",
                    consecutive_failed_rounds: 0,
                    backoff_active: false,
                    next_probe_in: None,
                },
                false,
            ),
            None
        );
        let (_, rows) = query_both();
        assert_eq!(rows.health, EndpointHealthState::Healthy);
        assert_eq!(
            rows.peers[0].health.as_ref().unwrap().state,
            if warm {
                OutboundDeviceHealthState::Reachable
            } else {
                OutboundDeviceHealthState::RecentlyHandshaken
            }
        );

        dev0.close_now();
        dev1.close_now();
        dev0.wait_workers_stopped().await.unwrap();
        dev1.wait_workers_stopped().await.unwrap();
    }
}
