use super::PeerRecovery;

#[test]
fn peer_recovered_only_once_after_authenticated_revival() {
    for expired in ["parked_expired", "keepalive_probing"] {
        let mut state = PeerRecovery::default();
        assert!(!state.observe(expired, "rekey_attempts_exhausted"));
        assert!(!state.observe("retrying", "outbound_demand_revived"));
        assert!(!state.observe("retrying", "rekey_timeout_retry"));
        assert!(!state.observe("active", "initial"));
        assert!(state.observe("active", "authenticated_handshake_response"));
        assert!(!state.observe("active", "authenticated_handshake_response"));
        assert!(!state.observe(expired, "handshake_backoff"));
        assert!(state.observe("active", "authenticated_handshake_init_revived"));
    }
}

#[cfg(feature = "peer-raw-ip-runtime")]
#[test]
fn partial_recovery_does_not_clear_another_peers_failure() {
    use super::{observe_shared, SharedPeerObservation};
    use zero_api::EndpointHealthState::{Degraded, Healthy};
    for first in 0..2 {
        let mut slots = [(0, PeerRecovery::default()); 2];
        let ids = |i| Some([1, 2][i]);
        for i in 0..2 {
            observe_shared(
                &mut slots,
                i,
                ids,
                "parked_expired",
                "rekey_attempts_exhausted",
                1,
                false,
            );
            observe_shared(
                &mut slots,
                i,
                ids,
                "retrying",
                "outbound_demand_revived",
                1,
                false,
            );
            observe_shared(&mut slots, i, ids, "active", "initial", 0, true);
        }
        let mut recover = |i| {
            observe_shared(
                &mut slots,
                i,
                ids,
                "active",
                "authenticated_handshake_response",
                0,
                false,
            )
        };
        assert_eq!(
            recover(first),
            Some(SharedPeerObservation {
                prev: Some("retrying"),
                newly_degraded: false,
                recovery_health: Some(Degraded),
            })
        );
        assert_eq!(recover(first), None);
        assert_eq!(
            recover(1 - first),
            Some(SharedPeerObservation {
                prev: Some("retrying"),
                newly_degraded: false,
                recovery_health: Some(Healthy),
            })
        );
    }
}

#[cfg(feature = "peer-raw-ip-runtime")]
#[test]
fn replacement_does_not_inherit_or_block_recovery_before_timer_rebuild() {
    use super::{observe_shared, SharedPeerObservation};
    use zero_api::EndpointHealthState::Healthy;
    for seed in [false, true] {
        let mut slots = [(0, PeerRecovery::default()); 2];
        for i in 0..2 {
            observe_shared(
                &mut slots,
                i,
                |j| Some([1, 2][j]),
                "keepalive_probing",
                "handshake_backoff",
                2,
                false,
            );
        }
        let ids = |i| Some([3, 2][i]);
        if seed {
            observe_shared(&mut slots, 0, ids, "active", "initial", 0, true);
        }
        let mut recover = |i| {
            observe_shared(
                &mut slots,
                i,
                ids,
                "active",
                "authenticated_handshake_init",
                0,
                false,
            )
        };
        assert_eq!(
            recover(1),
            Some(SharedPeerObservation {
                prev: Some("keepalive_probing"),
                newly_degraded: false,
                recovery_health: Some(Healthy),
            })
        );
        assert_eq!(recover(0), None);
    }
}

#[cfg(feature = "peer-raw-ip-runtime")]
#[test]
fn same_phase_exhaustion_without_intermediate_tick_degrades_once_and_recovers_once() {
    use super::{observe_shared, PeerRecoveryOutcome, SharedPeerObservation};
    use zero_api::EndpointHealthState::{Degraded, Healthy};

    // Standalone PeerRecovery: normal initial retries (failures=0) never degrade;
    // traffic-first exhaustion (Retrying -> Retrying, failures=1) degrades once,
    // deduplicates retries & subsequent KeepaliveProbing, and recovers once on auth.
    let mut standalone = PeerRecovery::default();
    assert_eq!(
        standalone.observe_with_failures("retrying", "outbound_demand", 0),
        PeerRecoveryOutcome {
            newly_degraded: false,
            recovered: false,
        }
    );
    assert!(!standalone.is_degraded());
    assert_eq!(
        standalone.observe_with_failures("retrying", "rekey_timeout_retry", 0),
        PeerRecoveryOutcome {
            newly_degraded: false,
            recovered: false,
        }
    );
    assert!(!standalone.is_degraded());
    assert_eq!(
        standalone.observe_with_failures("retrying", "outbound_demand_revived", 1),
        PeerRecoveryOutcome {
            newly_degraded: true,
            recovered: false,
        }
    );
    assert!(standalone.is_degraded());
    assert_eq!(
        standalone.observe_with_failures("retrying", "rekey_timeout_retry", 1),
        PeerRecoveryOutcome {
            newly_degraded: false,
            recovered: false,
        }
    );
    assert_eq!(
        standalone.observe_with_failures("keepalive_probing", "handshake_backoff", 2),
        PeerRecoveryOutcome {
            newly_degraded: false,
            recovered: false,
        }
    );
    assert!(standalone.is_degraded());
    assert_eq!(
        standalone.observe_with_failures("active", "authenticated_handshake_response", 0),
        PeerRecoveryOutcome {
            newly_degraded: false,
            recovered: true,
        }
    );
    assert!(!standalone.is_degraded());
    assert_eq!(
        standalone.observe_with_failures("active", "authenticated_handshake_response", 0),
        PeerRecoveryOutcome {
            newly_degraded: false,
            recovered: false,
        }
    );

    // Shared endpoint: both peers start in normal Retrying (failures=0), then exhaust
    // via traffic-first same-phase Retrying -> Retrying (failures=1) with no intermediate tick.
    let mut slots = [(0, PeerRecovery::default()); 2];
    let ids = |i| Some([10, 20][i]);
    for peer in 0..2 {
        assert_eq!(
            observe_shared(&mut slots, peer, ids, "active", "initial", 0, true),
            None
        );
        assert_eq!(
            observe_shared(
                &mut slots,
                peer,
                ids,
                "retrying",
                "outbound_demand",
                0,
                false
            ),
            Some(SharedPeerObservation {
                prev: Some("active"),
                newly_degraded: false,
                recovery_health: None,
            })
        );
        assert!(!slots[peer].1.is_degraded());
        assert_eq!(
            observe_shared(
                &mut slots,
                peer,
                ids,
                "retrying",
                "rekey_timeout_retry",
                0,
                false,
            ),
            None
        );
        assert!(!slots[peer].1.is_degraded());
    }

    // Peer 0 exhausts in-place (Retrying -> Retrying, failures=1): newly_degraded fires once.
    assert_eq!(
        observe_shared(
            &mut slots,
            0,
            ids,
            "retrying",
            "outbound_demand_revived",
            1,
            false,
        ),
        Some(SharedPeerObservation {
            prev: Some("retrying"),
            newly_degraded: true,
            recovery_health: None,
        })
    );
    assert!(slots[0].1.is_degraded());
    // Repeated same-phase retry while degraded is deduplicated.
    assert_eq!(
        observe_shared(
            &mut slots,
            0,
            ids,
            "retrying",
            "rekey_timeout_retry",
            1,
            false,
        ),
        None
    );
    // Peer 1 also degrades via same-phase exhaustion.
    assert_eq!(
        observe_shared(
            &mut slots,
            1,
            ids,
            "retrying",
            "outbound_demand_revived",
            1,
            false,
        ),
        Some(SharedPeerObservation {
            prev: Some("retrying"),
            newly_degraded: true,
            recovery_health: None,
        })
    );
    // Peer 0 authenticates while Peer 1 is still degraded => recovery_health stays Degraded.
    assert_eq!(
        observe_shared(
            &mut slots,
            0,
            ids,
            "active",
            "authenticated_handshake_response",
            0,
            false,
        ),
        Some(SharedPeerObservation {
            prev: Some("retrying"),
            newly_degraded: false,
            recovery_health: Some(Degraded),
        })
    );
    assert_eq!(
        observe_shared(
            &mut slots,
            0,
            ids,
            "active",
            "authenticated_handshake_response",
            0,
            false,
        ),
        None
    );
    // Peer 1 authenticates => last degraded sibling cleared => Healthy once.
    assert_eq!(
        observe_shared(
            &mut slots,
            1,
            ids,
            "active",
            "authenticated_handshake_response",
            0,
            false,
        ),
        Some(SharedPeerObservation {
            prev: Some("retrying"),
            newly_degraded: false,
            recovery_health: Some(Healthy),
        })
    );
    assert_eq!(
        observe_shared(
            &mut slots,
            1,
            ids,
            "active",
            "authenticated_handshake_response",
            0,
            false,
        ),
        None
    );

    // Seed synchronization on a retained already-failed peer must mark degraded silently
    // without fabricating an event, and still emit Healthy once upon later authentication.
    let mut seeded = [(0, PeerRecovery::default()); 1];
    assert_eq!(
        observe_shared(
            &mut seeded,
            0,
            |_| Some(99),
            "retrying",
            "outbound_demand_revived",
            1,
            true,
        ),
        None
    );
    assert!(seeded[0].1.is_degraded());
    assert_eq!(
        observe_shared(
            &mut seeded,
            0,
            |_| Some(99),
            "active",
            "authenticated_handshake_response",
            0,
            false,
        ),
        Some(SharedPeerObservation {
            prev: Some("retrying"),
            newly_degraded: false,
            recovery_health: Some(Healthy),
        })
    );
}
