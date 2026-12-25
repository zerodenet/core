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
    use super::observe_shared;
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
                false,
            );
            observe_shared(
                &mut slots,
                i,
                ids,
                "retrying",
                "outbound_demand_revived",
                false,
            );
            observe_shared(&mut slots, i, ids, "active", "initial", true);
        }
        let mut recover = |i| {
            observe_shared(
                &mut slots,
                i,
                ids,
                "active",
                "authenticated_handshake_response",
                false,
            )
        };
        assert_eq!(recover(first), Some((Some("retrying"), Some(Degraded))));
        assert_eq!(recover(first), None);
        assert_eq!(recover(1 - first), Some((Some("retrying"), Some(Healthy))));
    }
}

#[cfg(feature = "peer-raw-ip-runtime")]
#[test]
fn replacement_does_not_inherit_or_block_recovery_before_timer_rebuild() {
    use super::observe_shared;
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
                false,
            );
        }
        let ids = |i| Some([3, 2][i]);
        if seed {
            observe_shared(&mut slots, 0, ids, "active", "initial", true);
        }
        let mut recover = |i| {
            observe_shared(
                &mut slots,
                i,
                ids,
                "active",
                "authenticated_handshake_init",
                false,
            )
        };
        assert_eq!(recover(1), Some((Some("keepalive_probing"), Some(Healthy))));
        assert_eq!(recover(0), None);
    }
}
