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
