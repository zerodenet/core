use super::*;

#[test]
fn handshake_count_resets_at_one_second() {
    let limiter = RateLimiter::new(&PublicKey::from([1; 32]), 2);
    let mut state = limiter.state.lock().unwrap();
    let start = state.window_started_at;
    assert_eq!(state.count_handshake(start), 1);
    assert_eq!(state.count_handshake(start + Duration::from_millis(500)), 2);
    assert_eq!(state.count_handshake(start + Duration::from_millis(999)), 3);
    assert_eq!(state.count_handshake(start + Duration::from_secs(1)), 1);
    assert_eq!(
        state.count_handshake(start + Duration::from_millis(1999)),
        2
    );
}
