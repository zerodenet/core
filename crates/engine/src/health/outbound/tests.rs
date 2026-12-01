use super::*;

#[test]
fn relay_eof_requires_recent_failures_across_distinct_targets() {
    let mut evidence = RelayEofWindow::default();
    let first = Address::Domain("first.example".into());
    let same_host = Address::Domain("FIRST.example.".into());
    let second = Address::Domain("second.example".into());
    let now = Instant::now();

    assert!(!evidence.record(&first, now));
    assert!(!evidence.record(&same_host, now + Duration::from_secs(1)));
    assert!(!evidence.record(&first, now + Duration::from_secs(2)));
    assert_eq!(evidence.previous.len(), PRIOR_RELAY_EOFS);

    let later = now + FAILURE_WINDOW + Duration::from_secs(3);
    assert!(!evidence.record(&second, later));
    assert!(!evidence.record(&first, later + Duration::from_secs(1)));
    assert!(evidence.record(&first, later + Duration::from_secs(2)));
}

#[test]
fn relay_eof_quarantine_expires_without_extension_from_in_flight_failures() {
    let mut evidence = RelayEofWindow::default();
    let first = Address::Domain("first.example".into());
    let second = Address::Domain("second.example".into());
    let now = Instant::now();
    assert!(!evidence.record(&first, now));
    assert!(!evidence.record(&second, now));
    assert!(evidence.record(&second, now));

    let before_expiry = now + QUARANTINE_DURATION - Duration::from_millis(1);
    assert!(!evidence.record(&first, before_expiry));
    assert_eq!(evidence.quarantined_at, Some(now));
    assert!(in_quarantine(now, before_expiry));
    let expiry = now + QUARANTINE_DURATION;
    assert!(!in_quarantine(now, expiry));
    assert!(!evidence.record(&first, expiry));
    assert!(evidence.quarantined_at.is_none());
}
