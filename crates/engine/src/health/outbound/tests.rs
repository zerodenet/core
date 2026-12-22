use super::*;

#[test]
fn carrier_expiry_restores_concurrent_eligibility_without_reserving_a_flow() {
    let health = OutboundHealth::new();
    for _ in 0..FAILURE_THRESHOLD {
        health.record_failure("node");
    }
    let since = health.entries.lock().unwrap()["node"]
        .carrier_quarantine
        .unwrap();
    let expiry = since + QUARANTINE_DURATION;
    assert!(health
        .check_with_clock("node", || expiry - Duration::from_millis(1))
        .is_err());

    let ready = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                ready.wait();
                health.check_with_clock("node", || expiry).unwrap();
            });
        }
    });
    // Checking eligibility is observational. It cannot report a successful dial.
    assert_eq!(
        health.entries.lock().unwrap()["node"].carrier_quarantine,
        Some(since)
    );
}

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
