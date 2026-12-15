use super::{
    next_retry, next_retry_for_trigger, reconcile_prepare_failure_is_fatal, ReconcileTrigger,
    RouteRuntimeSpec, ROUTE_RETRY_DELAYS, ROUTE_WATCHDOG_INTERVAL,
};

#[test]
fn route_retry_backoff_starts_small_and_is_bounded() {
    assert_eq!(next_retry(None), 0);
    assert_eq!(next_retry(Some(0)), 1);
    assert_eq!(
        next_retry(Some(ROUTE_RETRY_DELAYS.len() - 1)),
        ROUTE_RETRY_DELAYS.len() - 1
    );
}

#[test]
fn only_platform_events_are_debounced() {
    assert!(ReconcileTrigger::PlatformEvent.should_debounce());
    assert!(!ReconcileTrigger::Retry.should_debounce());
    assert!(!ReconcileTrigger::Watchdog.should_debounce());
    assert!(ROUTE_WATCHDOG_INTERVAL > ROUTE_RETRY_DELAYS[0]);
}

#[test]
fn unchanged_and_locally_repaired_routes_preserve_the_current_generation() {
    let unchanged = zero_tun::RouteReconcileOutcome::default();
    let local_repair = zero_tun::RouteReconcileOutcome {
        egress_or_gateway_changed: false,
        exclusions_changed: false,
        routes_repaired: true,
    };
    let egress_changed = zero_tun::RouteReconcileOutcome {
        egress_or_gateway_changed: true,
        exclusions_changed: false,
        routes_repaired: false,
    };
    let exclusions_changed = zero_tun::RouteReconcileOutcome {
        egress_or_gateway_changed: false,
        exclusions_changed: true,
        routes_repaired: false,
    };

    assert!(!ReconcileTrigger::PlatformEvent.invalidates_network(unchanged));
    assert!(!ReconcileTrigger::PlatformEvent.invalidates_network(local_repair));
    assert!(!ReconcileTrigger::Watchdog.invalidates_network(local_repair));
    assert!(!ReconcileTrigger::Retry.invalidates_network(local_repair));
    assert!(ReconcileTrigger::PlatformEvent.invalidates_network(egress_changed));
    assert!(ReconcileTrigger::PlatformEvent.invalidates_network(exclusions_changed));
    assert!(ReconcileTrigger::Watchdog.invalidates_network(egress_changed));
    assert!(ReconcileTrigger::Manual.invalidates_network(unchanged));
    assert!(ReconcileTrigger::Manual.invalidates_network(local_repair));
}

#[test]
fn runtime_spec_tracks_only_managed_address_families() {
    let ipv4 = RouteRuntimeSpec {
        id: 1,
        tun_name: "tun0".to_owned(),
        recovery_key: "tun-in".to_owned(),
        primary_ipv6: false,
        addresses: vec![(
            "10.66.0.1".parse().unwrap(),
            "255.255.255.0".parse().unwrap(),
        )],
        include_cidrs: Vec::new(),
        exclude_cidrs: Vec::new(),
        dns_hijack: true,
        strict_route: true,
    };
    assert_eq!(ipv4.managed_families(), (true, false));

    let dual_stack = RouteRuntimeSpec {
        addresses: vec![
            ipv4.addresses[0],
            (
                "fd66::1".parse().unwrap(),
                "ffff:ffff:ffff:ffff::".parse().unwrap(),
            ),
        ],
        ..ipv4
    };
    assert_eq!(dual_stack.managed_families(), (true, true));
}

#[test]
fn recovering_from_unhealthy_invalidates_network_even_when_interface_is_unchanged() {
    let unchanged = zero_tun::RouteReconcileOutcome::default();
    let local_repair = zero_tun::RouteReconcileOutcome {
        egress_or_gateway_changed: false,
        exclusions_changed: false,
        routes_repaired: true,
    };

    // Steady-state healthy audits preserve network generation.
    assert!(!ReconcileTrigger::PlatformEvent.should_invalidate_network(unchanged, true, true));
    assert!(!ReconcileTrigger::Watchdog.should_invalidate_network(local_repair, true, true));
    // Transitioning from unhealthy/offline back to healthy MUST invalidate the
    // network generation even if the host reconnected to the same interface & gateway.
    assert!(ReconcileTrigger::PlatformEvent.should_invalidate_network(unchanged, false, true));
    assert!(ReconcileTrigger::Retry.should_invalidate_network(unchanged, false, true));
    assert!(ReconcileTrigger::Watchdog.should_invalidate_network(local_repair, false, true));
    // Remaining unhealthy never claims a healthy network invalidation.
    assert!(!ReconcileTrigger::Retry.should_invalidate_network(unchanged, false, false));
}

#[test]
fn platform_event_and_manual_recovery_reset_retry_backoff_for_fast_dhcp_recovery() {
    let maxed = Some(ROUTE_RETRY_DELAYS.len() - 1);
    assert_eq!(
        next_retry_for_trigger(ReconcileTrigger::PlatformEvent, maxed),
        0
    );
    assert_eq!(next_retry_for_trigger(ReconcileTrigger::Manual, maxed), 0);
    assert_eq!(next_retry_for_trigger(ReconcileTrigger::Retry, Some(1)), 2);
    assert_eq!(next_retry_for_trigger(ReconcileTrigger::Watchdog, None), 0);
}

#[test]
fn reconcile_dns_discovery_failure_matches_startup_strict_and_hijack_policy() {
    assert!(!reconcile_prepare_failure_is_fatal(false, false));
    assert!(reconcile_prepare_failure_is_fatal(true, false));
    assert!(reconcile_prepare_failure_is_fatal(false, true));
    assert!(reconcile_prepare_failure_is_fatal(true, true));
}
