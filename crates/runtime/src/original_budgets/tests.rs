//! Real hosted ResourceAccess over the same Root, without native packet IO.
use super::*;
use std::{num::NonZeroUsize, sync::Arc};
use zero_core::component::{ComponentId, ComponentInstanceId, ResourceGeneration};
use zero_platform_tokio::contract::{
    component::ResourceAccess, scope::TaskScope, CancellationToken,
};
use zero_tun::packet_memory::{PacketMetadataArc, PacketMetadataLayout};

#[tokio::test]
async fn hosted_metadata_views_keep_actual_weak_headers_charged_across_policy_shrink() {
    let roots = Arc::new(HostOriginalBudgets::default());
    let mut runtime = zero_config::RuntimeOptionsConfig::default();
    roots.install_original_limits(&runtime).unwrap();
    let scope = TaskScope::new(tokio::runtime::Handle::current(), NonZeroUsize::MIN);
    let resources = crate::component::instance::HostResources::new_hosted(
        ComponentInstanceId {
            component: ComponentId(7),
            generation: ResourceGeneration(1),
        },
        &[],
        CancellationToken::new(),
        scope.registrar().downgrade(),
        roots.clone(),
    )
    .unwrap();
    let view = resources.packet_driver_metadata().unwrap();
    let sibling = resources.packet_driver_metadata().unwrap();
    let baseline = roots.packet.driver_metadata().occupied;
    let layout = PacketMetadataArc::<[u8; 2048]>::layout().unwrap();
    let value = PacketMetadataArc::from_prepaid([7u8; 2048], view.reserve(layout).unwrap())
        .ok()
        .unwrap();
    let weak = PacketMetadataArc::downgrade(&value);
    drop(value);
    assert!(weak.upgrade().is_none());
    assert_eq!(
        sibling.snapshot().occupied,
        baseline.checked_add(layout).unwrap()
    );
    assert_eq!(sibling.snapshot(), roots.packet.driver_metadata());
    let unchanged = roots.packet.driver_metadata().limit;
    let prior = runtime.clone();
    runtime.packet_driver_metadata_total_max_bytes = Some(baseline.bytes() + 1);
    assert!(HostOriginalBudgets::limits_changed(&prior, &runtime));
    assert!(roots.install_original_limits(&runtime).is_err());
    assert_eq!(roots.packet.driver_metadata().limit, unchanged);
    drop(weak);
    assert_eq!(view.snapshot().occupied, baseline);
    roots.install_original_limits(&runtime).unwrap();
    assert_eq!(
        view.snapshot().limit,
        PacketMetadataLayout::new(
            runtime.effective_packet_driver_metadata_total_max_allocations(),
            baseline.bytes() + 1
        )
    );
    assert!(view.reserve(layout).is_err());
}

#[tokio::test]
async fn failed_packet_lane_leaves_earlier_host_budget_lanes_unchanged() {
    let roots = Arc::new(HostOriginalBudgets::default());
    let mut base = zero_config::RuntimeOptionsConfig::default();
    roots.install_original_limits(&base).unwrap();
    let scope = TaskScope::new(tokio::runtime::Handle::current(), NonZeroUsize::MIN);
    let resources = crate::component::instance::HostResources::new_hosted(
        ComponentInstanceId {
            component: ComponentId(8),
            generation: ResourceGeneration(1),
        },
        &[],
        CancellationToken::new(),
        scope.registrar().downgrade(),
        roots.clone(),
    )
    .unwrap();
    let view = resources.packet_driver_metadata().unwrap();
    let baseline = roots.packet.driver_metadata().occupied;
    let layout = PacketMetadataArc::<[u8; 2048]>::layout().unwrap();
    let held = PacketMetadataArc::from_prepaid([3u8; 2048], view.reserve(layout).unwrap())
        .ok()
        .unwrap();

    let prev_tasks = roots.component_tasks.usage().limit;
    let prev_carrier = roots.carrier.snapshot().limit;
    let prev_prep = roots.carrier.preparation_snapshot();

    base.component_total_max_tasks = Some(prev_tasks.saturating_sub(16).max(16));
    base.carrier_max_total_originals = Some(prev_carrier.get().saturating_sub(16).max(16));
    base.packet_driver_metadata_total_max_bytes = Some(baseline.bytes() + 1);

    assert!(roots.install_original_limits(&base).is_err());
    assert_eq!(roots.component_tasks.usage().limit, prev_tasks);
    assert_eq!(roots.carrier.snapshot().limit, prev_carrier);
    let after_prep = roots.carrier.preparation_snapshot();
    assert_eq!(after_prep.max_jobs, prev_prep.max_jobs);
    assert_eq!(after_prep.max_requests, prev_prep.max_requests);
    drop(held);
}

#[tokio::test]
async fn coordinated_carrier_policy_hot_reload_shrink_and_rollback() {
    use zero_platform_tokio::contract::{
        component::ResourceDeclaration, lifecycle::ResourceLifecycle,
    };
    use zero_platform_tokio::controlled_carrier::{
        CarrierOwner, CarrierOwnerPolicy, CarrierTotalsPolicy,
    };

    let roots = Arc::new(HostOriginalBudgets::default());
    let initial = zero_config::RuntimeOptionsConfig::default();
    roots.install_original_limits(&initial).unwrap();
    assert_eq!(
        roots.carrier.policy(),
        CarrierTotalsPolicy::new(
            NonZeroUsize::new(1024).unwrap(),
            64,
            NonZeroUsize::new(1).unwrap()
        )
        .unwrap()
    );

    // Hold one active original slot so policy shrink must reject without
    // disrupting the existing owner or installed policy.
    let mut scope = TaskScope::new(tokio::runtime::Handle::current(), NonZeroUsize::MIN);
    let host_cancel = Arc::new(CancellationToken::new());
    let instance = ComponentInstanceId {
        component: ComponentId(19),
        generation: ResourceGeneration(1),
    };
    let cap = NonZeroUsize::new(8).unwrap();
    let mut owner = CarrierOwner::with_policy(
        instance,
        cap,
        CarrierOwnerPolicy::standard(NonZeroUsize::new(4).unwrap(), true),
        &host_cancel,
    );
    owner
        .registration()
        .bind_declared_with_totals(
            &ResourceDeclaration::ControlledNodeCarrier {
                endpoint: zero_core::request::Destination::new(
                    zero_core::Address::Ipv4([127, 0, 0, 1]),
                    443,
                ),
                dial: Default::default(),
                max_sockets: cap,
            },
            &scope.registrar(),
            &host_cancel,
            &roots.carrier,
        )
        .unwrap();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    owner.start(deadline).await.unwrap();
    let grant = owner.grants().reserve().unwrap();

    let mut shrunk = initial.clone();
    shrunk.carrier_max_total_originals = Some(256);
    shrunk.carrier_reserved_critical_originals = Some(16);
    shrunk.carrier_fair_rebalance_rounds = Some(3);
    assert!(HostOriginalBudgets::limits_changed(&initial, &shrunk));
    assert!(
        roots.install_original_limits(&shrunk).is_err(),
        "active original must block global carrier policy shrink"
    );
    assert_eq!(roots.carrier.policy().limit.get(), 1024);
    assert_eq!(roots.carrier.policy().reserved_critical, 64);
    assert_eq!(roots.carrier.policy().fair_rebalance_rounds.get(), 1);

    // Retire the held grant and owner cleanly, then verify hot-reload shrink succeeds.
    drop(grant);
    assert!(owner.shutdown(deadline).await.unwrap().is_complete());
    assert_eq!(roots.carrier.snapshot().charged, 0);
    roots.install_original_limits(&shrunk).unwrap();
    let applied = roots.carrier.policy();
    assert_eq!(applied.limit.get(), 256);
    assert_eq!(applied.reserved_critical, 16);
    assert_eq!(applied.fair_rebalance_rounds.get(), 3);

    // Verify rollback of coordinated carrier policy when a later lane fails.
    let resources = crate::component::instance::HostResources::new_hosted(
        ComponentInstanceId {
            component: ComponentId(20),
            generation: ResourceGeneration(1),
        },
        &[],
        CancellationToken::new(),
        scope.registrar().downgrade(),
        roots.clone(),
    )
    .unwrap();
    let view = resources.packet_driver_metadata().unwrap();
    let baseline = roots.packet.driver_metadata().occupied;
    let layout = PacketMetadataArc::<[u8; 2048]>::layout().unwrap();
    let held = PacketMetadataArc::from_prepaid([9u8; 2048], view.reserve(layout).unwrap())
        .ok()
        .unwrap();

    let mut failing = shrunk.clone();
    failing.carrier_max_total_originals = Some(128);
    failing.carrier_reserved_critical_originals = Some(8);
    failing.carrier_fair_rebalance_rounds = Some(5);
    failing.packet_driver_metadata_total_max_bytes = Some(baseline.bytes() + 1);
    assert!(roots.install_original_limits(&failing).is_err());
    assert_eq!(
        roots.carrier.policy(),
        applied,
        "later packet-lane failure must roll back coordinated carrier policy atomically"
    );
    drop(held);
    assert!(scope.shutdown(deadline).await.is_complete());
}
