use super::*;
use zero_core::component::{ComponentId, ComponentInstanceId, ResourceGeneration};
use zero_platform_tokio::resource_metrics::{Kind, Registry};

#[tokio::test]
async fn resource_usage_only_charges_the_exhausted_dns_lane_through_original_host_ack() {
    let mut kinds = vec![(TaskKind::Query, Kind::DnsQuery)];
    #[cfg(feature = "doh")]
    kinds.push((TaskKind::Driver, Kind::DohDriverTask));
    for (kind, expected) in kinds.drain(..) {
        let one = NonZeroUsize::new(1).unwrap();
        let two = NonZeroUsize::new(2).unwrap();
        let mut scope = TaskScope::suspended_hosted(Handle::current(), Some(two));
        scope.enable_registration().unwrap();
        let registry = Registry::default();
        let budget = OwnedDnsQueryBudget::with_limits(one, two, one);
        let instance = ComponentInstanceId {
            component: ComponentId(12),
            generation: ResourceGeneration(3),
        };
        let tasks = OwnedDnsQueryTasks::new_observed_critical_with_budget(
            &scope.registrar(),
            two,
            budget.clone(),
            registry.recorder(),
            instance,
        );
        let (entered, ready) = oneshot::channel();
        let cancel = CancellationToken::new();
        let witness = tasks
            .spawn_kind(
                async move {
                    entered.send(()).unwrap();
                    std::future::pending::<()>().await;
                },
                cancel.clone(),
                None,
                kind,
            )
            .unwrap();
        ready.await.unwrap();
        let refused = tasks
            .spawn_kind(async {}, CancellationToken::new(), None, kind)
            .unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::WouldBlock);
        let sample = || {
            let (rows, truncated) = registry.snapshot(32).unwrap();
            assert!(!truncated);
            for row in &rows {
                if row.kind != expected {
                    assert_eq!(row.rejections, [0; 4], "{row:?}");
                }
            }
            rows.into_iter().find(|row| row.kind == expected).unwrap()
        };
        let full = sample();
        assert_eq!((full.limit, full.current, full.peak), (1, 1, 1));
        assert_eq!(full.rejections, [1, 0, 0, 0]);
        assert_eq!(full.last_rejected_by, Some(instance));
        cancel.cancel();
        let receipt = scope.next_receipt().await.unwrap();
        assert!(witness.is_joined());
        tasks.reap();
        assert_eq!(sample().current, 1, "joined is not Host ACK");
        scope.acknowledge(&receipt).unwrap();
        witness.wait_registration_released().await;
        budget.reap_released_permits();
        let idle = sample();
        assert_eq!((idle.current, idle.peak), (0, 1));
        assert_eq!(idle.admission.unwrap().iter().sum::<u64>(), 1);
        tasks
            .close(Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
        scope.begin_shutdown();
        assert!(scope.is_drained());
    }
}

#[tokio::test]
async fn resource_usage_local_dns_scope_refusal_rolls_back_shared_credit() {
    let one = NonZeroUsize::new(1).unwrap();
    let two = NonZeroUsize::new(2).unwrap();
    let mut scope = TaskScope::new(Handle::current(), two);
    let registry = Registry::default();
    let budget = OwnedDnsQueryBudget::new(two);
    let tasks = OwnedDnsQueryTasks::new_observed_critical_with_budget(
        &scope.registrar(),
        one,
        budget.clone(),
        registry.recorder(),
        ComponentInstanceId {
            component: ComponentId(13),
            generation: ResourceGeneration(4),
        },
    );
    let cancel = CancellationToken::new();
    let (entered, ready) = oneshot::channel();
    tasks
        .spawn(
            async move {
                entered.send(()).unwrap();
                std::future::pending::<()>().await;
            },
            cancel.clone(),
        )
        .unwrap();
    ready.await.unwrap();
    assert_eq!(
        tasks
            .spawn(async {}, CancellationToken::new())
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    let rows = registry.snapshot(32).unwrap().0;
    for row in rows {
        if row.kind == Kind::DnsQueryScope {
            assert_eq!(
                (row.current, row.limit, row.rejections),
                (1, 1, [1, 0, 0, 0])
            );
        } else {
            assert_eq!(row.rejections, [0; 4]);
            if row.kind == Kind::DnsQuery {
                assert_eq!(row.current, 1);
            }
        }
    }
    cancel.cancel();
    scope.next_exit().await.unwrap();
    tasks
        .close(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(budget.available_query_permits(), 2);
    assert!(registry
        .snapshot(32)
        .unwrap()
        .0
        .iter()
        .all(|row| row.current == 0));
}
