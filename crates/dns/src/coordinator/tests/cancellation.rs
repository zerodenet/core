use super::*;

#[tokio::test]
async fn cancelling_one_waiter_keeps_the_shared_worker_and_its_remaining_caller() {
    let coordinator = QueryCoordinator::<Vec<IpAddress>>::default();
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let first = {
        let coordinator = coordinator.clone();
        let entered = entered.clone();
        let release = release.clone();
        tokio::spawn(async move {
            coordinator
                .resolve(key(7), async move {
                    entered.notify_one();
                    release.notified().await;
                    Ok(vec![IpAddress::V4([192, 0, 2, 5])])
                })
                .await
        })
    };
    entered.notified().await;
    let second = {
        let coordinator = coordinator.clone();
        tokio::spawn(async move {
            coordinator
                .resolve(key(7), async {
                    panic!("follower must not execute another backend")
                })
                .await
        })
    };
    loop {
        let waiters = coordinator.state.lock().unwrap().in_flight[&key(7)]
            .waiters
            .load(Ordering::Acquire);
        if waiters == 2 {
            break;
        }
        tokio::task::yield_now().await;
    }
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    release.notify_one();
    assert_eq!(
        second.await.unwrap().unwrap(),
        vec![IpAddress::V4([192, 0, 2, 5])]
    );
    coordinator
        .shutdown(tokio::time::Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
}

#[tokio::test]
async fn last_waiter_cancellation_retires_and_actually_joins_its_worker_without_caching_a_failure()
{
    struct Exit(Option<tokio::sync::oneshot::Sender<()>>);
    impl Drop for Exit {
        fn drop(&mut self) {
            if let Some(sender) = self.0.take() {
                let _ = sender.send(());
            }
        }
    }
    let coordinator = QueryCoordinator::<Vec<IpAddress>>::default();
    let (entered, received) = tokio::sync::oneshot::channel();
    let (exited, exit) = tokio::sync::oneshot::channel();
    let request = {
        let coordinator = coordinator.clone();
        tokio::spawn(async move {
            coordinator
                .resolve(key(7), async move {
                    let _exit = Exit(Some(exited));
                    let _ = entered.send(());
                    std::future::pending().await
                })
                .await
        })
    };
    received.await.unwrap();
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    tokio::time::timeout(Duration::from_secs(1), exit)
        .await
        .unwrap()
        .unwrap();
    assert!(coordinator.state.lock().unwrap().in_flight.is_empty());
    assert!(coordinator.state.lock().unwrap().failures.is_empty());
    assert_eq!(
        coordinator
            .resolve(key(7), async { Ok(vec![IpAddress::V4([203, 0, 113, 1])]) })
            .await
            .unwrap(),
        vec![IpAddress::V4([203, 0, 113, 1])]
    );
    coordinator
        .shutdown(tokio::time::Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
    assert!(coordinator.state.lock().unwrap().tasks.is_empty());
}

#[tokio::test]
async fn timed_out_last_waiter_leaves_no_placeholder_or_negative_result() {
    let coordinator = QueryCoordinator::<u16>::default();
    let (started, entered) = tokio::sync::oneshot::channel();
    let mut caller = Box::pin(coordinator.resolve(key(7), async move {
        started.send(()).unwrap();
        std::future::pending().await
    }));
    tokio::select! {
        result = &mut caller => panic!("unexpected resolution: {result:?}"),
        ready = entered => ready.unwrap(),
    }
    assert!(tokio::time::timeout(Duration::ZERO, caller).await.is_err());
    {
        let state = coordinator.state.lock().unwrap();
        assert!(state.in_flight.is_empty() && state.failures.is_empty());
    }
    assert_eq!(
        coordinator.resolve(key(7), async { Ok(42) }).await.unwrap(),
        42
    );
    coordinator
        .shutdown(Deadline::now() + Duration::from_secs(2))
        .await
        .unwrap();
    assert!(coordinator.state.lock().unwrap().tasks.is_empty());
}

#[tokio::test]
async fn suspended_flight_does_not_capture_other_roles_policies_or_wire_semantics() {
    let coordinator = QueryCoordinator::<u16>::default();
    let (started, entered) = tokio::sync::oneshot::channel();
    let (release, finish) = tokio::sync::oneshot::channel();
    let base = key(7).with_wire_query(&[0, 1, 1, 0]);
    let leader = {
        let coordinator = coordinator.clone();
        let query = base.clone();
        tokio::spawn(async move {
            coordinator
                .resolve(query, async move {
                    started.send(()).unwrap();
                    finish.await.unwrap();
                    Ok(1)
                })
                .await
        })
    };
    entered.await.unwrap();
    let mut variants = vec![base.clone(); 5];
    variants[0].scope.role = DnsQueryRole::Node;
    variants[1].scope.family = AddressFamily::OnlyIpv4;
    variants[2].scope.config_generation += 1;
    variants[3].query_type = 28;
    variants[4] = key(7).with_wire_query(&[0, 2, 0, 0]);
    for variant in variants {
        let reply = tokio::time::timeout(
            Duration::from_secs(2),
            coordinator.resolve(variant, async { Ok(2) }),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(reply, 2);
    }
    release.send(()).unwrap();
    assert_eq!(leader.await.unwrap().unwrap(), 1);
    coordinator
        .shutdown(Deadline::now() + Duration::from_secs(2))
        .await
        .unwrap();
}
