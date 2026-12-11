use super::*;
use std::future::Future;
use zero_api::EventSource;

fn engine() -> zero_engine::Engine {
    zero_engine::Engine::new(
        zero_config::RuntimeConfig::parse(r#"{"route":{"final":{"type":"direct"}}}"#).unwrap(),
    )
    .unwrap()
}

#[tokio::test(start_paused = true)]
async fn no_statistics_deadline_with_no_sessions_or_readers() {
    use std::task::{Context, Wake, Waker};
    #[derive(Default)]
    struct WakeCount(AtomicUsize);
    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let owner = Sampler::default();
    let engine = engine();
    for running in [false, true] {
        if running {
            owner.start(engine.clone()).await.unwrap();
        }
        let count = Arc::new(WakeCount::default());
        let waker = Waker::from(count.clone());
        let mut poll = Box::pin(owner.sample(false));
        assert!(poll
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending());
        tokio::time::advance(Duration::from_secs(60)).await;
        tokio::task::yield_now().await;
        assert_eq!(count.0.load(Ordering::Relaxed), 0);
        if running {
            let state = owner.state.lock().await;
            let state = state.as_ref().unwrap();
            assert!(state.next_sample.is_none());
            assert_eq!(state.seconds, 0);
            assert!(state.pending.is_none());
        }
    }
    owner.shutdown().await.unwrap();
}

#[tokio::test]
async fn cold_statistics_poll_waits_for_the_actual_owner_start_notification() {
    let owner = Sampler::default();
    let mut sample = Box::pin(owner.next_sample());
    std::future::poll_fn(|cx| {
        assert!(sample.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    owner.start(engine()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), sample)
        .await
        .unwrap()
        .unwrap();
    owner.shutdown().await.unwrap();
}

#[tokio::test]
async fn statistics_drive_keeps_real_periodic_panel_events_running_while_the_operation_waits() {
    let owner = Sampler::default();
    let engine = engine();
    let events = zero_engine::EngineHandle::new(engine.clone())
        .subscribe(zero_api::EventFilter {
            event_types: vec!["stats.sampled".into()],
            ..Default::default()
        })
        .unwrap();
    owner
        .drive(Box::pin(async {
            owner.start(engine).await.unwrap();
            // This is the same pinned operation held in a long reload/network
            // await. Both samples use the unchanged production one-second timer.
            tokio::time::timeout(Duration::from_secs(3), async move {
                let mut samples = 0;
                loop {
                    if events.try_recv().is_some() {
                        samples += 1;
                        if samples == 2 {
                            break;
                        }
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            owner.shutdown().await.unwrap();
        }))
        .await;
    assert!(owner.state.lock().await.as_ref().unwrap().closed);
}

#[tokio::test]
async fn last_reader_drop_parks_the_sampler_instead_of_sampling_forever() {
    let filter = zero_api::EventFilter {
        event_types: vec![zero_api::event_type::STATS_SAMPLED.into()],
        ..Default::default()
    };
    let sampled = |engine: &zero_engine::Engine| engine.events_snapshot(&filter).len();

    let owner = Sampler::default();
    let engine = engine();
    owner.start(engine.clone()).await.unwrap();
    let subscriber = engine.subscribe(filter.clone()).unwrap();
    assert_eq!(sampled(&engine), 0);
    assert!(engine.has_telemetry_readers());

    tokio::time::timeout(
        Duration::from_secs(5),
        owner.drive(Box::pin(async {
            // An installed reader starts the periodic aggregate; the first
            // sample is due immediately because no deadline is retained while
            // the sampler is parked.
            while subscriber.try_recv().is_none() {
                tokio::task::yield_now().await;
            }
            drop(subscriber);
            assert!(!engine.has_telemetry_readers());
            // Let the sampler observe the last drop and park before counting.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let parked = sampled(&engine);
            // A parked sampler must not keep publishing 1 Hz aggregates.
            tokio::time::sleep(Duration::from_millis(1300)).await;
            assert_eq!(sampled(&engine), parked);
        })),
    )
    .await
    .expect("reader-gated sampling timed out");
    owner.shutdown().await.unwrap();
}

#[tokio::test]
async fn statistics_stop_wakes_the_interval_without_starting_another_original_worker() {
    let owner = Sampler::default();
    owner.start(engine()).await.unwrap();
    owner.next_sample().await.unwrap();
    let mut sample = Box::pin(owner.next_sample());
    std::future::poll_fn(|cx| {
        assert!(sample.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    // Keep the pending interval polled alongside its actual shutdown caller;
    // the stop notification releases its owner lock without waiting one second.
    tokio::time::timeout(Duration::from_millis(100), async {
        tokio::select! {
            result = owner.shutdown() => result.unwrap(),
            result = &mut sample => panic!("stopped sampling must remain pending: {result:?}"),
        }
    })
    .await
    .unwrap();
    drop(sample);
    let state = owner.state.lock().await;
    let state = state.as_ref().unwrap();
    assert!(state.closed);
    assert_eq!(state.seconds, 1);
    assert!(state.pending.is_none());
}

#[tokio::test]
async fn statistics_driver_failure_waits_for_the_original_operation_cleanup() {
    let owner = Sampler::default();
    let failure = owner
        .drive(Box::pin(async {
            owner.start(engine()).await.unwrap();
            {
                let mut state = owner.state.lock().await;
                state
                    .as_mut()
                    .unwrap()
                    .register(|| panic!("retained outer statistics failure"))
                    .unwrap();
            }
            let observed = owner.observe_failure().await;
            let closed = owner.shutdown().await.unwrap_err();
            let original = observed
                .get_ref()
                .unwrap()
                .downcast_ref::<Arc<ChannelError>>()
                .unwrap();
            let retained = closed
                .get_ref()
                .unwrap()
                .downcast_ref::<Arc<ChannelError>>()
                .unwrap();
            assert!(Arc::ptr_eq(original, retained));
            original.clone()
        }))
        .await;
    assert!(Arc::ptr_eq(
        owner.failure.lock().unwrap().as_ref().unwrap(),
        &failure
    ));
    assert!(owner.state.lock().await.as_ref().unwrap().closed);
}

#[tokio::test]
async fn cancelled_statistics_poll_and_shutdown_retain_the_same_original_blocking_join() {
    let book = zero_platform_tokio::contract::scope::TaskRegistrationBudget::new(
        std::num::NonZeroUsize::new(1).unwrap(),
    );
    let owner = Arc::new(Sampler::with_task_budget(book.clone()));
    owner.start(engine()).await.unwrap();
    let (started, running) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::sync_channel(1);
    let witness = {
        let mut state = owner.state.lock().await;
        let state = state.as_mut().unwrap();
        state
            .register(move || {
                started.send(()).unwrap();
                released.recv().unwrap();
                Ok(())
            })
            .unwrap();
        state.pending.clone().unwrap()
    };
    running.await.unwrap();
    assert_eq!(book.usage().charged, 1);
    let mut poll = Box::pin(owner.next_sample());
    std::future::poll_fn(|cx| {
        assert!(poll.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    drop(poll);
    assert!(!witness.is_joined());
    let mut shutdown = Box::pin(owner.shutdown());
    std::future::poll_fn(|cx| {
        assert!(shutdown.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    drop(shutdown);
    assert!(!witness.is_joined());
    assert_eq!(
        book.usage().charged,
        1,
        "cancelled observers do not refund the actual blocking worker"
    );
    {
        let state = owner.state.lock().await;
        let state = state.as_ref().unwrap();
        assert!(state.closing);
        assert!(!state.closed);
        assert!(state.pending.as_ref().unwrap().same_registration(&witness));
    }
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), owner.shutdown())
        .await
        .unwrap()
        .unwrap();
    assert!(witness.wait().await.result().is_ok());
    assert!(owner.state.lock().await.as_ref().unwrap().closed);
    assert_eq!(book.usage().charged, 0);
}

#[tokio::test]
async fn statistics_original_blocking_panic_is_joined_and_retained_for_shutdown() {
    let owner = Sampler::default();
    owner.start(engine()).await.unwrap();
    let witness = {
        let mut state = owner.state.lock().await;
        let state = state.as_mut().unwrap();
        state
            .register(|| panic!("original statistics blocking failure"))
            .unwrap();
        state.pending.clone().unwrap()
    };
    let observed = tokio::time::timeout(Duration::from_secs(1), owner.next_sample())
        .await
        .unwrap()
        .unwrap_err();
    let original = witness.wait().await.result().unwrap_err();
    assert!(Arc::ptr_eq(
        owner.failure.lock().unwrap().as_ref().unwrap(),
        &original
    ));
    let retained = observed
        .get_ref()
        .unwrap()
        .downcast_ref::<Arc<ChannelError>>()
        .unwrap();
    assert!(Arc::ptr_eq(retained, &original));
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(original.as_ref());
    let mut actual_panic = false;
    while let Some(error) = source {
        actual_panic |= error
            .downcast_ref::<tokio::task::JoinError>()
            .is_some_and(|error| error.is_panic());
        source = error.source();
    }
    assert!(actual_panic);
    let closed = owner.shutdown().await.unwrap_err();
    let retained = closed
        .get_ref()
        .unwrap()
        .downcast_ref::<Arc<ChannelError>>()
        .unwrap();
    assert!(Arc::ptr_eq(retained, &original));
    assert!(owner.state.lock().await.as_ref().unwrap().closed);
}

fn occupy_same_total(
    book: &Arc<TaskRegistrationBudget>,
) -> (
    zero_platform_tokio::contract::scope::HostedScope,
    tokio::sync::oneshot::Sender<()>,
    TaskJoinWitness,
) {
    let mut scope = TaskScope::suspended_hosted(
        tokio::runtime::Handle::current(),
        std::num::NonZeroUsize::new(1),
    );
    scope.bind_task_budget(book.clone()).unwrap();
    scope.enable_registration().unwrap();
    let (release, gate) = tokio::sync::oneshot::channel();
    let (_, witness) = scope
        .registrar()
        .spawn_tracked(TaskClass::Critical, async move {
            gate.await.unwrap();
            Ok(())
        })
        .unwrap();
    (scope, release, witness)
}

#[tokio::test]
async fn actual_shared_task_pressure_defers_sampling_until_original_host_ack_without_faulting_active_io(
) {
    tokio::time::timeout(Duration::from_secs(3), async {
        let book = TaskRegistrationBudget::new(std::num::NonZeroUsize::new(1).unwrap());
        let (mut foreign, release, witness) = occupy_same_total(&book);
        assert!(witness.native_task_id().is_some());
        let owner = Sampler::with_task_budget(book.clone());
        let engine = engine();
        owner.start(engine.clone()).await.unwrap();
        let mut cancelled = Box::pin(owner.next_sample());
        std::future::poll_fn(|cx| {
            assert!(cancelled.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        drop(cancelled);
        assert_eq!(book.usage().charged, 1);
        assert!(!witness.is_joined());
        assert!(owner.failure.lock().unwrap().is_none());
        assert!(owner.state.lock().await.as_ref().unwrap().pending.is_none());
        let mut sample = Box::pin(owner.next_sample());
        std::future::poll_fn(|cx| {
            assert!(sample.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        release.send(()).unwrap();
        let receipt = foreign.next_receipt().await.unwrap();
        assert!(witness.is_joined());
        assert_eq!(
            book.usage().charged,
            1,
            "real join before original ACK still blocks a new sampler worker"
        );
        assert!(engine
            .events_snapshot(&Default::default())
            .iter()
            .all(|event| event.event_type != "stats.sampled"));
        foreign.acknowledge(&receipt).unwrap();
        sample.await.unwrap();
        assert_eq!(book.usage().charged, 0);
        assert!(owner.failure.lock().unwrap().is_none());
        assert_eq!(
            engine
                .events_snapshot(&Default::default())
                .iter()
                .filter(|event| event.event_type == "stats.sampled")
                .count(),
            1
        );
        owner.shutdown().await.unwrap();
        foreign.begin_shutdown();
        assert!(foreign.is_drained());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn shutdown_wakes_a_sample_waiting_for_another_originals_task_credit() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let book = TaskRegistrationBudget::new(std::num::NonZeroUsize::new(1).unwrap());
        let (mut foreign, release, witness) = occupy_same_total(&book);
        let owner = Sampler::with_task_budget(book.clone());
        owner.start(engine()).await.unwrap();
        let mut sample = Box::pin(owner.next_sample());
        std::future::poll_fn(|cx| { assert!(sample.as_mut().poll(cx).is_pending()); std::task::Poll::Ready(()) }).await;
        tokio::select! {
            result = owner.shutdown() => result.unwrap(),
            result = &mut sample => panic!("a pressure-deferred sampler has no worker to complete: {result:?}"),
        }
        drop(sample);
        assert!(owner.state.lock().await.as_ref().unwrap().closed);
        assert!(!witness.is_joined());
        assert_eq!(book.usage().charged, 1, "stopping sampler cannot refund another original");
        release.send(()).unwrap();
        let receipt = foreign.next_receipt().await.unwrap();
        foreign.acknowledge(&receipt).unwrap();
        foreign.begin_shutdown();
        assert!(foreign.is_drained());
        assert_eq!(book.usage().charged, 0);
    }).await.unwrap();
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[tokio::test]
async fn statistics_owner_publishes_device_load_on_its_original_tick() {
    use zero_api::{DeviceLoadSnapshot, EventFilter, QueryRequest, QueryResponse, QueryService};
    let owner = Sampler::default();
    let engine = engine();
    let events = engine
        .subscribe(EventFilter {
            event_types: vec![zero_api::event_type::DEVICE_LOAD_SAMPLED.into()],
            ..Default::default()
        })
        .unwrap();
    owner.start(engine.clone()).await.unwrap();
    owner.next_sample().await.unwrap();
    owner.shutdown().await.unwrap();
    let event = events.try_recv().expect("device sample on first tick");
    let snapshot: DeviceLoadSnapshot = serde_json::from_value(event.payload).unwrap();
    assert_eq!(snapshot.core_instance_id, engine.core_instance_id());
    assert_eq!(snapshot.window_ms, None);
    assert_eq!(snapshot.cpu_percent, None);
    assert!(snapshot
        .process
        .as_ref()
        .and_then(|process| process.rss_bytes)
        .is_some_and(|rss| rss > 0));
    assert_eq!(
        engine
            .query(QueryRequest::DeviceLoad(Default::default()))
            .unwrap(),
        QueryResponse::DeviceLoad(Some(snapshot))
    );
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[tokio::test]
async fn device_load_interval_zero_disables_periodic_sampling() {
    let owner = Sampler::default();
    let config = zero_config::RuntimeConfig::parse(
        r#"{"runtime":{"device_load_sample_interval_seconds":0},"route":{"final":{"type":"direct"}}}"#,
    )
    .unwrap();
    let engine = zero_engine::Engine::new(config).unwrap();
    let events = engine
        .subscribe(zero_api::EventFilter {
            event_types: vec![zero_api::event_type::DEVICE_LOAD_SAMPLED.into()],
            ..Default::default()
        })
        .unwrap();
    owner.start(engine.clone()).await.unwrap();
    owner.next_sample().await.unwrap();
    owner.shutdown().await.unwrap();
    assert!(events.try_recv().is_none());
    assert_eq!(
        zero_api::QueryService::query(
            &engine,
            zero_api::QueryRequest::DeviceLoad(Default::default())
        )
        .unwrap(),
        zero_api::QueryResponse::DeviceLoad(None)
    );
}

#[tokio::test]
async fn proxy_dns_queries_flow_to_engine_history_and_live_event_stream() {
    use zero_api::{
        event_type::DNS_QUERY_COMPLETED, DnsQueryFilter, DnsQueryOutcome, EventFilter, EventSource,
        QueryRequest, QueryResponse, QueryService,
    };
    let config =
        zero_config::RuntimeConfig::parse(r#"{"route":{"final":{"type":"direct"}}}"#).unwrap();
    let proxy = crate::runtime::Proxy::new(config).unwrap();
    let events = proxy
        .engine()
        .subscribe(EventFilter {
            event_types: vec![DNS_QUERY_COMPLETED.into()],
            ..Default::default()
        })
        .unwrap();

    // Real wire DNS query for localhost exercises the proxy->engine observer
    // without touching any external network.
    let mut query = Vec::new();
    query.extend_from_slice(&[
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    query.push(9);
    query.extend_from_slice(b"localhost");
    query.push(0);
    query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    let response = proxy.resolver.answer_udp_query(&query).await.unwrap();
    assert!(!response.is_empty());

    let event = events.try_recv().expect("live dns.query.completed event");
    assert_eq!(event.event_type, DNS_QUERY_COMPLETED);
    assert_eq!(event.payload["qname"], "localhost");
    assert_eq!(event.payload["outcome"], "cache_hit");

    let QueryResponse::RecentDnsQueries(rows) = proxy
        .engine()
        .query(QueryRequest::RecentDnsQueries(DnsQueryFilter::default()))
        .unwrap()
    else {
        panic!("expected recent_dns_queries response");
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].qname, "localhost");
    assert_eq!(rows[0].outcome, DnsQueryOutcome::CacheHit);
    assert!(!rows[0].answers.is_empty());
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[tokio::test]
async fn device_load_uses_the_committed_interval_on_the_next_original_tick() {
    let owner = Sampler::default();
    let engine = engine();
    let events = engine
        .subscribe(zero_api::EventFilter {
            event_types: vec![zero_api::event_type::DEVICE_LOAD_SAMPLED.into()],
            ..Default::default()
        })
        .unwrap();
    owner.start(engine.clone()).await.unwrap();
    owner.next_sample().await.unwrap();
    assert!(events.try_recv().is_some());

    let previous = Instant::now() - Duration::from_secs(10);
    let tick = async || {
        {
            let mut state = owner.state.lock().await;
            let state = state.as_mut().unwrap();
            state.last_device_sample = Some(previous);
            state.next_sample = Some(tokio::time::Instant::now());
        }
        owner.next_sample().await.unwrap();
    };
    tick().await;
    assert!(
        events.try_recv().is_none(),
        "default interval is still in force"
    );

    let mut config = (*engine.config()).clone();
    config.runtime.device_load_sample_interval_seconds = Some(5);
    engine.reload_runtime_config(config).unwrap();
    tick().await;
    assert!(
        events.try_recv().is_some(),
        "shorter committed interval is due"
    );

    let mut config = (*engine.config()).clone();
    config.runtime.device_load_sample_interval_seconds = Some(60);
    engine.reload_runtime_config(config).unwrap();
    tick().await;
    assert!(
        events.try_recv().is_none(),
        "longer committed interval defers the next sample"
    );
    owner.shutdown().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn proxy_run_until_has_zero_wakes_over_60s_when_idle_and_storage_is_none() {
    use std::task::{Context, Wake, Waker};
    #[derive(Default)]
    struct WakeCount(AtomicUsize);
    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let config =
        zero_config::RuntimeConfig::parse(r#"{"route":{"final":{"type":"direct"}}}"#).unwrap();
    let proxy = crate::runtime::Proxy::new(config).unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let mut run = Box::pin(proxy.run_until(async move {
        let _ = shutdown_rx.await;
    }));

    // Drive startup to its real idle boundary. `statistics.start()` runs only
    // after the whole startup transaction (including its 5s component-start
    // watchdog) returned, so observing that live Scope proves every startup
    // timer is already retired. A round that both has no pending wake and has
    // that Scope is therefore quiescent; a still-armed startup timer would
    // otherwise fire inside the measured window and look like an idle wake.
    let wakes = Arc::new(WakeCount::default());
    let waker = Waker::from(wakes.clone());
    let mut settled = false;
    for _ in 0..64 {
        wakes.0.store(0, Ordering::SeqCst);
        let polled = run.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(
            polled.is_pending(),
            "idle Proxy::run_until exited early: {polled:?}"
        );
        tokio::task::yield_now().await;
        let started = proxy
            .statistics
            .state
            .try_lock()
            .is_ok_and(|state| state.as_ref().is_some_and(|state| !state.closed));
        settled = started && wakes.0.load(Ordering::SeqCst) == 0;
        if settled {
            break;
        }
    }
    assert!(
        settled,
        "Proxy::run_until never reached a started, wake-free orchestration loop"
    );

    // Over 60s of paused idle time with quota storage == None, neither
    // drive_quota_writer nor statistics::Sampler may fire any timer wake.
    wakes.0.store(0, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(60)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        wakes.0.load(Ordering::SeqCst),
        0,
        "idle Proxy::run_until must wake 0 times over 60s when quota storage is None"
    );

    let _ = shutdown_tx.send(());
    tokio::time::timeout(Duration::from_secs(5), run)
        .await
        .expect("Proxy::run_until shutdown timed out")
        .expect("Proxy::run_until shutdown failed");
}

#[tokio::test(start_paused = true)]
async fn idle_statistics_drive_arms_no_deadline_and_takes_no_timer_wake() {
    use std::task::{Context, Wake, Waker};
    #[derive(Default)]
    struct WakeCount(AtomicUsize);
    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let owner = Sampler::default();
    let engine = engine();
    owner.start(engine.clone()).await.unwrap();
    assert!(!engine.has_telemetry_readers());

    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let wakes = Arc::new(WakeCount::default());
    let waker = Waker::from(wakes.clone());
    let mut driven = Box::pin(owner.drive(Box::pin(async move {
        let _ = stopped.await;
    })));
    assert!(driven
        .as_mut()
        .poll(&mut Context::from_waker(&waker))
        .is_pending());
    tokio::task::yield_now().await;

    // The same retained driver used by `Proxy::run_until`: without a telemetry
    // reader no one observes the 1 Hz aggregate, so it must not arm a deadline
    // and must not be woken by a timer while sessions stay inactive.
    wakes.0.store(0, Ordering::Relaxed);
    tokio::time::advance(Duration::from_secs(60)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        wakes.0.load(Ordering::Relaxed),
        0,
        "an idle Sampler::drive must not wake without telemetry readers"
    );
    {
        let state = owner.state.lock().await;
        let state = state.as_ref().expect("started statistics Scope");
        assert!(state.next_sample.is_none());
        assert_eq!(state.seconds, 0);
        assert!(state.pending.is_none());
    }

    let _ = stop.send(());
    assert!(driven
        .as_mut()
        .poll(&mut Context::from_waker(&waker))
        .is_ready());
    drop(driven);
    owner.shutdown().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn no_statistics_1hz_aggregation_with_active_session_and_no_readers() {
    use std::task::{Context, Wake, Waker};
    #[derive(Default)]
    struct WakeCount(AtomicUsize);
    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let owner = Sampler::default();
    let engine = engine();
    owner.start(engine.clone()).await.unwrap();

    // Establish a live session with ongoing byte updates and NO telemetry readers.
    let mut session = zero_core::Session::new(
        0,
        zero_core::Address::Ipv4([1, 1, 1, 1]),
        443,
        zero_core::Network::Tcp,
        zero_core::ProtocolType::UNKNOWN,
    );
    engine.prepare_session(&mut session, "tun").unwrap();
    assert!(!engine.has_telemetry_readers());
    engine.record_session_upload(session.id, 1024);
    engine.record_session_download(session.id, 4096);

    let wakes = Arc::new(WakeCount::default());
    let waker = Waker::from(wakes.clone());
    let mut poll = Box::pin(owner.sample(false));
    assert!(poll
        .as_mut()
        .poll(&mut Context::from_waker(&waker))
        .is_pending());

    // Advance 60s: with active sessions but zero readers, Sampler must NOT run
    // 1 Hz periodic aggregation (0 wakes, 0 ticks).
    tokio::time::advance(Duration::from_secs(60)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        wakes.0.load(Ordering::Relaxed),
        0,
        "Sampler must not fire 1 Hz ticks when active sessions exist without telemetry readers"
    );
    {
        let state = owner.state.lock().await;
        let state = state.as_ref().unwrap();
        assert!(state.next_sample.is_none());
        assert_eq!(state.seconds, 0);
        assert!(state.pending.is_none());
    }

    // Live counters remain directly queryable on demand.
    let snap = engine.stats_snapshot();
    assert_eq!(snap.active_sessions, 1);
    assert_eq!(snap.bytes_up, 1024);
    assert_eq!(snap.bytes_down, 4096);

    drop(poll);
    engine.finish_session(session.id, zero_engine::SessionOutcome::DirectRelayed);
    owner.shutdown().await.unwrap();
}
