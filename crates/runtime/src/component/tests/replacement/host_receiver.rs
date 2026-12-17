//! Ordinary Host handoff after real task joins, including a lost waiter.
use super::*;

#[derive(Default)]
struct Destruction {
    count: std::sync::atomic::AtomicUsize,
    serial_free: AtomicBool,
    catalog_free: AtomicBool,
}
struct PanicOriginal {
    host: std::sync::Weak<crate::RuntimeHost<()>>,
    observed: Arc<Destruction>,
}
impl Drop for PanicOriginal {
    fn drop(&mut self) {
        if let Some(host) = self.host.upgrade() {
            self.observed.serial_free.store(
                host.components().transition.try_lock().is_ok(),
                Ordering::Release,
            );
            self.observed.catalog_free.store(
                host.components().state.try_lock().is_ok(),
                Ordering::Release,
            );
        }
        self.observed.count.fetch_add(1, Ordering::AcqRel);
    }
}

#[tokio::test]
async fn actual_host_retains_closed_original_fault_after_cancelled_waiter_and_explicit_restore() {
    let host = Arc::new(crate::RuntimeHost::<()>::new(
        crate::component::tests::default_factories(),
    ));
    let catalog = host.components();
    let (blocked, gate) = native::task_slot(catalog, false).await;
    let (panicking, panic) = native::task_slot(catalog, true).await;
    let old = plan(vec![blocked.clone(), panicking.clone()]);
    TestContext::new(old.order.iter().map(AsRef::as_ref))
        .drive(old.start(deadline()))
        .await
        .unwrap();
    let mut peer = panic.peer.lock().unwrap().take().unwrap();
    peer.write_u8(1).await.unwrap();
    drop(peer);
    catalog.state.lock().unwrap().retired = Some(old.clone());
    let target = config();
    let next = catalog.prepare(target.clone()).unwrap();
    let first = tokio::spawn({
        let host = host.clone();
        let target = target.clone();
        async move { host.components().start(target, deadline()).await }
    });
    gate.pending.notified().await;
    let batch = catalog.state.lock().unwrap().replacement.clone().unwrap();
    assert!(!batch.released());
    assert!(host.apply().current_component_retirement().is_none());
    assert!(!next.started.load(Ordering::Acquire));
    assert!(!old.confirmed(&BTreeSet::from([blocked.instance_id()])));
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    assert!(host.apply().current_component_retirement().is_none());
    assert!(Arc::ptr_eq(
        catalog.state.lock().unwrap().replacement.as_ref().unwrap(),
        &batch
    ));
    // Return the exact pending read. Neither waiter cancellation nor body
    // completion can stand in for this Scope's actual join/close collection.
    drop(gate.peer.lock().unwrap().take());
    let failure = catalog.start(target.clone(), deadline()).await.unwrap_err();
    assert!(batch.released());
    assert!(!next.started.load(Ordering::Acquire));
    assert!(old.confirmed(&BTreeSet::from([
        blocked.instance_id(),
        panicking.instance_id()
    ])));
    let original = original_failure(&failure).clone();
    let retained = host.apply().current_component_retirement().unwrap();
    assert!(Arc::ptr_eq(&retained, batch.terminal.get().unwrap()));
    assert_eq!(retained.instances().len(), 2);
    assert_eq!(retained.failures().len(), 1);
    assert!(Arc::ptr_eq(&retained.failures()[0], &original));
    let native_id = panic.native_task.lock().unwrap().unwrap();
    let join = crate::component::tests::source::<tokio::task::JoinError>(&failure);
    assert!(join.is_panic());
    assert_eq!(join.id(), native_id);
    let address = std::ptr::from_ref(join);
    // The failed attempt returns the same typed source. Only the next explicit
    // operation may start and commit; it uses ordinary production entrypoints.
    catalog.start(target.clone(), deadline()).await.unwrap();
    catalog.commit(&target, || Ok(())).unwrap();
    assert!(next.started.load(Ordering::Acquire));
    assert!(Arc::ptr_eq(
        host.apply()
            .current_component_retirement()
            .as_ref()
            .unwrap(),
        &retained
    ));
    assert_eq!(
        std::ptr::from_ref(crate::component::tests::source::<tokio::task::JoinError>(
            &retained.failures()[0].retained()
        )),
        address
    );
    catalog.shutdown(deadline()).await.unwrap();
}

#[tokio::test]
async fn lost_actual_configuration_owner_keeps_original_fault_unpublished_without_a_fallback() {
    let catalog = ComponentCatalog::default();
    let owner = Arc::new(crate::apply_owner::ApplyOwner::default());
    catalog.attach_configuration_owner(Arc::downgrade(&owner));
    drop(owner);
    let (panicking, panic) = native::task_slot(&catalog, true).await;
    let old = plan(vec![panicking]);
    TestContext::new(old.order.iter().map(AsRef::as_ref))
        .drive(old.start(deadline()))
        .await
        .unwrap();
    let mut peer = panic.peer.lock().unwrap().take().unwrap();
    peer.write_u8(1).await.unwrap();
    drop(peer);
    catalog.state.lock().unwrap().retired = Some(old);
    let target = config();
    let failure = catalog.start(target.clone(), deadline()).await.unwrap_err();
    let batch = catalog.state.lock().unwrap().replacement.clone().unwrap();
    assert!(!batch.released());
    let retry = catalog.start(target.clone(), deadline()).await.unwrap_err();
    assert!(Arc::ptr_eq(
        original_failure(&failure),
        original_failure(&retry)
    ));
    assert!(!batch.released());
    // Explicit genuine standalone supervision can still receive the original;
    // losing a Host never constructs one behind the caller's back.
    let mut received = Vec::new();
    catalog
        .start_reported(target.clone(), deadline(), |terminal| {
            received.extend(terminal.failures().iter().cloned());
            Ok(())
        })
        .await
        .unwrap_err();
    assert!(Arc::ptr_eq(&received[0], original_failure(&failure)));
    catalog.start(target.clone(), deadline()).await.unwrap();
    catalog.commit(&target, || Ok(())).unwrap();
    catalog.shutdown(deadline()).await.unwrap();
}

#[tokio::test]
async fn replacing_real_closed_panic_original_destroys_it_after_the_configuration_gate_releases() {
    let host = Arc::new(crate::RuntimeHost::<()>::new(
        crate::component::tests::default_factories(),
    ));
    let observed = Arc::new(Destruction::default());
    let target = config();
    {
        let catalog = host.components();
        let (panicking, panic) = native::task_slot(catalog, true).await;
        *panic.panic_payload.lock().unwrap() = Some(Box::new(PanicOriginal {
            host: Arc::downgrade(&host),
            observed: observed.clone(),
        }));
        let old = plan(vec![panicking]);
        TestContext::new(old.order.iter().map(AsRef::as_ref))
            .drive(old.start(deadline()))
            .await
            .unwrap();
        let mut peer = panic.peer.lock().unwrap().take().unwrap();
        peer.write_u8(1).await.unwrap();
        drop(peer);
        catalog.state.lock().unwrap().retired = Some(old);
        let failure = catalog.start(target.clone(), deadline()).await.unwrap_err();
        assert!(crate::component::tests::source::<tokio::task::JoinError>(&failure).is_panic());
        catalog.start(target.clone(), deadline()).await.unwrap();
        catalog.commit(&target, || Ok(())).unwrap();
    }
    assert_eq!(observed.count.load(Ordering::Acquire), 0);
    // Only the actual ApplyOwner's closed terminal now retains this original
    // native JoinError payload. Replace it through another real failed task.
    let catalog = host.components();
    let (second, panic) = native::task_slot(catalog, true).await;
    let old = plan(vec![second]);
    TestContext::new(old.order.iter().map(AsRef::as_ref))
        .drive(old.start(deadline()))
        .await
        .unwrap();
    let mut peer = panic.peer.lock().unwrap().take().unwrap();
    peer.write_u8(1).await.unwrap();
    drop(peer);
    catalog.state.lock().unwrap().retired = Some(old);
    let next = Arc::new(RuntimeConfig::parse(r#"{"outbounds":[{"tag":"next","protocol":{"type":"direct"}}],"route":{"final":{"type":"direct"}}}"#).unwrap());
    let failure = catalog.start(next.clone(), deadline()).await.unwrap_err();
    assert!(crate::component::tests::source::<tokio::task::JoinError>(&failure).is_panic());
    assert_eq!(observed.count.load(Ordering::Acquire), 1);
    assert!(observed.serial_free.load(Ordering::Acquire));
    assert!(observed.catalog_free.load(Ordering::Acquire));
    catalog.start(next.clone(), deadline()).await.unwrap();
    catalog.commit(&next, || Ok(())).unwrap();
    catalog.shutdown(deadline()).await.unwrap();
}

#[tokio::test]
async fn pre_isolated_component_replacement_recovers_same_candidate_generation_on_reload() {
    let host = Arc::new(crate::RuntimeHost::<()>::new(
        crate::component::tests::default_factories(),
    ));
    let catalog = host.components();
    let (panicking, panic) = native::task_slot(catalog, true).await;
    let faulted_instance = panicking.instance_id();
    let old = plan(vec![panicking.clone()]);
    TestContext::new(old.order.iter().map(AsRef::as_ref))
        .drive(old.start(deadline()))
        .await
        .unwrap();
    catalog.state.lock().unwrap().current = Some(Current {
        config: config(),
        plan: Ok(old.clone()),
    });

    // Trigger real critical task fault and let supervision isolate it before reload.
    let mut peer = panic.peer.lock().unwrap().take().unwrap();
    peer.write_u8(1).await.unwrap();
    drop(peer);
    let event = tokio::time::timeout_at(
        deadline(),
        catalog.drive_supervised(catalog.next_supervision_failure()),
    )
    .await
    .unwrap();
    assert_eq!(event.instance, Some(faulted_instance));
    assert!(event.isolated);

    // Snapshot pre-isolated instances just as budget_barrier::start_resources does.
    let mut pre_isolated = catalog.faulted_instance_failures();
    assert!(pre_isolated.contains_key(&faulted_instance));

    let target = config();
    let next = catalog.prepare(target.clone()).unwrap();

    // First start() physically closes gen 1 and publishes its historical fault
    // to ApplyOwner, returning Err(historical_fault) while marking replacement released.
    let first_err = catalog.start(target.clone(), deadline()).await.unwrap_err();
    assert!(
        catalog
            .state
            .lock()
            .unwrap()
            .replacement
            .as_ref()
            .unwrap()
            .released(),
        "StopOld must durably publish historical fault to ApplyOwner"
    );
    assert!(host.apply().current_component_retirement().is_some());
    assert!(
        !next.started.load(Ordering::Acquire),
        "candidate must not start before released replacement continuation"
    );

    // Non-pre-isolated caller cannot bypass the fault.
    let mut empty = BTreeMap::new();
    assert!(
        !catalog.consume_released_pre_isolated_replacement(&mut empty),
        "unexpected non-pre-isolated faults must not be bypassed"
    );

    // Pre-isolated caller consumes the already-released historical fault and
    // immediately continues into the exact staged candidate generation without rollback.
    assert!(
        catalog.consume_released_pre_isolated_replacement(&mut pre_isolated),
        "pre-isolated historical fault published to ApplyOwner must allow reload continuation"
    );
    assert!(
        !pre_isolated.contains_key(&faulted_instance),
        "consumed instance must be removed so continuation is bounded to once per fault"
    );
    assert!(!catalog.consume_released_pre_isolated_replacement(&mut pre_isolated));

    // Continuation starts and commits the exact same staged candidate `next` (no gen skip!).
    catalog.start(target.clone(), deadline()).await.unwrap();
    catalog.commit(&target, || Ok(())).unwrap();
    assert!(next.started.load(Ordering::Acquire));
    assert!(
        !catalog.has_pending_cleanup(),
        "no pending cleanup after clean replacement commit"
    );
    // Original fault remains durably retained on ApplyOwner for auditability.
    let retained = host.apply().current_component_retirement().unwrap();
    assert_eq!(retained.failures().len(), 1);
    assert_eq!(
        original_failure(&first_err).key(),
        retained.failures()[0].key()
    );
    catalog.shutdown(deadline()).await.unwrap();
}
