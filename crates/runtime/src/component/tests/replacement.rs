use super::*;
use crate::component::catalog::supervision::testing::TestContext;
use std::error::Error;
use tokio::{
    io::AsyncWriteExt,
    time::{Duration, Instant},
};
use zero_core::component::ResourceGeneration;
use zero_platform_tokio::contract::lifecycle::TaskClass;
#[path = "replacement/generations.rs"]
mod generations;
#[path = "replacement/host_receiver.rs"]
mod host_receiver;
#[path = "replacement/lifecycle.rs"]
mod lifecycle;
#[path = "replacement/native.rs"]
mod native;
#[path = "replacement/publication.rs"]
mod publication;
#[path = "replacement/resource_fault.rs"]
mod resource_fault;

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(3)
}
fn config() -> Arc<RuntimeConfig> {
    Arc::new(RuntimeConfig::parse(r#"{"route":{"final":{"type":"direct"}}}"#).unwrap())
}
fn plan(slots: Vec<Arc<ComponentSlot>>) -> Arc<ComponentPlan> {
    Arc::new(ComponentPlan {
        builtin: slots[0].clone(),
        borrowing: Default::default(),
        borrowing_revision: 0,
        // Private task/native or process fixture; no DNS-wire Apply candidate.
        dns_wire: Default::default(),
        outbounds: BTreeMap::new(),
        order: slots,
        started: AtomicBool::new(false),
        deferred_devices: std::collections::BTreeSet::new(),
        device_pass: false,
        failures: Default::default(),
        shared_identities: Default::default(),
        source_dependencies: Default::default(),
        confirmed_declared_close: Default::default(),
        closing: Default::default(),
        close_evidence: Default::default(),
    })
}
fn original_failure(error: &ChannelError) -> &Arc<plan::PlanFailure> {
    error
        .source()
        .unwrap()
        .downcast_ref::<Arc<plan::PlanFailure>>()
        .unwrap()
}

#[tokio::test]
async fn cancelled_task_retirement_keeps_the_same_batch_real_scope_and_original_join_failure() {
    let catalog = Arc::new(ComponentCatalog::default());
    let (blocked, gate) = native::task_slot(&catalog, false).await;
    let (panicking, panic) = native::task_slot(&catalog, true).await;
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
        let catalog = catalog.clone();
        let target = target.clone();
        async move { catalog.start(target, deadline()).await }
    });
    gate.pending.notified().await;
    let batch = catalog.state.lock().unwrap().replacement.clone().unwrap();
    assert!(Arc::ptr_eq(&batch.candidate, &next));
    assert!(old.confirmed(&BTreeSet::from([panicking.instance_id()])));
    assert!(!old.confirmed(&BTreeSet::from([blocked.instance_id()])));
    let failure = old
        .failures
        .lock()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .clone();
    assert_eq!(
        failure.task().expect("actual original task failure").id,
        panic.task.lock().unwrap().unwrap()
    );
    assert_eq!(
        failure.task().expect("actual original task failure").class,
        TaskClass::Critical
    );
    let native_id = panic.native_task.lock().unwrap().unwrap();
    let join = crate::component::tests::source::<tokio::task::JoinError>(
        &failure.task().expect("actual original task failure").error,
    );
    assert!(join.is_panic());
    assert_eq!(join.id(), native_id);
    let source_address = std::ptr::from_ref(join);
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    assert!(Arc::ptr_eq(
        &batch,
        catalog.state.lock().unwrap().replacement.as_ref().unwrap()
    ));
    drop(gate.peer.lock().unwrap().take());
    // This standalone catalog has no Host owner: completion cannot erase the fault.
    for _ in 0..2 {
        let error = catalog.start(target.clone(), deadline()).await.unwrap_err();
        assert!(Arc::ptr_eq(original_failure(&error), &failure));
        assert!(!batch.released());
    }
    assert!(old.confirmed(&BTreeSet::from([
        blocked.instance_id(),
        panicking.instance_id()
    ])));
    let mut supervisor = Vec::new();
    let reported = catalog
        .start_reported(target.clone(), deadline(), |terminal| {
            assert_eq!(terminal.instances().len(), 2);
            supervisor.extend(terminal.failures().iter().cloned());
            Ok(())
        })
        .await
        .unwrap_err();
    assert!(batch.released());
    assert!(Arc::ptr_eq(&supervisor[0], &failure));
    assert!(Arc::ptr_eq(original_failure(&reported), &failure));
    let retained_join = crate::component::tests::source::<tokio::task::JoinError>(
        &supervisor[0]
            .task()
            .expect("actual original task failure")
            .error,
    );
    assert_eq!(std::ptr::from_ref(retained_join), source_address);
    // This rejects the failed attempt; only the next explicit retry starts target.
    assert!(!next.started.load(Ordering::Acquire));
    // Restore a different actual target. The same already-published task fault
    // must not be republished simply because a new retirement batch collects it.
    let restore = Arc::new(RuntimeConfig::parse(r#"{"outbounds":[{"tag":"restore","protocol":{"type":"direct"}}],"route":{"final":{"type":"direct"}}}"#).unwrap());
    catalog.start(restore.clone(), deadline()).await.unwrap();
    catalog.commit(&restore, || Ok(())).unwrap();
    assert!(
        old.shutdown(deadline()).await.is_err(),
        "raw plan shutdown remains sticky after handoff"
    );
    catalog.shutdown(deadline()).await.unwrap();
}

#[tokio::test]
async fn typed_receipt_reissues_after_unaccepted_publication_error_but_cannot_replay_consumption() {
    let catalog = ComponentCatalog::default();
    let (panicking, state) = native::task_slot(&catalog, true).await;
    let old = plan(vec![panicking]);
    let host = TestContext::new(old.order.iter().map(AsRef::as_ref));
    host.drive(old.start(deadline())).await.unwrap();
    let mut peer = state.peer.lock().unwrap().take().unwrap();
    peer.write_u8(1).await.unwrap();
    drop(peer);
    let target = catalog.prepare(config()).unwrap();
    let batch = Replacement::new(target, None, [old.clone()]).unwrap();
    let receipt = host.drive(batch.confirm(deadline())).await.unwrap();
    let failure = receipt.0.failure().unwrap().clone();
    let original_nonce = Arc::as_ptr(&receipt.0);
    assert!(batch
        .release(receipt, |_| Err(invalid(
            Reason::Internal,
            "publication failed"
        )))
        .is_err());
    assert!(!batch.released());
    let receipt = batch.confirm(deadline()).await.unwrap();
    assert_eq!(Arc::as_ptr(&receipt.0), original_nonce);
    let replay = batch.confirm(deadline()).await.unwrap();
    let foreign = Replacement::new(batch.candidate.clone(), None, []).unwrap();
    let foreign_receipt = foreign.confirm(deadline()).await.unwrap();
    let error = batch
        .release(foreign_receipt, |_| {
            panic!("foreign terminal cannot publish")
        })
        .unwrap_err();
    assert_eq!(error.reason, Reason::StalePlan);
    assert!(!batch.released());
    let mut supervisor = Vec::new();
    let error = batch
        .release(receipt, |terminal| {
            supervisor.extend(terminal.failures().iter().cloned());
            Ok(())
        })
        .unwrap()
        .unwrap();
    assert!(Arc::ptr_eq(&supervisor[0], &failure));
    assert!(Arc::ptr_eq(original_failure(&error), &failure));
    let replayed = batch
        .release(replay, |_| panic!("consumed receipt cannot publish twice"))
        .unwrap_err();
    assert_eq!(replayed.reason, Reason::StalePlan);
    assert!(batch.released());
    assert!(Arc::ptr_eq(
        original_failure(&old.shutdown(deadline()).await.unwrap_err()),
        &failure
    ));
    let weak = Arc::downgrade(&old);
    drop(batch);
    drop(host);
    drop(old);
    assert!(
        weak.upgrade().is_none(),
        "published original task failures cannot retain the old plan"
    );
    assert!(crate::component::tests::source::<tokio::task::JoinError>(
        &supervisor[0]
            .task()
            .expect("actual original task failure")
            .error
    )
    .is_panic());
}

#[tokio::test]
async fn native_declaration_confirms_original_close_without_erasing_its_real_scope_fault() {
    let catalog = ComponentCatalog::default();
    let (slot, state) = native::native_slot(&catalog, true).await;
    let original = plan(vec![slot.clone()]);
    TestContext::new(original.order.iter().map(AsRef::as_ref))
        .drive(original.start(deadline()))
        .await
        .unwrap();
    native::assert_bound(&state);
    let mut peer = state.peer.lock().unwrap().take().unwrap();
    peer.write_u8(1).await.unwrap();
    drop(peer);
    catalog.state.lock().unwrap().retired = Some(original.clone());
    let target = config();
    let candidate = catalog.prepare(target.clone()).unwrap();
    for _ in 0..2 {
        let error = catalog.start(target.clone(), deadline()).await.unwrap_err();
        assert_eq!(error.reason, Reason::Internal);
        assert_eq!(
            error.delivery,
            zero_platform_tokio::contract::DeliveryState::Unknown
        );
        native::assert_released(&state);
        assert!(original.confirmed(&BTreeSet::from([slot.instance_id()])));
        let batch = catalog.state.lock().unwrap().replacement.clone().unwrap();
        assert!(!batch.released());
        assert!(
            batch.terminal.get().is_some(),
            "physical closure retains a terminal with the original fault"
        );
        let evidence = original.close_evidence.lock().unwrap();
        let retained = &evidence[&slot.instance_id()];
        assert_eq!(
            retained.closed_io.len(),
            1,
            "actual controlled original listener receipt survives retry"
        );
        assert_eq!(retained.exited_tasks, [state.task.lock().unwrap().unwrap()]);
        assert!(
            retained.unfinished.is_empty(),
            "actual native closure is independent of the retained task panic"
        );
    }
    let failure = original
        .failures
        .lock()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .clone();
    assert_eq!(
        failure.task().expect("actual original task failure").class,
        TaskClass::Critical
    );
    assert!(!failure.reported());
    assert!(crate::component::tests::source::<tokio::task::JoinError>(
        &failure.task().expect("actual original task failure").error
    )
    .is_panic());
    assert!(!candidate.started.load(Ordering::Acquire));
    assert!(catalog.commit(&target, || Ok(())).is_err());
    assert!(catalog.shutdown(deadline()).await.is_err());
    native::assert_released(&state);
}

#[tokio::test]
async fn a_current_native_owner_must_confirm_its_original_before_a_candidate_can_start() {
    let catalog = Arc::new(ComponentCatalog::default());
    let (slot, native) = native::native_slot(&catalog, false).await;
    let original = plan(vec![slot.clone()]);
    TestContext::new(original.order.iter().map(AsRef::as_ref))
        .drive(original.start(deadline()))
        .await
        .unwrap();
    let previous_config = config();
    catalog.state.lock().unwrap().current = Some(Current {
        config: previous_config,
        plan: Ok(original.clone()),
    });
    let target = config();
    let candidate = catalog.prepare(target.clone()).unwrap();
    let closing = tokio::spawn({
        let catalog = catalog.clone();
        let target = target.clone();
        async move { catalog.start(target, deadline()).await }
    });
    tokio::time::timeout_at(deadline(), native.pending.notified())
        .await
        .unwrap();
    assert!(
        !closing.is_finished(),
        "the real old owner is suspended in its cleanup I/O"
    );
    assert!(!candidate.started.load(Ordering::Acquire));
    assert!(!original.confirmed(&BTreeSet::from([slot.instance_id()])));
    closing.abort();
    assert!(closing.await.unwrap_err().is_cancelled());
    assert!(Arc::ptr_eq(
        &catalog
            .state
            .lock()
            .unwrap()
            .replacement
            .as_ref()
            .unwrap()
            .candidate,
        &candidate
    ));
    assert!(!candidate.started.load(Ordering::Acquire));
    drop(native.peer.lock().unwrap().take());
    catalog.start(target.clone(), deadline()).await.unwrap();
    assert!(original.confirmed(&BTreeSet::from([slot.instance_id()])));
    {
        let evidence = original.close_evidence.lock().unwrap();
        assert_eq!(
            evidence[&slot.instance_id()].closed_io.len(),
            1,
            "consume the actual original controller's close receipt"
        );
        assert!(evidence[&slot.instance_id()].unfinished.is_empty());
    }
    catalog.commit(&target, || Ok(())).unwrap();
    catalog.shutdown(deadline()).await.unwrap();
}

#[tokio::test]
async fn discard_device_candidate_clears_released_replacement_with_reported_fault_immediately() {
    let catalog = Arc::new(ComponentCatalog::default());
    let owner = Arc::new(crate::apply_owner::ApplyOwner::default());
    catalog.attach_configuration_owner(Arc::downgrade(&owner));
    let (blocked, gate) = native::task_slot(&catalog, false).await;
    let (panicking, panic_state) = native::task_slot(&catalog, true).await;
    let old = plan(vec![blocked.clone(), panicking.clone()]);
    TestContext::new(old.order.iter().map(AsRef::as_ref))
        .drive(old.start(deadline()))
        .await
        .unwrap();
    let mut peer = panic_state.peer.lock().unwrap().take().unwrap();
    peer.write_u8(1).await.unwrap();
    drop(peer);
    catalog.state.lock().unwrap().retired = Some(old.clone());
    let target = config();
    let _next = catalog.prepare(target.clone()).unwrap();
    let first = tokio::spawn({
        let catalog = catalog.clone();
        let target = target.clone();
        async move {
            catalog
                .start(target, Instant::now() + Duration::from_millis(80))
                .await
        }
    });
    gate.pending.notified().await;
    assert!(first.await.unwrap().is_err());
    let batch = catalog.state.lock().unwrap().replacement.clone().unwrap();
    assert!(!batch.released());
    // Release the blocked retiring slot so the original retirement completes
    // with the retained panic fault when discard_device_candidate retries.
    drop(gate.peer.lock().unwrap().take());
    catalog
        .discard_device_candidate(&target, deadline())
        .await
        .expect("discarding a candidate whose replacement just released must clear it immediately");
    assert!(batch.released());
    assert!(
        owner.current_component_retirement().is_some(),
        "original retirement fault must be delivered to the Host owner"
    );
    {
        let state = catalog.state.lock().unwrap();
        assert!(state.replacement.is_none());
        assert!(state.cold.is_none());
        assert!(state.staged.is_none());
    }
    let fresh = Arc::new(
        RuntimeConfig::parse(
            r#"{"outbounds":[{"tag":"fresh","protocol":{"type":"direct"}}],"route":{"final":{"type":"direct"}}}"#,
        )
        .unwrap(),
    );
    catalog.start(fresh.clone(), deadline()).await.unwrap();
    catalog.commit(&fresh, || Ok(())).unwrap();
    catalog.shutdown(deadline()).await.unwrap();
}

#[tokio::test]
async fn independent_retirement_groups_close_concurrently_without_starving_siblings() {
    let catalog = Arc::new(ComponentCatalog::default());
    let (blocked, gate) = native::task_slot(&catalog, false).await;
    let (sibling, sibling_gate) = native::task_slot(&catalog, false).await;
    // Order the blocked slot FIRST so a serial loop would burn the entire
    // deadline on `blocked` and starve `sibling` with remaining_ms=0.
    let old = plan(vec![blocked.clone(), sibling.clone()]);
    TestContext::new(old.order.iter().map(AsRef::as_ref))
        .drive(old.start(deadline()))
        .await
        .unwrap();
    // Release sibling immediately so it closes cleanly as soon as its shutdown starts.
    drop(sibling_gate.peer.lock().unwrap().take());

    let target = catalog.prepare(config()).unwrap();
    let batch = Replacement::new(target, None, [old.clone()]).unwrap();
    let short_deadline = Instant::now() + Duration::from_millis(120);
    let Err(err) = batch.confirm(short_deadline).await else {
        panic!("blocked slot must keep replacement confirm pending until deadline");
    };
    assert_eq!(err.reason, Reason::Timeout);
    assert!(
        old.confirmed(&BTreeSet::from([sibling.instance_id()])),
        "independent healthy sibling must close concurrently without being starved by blocked slot"
    );
    assert!(
        !old.confirmed(&BTreeSet::from([blocked.instance_id()])),
        "blocked slot remains unconfirmed until released"
    );

    drop(gate.peer.lock().unwrap().take());
    let receipt = batch.confirm(deadline()).await.unwrap();
    assert!(old.confirmed(&BTreeSet::from([
        blocked.instance_id(),
        sibling.instance_id(),
    ])));
    drop(receipt);
    catalog.shutdown(deadline()).await.unwrap();
}
