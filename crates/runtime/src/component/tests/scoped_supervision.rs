//! Actual hosted exits remain owned after an edge-triggered scoped fault.
use super::*;
use crate::component::catalog::supervision::{safely_component_scoped, SupervisionFailureKind};
#[path = "scoped_supervision/error_chain.rs"]
mod error_chain;
use super::tests::fixtures;
#[path = "scoped_supervision/host_priority.rs"]
mod host_priority;
use std::{
    future::Future,
    task::{Context, Poll, Wake, Waker},
};
use tokio::io::AsyncWriteExt;
use zero_core::component::ComponentInstanceId;
use zero_platform_tokio::contract::{Impact, Stage};
fn end() -> tokio::time::Instant {
    tokio::time::Instant::now() + std::time::Duration::from_secs(3)
}
fn plan(order: Vec<Arc<ComponentSlot>>) -> Arc<ComponentPlan> {
    Arc::new(ComponentPlan {
        builtin: order[0].clone(),
        borrowing: Default::default(),
        borrowing_revision: 0,
        dns_wire: Default::default(),
        outbounds: BTreeMap::new(),
        order,
        started: AtomicBool::new(false),
        deferred_devices: Default::default(),
        device_pass: false,
        failures: Default::default(),
        confirmed_declared_close: Default::default(),
        closing: Default::default(),
        close_evidence: Default::default(),
        shared_identities: Default::default(),
        source_dependencies: Default::default(),
    })
}
fn current(catalog: &ComponentCatalog, plan: Arc<ComponentPlan>) {
    catalog.state.lock().unwrap().current = Some(Current {
        config: Arc::new(RuntimeConfig::parse(r#"{"route":{"final":{"type":"direct"}}}"#).unwrap()),
        plan: Ok(plan),
    });
}
#[derive(Default)]
struct CountWake(std::sync::atomic::AtomicUsize);
impl Wake for CountWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn retired_task_fault_fences_transitive_actual_generation_once_without_ack() {
    let catalog = ComponentCatalog::default();
    let (old, state) = fixtures::slot(701, true);
    let (child, native) = fixtures::dependent_slot(702, old.instance_id());
    let (grandchild, _) = fixtures::dependent_slot(703, child.instance_id());
    child.bind_dependency_slots(Arc::from([Arc::downgrade(&old)]));
    grandchild.bind_dependency_slots(Arc::from([Arc::downgrade(&child)]));
    let fresh = Arc::new(ComponentSlot::from_recipe(
        old.id,
        ResourceGeneration(2),
        old.recipe.clone(),
        Default::default(),
        "new-generation",
    ));
    let retired = plan(vec![old.clone()]);
    let active = plan(vec![fresh.clone(), child.clone(), grandchild.clone()]);
    current(&catalog, active);
    catalog.state.lock().unwrap().retired = Some(retired);
    // Retain the same actual current/retired owners installed above; the
    // supervisor census is private and must not become a test-facing API.
    let original_slots = [&old, &fresh, &child, &grandchild];
    for slot in &original_slots {
        slot.bind_original_budgets(catalog.original_budgets());
        slot.bind_admission(catalog.admission.clone());
    }
    catalog
        .admission
        .stage(original_slots.iter().map(|slot| slot.admission_grant()));
    catalog.drive_supervised(old.start(end())).await.unwrap();
    // Start and retain an actual native duplex owner in the dependency closure.
    catalog.drive_supervised(child.start(end())).await.unwrap();
    let mut peer = state.peer.lock().unwrap().take().unwrap();
    peer.write_u8(1).await.unwrap();
    let event = tokio::time::timeout_at(
        end(),
        catalog.drive_supervised(catalog.next_supervision_failure()),
    )
    .await
    .unwrap();
    assert_eq!(event.instance, Some(old.instance_id()));
    assert!(event.isolated);
    let SupervisionFailureKind::Task(fault) = &event.kind else {
        panic!("real task fault required")
    };
    assert_eq!(fault.id, state.task.lock().unwrap().unwrap());
    let original = crate::component::tests::source::<tokio::task::JoinError>(fault.source.as_ref());
    assert_eq!(original.id(), state.native_id.lock().unwrap().unwrap());
    assert!(original.is_panic());
    assert!(Arc::ptr_eq(
        &catalog.get_isolation_failure(child.instance_id()).unwrap(),
        &event.source
    ));
    assert!(grandchild.faulted_failure().is_some());
    assert!(
        fresh.faulted_failure().is_none(),
        "old component ID must not fence the new generation"
    );
    assert!(
        !native.closed.load(Ordering::Acquire),
        "fencing is NOT a native close receipt"
    );
    assert!(
        Arc::ptr_eq(&old.task_fault().unwrap(), fault),
        "original charged exit is retained"
    );
    // Fatal maintenance observation still returns the original retained fault.
    let retained = catalog.next_failure().await;
    let same = crate::component::tests::source::<tokio::task::JoinError>(&retained);
    assert_eq!(std::ptr::from_ref(same), std::ptr::from_ref(original));
    let wake = Arc::new(CountWake::default());
    let waker = Waker::from(wake.clone());
    let mut cx = Context::from_waker(&waker);
    let mut next = Box::pin(catalog.drive_supervised(catalog.next_supervision_failure()));
    assert!(matches!(next.as_mut().poll(&mut cx), Poll::Pending));
    wake.0.store(0, Ordering::SeqCst);
    assert!(matches!(next.as_mut().poll(&mut cx), Poll::Pending));
    assert_eq!(
        wake.0.load(Ordering::SeqCst),
        0,
        "retained fault must not re-arm a hot loop"
    );
    drop(next);
    drop(native.peer.lock().unwrap().take());
    assert!(catalog
        .drive_supervised(child.shutdown(end()))
        .await
        .unwrap()
        .is_complete());
    assert!(native.closed.load(Ordering::Acquire));
    let report = catalog.drive_supervised(old.shutdown(end())).await.unwrap();
    assert_eq!(
        report.failed_tasks.len(),
        1,
        "only explicit cleanup consumes the original task exit"
    );
}

#[test]
fn verified_external_source_fences_exact_dependencies_but_unknown_component_stays_fatal() {
    let catalog = ComponentCatalog::default();
    let source = ComponentInstanceId {
        component: ComponentId(800),
        generation: ResourceGeneration(3),
    };
    let old = ComponentInstanceId {
        generation: ResourceGeneration(2),
        ..source
    };
    let (child, _) = fixtures::dependent_slot(711, source);
    current(&catalog, plan(vec![child.clone()]));
    let mut donor_error = ChannelError::new(Stage::Receive, Reason::Io, Impact::Component);
    donor_error.component = Some(ComponentId(900));
    let error = Arc::new(donor_error);
    assert!(!catalog.isolate_component_failure(source, error.clone()));
    assert!(catalog.isolate_source_dependents(old, error.clone()));
    assert!(child.faulted_failure().is_none());
    assert!(catalog.isolate_source_dependents(source, error.clone()));
    assert!(Arc::ptr_eq(child.faulted_failure().unwrap(), &error));
    assert_eq!(
        child.faulted_failure().unwrap().component,
        Some(ComponentId(900))
    );
    assert!(!catalog.isolate_component_failure(child.instance_id(), error));
}

#[test]
fn component_wrapper_never_demotes_nested_host_fault_even_in_io_payload() {
    let original = Arc::new(ChannelError::new(Stage::Receive, Reason::Io, Impact::Host));
    let wrapper = ChannelError::new(Stage::Receive, Reason::Io, Impact::Component)
        .with_source(std::io::Error::other(original));
    assert!(!safely_component_scoped(&wrapper));
    assert!(safely_component_scoped(&ChannelError::new(
        Stage::Receive,
        Reason::Io,
        Impact::Component
    )));
}

#[test]
fn staged_consumer_real_loan_edge_is_fenced_but_unrelated_candidate_is_retained() {
    let catalog = ComponentCatalog::default();
    let (donor, _) = fixtures::slot(720, false);
    let (consumer, _) = fixtures::slot(721, false);
    let (unrelated, _) = fixtures::slot(722, false);
    current(&catalog, plan(vec![donor.clone()]));
    let config = catalog
        .state
        .lock()
        .unwrap()
        .current
        .as_ref()
        .unwrap()
        .config
        .clone();
    catalog.state.lock().unwrap().staged = Some(Current {
        config,
        plan: Ok(plan(vec![consumer.clone(), unrelated.clone()])),
    });
    catalog.admission.stage(
        [
            donor.admission_grant(),
            consumer.admission_grant(),
            unrelated.admission_grant(),
        ]
        .into_iter(),
    );
    catalog
        .admission
        .borrow_from(
            consumer.admission_grant(),
            vec![donor.admission_grant()],
            &[],
            &Default::default(),
        )
        .unwrap();
    let before = catalog.admission.loan_snapshot();
    let source = Arc::new(ChannelError::new(
        Stage::Receive,
        Reason::Io,
        Impact::Component,
    ));
    assert!(catalog.isolate_component_failure(donor.instance_id(), source));
    assert!(consumer.faulted_failure().is_some());
    assert!(unrelated.faulted_failure().is_none());
    assert_eq!(
        before,
        catalog.admission.loan_snapshot(),
        "fencing cannot forge loan-release or ACK"
    );
    assert!(catalog
        .admission
        .check_installed(consumer.instance_id(), &consumer.admission_grant().1)
        .is_err());
    assert!(catalog
        .admission
        .check_installed(unrelated.instance_id(), &unrelated.admission_grant().1)
        .is_ok());
}

#[tokio::test]
async fn real_journal_fault_preserves_resource_original_without_fabricating_task_receipt() {
    let catalog = ComponentCatalog::default();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("journal");
    let (owner, original) =
        crate::component::instance::resource_fault_supervision_tests::slot(path.clone(), 8);
    let owner = Arc::new(owner);
    owner.bind_original_budgets(catalog.original_budgets());
    owner.bind_admission(catalog.admission.clone());
    catalog
        .admission
        .stage(std::iter::once(owner.admission_grant()));
    current(&catalog, plan(vec![owner.clone()]));
    let root = catalog.original_budgets();
    root.carrier
        .install_after_retirement(std::num::NonZeroUsize::new(1).unwrap())
        .unwrap();
    catalog.drive_supervised(owner.start(end())).await.unwrap();
    let grant = original.lock().unwrap().as_ref().unwrap().clone();
    std::fs::create_dir(&path).unwrap();
    assert!(grant
        .append(1, |writer| std::io::Write::write_all(writer, b"x"))
        .is_err());
    let original_fault = owner.observe_resource_fault().unwrap();
    assert!(!grant.native_closed());
    assert_eq!(root.carrier.snapshot().charged, 1);
    let event = tokio::time::timeout_at(
        end(),
        catalog.drive_supervised(catalog.next_supervision_failure()),
    )
    .await
    .unwrap();
    assert!(event.isolated);
    assert_eq!(event.instance, Some(owner.instance_id()));
    let SupervisionFailureKind::Resource(fault) = event.kind else {
        panic!("actual resource fault required")
    };
    assert!(Arc::ptr_eq(&fault, &original_fault));
    assert!(owner.task_fault().is_none());
    let report = catalog
        .drive_supervised(owner.shutdown(end()))
        .await
        .unwrap();
    assert!(report.is_complete());
    assert!(
        grant.native_closed(),
        "only the actual resource controller can establish close"
    );
    assert_eq!(root.carrier.snapshot().charged, 0);
    assert!(report.failed_tasks.is_empty());
    assert!(Arc::ptr_eq(&report.resource_failures[0], &original_fault));
}

#[test]
fn isolated_external_source_is_tracked_while_host_impact_still_rejects_demotion() {
    let catalog = ComponentCatalog::default();
    let external_source = ComponentInstanceId {
        component: ComponentId(850),
        generation: ResourceGeneration(1),
    };
    let (dependent, _) = fixtures::dependent_slot(730, external_source);
    current(&catalog, plan(vec![dependent.clone()]));

    let scoped_error = Arc::new(ChannelError::new(
        Stage::Prepare,
        Reason::Io,
        Impact::Component,
    ));
    assert!(catalog.isolate_source_dependents(external_source, scoped_error));
    assert!(dependent.faulted_failure().is_some());
    assert!(
        catalog
            .state
            .lock()
            .unwrap()
            .isolated_sources
            .contains(&external_source),
        "isolated external source must be tracked to suppress duplicate Host escalation"
    );

    // Host-impact faults are never demoted by external source isolation.
    let host_error = Arc::new(ChannelError::new(Stage::Prepare, Reason::Io, Impact::Host));
    assert!(!safely_component_scoped(&host_error));
    assert!(!catalog.isolate_source_dependents(external_source, host_error));
}

#[tokio::test]
async fn retained_plan_waits_only_for_matching_original_close() {
    let catalog = ComponentCatalog::default();
    let (old, state) = fixtures::slot(881, false);
    old.bind_original_budgets(catalog.original_budgets());
    old.bind_admission(catalog.admission.clone());
    catalog
        .admission
        .stage(std::iter::once(old.admission_grant()));
    catalog.drive_supervised(old.start(end())).await.unwrap();
    let fresh = Arc::new(ComponentSlot::from_recipe(
        old.id,
        ResourceGeneration(2),
        old.recipe.clone(),
        Default::default(),
        "fresh",
    ));
    let retired = plan(vec![old.clone()]);
    current(&catalog, plan(vec![fresh.clone()]));
    catalog.state.lock().unwrap().retired = Some(retired.clone());
    let foreign = std::collections::BTreeSet::from([fresh.instance_id()]);
    assert!(retired.confirm_instances(&foreign, end()).await.is_err());
    let closing = catalog.drive_supervised(retired.shutdown(end()));
    tokio::pin!(closing);
    tokio::select! {
        _ = state.pending.notified() => {},
        result = &mut closing => panic!("closed before native release: {result:?}"),
    }
    assert_eq!(
        catalog.component_cleanup_wait().unwrap().0,
        Some(old.instance_id())
    );
    drop(state.peer.lock().unwrap().take());
    closing.await.unwrap();
    assert!(state.closed.load(Ordering::Acquire));
    assert!(!catalog.has_pending_cleanup());
    assert!(catalog.state.lock().unwrap().retired.is_some());
}
