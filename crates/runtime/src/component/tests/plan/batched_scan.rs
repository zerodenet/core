use super::fixtures::{scenario_slot, StartBehavior, TaskBehavior};
use super::*;
use crate::component::catalog::supervision::testing::TestContext;
use std::error::Error;
use tokio::time::{Duration, Instant};

fn plan_of(order: Vec<Arc<ComponentSlot>>) -> Arc<ComponentPlan> {
    Arc::new(ComponentPlan {
        builtin: order[0].clone(),
        borrowing: Default::default(),
        borrowing_revision: 0,
        dns_wire: Default::default(),
        outbounds: BTreeMap::new(),
        order,
        started: AtomicBool::new(false),
        deferred_devices: std::collections::BTreeSet::new(),
        device_pass: false,
        failures: Mutex::new(BTreeMap::new()),
        confirmed_declared_close: Default::default(),
        closing: Default::default(),
        close_evidence: Default::default(),
        shared_identities: Default::default(),
        source_dependencies: Default::default(),
    })
}

#[tokio::test]
async fn batched_start_aborts_on_early_start_failure_without_starting_later_slots() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let (first, first_state) = scenario_slot(
        1,
        log.clone(),
        StartBehavior::Fail,
        TaskBehavior::None,
        Arc::from([]),
    );
    let (later, later_state) = scenario_slot(
        2,
        log.clone(),
        StartBehavior::Pending,
        TaskBehavior::None,
        Arc::from([first.instance_id()]),
    );
    let plan = plan_of(vec![first, later]);
    let begin = Instant::now();
    let error = TestContext::new(plan.order.iter().map(AsRef::as_ref))
        .drive(plan.start(Instant::now() + Duration::from_secs(3)))
        .await
        .unwrap_err();
    assert!(begin.elapsed() < Duration::from_millis(500));
    assert_eq!(error.reason, Reason::Io);
    assert_eq!(*log.lock().unwrap(), vec![1]);
    assert!(!plan.started.load(Ordering::Acquire));
    TestContext::new(plan.order.iter().map(AsRef::as_ref))
        .drive(plan.shutdown(deadline()))
        .await
        .unwrap();
    assert!(first_state.closed.load(Ordering::Acquire));
    assert!(!later_state.closed.load(Ordering::Acquire));
}

#[tokio::test]
async fn batched_start_aborts_on_early_task_panic_without_hanging_or_swallowing_it() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let (first, first_state) = scenario_slot(
        1,
        log.clone(),
        StartBehavior::Immediate,
        TaskBehavior::PanicImmediate,
        Arc::from([]),
    );
    let (later, later_state) = scenario_slot(
        2,
        log.clone(),
        StartBehavior::Pending,
        TaskBehavior::None,
        Arc::from([first.instance_id()]),
    );
    let plan = plan_of(vec![first, later]);
    let begin = Instant::now();
    let error = TestContext::new(plan.order.iter().map(AsRef::as_ref))
        .drive(plan.start(Instant::now() + Duration::from_secs(3)))
        .await
        .unwrap_err();
    assert!(begin.elapsed() < Duration::from_millis(500));
    assert!(error.to_string().contains("critical") || error.source().is_some());
    assert_eq!(*log.lock().unwrap(), vec![1]);
    assert!(!plan.started.load(Ordering::Acquire));
    let shutdown = TestContext::new(plan.order.iter().map(AsRef::as_ref))
        .drive(plan.shutdown(deadline()))
        .await;
    assert!(shutdown.is_err());
    assert!(first_state.closed.load(Ordering::Acquire));
    assert!(!later_state.closed.load(Ordering::Acquire));
}

#[tokio::test]
async fn batched_start_accepts_early_task_completion_and_starts_later_slots() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let (first, first_state) = scenario_slot(
        1,
        log.clone(),
        StartBehavior::Immediate,
        TaskBehavior::ExitImmediate,
        Arc::from([]),
    );
    let (later, later_state) = scenario_slot(
        2,
        log.clone(),
        StartBehavior::Immediate,
        TaskBehavior::ExitOnCancel,
        Arc::from([first.instance_id()]),
    );
    let plan = plan_of(vec![first, later]);
    TestContext::new(plan.order.iter().map(AsRef::as_ref))
        .drive(plan.start(deadline()))
        .await
        .unwrap();
    assert_eq!(*log.lock().unwrap(), vec![1, 2]);
    assert!(plan.started.load(Ordering::Acquire));
    assert!(first_state.task.lock().unwrap().is_some());
    assert!(later_state.task.lock().unwrap().is_some());
    assert!(plan
        .component(ComponentId(1))
        .unwrap()
        .task_fault()
        .is_none());
    assert!(plan
        .component(ComponentId(2))
        .unwrap()
        .task_fault()
        .is_none());
    TestContext::new(plan.order.iter().map(AsRef::as_ref))
        .drive(plan.shutdown(deadline()))
        .await
        .unwrap();
    assert!(first_state.closed.load(Ordering::Acquire));
    assert!(later_state.closed.load(Ordering::Acquire));
}

#[tokio::test]
async fn batched_start_waits_for_later_dependency_and_times_out_cleanly() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let (first, first_state) = scenario_slot(
        1,
        log.clone(),
        StartBehavior::Immediate,
        TaskBehavior::None,
        Arc::from([]),
    );
    let (later, later_state) = scenario_slot(
        2,
        log.clone(),
        StartBehavior::Pending,
        TaskBehavior::None,
        Arc::from([first.instance_id()]),
    );
    let plan = plan_of(vec![first, later]);
    let begin = Instant::now();
    let error = TestContext::new(plan.order.iter().map(AsRef::as_ref))
        .drive(plan.start(Instant::now() + Duration::from_millis(150)))
        .await
        .unwrap_err();
    let elapsed = begin.elapsed();
    assert!(elapsed >= Duration::from_millis(100));
    assert!(elapsed < Duration::from_secs(1));
    assert_eq!(error.reason, Reason::Timeout);
    assert_eq!(*log.lock().unwrap(), vec![1, 2]);
    assert!(!plan.started.load(Ordering::Acquire));
    TestContext::new(plan.order.iter().map(AsRef::as_ref))
        .drive(plan.shutdown(deadline()))
        .await
        .unwrap();
    assert!(first_state.closed.load(Ordering::Acquire));
    assert!(later_state.closed.load(Ordering::Acquire));
}

#[tokio::test]
async fn cancelled_batched_start_cleans_up_and_retires_both_slots() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let (first, first_state) = scenario_slot(
        1,
        log.clone(),
        StartBehavior::Immediate,
        TaskBehavior::ExitOnCancel,
        Arc::from([]),
    );
    let (later, later_state) = scenario_slot(
        2,
        log.clone(),
        StartBehavior::Pending,
        TaskBehavior::None,
        Arc::from([first.instance_id()]),
    );
    let plan = plan_of(vec![first, later]);
    let starting = tokio::spawn({
        let plan = plan.clone();
        async move {
            TestContext::new(plan.order.iter().map(AsRef::as_ref))
                .drive(plan.start(Instant::now() + Duration::from_secs(5)))
                .await
        }
    });
    later_state.entered.notified().await;
    starting.abort();
    assert!(starting.await.unwrap_err().is_cancelled());
    assert_eq!(*log.lock().unwrap(), vec![1, 2]);
    TestContext::new(plan.order.iter().map(AsRef::as_ref))
        .drive(plan.shutdown(deadline()))
        .await
        .unwrap();
    assert!(!plan.started.load(Ordering::Acquire));
    assert!(plan.has_retired_components());
    assert!(first_state.closed.load(Ordering::Acquire));
    assert!(later_state.closed.load(Ordering::Acquire));
    assert!(plan
        .component(ComponentId(1))
        .unwrap()
        .task_fault()
        .is_none());
    assert!(plan
        .component(ComponentId(2))
        .unwrap()
        .task_fault()
        .is_none());
}

#[tokio::test]
async fn old_task_scan_epoch_does_not_satisfy_a_new_scan() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let (first, _first_state) = scenario_slot(
        1,
        log.clone(),
        StartBehavior::Immediate,
        TaskBehavior::ExitOnCancel,
        Arc::from([]),
    );
    let plan = plan_of(vec![first]);
    TestContext::new(plan.order.iter().map(AsRef::as_ref))
        .drive(plan.start(deadline()))
        .await
        .unwrap();
    let slot = plan.component(ComponentId(1)).unwrap();
    // This starts a fresh epoch. The already-completed previous scan epoch
    // must not make the new one appear ready without an actual supervisor pass.
    let epoch = slot.begin_task_scan().unwrap().unwrap();
    let stale = slot
        .wait_task_scan(epoch, Instant::now() + Duration::from_millis(40))
        .await
        .unwrap_err();
    assert_eq!(stale.reason, Reason::Timeout);
    TestContext::new(plan.order.iter().map(AsRef::as_ref))
        .drive(plan.scan_tasks(deadline()))
        .await
        .unwrap();
    TestContext::new(plan.order.iter().map(AsRef::as_ref))
        .drive(plan.shutdown(deadline()))
        .await
        .unwrap();
}
