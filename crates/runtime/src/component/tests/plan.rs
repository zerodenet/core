use super::*;
use crate::component::catalog::supervision::testing::TestContext;
#[path = "plan/fixtures.rs"]
pub(super) mod fixtures;
use std::error::Error;
use tokio::time::{Duration, Instant};
use zero_platform_tokio::contract::lifecycle::TaskClass;
#[path = "plan/batched_scan.rs"]
mod batched_scan;

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(3)
}

#[tokio::test]
async fn cancelled_plan_shutdown_retains_actual_join_failure_after_report_consumption() {
    use tokio::io::AsyncWriteExt;
    let (blocking, blocked) = fixtures::slot(1, false);
    let (panicking, panic) = fixtures::slot(2, true);
    let plan = Arc::new(ComponentPlan {
        builtin: blocking.clone(),
        borrowing: Default::default(),
        borrowing_revision: 0,
        // Private task/native or process fixture; no DNS-wire Apply candidate.
        dns_wire: Default::default(),
        outbounds: BTreeMap::new(),
        order: vec![blocking, panicking],
        started: AtomicBool::new(false),
        deferred_devices: std::collections::BTreeSet::new(),
        device_pass: false,
        failures: Mutex::new(BTreeMap::new()),
        confirmed_declared_close: Default::default(),
        closing: Default::default(),
        close_evidence: Default::default(),
        shared_identities: Default::default(),
        source_dependencies: Default::default(),
    });
    TestContext::new(plan.order.iter().map(AsRef::as_ref))
        .drive(plan.start(deadline()))
        .await
        .unwrap();
    // The critical task must actually receive from its owned stream before it
    // panics; its native join ID is captured inside that real task.
    let mut peer = panic.peer.lock().unwrap().take().unwrap();
    peer.write_u8(1).await.unwrap();
    let first = tokio::spawn({
        let plan = plan.clone();
        async move {
            TestContext::new(plan.order.iter().map(AsRef::as_ref))
                .drive(plan.shutdown(deadline()))
                .await
        }
    });
    blocked.pending.notified().await;
    // The second owner is suspended in an actual read. The first owner's real
    // exit has already been joined and its one-shot report consumed.
    let original = plan
        .failures
        .lock()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .clone();
    assert_eq!(
        original.task().expect("actual original task failure").id,
        panic.task.lock().unwrap().unwrap()
    );
    assert_eq!(
        original.task().expect("actual original task failure").class,
        TaskClass::Critical
    );
    let native_id = panic.native_id.lock().unwrap().unwrap();
    let join = crate::component::tests::source::<tokio::task::JoinError>(
        &original.task().expect("actual original task failure").error,
    );
    assert!(join.is_panic());
    assert_eq!(join.id(), native_id);
    let source_address = std::ptr::from_ref(join);
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    assert!(!blocked.closed.load(Ordering::Acquire));
    drop(blocked.peer.lock().unwrap().take());
    for _ in 0..2 {
        let error = TestContext::new(plan.order.iter().map(AsRef::as_ref))
            .drive(plan.shutdown(deadline()))
            .await
            .unwrap_err();
        let retained = error
            .source()
            .unwrap()
            .downcast_ref::<Arc<plan::PlanFailure>>()
            .unwrap();
        assert!(Arc::ptr_eq(retained, &original));
        let join = crate::component::tests::source::<tokio::task::JoinError>(
            &retained.task().expect("actual original task failure").error,
        );
        assert_eq!(std::ptr::from_ref(join), source_address);
        assert_eq!(join.id(), native_id);
    }
    assert!(blocked.closed.load(Ordering::Acquire));
}

#[cfg(target_os = "linux")]
#[path = "plan/demand_process.rs"]
mod demand_process;
