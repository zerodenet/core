//! Deadline diagnostics never replace original construction or Scope receipts.
use super::*;

fn assert_deadline(error: &EngineError, stage: &str) {
    let EngineError::Io(error) = error else {
        panic!("expected original cleanup deadline: {error:?}");
    };
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    let diagnostic = error
        .get_ref()
        .unwrap()
        .downcast_ref::<StackStopTimeout>()
        .expect("structured cleanup phase");
    assert_eq!(diagnostic.stage, stage);
    assert!(std::error::Error::source(diagnostic)
        .unwrap()
        .is::<tokio::time::error::Elapsed>());
}

#[tokio::test]
async fn construction_deadline_preserves_attempt_and_original_build_failure() {
    let owner = EndpointStackOwner::new();
    let building = owner.clone();
    let (entered, ready) = tokio::sync::oneshot::channel();
    let (release, held) = std::sync::mpsc::channel();
    // Suspend inside the actual construction fence, before native acquisition.
    // This test does not claim a device or any physical close receipt.
    let constructor = std::thread::spawn(move || {
        building.start_original(|| {
            entered.send(()).unwrap();
            held.recv().unwrap();
            Err(std::io::Error::other("original construction failure").into())
        })
    });
    ready.await.unwrap();
    let error = owner
        .stop(tokio::time::Instant::now() + Duration::from_millis(20))
        .await
        .unwrap_err();
    assert_deadline(&error, "raw_ip_stack_build_finish");
    assert!(owner.state.lock().unwrap().building);
    assert!(!owner.is_drained());
    release.send(()).unwrap();
    assert!(constructor.join().unwrap().is_err());
    let original = owner.state.lock().unwrap().failure.clone().unwrap();
    let EngineError::Io(error) = owner.stop(deadline()).await.unwrap_err() else {
        panic!("expected retained original construction failure");
    };
    let retained = error
        .get_ref()
        .unwrap()
        .downcast_ref::<SharedFailure>()
        .unwrap();
    assert!(Arc::ptr_eq(&retained.0, &original));
    assert!(owner.is_drained());
}

#[tokio::test]
async fn worker_join_deadline_retains_original_scope_ack_and_allows_retry() {
    use zero_platform_tokio::contract::scope::TaskScope;
    let mut scope = TaskScope::suspended_hosted(
        tokio::runtime::Handle::current(),
        std::num::NonZeroUsize::new(3),
    );
    scope.enable_registration().unwrap();
    let owner = EndpointStackOwner::suspended();
    owner.bind_scope(scope.registrar().downgrade()).unwrap();
    let (recipe, _packets) = prepared_recipe();
    let device = owner.start(recipe).unwrap();
    let original = owner.driver_witness().unwrap();
    tokio::time::timeout_at(deadline(), device.wait_ready())
        .await
        .unwrap()
        .unwrap();
    assert!(!original.is_joined());
    // The real worker cannot be joined until its real hosted receipt is read.
    let error = owner
        .stop(tokio::time::Instant::now() + Duration::from_millis(20))
        .await
        .unwrap_err();
    assert_deadline(&error, "raw_ip_stack_worker_join");
    assert!(!owner.is_drained());
    let receipt = tokio::time::timeout_at(deadline(), scope.next_receipt())
        .await
        .unwrap()
        .unwrap();
    assert!(original.matches_joined(receipt.joined()));
    assert!(receipt.result().is_ok());
    assert!(!original.try_joined().unwrap().registration_released());
    scope.acknowledge(&receipt).unwrap();
    assert!(owner.stop(deadline()).await.unwrap().is_complete());
    assert!(original.try_joined().unwrap().registration_released());
    scope.begin_shutdown();
    assert!(scope.next_receipt().await.is_none());
}
