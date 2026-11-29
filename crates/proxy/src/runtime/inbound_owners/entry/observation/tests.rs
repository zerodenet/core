use super::*;
use zero_core::component::{ComponentId, ResourceGeneration};

#[test]
fn identity_read_neither_consumes_notification_nor_accepts_mismatched_disposition() {
    let identity = ComponentInstanceId {
        component: ComponentId(1),
        generation: ResourceGeneration(1),
    };
    let disposition = Arc::new(ObservationDisposition::new(identity));
    let error: EngineError = std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        ObservedInboundError {
            identity,
            disposition: disposition.clone(),
            source: std::io::Error::other("original").into(),
        },
    )
    .into();
    assert_eq!(observed_failure_identity(&error), Some(identity));
    assert!(!observed_failure_released(&error));
    assert!(!consume_reported_error(&error));
    assert_eq!(observed_failure_identity(&error), Some(identity));
    assert!(consume_reported_error(&error));
    assert!(!observed_failure_released(&error));
    disposition.publish();
    assert!(observed_failure_released(&error));
    let preserved = preserve_io_kind(error);
    assert_eq!(observed_failure_identity(&preserved), Some(identity));
    assert!(
        matches!(&preserved, EngineError::Io(io) if io.kind() == std::io::ErrorKind::PermissionDenied)
    );

    let stale: EngineError = std::io::Error::other(ObservedInboundError {
        identity: ComponentInstanceId {
            generation: ResourceGeneration(2),
            ..identity
        },
        disposition,
        source: std::io::Error::other("not this generation").into(),
    })
    .into();
    assert!(observed_failure_identity(&stale).is_none());
    assert!(!observed_failure_released(&stale));
    assert!(!consume_reported_error(&stale));
    let unobserved: EngineError = std::io::Error::other("no host identity").into();
    assert!(observed_failure_identity(&unobserved).is_none());
}

#[tokio::test]
async fn consumed_component_fault_does_not_hide_later_original_critical_host_failure() {
    let proxy = crate::runtime::inbound_owners::bind::tests::proxy();
    let registry = &proxy.inbound_owners;
    let (stop, _) = watch::channel(false);
    let installed = registry
        .install("late-host", &proxy.protocols, 2, stop)
        .unwrap();
    let owner = installed.owner();
    // Enable this original Scope through its real preparation registration path.
    owner.preparation_tasks().unwrap();
    owner
        .task_access()
        .spawn_critical(async { Err(std::io::Error::other("first Component").into()) })
        .unwrap();
    {
        let mut scope = owner.scope.lock().await;
        let exit = scope.next_exit().await.unwrap();
        assert!(owner.record_scoped(&scope, exit));
    }
    let first = owner.failure.lock().unwrap().clone().unwrap();
    let original = owner.wait_unreported_failure().await;
    assert!(consume_reported_error(&original));
    let waiting = owner.wait_unreported_failure();
    tokio::pin!(waiting);
    std::future::poll_fn(|cx| {
        assert!(
            waiting.as_mut().poll(cx).is_pending(),
            "already reported Component must wait for new original evidence"
        );
        std::task::Poll::Ready(())
    })
    .await;
    owner
        .task_access()
        .spawn_critical(async {
            Err(
                std::io::Error::other(ChannelError::new(Stage::Close, Reason::Io, Impact::Host))
                    .into(),
            )
        })
        .unwrap();
    {
        let mut scope = owner.scope.lock().await;
        let exit = scope.next_exit().await.unwrap();
        assert!(owner.record_scoped(&scope, exit));
    }
    let host = tokio::time::timeout(tokio::time::Duration::from_secs(2), waiting)
        .await
        .unwrap();
    assert!(!zero_runtime::component::catalog::supervision::safe_component_source(&host));
    assert_eq!(observed_failure_identity(&host), Some(owner.identity()));
    assert!(!consume_reported_error(&host));
    assert!(!consume_reported_error(&host));
    assert!(std::ptr::eq(
        owner.failure.lock().unwrap().as_ref().unwrap().as_ref(),
        first.as_ref()
    ));
    let receipt = registry
        .confirm_shutdown(
            "late-host",
            tokio::time::Instant::now() + tokio::time::Duration::from_secs(2),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(receipt.terminal().joined_tasks(), 2);
    assert_eq!(receipt.terminal().task_failures().len(), 2);
    assert!(std::ptr::eq(
        receipt.terminal().failure().unwrap().as_ref(),
        first.as_ref()
    ));
    registry.release_closed(receipt, |_| Ok(())).unwrap();
    assert!(observed_failure_released(&original));
    assert!(
        !observed_failure_released(&host),
        "real close publication must not demote a queued Host failure"
    );
    assert!(!consume_reported_error(&host));
}
