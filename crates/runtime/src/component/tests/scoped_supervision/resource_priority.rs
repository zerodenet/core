//! Late protocol-resource sources use the actual original Scope receiver.
use super::*;
use zero_platform_tokio::contract::CleanupFailureReceipt;
fn original(path: &std::path::Path, impact: Impact) -> (Arc<ChannelError>, CleanupFailureReceipt) {
    let native = Arc::new(std::fs::File::open(path).unwrap_err());
    let receipt = CleanupFailureReceipt::new();
    assert!(receipt.bind_payload(native.clone()));
    (
        Arc::new(
            ChannelError::new(Stage::Close, Reason::Io, impact)
                .with_source(native)
                .with_cleanup_failure_receipt(receipt.clone()),
        ),
        receipt,
    )
}
#[tokio::test]
async fn isolated_first_resource_cannot_hide_later_host_after_original_receiver_handoff() {
    late_host(false, 1).await;
}
#[tokio::test]
async fn isolated_first_resource_cannot_hide_later_typed_host_child_after_original_receiver_handoff(
) {
    late_host(true, 1).await;
}

#[tokio::test]
async fn wide_protocol_cleanup_is_isolated_until_a_real_host_fault_arrives() {
    late_host(true, 14).await;
}

async fn late_host(typed_child: bool, component_faults: usize) {
    let directory = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let mut registry = ComponentRegistry::<()>::default();
    registry
        .register(
            zero_proxy::component::direct_descriptor(),
            Factory(state.clone()),
            |_| Ok(()),
        )
        .unwrap();
    let owner = Arc::new(ComponentSlot::new(
        ComponentId(731),
        ResourceGeneration(1),
        registry.prepare("direct", &()).unwrap(),
        Default::default(),
    ));
    let catalog = ComponentCatalog::default();
    owner.bind_original_budgets(catalog.original_budgets());
    owner.bind_admission(catalog.admission.clone());
    catalog
        .admission
        .stage(std::iter::once(owner.admission_grant()));
    current(&catalog, plan(vec![owner.clone()]));
    catalog.drive_supervised(owner.start(end())).await.unwrap();
    tokio::time::timeout_at(
        end(),
        catalog.drive_supervised(async {
            tokio::join!(state.entered[0].notified(), state.entered[1].notified());
        }),
    )
    .await
    .unwrap();
    let resources = state.resources.get().unwrap();
    let scope = state.scope.get().unwrap();
    let (safe, safe_receipt) = original(&directory.path().join("first-missing"), Impact::Component);
    let canonical = if typed_child {
        let mut report = CloseReport::default();
        report.resource_failures.push(Arc::new(
            zero_platform_tokio::contract::lifecycle::ResourceFailure::new(
                owner.instance_id(),
                zero_platform_tokio::contract::lifecycle::ResourceFailurePhase::ProtocolLifecycle,
                safe.clone(),
            ),
        ));
        resources
            .receive_protocol_report(scope, &mut report)
            .unwrap()
            .unwrap()
    } else {
        resources
            .receive_protocol_failure(scope, &safe.clone().into())
            .unwrap()
    };
    assert!(safe_receipt.is_acknowledged());
    let retain_component_fault = |index| {
        let (mut source, _) = original(
            &directory
                .path()
                .join(format!("missing-close-source-{index}")),
            Impact::Component,
        );
        for _ in 0..2 {
            source = Arc::new(
                ChannelError::new(Stage::Close, Reason::Io, Impact::Component)
                    .with_source(std::io::Error::other(source)),
            );
        }
        let mut report = CloseReport::default();
        report.resource_failures.push(Arc::new(
            zero_platform_tokio::contract::lifecycle::ResourceFailure::new(
                owner.instance_id(),
                zero_platform_tokio::contract::lifecycle::ResourceFailurePhase::ProtocolLifecycle,
                source,
            ),
        ));
        let same = resources
            .receive_protocol_report(scope, &mut report)
            .unwrap()
            .unwrap();
        assert!(Arc::ptr_eq(&same, &canonical));
    };
    if component_faults > 1 {
        retain_component_fault(1);
    }
    let first = tokio::time::timeout_at(
        end(),
        catalog.drive_supervised(catalog.next_supervision_failure()),
    )
    .await
    .unwrap();
    assert!(first.isolated);
    let SupervisionFailureKind::Resource(first_resource) = first.kind else {
        panic!("original resource required")
    };
    assert!(Arc::ptr_eq(&canonical, &first_resource));
    if component_faults > 1 {
        for index in 2..component_faults {
            retain_component_fault(index);
        }
        assert!(safely_component_scoped(canonical.source.as_ref()));
        let mut observation =
            Box::pin(catalog.drive_supervised(catalog.next_supervision_failure()));
        std::future::poll_fn(|cx| {
            assert!(observation.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
    }
    let (host, host_receipt) = original(&directory.path().join("second-missing"), Impact::Host);
    let late_child = Arc::new(
        zero_platform_tokio::contract::lifecycle::ResourceFailure::new(
            owner.instance_id(),
            zero_platform_tokio::contract::lifecycle::ResourceFailurePhase::ProtocolLifecycle,
            host.clone(),
        ),
    );
    let same = if typed_child {
        let mut report = CloseReport::default();
        report.resource_failures.push(late_child.clone());
        resources
            .receive_protocol_report(scope, &mut report)
            .unwrap()
            .unwrap()
    } else {
        resources
            .receive_protocol_failure(scope, &host.clone().into())
            .unwrap()
    };
    assert!(
        !crate::component::catalog::supervision::safe_component_source(canonical.source.as_ref()),
        "Host in a non-first original receiver sibling cannot be demoted by its Component capsule"
    );
    assert!(
        Arc::ptr_eq(&same, &canonical),
        "original receiver must remain first-source stable"
    );
    assert!(
        host_receipt.is_acknowledged(),
        "original receiver, not a Root fallback, now owns this Host source"
    );
    assert!(
        catalog
            .original_budgets()
            .carrier
            .failures_with_instances()
            .is_empty(),
        "no charged carrier row can rescue a missed protocol source"
    );
    let second = tokio::time::timeout_at(
        end(),
        catalog.drive_supervised(catalog.next_supervision_failure()),
    )
    .await
    .unwrap();
    assert!(!second.isolated);
    assert!(
        Arc::ptr_eq(&second.source, &host),
        "preserve the exact late Host original Arc"
    );
    let SupervisionFailureKind::Resource(second_resource) = second.kind else {
        panic!("original resource required")
    };
    assert!(Arc::ptr_eq(
        if typed_child { &late_child } else { &canonical },
        &second_resource
    ));
    assert!(Arc::ptr_eq(owner.faulted_failure().unwrap(), &first.source));
    let legacy = catalog.drive_supervised(catalog.next_failure()).await;
    assert_eq!(legacy.impact, Impact::Component);
    assert!(
        owner.task_fault().is_none(),
        "resource observation cannot manufacture a TaskScope exit"
    );
    assert!(
        state.peers.lock().unwrap().iter().all(Option::is_some),
        "both actual I/O peers are still retained before explicit cleanup"
    );
    drop(state.peers.lock().unwrap()[0].take());
    drop(state.peers.lock().unwrap()[1].take());
    let report = catalog
        .drive_supervised(owner.shutdown(end()))
        .await
        .unwrap();
    assert_eq!(report.failed_tasks.len(), 2);
    assert!(report
        .resource_failures
        .iter()
        .any(|resource| Arc::ptr_eq(resource, &canonical)));
}
