//! Real hosted join and ACK remain separate from a returned probe body.
use super::*;
use std::{
    future::{poll_fn, Future},
    num::NonZeroUsize,
};
use zero_platform_tokio::contract::scope::TaskScope;

#[tokio::test]
async fn body_and_actual_join_do_not_refund_the_same_probe_before_host_ack() {
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let one = NonZeroUsize::new(1).unwrap();
        let mut scope = TaskScope::suspended_hosted(tokio::runtime::Handle::current(), Some(one));
        scope.enable_registration().unwrap();
        let owner = Arc::new(ProbeOwner::default());
        let target = Arc::new(WaitTarget::default());
        let mut request = Box::pin(owner.run(
            scope.registrar(),
            reserve_probe().await.unwrap(),
            one,
            ServicePurpose::DiagnosticProbe,
            Instant::now() + std::time::Duration::from_secs(2),
            |_| async { 42 },
        ));
        poll_fn(|cx| {
            assert!(request.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        let receipt = scope.next_receipt().await.unwrap();
        receipt.result().unwrap();
        assert!(!receipt.joined().registration_released());
        owner.poll(&target);
        poll_fn(|cx| {
            assert!(request.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        {
            let admission = lock(&owner.admission);
            let entries = &admission.entries;
            assert_eq!(entries.len(), 1, "N1 still retains this exact original");
            assert!(!entries[0].complete.load(Ordering::Acquire));
            assert!(
                lock(&entries[0].credit).is_some(),
                "actual global credit has not returned"
            );
        }
        assert!(
            owner.reopen_after_retirement().is_err(),
            "same original hosted join without ACK still blocks reuse"
        );
        scope.acknowledge(&receipt).unwrap();
        let result = poll_fn(|cx| {
            target.register(cx);
            owner.poll(&target);
            request.as_mut().poll(cx)
        })
        .await
        .unwrap();
        assert_eq!(result, 42);
        assert!(lock(&owner.admission).entries.is_empty());
        scope.begin_shutdown();
        assert!(scope.next_receipt().await.is_none());
        assert!(scope.is_drained());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn pending_and_committed_limits_fence_probes_from_the_previous_plan() {
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let two = NonZeroUsize::new(2).unwrap();
        let mut scope = TaskScope::suspended_hosted(tokio::runtime::Handle::current(), Some(two));
        scope.enable_registration().unwrap();
        let owner = Arc::new(ProbeOwner::default());
        let target = Arc::new(WaitTarget::default());
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();

        // Admit one live probe under old limit = 2.
        let mut first = Box::pin(owner.run(
            scope.registrar(),
            reserve_probe().await.unwrap(),
            two,
            ServicePurpose::DiagnosticProbe,
            Instant::now() + std::time::Duration::from_secs(2),
            move |_| async move {
                let _ = started_tx.send(());
                let _ = release_rx.await;
                7
            },
        ));
        poll_fn(|cx| {
            assert!(first.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        started_rx.await.unwrap();

        // Prepare shrink to 1: succeeds because entries.len() == 1.
        let candidate = owner
            .prepare_limit(1)
            .expect("shrink to held count must prepare");

        // Second candidate while first is pending is rejected.
        assert_eq!(
            owner.prepare_limit(1).err().map(|e| e.reason),
            Some(Reason::Capacity)
        );

        // Concurrent probe still reading old limit = 2 MUST be fenced by pending limit = 1.
        let fenced = owner
            .run(
                scope.registrar(),
                reserve_probe().await.unwrap(),
                two,
                ServicePurpose::DiagnosticProbe,
                Instant::now() + std::time::Duration::from_secs(2),
                |_| async { 99 },
            )
            .await
            .expect_err("pending shrunk limit must fence concurrent admission");
        assert_eq!(fenced.reason, Reason::Capacity);

        // Dropping an uncommitted candidate lifts the fence.
        drop(candidate);
        let second_candidate = owner
            .prepare_limit(1)
            .expect("dropping uncommitted candidate allows next prepare");
        second_candidate.commit();

        let stale = owner
            .run(
                scope.registrar(),
                reserve_probe().await.unwrap(),
                two,
                ServicePurpose::DiagnosticProbe,
                Instant::now() + std::time::Duration::from_secs(2),
                |_| async { 100 },
            )
            .await
            .expect_err("committed ceiling must still fence a stale probe");
        assert_eq!(stale.reason, Reason::Capacity);

        // Release first probe and drain cleanly.
        let _ = release_tx.send(());
        let receipt = scope.next_receipt().await.unwrap();
        receipt.result().unwrap();
        scope.acknowledge(&receipt).unwrap();
        let value = poll_fn(|cx| {
            target.register(cx);
            owner.poll(&target);
            first.as_mut().poll(cx)
        })
        .await
        .unwrap();
        assert_eq!(value, 7);
        scope.begin_shutdown();
        assert!(scope.next_receipt().await.is_none());
        assert!(scope.is_drained());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn catalog_publication_commits_probe_limit_only_after_success() {
    use crate::component::catalog::ComponentCatalog;
    use zero_config::RuntimeConfig;

    let catalog = ComponentCatalog::default();
    let owner = Arc::new(ProbeOwner::default());
    catalog.attach_probe_owner(Arc::downgrade(&owner));
    let end = || Instant::now() + std::time::Duration::from_secs(5);
    catalog
        .drive_supervised(async {
            let mut initial =
                RuntimeConfig::parse(r#"{"route":{"final":{"type":"direct"}}}"#).unwrap();
            initial.runtime.diagnostic_max_operations = Some(2);
            let mut updated = initial.clone();
            updated.runtime.diagnostic_max_operations = Some(1);
            let initial = Arc::new(initial);
            let updated = Arc::new(updated);
            catalog.start(initial.clone(), end()).await.unwrap();
            catalog.commit(&initial, || Ok(())).unwrap();

            catalog.start(updated.clone(), end()).await.unwrap();
            let attempt = catalog.prepare_commit(&updated).unwrap();
            assert_eq!(lock(&owner.admission).pending_limit, Some(1));
            assert!(attempt
                .commit(|| Err::<(), _>("publication rejected".into()))
                .is_err());
            {
                let admission = lock(&owner.admission);
                assert_eq!(admission.pending_limit, None);
                assert_eq!(admission.committed_limit, Some(2));
            }
            assert!(catalog.current(&initial).is_some());

            catalog.commit(&updated, || Ok(())).unwrap();
            assert_eq!(lock(&owner.admission).committed_limit, Some(1));
            assert!(catalog.current(&updated).is_some());
            catalog.shutdown(end()).await.unwrap();
        })
        .await;
}

#[path = "tests/fault.rs"]
mod fault;
