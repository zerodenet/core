use super::*;
#[tokio::test]
async fn n1_sequential_rejections_stay_paid_backpressure_before_accept_and_preserve_every_original()
{
    timeout(Duration::from_secs(5), async {
        let root = packet_root(metadata_limit(&[1, 2, 4]));
        let view = root.driver_metadata_view();
        let mut scope = TaskScope::new(tokio::runtime::Handle::current(), NonZeroUsize::MIN);
        let faults = AcceptedTaskFailures::prepare(instance(), &scope.registrar(), &view).unwrap();
        let mut owner = listener(&scope);
        // A real global original Root cannot silently select unpaid history.
        let originals = CarrierOriginalTotals::new(NonZeroUsize::new(2).unwrap());
        let denied = owner
            .bind_original_totals(instance(), &scope.registrar(), &originals)
            .unwrap_err();
        assert_eq!(denied.delivery, DeliveryState::NotSubmitted);
        owner.bind_task_failure_receiver(&faults).unwrap();
        owner
            .bind_original_totals(instance(), &scope.registrar(), &originals)
            .unwrap();
        let receiver = owner.accepted_task_receiver().unwrap();
        assert!(receiver.task_failures().unwrap().same_receiver(&faults));
        let mut io = owner.bind_listener("127.0.0.1:0".parse().unwrap()).unwrap();
        let mut originals_received = Vec::new();
        for _ in 0..4 {
            let actual = reject(&mut scope, &mut owner, &mut io).await;
            originals_received.push(actual);
            let report = owner.take_accepted_report();
            assert!(
                report.failed_tasks.is_empty(),
                "no unbounded shadow report Vec"
            );
            assert_eq!(owner.accepted_evidence().unwrap().retained, 0);
            assert_eq!(
                originals.snapshot().charged,
                1,
                "only real listener remains"
            );
        }
        assert_eq!(faults.len(), 4);
        let before = view.snapshot();
        let next = rejected(io.accept_owned().await);
        assert_eq!(
            (next.reason, next.delivery),
            (Reason::Capacity, DeliveryState::NotSubmitted)
        );
        assert_eq!(owner.accepted_evidence().unwrap().retained, 0);
        assert_eq!(originals.snapshot().charged, 1);
        assert_eq!(view.snapshot(), before);
        // This is the actual ordinary Source admission wait, not a retry loop
        // spinning on the still-ready Carrier N book. No native is acquired.
        pending(io.accept_owned_wait()).await;
        assert_eq!(view.snapshot(), before);
        for (retained, received) in faults.iter().zip(&originals_received) {
            assert_eq!(retained.id(), received.id());
            assert!(retained.matches_joined(received));
        }
        // Full metadata never creates a shutdown allocation dependency.
        drop(io);
        assert!(owner.wait_closed(deadline()).await.unwrap().is_complete());
        assert!(scope.shutdown(deadline()).await.is_complete());
        assert_eq!(
            originals.snapshot().charged,
            0,
            "same original listener and Scope truly retired"
        );
        let cursor = faults.iter();
        let delivery = faults.iter().next().unwrap();
        drop(originals_received); // no old raw Scope result escapes this actual receiver
        drop(receiver);
        drop(owner);
        drop(faults);
        assert_eq!(view.snapshot().occupied, before.occupied);
        drop(cursor);
        assert_eq!(
            view.snapshot().occupied,
            before.occupied,
            "sealed delivery still owns same Book"
        );
        assert!(delivery.result().is_err());
        drop(delivery);
        assert_eq!(
            view.snapshot().occupied,
            zero_traits::packet_metadata::PacketMetadataCounter::owned_layout()
        );
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn n1_successful_callers_reuse_the_actual_prepaid_fault_cell_without_new_allocations() {
    timeout(Duration::from_secs(5), async {
        let root = packet_root(metadata_limit(&[1]));
        let view = root.driver_metadata_view();
        let mut scope = TaskScope::new(tokio::runtime::Handle::current(), NonZeroUsize::MIN);
        let faults = AcceptedTaskFailures::prepare(instance(), &scope.registrar(), &view).unwrap();
        let mut owner = listener(&scope);
        owner.bind_task_failure_receiver(&faults).unwrap();
        let mut io = owner.bind_listener("127.0.0.1:0".parse().unwrap()).unwrap();
        let receiver = owner.accepted_task_receiver().unwrap();
        let original = view.snapshot();
        for _ in 0..12 {
            let (mut peer, accepted) = connection(&mut io).await;
            let claim = accepted.claim();
            let (id, _) = accepted
                .spawn_handler_bound(TaskClass::Auxiliary, |mut actual, _| async move {
                    actual.read_u8().await.map_err(|source| {
                        ChannelError::new(Stage::Receive, Reason::Io, Impact::Session)
                            .with_source(source)
                    })?;
                    Ok(())
                })
                .unwrap();
            peer.write_u8(1).await.unwrap();
            assert_eq!(scope.next_exit().await.unwrap().id, id);
            assert!(receiver.observe_joined(id).unwrap().result().is_ok());
            assert!(owner
                .close_accepted_graph(&claim, deadline())
                .await
                .unwrap()
                .unwrap()
                .matches(&claim));
            assert!(owner.take_accepted_report().failed_tasks.is_empty());
            assert_eq!(view.snapshot(), original);
            assert!(faults.is_empty());
        }
        drop(io);
        assert!(owner.wait_closed(deadline()).await.unwrap().is_complete());
        assert!(scope.shutdown(deadline()).await.is_complete());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn success_registration_and_observer_keep_old_header_ticket_until_actual_originals_drop() {
    let root = packet_root(metadata_limit(&[1]));
    let view = root.driver_metadata_view();
    let mut scope = TaskScope::new(tokio::runtime::Handle::current(), NonZeroUsize::MIN);
    let faults = AcceptedTaskFailures::prepare(instance(), &scope.registrar(), &view).unwrap();
    let mut reserved = faults.reserve().unwrap();
    reserved.begin_registration();
    let (_, witness) = scope
        .registrar()
        .spawn_tracked(TaskClass::Auxiliary, async { Ok(()) })
        .unwrap();
    let registration = reserved.registered(&witness).unwrap();
    scope.next_exit().await.unwrap();
    let joined = witness.wait().await;
    registration.receive(&joined).unwrap();
    let observer = registration.clone();
    let occupied = view.snapshot();
    assert!(
        faults.reserve().is_err(),
        "live original header holders cannot reuse this ticket"
    );
    assert_eq!(view.snapshot(), occupied);
    drop(joined);
    drop(witness);
    drop(registration);
    assert!(
        faults.reserve().is_err(),
        "actual observer still pins original headers and their ticket"
    );
    assert_eq!(view.snapshot(), occupied);
    drop(observer);
    let reused = faults.reserve().unwrap();
    assert_eq!(
        view.snapshot(),
        occupied,
        "real header destruction permits the same prepaid promise"
    );
    drop(reused);
    assert!(scope.shutdown(deadline()).await.is_complete());
    drop(faults);
    assert_eq!(
        view.snapshot().occupied,
        zero_traits::packet_metadata::PacketMetadataCounter::owned_layout()
    );
}

#[tokio::test]
async fn handed_off_failures_reclaim_budget_and_unblock_waiting_and_sibling_listeners() {
    timeout(Duration::from_secs(10), async {
        // Global metadata budget shared by two listeners, sized tightly enough
        // that Listener A holding 4 retained failures starves Listener B until
        // Listener A hands off and reclaims its settled failures.
        let one_listener = metadata_limit(&[1, 2, 4]);
        let two_books = one_listener
            .checked_add(PacketMetadataArc::<Original>::layout().unwrap())
            .unwrap()
            .checked_add(liability::HeaderLiability::layout().unwrap())
            .unwrap()
            .checked_add(PacketMetadataLayout::array::<rows::Cell>(1).unwrap())
            .unwrap();
        let root = packet_root(two_books);
        let view = root.driver_metadata_view();

        let mut scope_a = TaskScope::new(tokio::runtime::Handle::current(), NonZeroUsize::MIN);
        let faults_a =
            AcceptedTaskFailures::prepare(instance(), &scope_a.registrar(), &view).unwrap();
        faults_a.set_retained_failure_limit(1);
        let mut owner_a = listener(&scope_a);
        owner_a.bind_task_failure_receiver(&faults_a).unwrap();
        let mut io_a = owner_a
            .bind_listener("127.0.0.1:0".parse().unwrap())
            .unwrap();
        let receiver_a = owner_a.accepted_task_receiver().unwrap();

        let mut scope_b = TaskScope::new(tokio::runtime::Handle::current(), NonZeroUsize::MIN);
        let faults_b =
            AcceptedTaskFailures::prepare(instance(), &scope_b.registrar(), &view).unwrap();
        faults_b.set_retained_failure_limit(1);
        let mut owner_b = listener(&scope_b);
        owner_b.bind_task_failure_receiver(&faults_b).unwrap();
        let mut io_b = owner_b
            .bind_listener("127.0.0.1:0".parse().unwrap())
            .unwrap();

        // Fill Listener A with 4 un-handed-off failures; do not hand off yet.
        let mut closed_claims = Vec::new();
        for _ in 0..4 {
            let (mut peer, accepted) = connection(&mut io_a).await;
            let claim = accepted.claim();
            let (id, witness) = accepted
                .spawn_handler_bound(TaskClass::Auxiliary, |mut original, _| async move {
                    let mut byte = [0];
                    let source = original.read_exact(&mut byte).await.unwrap_err();
                    Err(
                        ChannelError::new(Stage::Receive, Reason::Io, Impact::Session)
                            .with_source(source),
                    )
                })
                .unwrap();
            peer.shutdown().await.unwrap();
            assert_eq!(scope_a.next_exit().await.unwrap().id, id);
            let joined = witness.wait().await;
            assert!(joined.result().is_err());
            assert!(receiver_a.observe_joined(id).is_some());
            drop((joined, witness));
            let closed = owner_a
                .close_accepted_graph(&claim, deadline())
                .await
                .unwrap()
                .unwrap();
            drop(peer);
            closed_claims.push((claim, closed));
        }

        assert_eq!(faults_a.stats().retained_failures, 4);
        assert_eq!(faults_a.stats().unhanded_off_failures, 4);
        assert_eq!(faults_a.stats().handed_off_failures, 0);

        // Listener A is now out of metadata budget; accept_owned_wait blocks and
        // accurately reports `capacity_waiting == true`.
        let addr_a = io_a.local_addr().unwrap();
        let mut wait_a = Box::pin(io_a.accept_owned_wait());
        poll_fn(|cx| {
            assert!(wait_a.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        let cap_health = receiver_a.capacity_health().unwrap();
        assert!(cap_health.capacity_waiting);
        assert!(cap_health.capacity_wait_count >= 1);

        // Cancelling and re-polling the same source cannot pay a new admission.
        drop(wait_a);
        assert_eq!(receiver_a.capacity_health().unwrap(), cap_health);
        let mut wait_a = Box::pin(io_a.accept_owned_wait());
        poll_fn(|cx| {
            assert!(wait_a.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(receiver_a.capacity_health().unwrap(), cap_health);

        // Now explicitly hand off all 4 confirmed-closed failures on Listener A.
        let mut handed_off = 0usize;
        for (claim, closed) in closed_claims {
            handed_off += receiver_a
                .handoff_closed_failures(&claim, &closed, deadline())
                .await
                .unwrap();
            drop((claim, closed));
        }
        assert_eq!(handed_off, 4);
        receiver_a.reap_task_failures();

        let stats_after = faults_a.stats();
        assert_eq!(stats_after.total_handed_off_failures, 4);
        assert!(
            stats_after.total_reclaimed_failures >= 2,
            "expected reclaimed failures after handoff, got {stats_after:?}"
        );
        assert!(
            stats_after.retained_failures <= 2,
            "expected bounded retained failures, got {stats_after:?}"
        );

        // Listener A's waiting accept_owned_wait unblocks automatically and accepts a real peer!
        let (client_a, accepted_a) = tokio::join!(TcpStream::connect(addr_a), wait_a);
        let client_a = client_a.unwrap();
        let (accepted_a, _) = accepted_a.unwrap();
        assert!(!receiver_a.capacity_health().unwrap().capacity_waiting);
        let claim_a = accepted_a.claim();
        drop(accepted_a);
        drop(client_a);
        let _ = owner_a.close_accepted_graph(&claim_a, deadline()).await;
        drop(claim_a);

        // Sibling Listener B can also accept cleanly using the shared global metadata budget.
        let (client_b, accepted_b) = connection(&mut io_b).await;
        let claim_b = accepted_b.claim();
        drop((accepted_b, client_b));
        let _ = owner_b.close_accepted_graph(&claim_b, deadline()).await;
        drop(claim_b);

        // Sustain 30 more consecutive failures with handoff on Listener A without exhausting budget.
        for _ in 0..30 {
            let (mut peer, accepted) = connection(&mut io_a).await;
            let claim = accepted.claim();
            let (id, witness) = accepted
                .spawn_handler_bound(TaskClass::Auxiliary, |mut original, _| async move {
                    let mut byte = [0];
                    let source = original.read_exact(&mut byte).await.unwrap_err();
                    Err(
                        ChannelError::new(Stage::Receive, Reason::Io, Impact::Session)
                            .with_source(source),
                    )
                })
                .unwrap();
            peer.shutdown().await.unwrap();
            assert_eq!(scope_a.next_exit().await.unwrap().id, id);
            let joined = witness.wait().await;
            assert!(receiver_a.observe_joined(id).is_some());
            drop((joined, witness));
            let closed = owner_a
                .close_accepted_graph(&claim, deadline())
                .await
                .unwrap()
                .unwrap();
            receiver_a
                .handoff_closed_failures(&claim, &closed, deadline())
                .await
                .unwrap();
            drop((claim, closed, peer));
            receiver_a.reap_task_failures();
        }
        let final_stats = faults_a.stats();
        assert!(final_stats.total_received_failures >= 34);
        assert!(final_stats.total_reclaimed_failures >= 30);
        assert!(final_stats.retained_failures <= 2);

        drop((io_a, io_b));
        assert!(owner_a.wait_closed(deadline()).await.unwrap().is_complete());
        assert!(owner_b.wait_closed(deadline()).await.unwrap().is_complete());
        assert!(scope_a.shutdown(deadline()).await.is_complete());
        assert!(scope_b.shutdown(deadline()).await.is_complete());
        drop((receiver_a, owner_a, owner_b, faults_a, faults_b));
        assert_eq!(
            view.snapshot().occupied,
            zero_traits::packet_metadata::PacketMetadataCounter::owned_layout()
        );
    })
    .await
    .unwrap();
}
