//! Multi-outbound fair return-round contention and 166 / 1,000 burst replays (#158).
use super::*;

#[tokio::test]
async fn multi_outbound_contention_hands_over_fair_quota_within_bounded_return_rounds_and_protects_established(
) {
    for rounds in [1usize, 3usize] {
        let policy = CarrierTotalsPolicy::new(
            NonZeroUsize::new(20).unwrap(),
            4,
            NonZeroUsize::new(rounds).unwrap(),
        )
        .unwrap();
        let totals = CarrierOriginalTotals::with_policy(policy);
        let hot = CoordinatedNode::new(
            1020 + rounds as u64,
            20,
            CarrierOwnerPolicy::standard(NonZeroUsize::new(4).unwrap(), true),
            20,
            totals.clone(),
        )
        .await;
        let cold = CoordinatedNode::new(
            1030 + rounds as u64,
            20,
            CarrierOwnerPolicy::standard(NonZeroUsize::new(4).unwrap(), true),
            20,
            totals.clone(),
        )
        .await;

        let mut hot_established = Vec::new();
        for _ in 0..4 {
            hot_established.push(hot.open().await);
        }
        let mut hot_borrowed = Vec::new();
        for _ in 0..12 {
            hot_borrowed.push(Opening(hot.role.reserve_transfer(None).unwrap()));
        }
        assert_eq!(totals.snapshot().charged, 16);

        let cold_err = cold.role.reserve_transfer(None).err().unwrap();
        assert_eq!(cold_err.reason, Reason::Capacity);
        assert_eq!(
            local_capacity_denial(&cold_err).unwrap().scope,
            CapacityDenialScope::CriticalReserve
        );
        assert_eq!(totals.budget_snapshot().contending_owners, 1);

        for (loan, peer) in &mut hot_established {
            loan.io.write_all(b"ok").await.unwrap();
            let mut buf = [0u8; 2];
            peer.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ok");
        }

        for step in 1..=rounds {
            drop(hot_borrowed.pop().unwrap());
            if step < rounds {
                hot_borrowed.push(Opening(hot.role.reserve_transfer(None).unwrap()));
                assert_eq!(
                    cold.role.reserve_transfer(None).err().unwrap().reason,
                    Reason::Capacity
                );
            }
        }

        assert!(totals.budget_snapshot().handover_credits >= 1);
        for _ in 0..8 {
            let err = hot.role.reserve_transfer(None).err().unwrap();
            assert_eq!(err.reason, Reason::Capacity);
            let denial = local_capacity_denial(&err).unwrap();
            assert_eq!(denial.scope, CapacityDenialScope::FairRebalance);
            assert_eq!(denial.fair_share, Some(8));
            assert_eq!(denial.rebalance_rounds, Some(rounds));
        }

        let mut cold_held = vec![Opening(cold.role.reserve_transfer(None).unwrap())];
        assert!(totals.budget_snapshot().total_handovers >= 1);
        assert_eq!(totals.snapshot().charged, 16);

        if rounds == 1 {
            for _ in 0..7 {
                drop(hot_borrowed.pop().unwrap());
                assert_eq!(
                    local_capacity_denial(&hot.role.reserve_transfer(None).err().unwrap())
                        .unwrap()
                        .scope,
                    CapacityDenialScope::FairRebalance
                );
                cold_held.push(Opening(cold.role.reserve_transfer(None).unwrap()));
            }
            assert_eq!(cold_held.len(), 8);
            assert_eq!(hot.owner.retained(), 8);
            assert_eq!(totals.budget_snapshot().contending_owners, 0);
        }

        drop(cold_held);
        cold.shutdown().await;
        assert_eq!(totals.budget_snapshot().contending_owners, 0);
        while hot.owner.retained() < 16 {
            hot_borrowed.push(Opening(hot.role.reserve_transfer(None).unwrap()));
        }
        assert_eq!(totals.snapshot().charged, 16);
        assert_host_conserved(&totals);

        drop(hot_borrowed);
        for (loan, peer) in hot_established {
            close(loan, peer).await;
        }
        hot.shutdown().await;
        assert_host_conserved(&totals);
        assert_eq!(totals.snapshot().charged, 0);
    }
}

#[tokio::test]
async fn replay_burst_166_and_1000_preserves_established_returns_bounded_capacity_and_recovers() {
    let policy = CarrierTotalsPolicy::new(
        NonZeroUsize::new(1024).unwrap(),
        64,
        NonZeroUsize::new(1).unwrap(),
    )
    .unwrap();
    let totals = CarrierOriginalTotals::with_policy(policy);
    let ss_hotspot = CoordinatedNode::new(
        1040,
        1024,
        CarrierOwnerPolicy::standard(NonZeroUsize::new(256).unwrap(), true),
        1024,
        totals.clone(),
    )
    .await;
    let critical = CoordinatedNode::new(
        1041,
        64,
        CarrierOwnerPolicy::critical(NonZeroUsize::new(64).unwrap()),
        64,
        totals.clone(),
    )
    .await;

    let mut baseline_held = Vec::with_capacity(227);
    for _ in 0..227 {
        baseline_held.push(Opening(ss_hotspot.role.reserve_transfer(None).unwrap()));
    }
    let mut burst_166 = Vec::with_capacity(166);
    for _ in 0..166 {
        burst_166.push(Opening(ss_hotspot.role.reserve_transfer(None).unwrap()));
    }
    assert_eq!(ss_hotspot.owner.retained(), 393);
    assert_eq!(totals.snapshot().charged, 393);
    assert_host_conserved(&totals);
    drop(burst_166);
    drop(baseline_held);
    assert_eq!(totals.snapshot().charged, 0);

    let mut established = Vec::with_capacity(32);
    for _ in 0..32 {
        established.push(ss_hotspot.open().await);
    }
    let mut admitted_burst = Vec::new();
    let mut rejected_burst = 0usize;
    for _ in 0..1000 {
        match ss_hotspot.role.reserve_transfer(None) {
            Ok(transfer) => admitted_burst.push(Opening(transfer)),
            Err(err) => {
                assert_eq!(err.reason, Reason::Capacity);
                let denial = local_capacity_denial(&err).expect("structured denial");
                assert_eq!(denial.scope, CapacityDenialScope::CriticalReserve);
                rejected_burst += 1;
            }
        }
    }
    assert_eq!(admitted_burst.len(), 960 - 32);
    assert_eq!(rejected_burst, 1000 - (960 - 32));
    assert_eq!(totals.snapshot().charged, 960);

    let probe_slot = Opening(critical.role.reserve_transfer(None).unwrap());
    assert_eq!(totals.snapshot().charged, 961);
    for (idx, (loan, peer)) in established.iter_mut().enumerate() {
        let byte = (idx as u8).wrapping_add(1);
        loan.io.write_all(&[byte]).await.unwrap();
        let mut rx = [0u8; 1];
        peer.read_exact(&mut rx).await.unwrap();
        assert_eq!(rx[0], byte);
    }
    assert_host_conserved(&totals);

    drop(probe_slot);
    drop(admitted_burst);
    for (loan, peer) in established {
        close(loan, peer).await;
    }
    assert_eq!(totals.snapshot().charged, 0);
    ss_hotspot.assert_stream_conserved();
    assert_host_conserved(&totals);

    let (mut loan, mut peer) = ss_hotspot.open().await;
    loan.io.write_all(b"recovered").await.unwrap();
    let mut rx = [0u8; 9];
    peer.read_exact(&mut rx).await.unwrap();
    assert_eq!(&rx, b"recovered");
    close(loan, peer).await;

    critical.shutdown().await;
    ss_hotspot.shutdown().await;
    assert_host_conserved(&totals);
    assert_eq!(totals.snapshot().charged, 0);
}
