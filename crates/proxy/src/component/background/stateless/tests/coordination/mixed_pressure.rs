//! Regressions for mixed critical + standard contention under both ordering
//! timings (critical established before registration vs. after returns) and at
//! the default 1024/64/1 tier (#158).
use super::*;
use zero_core::request::ServicePurpose;

#[tokio::test]
async fn mixed_critical_before_and_after_returns_preserves_fair_head_order_over_real_tcp() {
    for critical_before_register in [true, false] {
        // Host 20 / reserved 4 (standard_ceiling = 16) / rounds 1.
        // Standard A=14, B=1, D=1, C=0; C then B register on saturation;
        // A returns 5 while D holds 4 Runtime DnsQuery connections (established
        // either before registration or after A's returns). Live standard
        // headroom is only 1 slot (charged = 15). Across 64 rounds where B
        // always bids before C and the winner transfers real TCP bytes and
        // closes with a real receipt, B and C must alternate 32:32 (never 64:0).
        let policy = CarrierTotalsPolicy::new(
            NonZeroUsize::new(20).unwrap(),
            4,
            NonZeroUsize::new(1).unwrap(),
        )
        .unwrap();
        let totals = CarrierOriginalTotals::with_policy(policy);
        let a = CoordinatedNode::new(
            1201,
            20,
            CarrierOwnerPolicy::standard(NonZeroUsize::new(256).unwrap(), true),
            20,
            totals.clone(),
        )
        .await;
        let b = CoordinatedNode::new(
            1202,
            20,
            CarrierOwnerPolicy::standard(NonZeroUsize::new(256).unwrap(), true),
            20,
            totals.clone(),
        )
        .await;
        let c = CoordinatedNode::new(
            1203,
            20,
            CarrierOwnerPolicy::standard(NonZeroUsize::new(256).unwrap(), true),
            20,
            totals.clone(),
        )
        .await;
        let d = CoordinatedNode::new(
            1204,
            20,
            CarrierOwnerPolicy::standard(NonZeroUsize::new(256).unwrap(), true),
            20,
            totals.clone(),
        )
        .await;

        let mut a_held = Vec::new();
        for _ in 0..14 {
            a_held.push(Opening(a.role.reserve_transfer(None).unwrap()));
        }
        let b_held = vec![Opening(b.role.reserve_transfer(None).unwrap())];
        let d_std_held = vec![Opening(d.role.reserve_transfer(None).unwrap())];
        assert_eq!(totals.snapshot().charged, 16);

        let mut d_dns = Vec::new();
        if critical_before_register {
            for _ in 0..4 {
                d_dns.push(
                    d.open_runtime_service(ServicePurpose::DnsQuery)
                        .await
                        .unwrap(),
                );
            }
            assert_eq!(totals.snapshot().charged, 20);
        }

        // C registers first, then B registers while saturated -> queue [C, B].
        assert_eq!(
            c.role.reserve_transfer(None).err().unwrap().reason,
            Reason::Capacity
        );
        assert_eq!(
            b.role.reserve_transfer(None).err().unwrap().reason,
            Reason::Capacity
        );

        // A returns 5 slots.
        for _ in 0..5 {
            drop(a_held.pop().unwrap());
        }

        if !critical_before_register {
            for _ in 0..4 {
                d_dns.push(
                    d.open_runtime_service(ServicePurpose::DnsQuery)
                        .await
                        .unwrap(),
                );
            }
        }

        assert_eq!(totals.snapshot().charged, 15);
        assert_eq!(
            totals.budget_snapshot().handover_credits,
            1,
            "redeemable handover credits must match live free standard capacity (1), not 5"
        );

        let mut b_wins = 0usize;
        let mut c_wins = 0usize;
        for _ in 0..64 {
            if let Ok(loan) = b.role.connect_carrier(b.request(), b.service()).await {
                let mut loan = loan.io;
                let mut peer = b.listener.accept().await.unwrap().0;
                loan.io.write_all(b"b").await.unwrap();
                let mut byte = [0u8; 1];
                peer.read_exact(&mut byte).await.unwrap();
                assert_eq!(&byte, b"b");
                close(loan, peer).await;
                b_wins += 1;
            } else if let Ok(loan) = c.role.connect_carrier(c.request(), c.service()).await {
                let mut loan = loan.io;
                let mut peer = c.listener.accept().await.unwrap().0;
                loan.io.write_all(b"c").await.unwrap();
                let mut byte = [0u8; 1];
                peer.read_exact(&mut byte).await.unwrap();
                assert_eq!(&byte, b"c");
                close(loan, peer).await;
                c_wins += 1;
            } else {
                panic!("either head recipient C or rotated recipient B must claim the live slot");
            }
        }
        assert_eq!(
            (b_wins, c_wins),
            (32, 32),
            "critical_before_register={critical_before_register} must alternate 32:32"
        );
        assert_eq!(totals.budget_snapshot().total_handovers, 64);

        // Verify all 4 critical Runtime DnsQuery streams stayed live throughout.
        for (loan, peer) in &mut d_dns {
            loan.io.write_all(b"dns").await.unwrap();
            let mut buf = [0u8; 3];
            peer.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"dns");
        }
        assert_host_conserved(&totals);

        for (loan, peer) in d_dns {
            close(loan, peer).await;
        }
        drop(d_std_held);
        drop(b_held);
        drop(a_held);
        d.shutdown().await;
        c.shutdown().await;
        b.shutdown().await;
        a.shutdown().await;
        assert_host_conserved(&totals);
        assert_eq!(totals.snapshot().charged, 0);
    }
}

#[tokio::test]
async fn mixed_critical_and_opening_contention_prevents_starvation_at_default_1024_tier() {
    // Default 1024/64/1 tier, opening=256, 16 standard owners:
    // 238 + 237*3 + B(1) + C(0) + 10*1 = 960 standard + 64 Runtime DnsQuery = 1024.
    // C then B register on saturation, first heavy owner returns 65 -> charged=959
    // (1 live free standard slot). Across 256 rounds where B bids before C and
    // the winner releases immediately, B and C must alternate 128:128 (never 256:0).
    let policy = CarrierTotalsPolicy::new(
        NonZeroUsize::new(1024).unwrap(),
        64,
        NonZeroUsize::new(1).unwrap(),
    )
    .unwrap();
    let totals = CarrierOriginalTotals::with_policy(policy);
    let mut nodes = Vec::with_capacity(16);
    for idx in 0..16u64 {
        nodes.push(
            CoordinatedNode::new(
                1220 + idx,
                1024,
                CarrierOwnerPolicy::standard(NonZeroUsize::new(256).unwrap(), true),
                256,
                totals.clone(),
            )
            .await,
        );
    }
    let mut held: Vec<Vec<Opening>> = (0..16).map(|_| Vec::new()).collect();
    let counts = [238usize, 237, 237, 237, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1];
    for (idx, &count) in counts.iter().enumerate() {
        for _ in 0..count {
            held[idx].push(Opening(nodes[idx].role.reserve_transfer(None).unwrap()));
        }
    }
    assert_eq!(totals.snapshot().charged, 960);

    // 64 critical Runtime DnsQuery originals on owner 15 (using the 64 critical reserve).
    let mut dns_held = Vec::with_capacity(64);
    for _ in 0..64 {
        dns_held.push(Opening(
            nodes[15]
                .role
                .reserve_transfer_with_class(
                    None,
                    zero_platform_tokio::controlled_carrier::CarrierAdmissionClass::Critical,
                )
                .unwrap(),
        ));
    }
    assert_eq!(totals.snapshot().charged, 1024);

    // C (idx 5) registers first, then B (idx 4).
    assert_eq!(
        nodes[5].role.reserve_transfer(None).err().unwrap().reason,
        Reason::Capacity
    );
    assert_eq!(
        nodes[4].role.reserve_transfer(None).err().unwrap().reason,
        Reason::Capacity
    );

    // First heavy owner returns 65 -> charged=959, live free_standard=1.
    for _ in 0..65 {
        drop(held[0].pop().unwrap());
    }
    assert_eq!(totals.snapshot().charged, 959);
    assert_eq!(totals.budget_snapshot().handover_credits, 1);

    let mut b_wins = 0usize;
    let mut c_wins = 0usize;
    for _ in 0..256 {
        if let Ok(t) = nodes[4].role.reserve_transfer(None) {
            drop(Opening(t));
            b_wins += 1;
        } else if let Ok(t) = nodes[5].role.reserve_transfer(None) {
            drop(Opening(t));
            c_wins += 1;
        } else {
            panic!("head recipient must be able to claim the live standard slot");
        }
    }
    assert_eq!((b_wins, c_wins), (128, 128));
    assert_eq!(totals.budget_snapshot().total_handovers, 256);
    assert_host_conserved(&totals);

    drop(dns_held);
    drop(held);
    for node in nodes {
        node.shutdown().await;
    }
    assert_host_conserved(&totals);
    assert_eq!(totals.snapshot().charged, 0);
}
