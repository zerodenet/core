//! Regressions for ineligible FIFO head-of-line contenders (#158):
//! when a contending outbound hits its local hard limit or opening-burst cap
//! (either via subsequent critical work or after receiving a standard handover
//! slot), it must immediately yield head-of-line priority to eligible cold
//! siblings behind it without waiting for CONTENDER_TTL, while remaining able
//! to contend again once local headroom returns.
use super::*;
use zero_core::request::ServicePurpose;

async fn roundtrip_close(node: &CoordinatedNode, payload: &[u8]) {
    let mut loan = node
        .role
        .connect_carrier(node.request(), node.service())
        .await
        .expect("eligible cold sibling must be admitted over real TCP")
        .io;
    let mut peer = node.listener.accept().await.unwrap().0;
    loan.io.write_all(payload).await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    peer.read_exact(&mut buf).await.unwrap();
    assert_eq!(buf.as_slice(), payload);
    peer.write_all(payload).await.unwrap();
    let mut echo = vec![0u8; payload.len()];
    loan.io.read_exact(&mut echo).await.unwrap();
    assert_eq!(echo.as_slice(), payload);
    close(loan, peer).await;
}

#[tokio::test]
async fn default_tier_opening_full_head_after_critical_dns_opening_yields_to_cold_sibling() {
    // Default 1024/64/1 tier, opening=256, soft_limit=256 borrowable.
    // A holds 705 published real TCP streams, C holds 255 standard openings,
    // B holds 0 (charged=960). C then B register on saturation. C then takes
    // 1 Runtime DnsQuery opening (via real OpenContext classification), hitting
    // opening=256 (charged=961). A closes 257 streams one by one; after the
    // first brings charged back to 960, each round C probes (OpeningBurst) and
    // B must succeed over real TCP across all 256 rounds (never FairRebalance).
    let policy = CarrierTotalsPolicy::new(
        NonZeroUsize::new(1024).unwrap(),
        64,
        NonZeroUsize::new(1).unwrap(),
    )
    .unwrap();
    let totals = CarrierOriginalTotals::with_policy(policy);
    let a = CoordinatedNode::new(
        1301,
        1024,
        CarrierOwnerPolicy::standard(NonZeroUsize::new(256).unwrap(), true),
        256,
        totals.clone(),
    )
    .await;
    let b = CoordinatedNode::new(
        1302,
        1024,
        CarrierOwnerPolicy::standard(NonZeroUsize::new(256).unwrap(), true),
        256,
        totals.clone(),
    )
    .await;
    let c = CoordinatedNode::new(
        1303,
        1024,
        CarrierOwnerPolicy::standard(NonZeroUsize::new(256).unwrap(), true),
        256,
        totals.clone(),
    )
    .await;

    let mut a_streams = Vec::with_capacity(705);
    for _ in 0..705 {
        a_streams.push(a.open().await);
    }
    let mut c_openings = Vec::with_capacity(256);
    for _ in 0..255 {
        c_openings.push(Opening(c.role.reserve_transfer(None).unwrap()));
    }
    assert_eq!(totals.snapshot().charged, 960);

    // Register C first, then B while saturated.
    let c_sat = c
        .role
        .connect_carrier(c.request(), c.service())
        .await
        .err()
        .unwrap();
    assert_eq!(
        local_capacity_denial(&c_sat).unwrap().scope,
        CapacityDenialScope::CriticalReserve
    );
    let b_sat = b
        .role
        .connect_carrier(b.request(), b.service())
        .await
        .err()
        .unwrap();
    assert_eq!(
        local_capacity_denial(&b_sat).unwrap().scope,
        CapacityDenialScope::CriticalReserve
    );

    // C acquires its 256th opening using a real Runtime DnsQuery OpenContext.
    let dns_class = crate::component::background::stateless::admission::admission_class_for_context(
        &c.runtime_service(ServicePurpose::DnsQuery),
    );
    c_openings.push(Opening(
        c.role.reserve_transfer_with_class(None, dns_class).unwrap(),
    ));
    assert_eq!(totals.snapshot().charged, 961);

    // First close brings charged back to 960.
    let (loan, peer) = a_streams.pop().unwrap();
    close(loan, peer).await;
    assert_eq!(totals.snapshot().charged, 960);

    // Next 256 closes: C hits OpeningBurst, B must succeed 256/256 over real TCP.
    let mut b_ok = 0usize;
    for _ in 0..256 {
        let (loan, peer) = a_streams.pop().unwrap();
        close(loan, peer).await;

        let c_err = c
            .role
            .connect_carrier(c.request(), c.service())
            .await
            .err()
            .unwrap();
        assert_eq!(
            local_capacity_denial(&c_err).unwrap().scope,
            CapacityDenialScope::OpeningBurst
        );

        roundtrip_close(&b, b"b").await;
        b_ok += 1;
    }
    assert_eq!(b_ok, 256);
    assert_host_conserved(&totals);

    // Release one opening on C so C is locally eligible again: B currently
    // holds head-of-line priority for the remaining standard headroom, so C
    // re-registers cleanly via FairRebalance, B takes one turn to rotate, and
    // C then transmits over real TCP.
    drop(c_openings.pop().unwrap());
    let c_reenter = c
        .role
        .connect_carrier(c.request(), c.service())
        .await
        .err()
        .unwrap();
    assert_eq!(
        local_capacity_denial(&c_reenter).unwrap().scope,
        CapacityDenialScope::FairRebalance
    );
    roundtrip_close(&b, b"b_rot").await;
    roundtrip_close(&c, b"c").await;

    drop(c_openings);
    for (loan, peer) in a_streams {
        close(loan, peer).await;
    }
    c.shutdown().await;
    b.shutdown().await;
    a.shutdown().await;
    assert_host_conserved(&totals);
    assert_eq!(totals.snapshot().charged, 0);
}

#[tokio::test]
async fn explicit_local_hard_limit_head_filled_by_critical_dns_yields_to_cold_sibling_over_real_tcp(
) {
    // All real TCP, Host 20/4/1, 6 owners each with explicit hard limit=4 and
    // opening=4. Four owners hold 4 each (charged=16). C then B register on
    // saturation. C establishes and holds 4 real Runtime DnsQuery TCP streams
    // (charged=20, C at explicit LocalHardLimit=4). Four owners return 14
    // streams (4+4+4+2); on returns 5..=14 C hits LocalHardLimit and B must
    // pass 10/10 immediately without waiting for CONTENDER_TTL.
    let policy = CarrierTotalsPolicy::new(
        NonZeroUsize::new(20).unwrap(),
        4,
        NonZeroUsize::new(1).unwrap(),
    )
    .unwrap();
    let totals = CarrierOriginalTotals::with_policy(policy);
    let mut nodes = Vec::with_capacity(6);
    for idx in 0..6u64 {
        nodes.push(
            CoordinatedNode::new(
                1310 + idx,
                4,
                CarrierOwnerPolicy::standard(NonZeroUsize::new(4).unwrap(), false),
                4,
                totals.clone(),
            )
            .await,
        );
    }

    let mut held: Vec<Vec<(StreamLoan, tokio::net::TcpStream)>> =
        (0..4).map(|_| Vec::new()).collect();
    for idx in 0..4 {
        for _ in 0..4 {
            held[idx].push(nodes[idx].open().await);
        }
    }
    assert_eq!(totals.snapshot().charged, 16);

    // C (idx 4) registers first, then B (idx 5).
    for idx in [4usize, 5usize] {
        let err = nodes[idx]
            .role
            .connect_carrier(nodes[idx].request(), nodes[idx].service())
            .await
            .err()
            .unwrap();
        assert_eq!(
            local_capacity_denial(&err).unwrap().scope,
            CapacityDenialScope::CriticalReserve
        );
    }

    // C establishes 4 real Runtime DnsQuery TCP streams, hitting its hard cap 4.
    let mut c_dns = Vec::with_capacity(4);
    for _ in 0..4 {
        c_dns.push(
            nodes[4]
                .open_runtime_service(ServicePurpose::DnsQuery)
                .await
                .unwrap(),
        );
    }
    assert_eq!(totals.snapshot().charged, 20);

    // Four owners return 14 streams (4+4+4+2).
    let mut returns = 0usize;
    let mut b_ok = 0usize;
    for (idx, count) in [(0usize, 4usize), (1, 4), (2, 4), (3, 2)] {
        for _ in 0..count {
            let (loan, peer) = held[idx].pop().unwrap();
            close(loan, peer).await;
            returns += 1;

            let c_err = nodes[4]
                .role
                .connect_carrier(nodes[4].request(), nodes[4].service())
                .await
                .err()
                .unwrap();
            assert_eq!(
                local_capacity_denial(&c_err).unwrap().scope,
                CapacityDenialScope::LocalHardLimit
            );

            if returns >= 5 {
                roundtrip_close(&nodes[5], b"b").await;
                b_ok += 1;
            }
        }
    }
    assert_eq!(b_ok, 10);
    assert_host_conserved(&totals);

    // All 4 critical DNS streams on C stayed alive throughout.
    for (loan, peer) in &mut c_dns {
        loan.io.write_all(b"dns").await.unwrap();
        let mut buf = [0u8; 3];
        peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"dns");
    }

    for (loan, peer) in c_dns {
        close(loan, peer).await;
    }
    for group in held {
        for (loan, peer) in group {
            close(loan, peer).await;
        }
    }
    for node in nodes {
        node.shutdown().await;
    }
    assert_host_conserved(&totals);
    assert_eq!(totals.snapshot().charged, 0);
}

#[tokio::test]
async fn standard_handover_filling_opening_cap_without_critical_yields_to_cold_sibling() {
    // Host 20/4/1, opening=1, no critical traffic.
    // A holds 16 real TCP streams; C then B register on saturation.
    // A returns 1 -> C receives and holds 1 standard Opening (hitting opening=1).
    // A returns 1 -> B connects over real TCP and closes.
    // A returns 5 more -> each round C probes (OpeningBurst), and B must
    // succeed 5/5 over real TCP without being blocked by C.
    let policy = CarrierTotalsPolicy::new(
        NonZeroUsize::new(20).unwrap(),
        4,
        NonZeroUsize::new(1).unwrap(),
    )
    .unwrap();
    let totals = CarrierOriginalTotals::with_policy(policy);
    let a = CoordinatedNode::new(
        1321,
        20,
        CarrierOwnerPolicy::standard(NonZeroUsize::new(256).unwrap(), true),
        20,
        totals.clone(),
    )
    .await;
    let b = CoordinatedNode::new(
        1322,
        20,
        CarrierOwnerPolicy::standard(NonZeroUsize::new(256).unwrap(), true),
        1,
        totals.clone(),
    )
    .await;
    let c = CoordinatedNode::new(
        1323,
        20,
        CarrierOwnerPolicy::standard(NonZeroUsize::new(256).unwrap(), true),
        1,
        totals.clone(),
    )
    .await;

    let mut a_streams = Vec::with_capacity(16);
    for _ in 0..16 {
        a_streams.push(a.open().await);
    }
    assert_eq!(totals.snapshot().charged, 16);

    // Register C then B on saturation.
    for node in [&c, &b] {
        let err = node
            .role
            .connect_carrier(node.request(), node.service())
            .await
            .err()
            .unwrap();
        assert_eq!(
            local_capacity_denial(&err).unwrap().scope,
            CapacityDenialScope::CriticalReserve
        );
    }

    // Return 1: C claims and keeps 1 standard Opening (opening == max_opening == 1).
    let (loan, peer) = a_streams.pop().unwrap();
    close(loan, peer).await;
    let c_opening = Opening(c.role.reserve_transfer(None).unwrap());
    assert_eq!(totals.snapshot().charged, 16);

    // Return 1: B connects over real TCP and closes cleanly.
    let (loan, peer) = a_streams.pop().unwrap();
    close(loan, peer).await;
    roundtrip_close(&b, b"b0").await;

    // Return 5 more: C hits OpeningBurst each round; B succeeds 5/5.
    let mut b_ok = 0usize;
    for _ in 0..5 {
        let (loan, peer) = a_streams.pop().unwrap();
        close(loan, peer).await;

        let c_err = c
            .role
            .connect_carrier(c.request(), c.service())
            .await
            .err()
            .unwrap();
        assert_eq!(
            local_capacity_denial(&c_err).unwrap().scope,
            CapacityDenialScope::OpeningBurst
        );

        roundtrip_close(&b, b"b").await;
        b_ok += 1;
    }
    assert_eq!(b_ok, 5);
    assert_host_conserved(&totals);

    // Once C releases its opening, C is eligible again and completes real TCP.
    drop(c_opening);
    roundtrip_close(&c, b"c").await;

    for (loan, peer) in a_streams {
        close(loan, peer).await;
    }
    c.shutdown().await;
    b.shutdown().await;
    a.shutdown().await;
    assert_host_conserved(&totals);
    assert_eq!(totals.snapshot().charged, 0);
}
