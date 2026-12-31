//! Regressions for rotating assigned handover recipients, dual under-share
//! contenders at soft_limit, revocation/expiry credit reclamation, and trusted
//! per-request Runtime Service critical admission (#158).
use super::*;
use zero_core::request::ServicePurpose;

#[tokio::test]
async fn intermediate_owner_cannot_starve_zero_quota_contender_across_returns() {
    // Host 20 / reserved 4 (standard_ceiling = 16) / rounds 1, soft = 256.
    // A holds 15, B holds 1, C holds 0. After C registers on saturation,
    // returning B's slot must protect the handover for C rather than letting B
    // immediately recapture while starving C at 0/64.
    let policy = CarrierTotalsPolicy::new(
        NonZeroUsize::new(20).unwrap(),
        4,
        NonZeroUsize::new(1).unwrap(),
    )
    .unwrap();
    let totals = CarrierOriginalTotals::with_policy(policy);
    let a = CoordinatedNode::new(
        1101,
        20,
        CarrierOwnerPolicy::standard(NonZeroUsize::new(256).unwrap(), true),
        20,
        totals.clone(),
    )
    .await;
    let b = CoordinatedNode::new(
        1102,
        20,
        CarrierOwnerPolicy::standard(NonZeroUsize::new(256).unwrap(), true),
        20,
        totals.clone(),
    )
    .await;
    let c = CoordinatedNode::new(
        1103,
        20,
        CarrierOwnerPolicy::standard(NonZeroUsize::new(256).unwrap(), true),
        20,
        totals.clone(),
    )
    .await;

    let mut a_held = Vec::new();
    for _ in 0..15 {
        a_held.push(Opening(a.role.reserve_transfer(None).unwrap()));
    }
    let mut b_held = vec![Opening(b.role.reserve_transfer(None).unwrap())];
    assert_eq!(totals.snapshot().charged, 16);

    // C hits saturation and enters the FIFO contender queue.
    let c_err = c.role.reserve_transfer(None).err().unwrap();
    assert_eq!(
        local_capacity_denial(&c_err).unwrap().scope,
        CapacityDenialScope::CriticalReserve
    );

    // B returns 1 slot and immediately tries to recapture before C arrives.
    // B must be blocked by FairRebalance; C must claim the slot on round 1.
    drop(b_held.pop().unwrap());
    let b_recapture = b.role.reserve_transfer(None).err().unwrap();
    assert_eq!(b_recapture.reason, Reason::Capacity);
    assert_eq!(
        local_capacity_denial(&b_recapture).unwrap().scope,
        CapacityDenialScope::FairRebalance
    );

    let mut c_held = vec![Opening(c.role.reserve_transfer(None).unwrap())];
    assert_eq!(totals.budget_snapshot().total_handovers, 1);
    assert_eq!(totals.snapshot().charged, 16);

    // Continue returning from A across 8 more rounds: B and C must alternate
    // cleanly without either starving, while A cannot recapture.
    let mut b_wins = 0usize;
    let mut c_wins = 1usize;
    for _ in 0..8 {
        drop(a_held.pop().unwrap());
        assert_eq!(
            local_capacity_denial(&a.role.reserve_transfer(None).err().unwrap())
                .unwrap()
                .scope,
            CapacityDenialScope::FairRebalance
        );
        if let Ok(slot) = b.role.reserve_transfer(None) {
            b_held.push(Opening(slot));
            b_wins += 1;
        } else if let Ok(slot) = c.role.reserve_transfer(None) {
            c_held.push(Opening(slot));
            c_wins += 1;
        } else {
            panic!("assigned handover slot must be claimable by the next contender");
        }
    }
    assert!(
        b_wins >= 4 && c_wins >= 4,
        "b_wins={b_wins}, c_wins={c_wins}"
    );
    assert_host_conserved(&totals);

    drop(c_held);
    drop(b_held);
    drop(a_held);
    c.shutdown().await;
    b.shutdown().await;
    a.shutdown().await;
    assert_host_conserved(&totals);
    assert_eq!(totals.snapshot().charged, 0);
}

#[tokio::test]
async fn dual_under_share_contenders_at_soft_limit_rotate_without_mutual_deadlock_and_reclaim_on_revoke(
) {
    // Host 1024 / 64 / 1 (standard_ceiling = 960), soft = 256, opening = 512.
    // A = 448, B = 256, C = 256 -> fair share = 320. Both B and C are below
    // fair share despite reaching soft_limit=256. Returning A1 must hand over
    // to B (never mutally deadlocking A, B, and C), then returning A2 hands
    // over to C; revoking a recipient must immediately pass its credit on.
    let policy = CarrierTotalsPolicy::new(
        NonZeroUsize::new(1024).unwrap(),
        64,
        NonZeroUsize::new(1).unwrap(),
    )
    .unwrap();
    let totals = CarrierOriginalTotals::with_policy(policy);
    let a = CoordinatedNode::new(
        1111,
        1024,
        CarrierOwnerPolicy::standard(NonZeroUsize::new(256).unwrap(), true),
        512,
        totals.clone(),
    )
    .await;
    let b = CoordinatedNode::new(
        1112,
        1024,
        CarrierOwnerPolicy::standard(NonZeroUsize::new(256).unwrap(), true),
        512,
        totals.clone(),
    )
    .await;
    let c = CoordinatedNode::new(
        1113,
        1024,
        CarrierOwnerPolicy::standard(NonZeroUsize::new(256).unwrap(), true),
        512,
        totals.clone(),
    )
    .await;

    let mut a_held = Vec::with_capacity(448);
    let mut b_held = Vec::with_capacity(256);
    let mut c_held = Vec::with_capacity(256);
    for _ in 0..448 {
        a_held.push(Opening(a.role.reserve_transfer(None).unwrap()));
    }
    for _ in 0..256 {
        b_held.push(Opening(b.role.reserve_transfer(None).unwrap()));
        c_held.push(Opening(c.role.reserve_transfer(None).unwrap()));
    }
    assert_eq!(totals.snapshot().charged, 960);

    // B then C hit saturation and register in FIFO order: [B, C].
    assert_eq!(
        local_capacity_denial(&b.role.reserve_transfer(None).err().unwrap())
            .unwrap()
            .scope,
        CapacityDenialScope::CriticalReserve
    );
    assert_eq!(
        local_capacity_denial(&c.role.reserve_transfer(None).err().unwrap())
            .unwrap()
            .scope,
        CapacityDenialScope::CriticalReserve
    );

    // Return A1 -> credit assigned to B; A and C are held back while B succeeds.
    drop(a_held.pop().unwrap());
    assert_eq!(
        local_capacity_denial(&a.role.reserve_transfer(None).err().unwrap())
            .unwrap()
            .scope,
        CapacityDenialScope::FairRebalance
    );
    assert_eq!(
        local_capacity_denial(&c.role.reserve_transfer(None).err().unwrap())
            .unwrap()
            .scope,
        CapacityDenialScope::FairRebalance
    );
    b_held.push(Opening(b.role.reserve_transfer(None).unwrap()));
    assert_eq!(b_held.len(), 257);

    // Return A2 -> credit rotates to C; A and B are held back while C succeeds.
    drop(a_held.pop().unwrap());
    assert_eq!(
        local_capacity_denial(&a.role.reserve_transfer(None).err().unwrap())
            .unwrap()
            .scope,
        CapacityDenialScope::FairRebalance
    );
    assert_eq!(
        local_capacity_denial(&b.role.reserve_transfer(None).err().unwrap())
            .unwrap()
            .scope,
        CapacityDenialScope::FairRebalance
    );
    c_held.push(Opening(c.role.reserve_transfer(None).unwrap()));
    assert_eq!(c_held.len(), 257);

    // Return A3 -> credit rotates back to B, then B revokes before claiming it:
    // B's unclaimed credit must immediately transfer to C while A stays blocked.
    drop(a_held.pop().unwrap());
    assert_eq!(totals.budget_snapshot().handover_credits, 1);
    b.owner.revoke();
    assert_eq!(totals.budget_snapshot().handover_credits, 1);
    assert_eq!(
        local_capacity_denial(&a.role.reserve_transfer(None).err().unwrap())
            .unwrap()
            .scope,
        CapacityDenialScope::FairRebalance
    );
    c_held.push(Opening(c.role.reserve_transfer(None).unwrap()));
    assert_eq!(c_held.len(), 258);

    // Return A4 while C is still contending, then let C go quiet past
    // CONTENDER_TTL (500ms): C's unclaimed credit must expire cleanly so A can
    // borrow the free slot again instead of leaving capacity permanently pinned.
    drop(a_held.pop().unwrap());
    assert_eq!(totals.budget_snapshot().handover_credits, 1);
    tokio::time::sleep(std::time::Duration::from_millis(550)).await;
    a_held.push(Opening(a.role.reserve_transfer(None).unwrap()));
    assert_eq!(totals.budget_snapshot().handover_credits, 0);
    assert_host_conserved(&totals);

    drop(b_held);
    b.shutdown().await;

    drop(c_held);
    drop(a_held);
    c.shutdown().await;
    a.shutdown().await;
    assert_host_conserved(&totals);
    assert_eq!(totals.snapshot().charged, 0);
}

#[tokio::test]
async fn trusted_runtime_service_purposes_use_critical_reserve_over_standard_outbound_without_upgrading_owner(
) {
    // Host 20 / reserved 4 (standard_ceiling = 16). Ordinary outbound A fills
    // all 16 standard slots; idle ordinary outbound B (Standard owner, NOT a
    // Critical owner) receives real `connect_carrier` calls with Runtime
    // HealthProbe, DnsQuery, and BackgroundControl.
    let policy = CarrierTotalsPolicy::new(
        NonZeroUsize::new(20).unwrap(),
        4,
        NonZeroUsize::new(1).unwrap(),
    )
    .unwrap();
    let totals = CarrierOriginalTotals::with_policy(policy);
    let busy = CoordinatedNode::new(
        1121,
        20,
        CarrierOwnerPolicy::standard(NonZeroUsize::new(256).unwrap(), true),
        20,
        totals.clone(),
    )
    .await;
    let standard = CoordinatedNode::new(
        1122,
        20,
        CarrierOwnerPolicy::standard(NonZeroUsize::new(256).unwrap(), true),
        20,
        totals.clone(),
    )
    .await;
    let capped = CoordinatedNode::new(
        1123,
        1,
        CarrierOwnerPolicy::standard(NonZeroUsize::new(1).unwrap(), false),
        1,
        totals.clone(),
    )
    .await;

    let mut busy_held = Vec::with_capacity(16);
    for _ in 0..16 {
        busy_held.push(Opening(busy.role.reserve_transfer(None).unwrap()));
    }
    assert_eq!(totals.snapshot().charged, 16);

    // Ordinary request on `standard` is still blocked by CriticalReserve (owner
    // was NOT upgraded to Critical).
    assert_eq!(
        local_capacity_denial(&standard.role.reserve_transfer(None).err().unwrap())
            .unwrap()
            .scope,
        CapacityDenialScope::CriticalReserve
    );
    // Component-origin Service request is also non-privileged.
    let comp_err = standard
        .role
        .connect_carrier(standard.request(), standard.service())
        .await
        .err()
        .unwrap();
    assert_eq!(
        local_capacity_denial(&comp_err).unwrap().scope,
        CapacityDenialScope::CriticalReserve
    );

    // Trusted Runtime critical service calls succeed through the real
    // `connect_carrier` path on the Standard outbound and transfer real bytes.
    let mut critical_loans = Vec::new();
    for purpose in [
        ServicePurpose::HealthProbe,
        ServicePurpose::DnsQuery,
        ServicePurpose::BackgroundControl,
    ] {
        let (mut loan, mut peer) = standard.open_runtime_service(purpose).await.unwrap();
        loan.io.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        critical_loans.push((loan, peer));
    }
    assert_eq!(totals.snapshot().charged, 19);
    assert_eq!(totals.budget_snapshot().standard_charged, 16);
    assert_host_conserved(&totals);

    // Explicit local hard cap (N=1) still holds even for Runtime HealthProbe:
    // first call uses the 20th Host slot, second call hits LocalHardLimit.
    let capped_first = capped
        .open_runtime_service(ServicePurpose::HealthProbe)
        .await
        .unwrap();
    assert_eq!(totals.snapshot().charged, 20);
    let capped_second = capped
        .open_runtime_service(ServicePurpose::HealthProbe)
        .await
        .err()
        .unwrap();
    assert_eq!(
        local_capacity_denial(&capped_second).unwrap().scope,
        CapacityDenialScope::LocalHardLimit
    );

    // Host hard cap (20/20) still holds for another critical Service call on `standard`.
    let overflow = standard
        .open_runtime_service(ServicePurpose::HealthProbe)
        .await
        .err()
        .unwrap();
    assert_eq!(
        local_capacity_denial(&overflow).unwrap().scope,
        CapacityDenialScope::HostHardLimit
    );

    close(capped_first.0, capped_first.1).await;
    for (loan, peer) in critical_loans {
        close(loan, peer).await;
    }
    drop(busy_held);
    capped.shutdown().await;
    standard.shutdown().await;
    busy.shutdown().await;
    assert_host_conserved(&totals);
    assert_eq!(totals.snapshot().charged, 0);
}
