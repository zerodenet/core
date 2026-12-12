use super::*;
use zero_tun::packet_memory::PacketReturnTotals;

// These tests exercise the compatibility lookup as well as explicit selection.
static TEST: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn timing_ring_observes_real_scope_toggle_and_eviction() {
    let _serial = TEST.lock().await;
    let root = Arc::new(PacketReturnTotals::default());
    let grant = root.native_grant(128).unwrap();
    let _registration = register(&grant.memory_view().unwrap());
    let telemetry = global();
    assert!(!telemetry.is_enabled());
    scope(telemetry.clone(), || unreachable!(), async { bind_flow(1) }).await;
    assert!(recent_flows().is_empty());
    telemetry.set_enabled(true);
    scope(telemetry.clone(), || 2, async {
        bind_flow(2);
        telemetry.set_enabled(false);
        telemetry.set_enabled(true);
    })
    .await;
    assert!(recent_flows().is_empty());
    for id in 1..=CAPACITY as u64 + 1 {
        scope(telemetry.clone(), || 3, async {
            bind_flow(id);
            drop(stage(Stage::Dial));
            first_response();
            first_response();
        })
        .await;
    }
    telemetry.set_enabled(false);
    let samples = recent_flows();
    assert_eq!(samples.len(), CAPACITY);
    assert_eq!(samples.last().unwrap().flow_id, 2);
    assert_eq!(samples[0].flow_id, CAPACITY as u64 + 1);
    assert_eq!(samples[0].network_generation, 3);
    assert!(samples[0].dial_ns.is_some() && samples[0].first_response_ns.is_some());
    assert!(samples[0].tls_ns.is_none());
}

#[tokio::test]
async fn separate_roots_do_not_inherit_flows_switches_or_parallel_handshakes() {
    let _serial = TEST.lock().await;
    let a = Arc::new(PacketReturnTotals::default());
    let b = Arc::new(PacketReturnTotals::default());
    let ga = a.native_grant(128).unwrap();
    let gb = b.native_grant(128).unwrap();
    let first = register(&ga.memory_view().unwrap());
    let old = global();
    old.set_enabled(true);
    a.telemetry().record_tun_rx(91);
    tokio::join!(
        scope(old.clone(), || 7, async {
            bind_flow(41);
            tokio::task::yield_now().await;
            record_rustls_handshake(true);
            drop(dns_family_wait());
        }),
        async {
            record_rustls_handshake(false);
            drop(dns_family_wait());
        }
    );
    assert_eq!(old.snapshot().tls_handshakes, 1);
    assert_eq!(old.snapshot().tls_resumed_handshakes, 1);
    assert_eq!(old.snapshot().dns_family_wait_cancelled, 1);
    assert_eq!(recent_flows()[0].flow_id, 41);
    let second = register(&gb.memory_view().unwrap());
    assert!(!global().is_enabled());
    assert!(recent_flows().is_empty());
    assert_eq!(for_root(a.telemetry()).snapshot().tun_rx_bytes, 91);
    assert!(!for_root(b.telemetry()).is_enabled());
    scope(old.clone(), || 8, async {
        bind_flow(42);
        drop(first);
        global().set_enabled(true);
        record_rustls_handshake(false);
        first_response();
        global().set_enabled(false);
    })
    .await;
    assert_eq!(old.recent_flows().len(), 1);
    old.set_enabled(true);
    assert!(!old.is_enabled());
    let current = global();
    assert!(!current.is_enabled());
    assert_eq!(current.snapshot().tun_rx_bytes, 0);
    assert_eq!(current.snapshot().tls_handshakes, 0);
    assert!(current.recent_flows().is_empty());
    current.set_enabled(true);
    a.telemetry().record_tun_rx(99);
    b.telemetry().record_tun_rx(5);
    assert_eq!(current.snapshot().tun_rx_bytes, 5);
    drop(second);
    assert!(!global().is_enabled());
}

#[tokio::test]
async fn live_credit_gauges_follow_disabled_returns_and_policy_changes() {
    let _serial = TEST.lock().await;
    let root = Arc::new(PacketReturnTotals::default());
    let grant = root.native_grant(128).unwrap();
    let view = grant.memory_view().unwrap();
    let _registration = register(&view);
    let owner = global();
    owner.set_enabled(true);
    assert_eq!(
        owner.snapshot().credit_tx_limit_frames,
        view.transmit().limit.frames as u64
    );
    let baseline = owner.snapshot();
    let packet = view.transmit_packet(128, 0, 0).unwrap();
    let held = owner.snapshot();
    assert_eq!(
        held.credit_tx_occupied_frames,
        baseline.credit_tx_occupied_frames + 1
    );
    assert_eq!(
        held.credit_tx_occupied_bytes,
        baseline.credit_tx_occupied_bytes + 128
    );
    assert_eq!(
        held.credit_meta_occupied_allocs,
        view.driver_metadata().occupied.allocations() as u64
    );
    owner.set_enabled(false);
    drop(packet);
    root.install_transmit(32, 262144).unwrap();
    owner.set_enabled(true);
    let after = owner.snapshot();
    assert_eq!(
        after.credit_tx_occupied_frames,
        baseline.credit_tx_occupied_frames
    );
    assert_eq!(
        after.credit_tx_occupied_bytes,
        baseline.credit_tx_occupied_bytes
    );
    assert_eq!(
        after.credit_meta_occupied_allocs,
        baseline.credit_meta_occupied_allocs
    );
    assert_eq!(after.credit_tx_limit_frames, 32);
    assert_eq!(after.credit_tx_limit_bytes, 262144);
    assert_eq!(
        after.credit_meta_limit_allocs,
        view.driver_metadata().limit.allocations() as u64
    );
    assert_eq!(after.credit_return_count, 0);
    drop(view.transmit_packet(128, 0, 0).unwrap());
    assert_eq!(owner.snapshot().credit_return_count, 1);
}
