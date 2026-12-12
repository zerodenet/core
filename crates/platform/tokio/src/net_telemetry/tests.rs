use super::*;

#[tokio::test]
async fn timing_ring_observes_real_scope_toggle_and_eviction() {
    let telemetry = tun_telemetry::global();
    assert!(!telemetry.is_enabled());
    scope(|| unreachable!(), async { bind_flow(1) }).await;
    assert!(recent_flows().is_empty());
    telemetry.set_enabled(true);
    scope(|| 2, async {
        bind_flow(2);
        telemetry.set_enabled(false);
        telemetry.set_enabled(true);
    })
    .await;
    assert!(recent_flows().is_empty());
    for id in 1..=CAPACITY as u64 + 1 {
        scope(|| 3, async {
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
