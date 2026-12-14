use std::time::{Duration, Instant};

use super::CubicState;

const MSS: u32 = 1400;

#[test]
fn cubic_applies_beta_0_7_and_fast_convergence_on_loss() {
    let mut cubic = CubicState::new();
    let initial_cwnd = 100 * MSS;

    // First congestion event: beta = 0.7 -> ssthresh = 70 MSS, w_max = 100 MSS.
    let (ssthresh1, recovery_cwnd1) = cubic.on_congestion_event(initial_cwnd, MSS);
    assert_eq!(ssthresh1, 70 * MSS);
    assert_eq!(recovery_cwnd1, 73 * MSS);

    // Second congestion event before reaching prior peak (at 80 MSS < 100 MSS):
    // RFC 9438 §4.7 fast convergence scales w_max down to 80 * 0.85 = 68 MSS.
    let (ssthresh2, _) = cubic.on_congestion_event(80 * MSS, MSS);
    assert_eq!(ssthresh2, 56 * MSS);
    assert!(
        (cubic.w_max - 68.0).abs() < 1e-6,
        "fast convergence expected w_max=68, got {}",
        cubic.w_max
    );
}

#[test]
fn cubic_convex_probing_outpaces_reno_over_sustained_rtts() {
    let mut cubic = CubicState::new();
    let rtt = Duration::from_millis(50);
    let t0 = Instant::now();

    // Simulate loss from 200 MSS: CUBIC drops to 140 MSS (beta = 0.7), K = cbrt(60 / 0.4) ~= 5.31s.
    let (ssthresh, _) = cubic.on_congestion_event(200 * MSS, MSS);
    let mut cubic_cwnd = ssthresh;
    // Compare against even an optimistic Reno starting from the same 140 MSS floor.
    let mut reno_cwnd = ssthresh;

    // Advance 14 seconds (280 RTTs at 50ms) so t >> K and CUBIC enters convex probing.
    for step in 0..280_u32 {
        let now = t0 + rtt * step;
        let acks_in_rtt = (cubic_cwnd / MSS).max(1);
        for _ in 0..acks_in_rtt {
            cubic_cwnd = cubic.on_ack(cubic_cwnd, ssthresh, MSS, MSS, Some(rtt), now);
        }
        reno_cwnd += MSS;
    }

    assert!(
        cubic_cwnd > reno_cwnd,
        "CUBIC ({cubic_cwnd}) must outpace Reno ({reno_cwnd}) after crossing W_max into convex probing"
    );
}

#[test]
fn cubic_timeout_resets_cwnd_to_one_mss_and_preserves_beta_ssthresh() {
    let mut cubic = CubicState::new();
    let (ssthresh, cwnd) = cubic.on_timeout(40 * MSS, MSS);
    assert_eq!(cwnd, MSS);
    assert_eq!(ssthresh, 28 * MSS);
    assert!(cubic.epoch_start.is_none());
    assert_eq!(cubic.w_max, 0.0);
}

#[test]
fn application_limited_time_does_not_grow_the_congestion_window() {
    let mut cubic = CubicState::new();
    let start = Instant::now();
    let rtt = Duration::from_millis(50);
    let threshold = 100 * MSS;
    let cwnd = cubic.on_ack(threshold, threshold, MSS, MSS, Some(rtt), start);
    let mut active = cubic.clone();

    let paused = start + rtt / 2;
    let resumed = paused + Duration::from_secs(60);
    cubic.observe_flight(
        &zero_traits::tun_telemetry::TunPipelineTelemetry::new(),
        0,
        cwnd,
        u32::MAX,
        paused,
    );
    assert_eq!(
        cubic.on_ack(cwnd, threshold, MSS, MSS, Some(rtt), resumed),
        cwnd,
        "application-limited ACKs do not grow cwnd"
    );
    cubic.observe_flight(
        &zero_traits::tun_telemetry::TunPipelineTelemetry::new(),
        cwnd,
        cwnd,
        u32::MAX,
        resumed,
    );

    assert_eq!(
        cubic.on_ack(cwnd, threshold, MSS, MSS, Some(rtt), resumed + rtt / 2),
        active.on_ack(cwnd, threshold, MSS, MSS, Some(rtt), start + rtt)
    );
}
