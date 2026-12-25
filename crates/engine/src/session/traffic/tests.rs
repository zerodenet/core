use super::{ThroughputSnapshot, TrafficSampler};

#[test]
fn rates_use_elapsed_milliseconds_and_reuse_the_last_complete_window() {
    let sampler = TrafficSampler::new(10_000);
    for (now, up, down, up_bps, down_bps) in [
        (10_999, 900, 400, 0, 0),
        (11_000, 1000, 500, 1000, 500),
        (11_999, 1500, 700, 1000, 500),
        (13_500, 4001, 6500, 1200, 2400),
        (14_500, 4001, 6500, 0, 0),
    ] {
        assert_eq!(
            sampler.snapshot(now, up, down),
            ThroughputSnapshot { up_bps, down_bps },
            "at {now} ms"
        );
    }
}
