use super::*;

fn capture(cpu: Option<(u64, u64)>) -> Capture {
    Capture {
        cpu,
        memory: None,
        filesystem: None,
        process: None,
    }
}

fn interface(index: u32, rx: u64, tx: u64) -> InterfaceStatistics {
    InterfaceStatistics {
        name: "test-example".into(),
        display_name: None,
        index,
        accounting_basis: "fixture",
        rx_bytes: rx,
        tx_bytes: tx,
        rx_packets: 0,
        tx_packets: 0,
        rx_dropped_packets: None,
        tx_dropped_packets: None,
        rx_errors: None,
        tx_errors: None,
    }
}

#[test]
fn device_load_uses_one_window_and_rebaselines_after_failure_or_replacement() {
    let now = Instant::now();
    let mut baseline = Baseline::default();
    let mut sample = |seconds, cpu, interfaces| {
        baseline.snapshot(
            "fixture",
            1,
            now + Duration::from_secs(seconds),
            Duration::from_secs(30),
            capture(cpu),
            interfaces,
        )
    };
    let first = sample(0, Some((0, 10)), Some(vec![interface(1, 5, 20)]));
    assert_eq!(first.cpu_percent, None);
    assert_eq!(first.window_ms, None);
    let valid = sample(5, Some((20, 50)), Some(vec![interface(1, 55, 20)]));
    assert_eq!(valid.window_ms, Some(5000));
    assert_eq!(valid.cpu_percent, Some(50.0));
    let nic = &valid.network.unwrap()[0];
    assert_eq!(nic.rx_bytes_per_second, Some(10.0));
    assert_eq!(nic.tx_bytes_per_second, Some(0.0));
    let replaced = sample(10, Some((30, 70)), Some(vec![interface(2, 105, 50)]));
    assert_eq!(replaced.network.unwrap()[0].rx_bytes_per_second, None);
    let failed = sample(15, None, None);
    assert_eq!(failed.network, None);
    let recovered = sample(20, Some((50, 120)), Some(vec![interface(2, 205, 100)]));
    assert_eq!(recovered.cpu_percent, None);
    assert_eq!(recovered.network.unwrap()[0].rx_bytes_per_second, None);
    let gap = sample(130, Some((80, 200)), Some(vec![interface(2, 250, 160)]));
    assert_eq!(gap.window_ms, None);
    assert_eq!(gap.network.unwrap()[0].rx_bytes_per_second, None);
}

#[test]
fn device_load_distinguishes_sub_byte_per_second_from_idle() {
    assert_eq!(rate(10, 11, Duration::from_secs(4)), Some(0.25));
    assert_eq!(rate(10, 9, Duration::from_secs(4)), None);
}

#[test]
fn device_load_preserves_the_baseline_across_interval_changes() {
    let now = Instant::now();
    let mut baseline = Baseline::default();
    let mut sample = |seconds, interval, total, rx| {
        baseline.snapshot(
            "fixture",
            1,
            now + Duration::from_secs(seconds),
            Duration::from_secs(interval),
            capture(Some((0, total))),
            Some(vec![interface(1, rx, 0)]),
        )
    };
    sample(0, 30, 1, 0);
    let longer = sample(300, 300, 301, 300);
    assert_eq!(longer.window_ms, Some(300_000));
    assert_eq!(longer.cpu_percent, Some(100.0));
    assert_eq!(longer.network.unwrap()[0].rx_bytes_per_second, Some(1.0));
    let shorter = sample(400, 1, 401, 400);
    assert_eq!(shorter.window_ms, Some(100_000));
    assert_eq!(sample(404, 1, 405, 404).window_ms, None);
}
