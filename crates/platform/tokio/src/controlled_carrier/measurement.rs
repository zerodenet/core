//! Per-thread, opt-in admission probes for the isolated loopback regression.
use std::{cell::Cell, time::Instant};

#[derive(Default, Copy, Clone)]
pub struct Sample {
    pub transfer_rows: usize,
    pub grant_rows: usize,
    pub root_rows: usize,
    pub lock_ns: u64,
    pub cleanup_ns: u64,
}
thread_local! {
    static SAMPLE: Cell<Option<Sample>> = const { Cell::new(None) };
}
pub fn start() {
    SAMPLE.set(Some(Sample::default()));
}
pub fn take() -> Sample {
    SAMPLE.replace(None).unwrap()
}
pub fn record(f: impl FnOnce(&mut Sample)) {
    if let Some(mut sample) = SAMPLE.get() {
        f(&mut sample);
        SAMPLE.set(Some(sample));
    }
}
pub fn locked(start: Instant) {
    record(|s| s.lock_ns += start.elapsed().as_nanos() as u64);
}
