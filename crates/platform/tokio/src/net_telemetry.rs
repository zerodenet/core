//! Opt-in timings for the actual TUN TCP caller. No endpoint or payload data
//! enters the fixed-capacity ring. A slot is published once, on first response
//! or when an unsuccessful flow leaves its original caller.
use std::{cell::RefCell, future::Future, sync::Mutex, time::Instant};

use zero_traits::tun_telemetry;

const CAPACITY: usize = 128;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, Default)]
pub struct FlowTiming {
    pub flow_id: u64,
    pub network_generation: u64,
    pub dns_ns: Option<u64>,
    pub dial_ns: Option<u64>,
    pub tls_ns: Option<u64>,
    pub sniff_ns: Option<u64>,
    pub first_response_ns: Option<u64>,
}

struct Ring {
    samples: [Option<FlowTiming>; CAPACITY],
    next: usize,
}

static RING: Mutex<Ring> = Mutex::new(Ring {
    samples: [None; CAPACITY],
    next: 0,
});

pub fn recent_flows() -> Vec<FlowTiming> {
    let ring = RING.lock().unwrap_or_else(|e| e.into_inner());
    (0..CAPACITY)
        .filter_map(|i| ring.samples[(ring.next + CAPACITY - 1 - i) % CAPACITY])
        .collect()
}

struct Trace {
    epoch: u64,
    started: Instant,
    timing: FlowTiming,
    published: bool,
}

impl Trace {
    fn publish(&mut self) {
        if self.published || self.timing.flow_id == 0 {
            return;
        }
        self.published = true;
        let mut ring = RING.lock().unwrap_or_else(|e| e.into_inner());
        if tun_telemetry::global().enabled_epoch() != Some(self.epoch) {
            return;
        }
        let index = ring.next;
        ring.samples[index] = Some(self.timing);
        ring.next = (index + 1) % CAPACITY;
    }
}

impl Drop for Trace {
    fn drop(&mut self) {
        self.publish();
    }
}

tokio::task_local! {
    static TRACE: RefCell<Trace>;
}

pub async fn scope<F: Future>(network_generation: impl FnOnce() -> u64, work: F) -> F::Output {
    let Some(epoch) = tun_telemetry::global().enabled_epoch() else {
        return work.await;
    };
    TRACE
        .scope(
            RefCell::new(Trace {
                epoch,
                started: Instant::now(),
                timing: FlowTiming {
                    network_generation: network_generation(),
                    ..FlowTiming::default()
                },
                published: false,
            }),
            work,
        )
        .await
}

pub fn bind_flow(id: u64) {
    let _ = TRACE.try_with(|trace| trace.borrow_mut().timing.flow_id = id);
}

pub fn is_tracing() -> bool {
    tun_telemetry::global().is_enabled() && TRACE.try_with(|_| ()).is_ok()
}

pub fn first_response() {
    let _ = TRACE.try_with(|trace| {
        let mut trace = trace.borrow_mut();
        if !trace.published {
            trace.timing.first_response_ns = Some(elapsed_ns(trace.started));
            trace.publish();
        }
    });
}

#[derive(Clone, Copy)]
pub enum Stage {
    Dns,
    Dial,
    Tls,
    Sniff,
}

pub struct StageTimer(Option<Instant>, Stage);

#[inline]
pub fn stage(stage: Stage) -> StageTimer {
    let started = tun_telemetry::global()
        .is_enabled()
        .then(|| TRACE.try_with(|_| Instant::now()).ok())
        .flatten();
    StageTimer(started, stage)
}

impl Drop for StageTimer {
    fn drop(&mut self) {
        let Some(started) = self.0 else { return };
        let _ = TRACE.try_with(|trace| {
            let mut trace = trace.borrow_mut();
            let timing = match self.1 {
                Stage::Dns => &mut trace.timing.dns_ns,
                Stage::Dial => &mut trace.timing.dial_ns,
                Stage::Tls => &mut trace.timing.tls_ns,
                Stage::Sniff => &mut trace.timing.sniff_ns,
            };
            *timing = Some(timing.unwrap_or(0).saturating_add(elapsed_ns(started)));
        });
    }
}

fn elapsed_ns(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX)
}
