//! Opt-in timings for the actual TUN TCP caller. No endpoint or payload data
//! enters the fixed-capacity ring. A slot is published once, on first response
//! or when an unsuccessful flow leaves its original caller.
use std::{cell::RefCell, future::Future, sync::Arc, time::Instant};

use zero_traits::tun_telemetry;
pub use zero_traits::tun_telemetry::{TunPipelineSnapshot, TunPipelineTelemetry};
mod owner;
pub use owner::{for_root, global, register, Handle};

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

pub fn recent_flows() -> Vec<FlowTiming> {
    global().recent_flows()
}

struct Trace {
    owner: Handle,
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
        self.owner.publish(self.epoch, self.timing);
    }
}

impl Drop for Trace {
    fn drop(&mut self) {
        self.publish();
    }
}

tokio::task_local! {
    static ORCHESTRATION: Arc<tun_telemetry::TunPipelineTelemetry>;
    static TRACE: RefCell<Trace>;
}

pub async fn drive<F: Future>(
    owner: Arc<tun_telemetry::TunPipelineTelemetry>,
    work: F,
) -> F::Output {
    ORCHESTRATION.scope(owner, work).await
}

pub fn quota_timer_wake() {
    let _ = ORCHESTRATION.try_with(|owner| owner.record_quota_driver_timer_wake());
}

pub fn statistics_timer_wake() {
    let _ = ORCHESTRATION.try_with(|owner| owner.record_statistics_sampler_timer_wake());
}

pub async fn scope<F: Future>(
    owner: Handle,
    network_generation: impl FnOnce() -> u64,
    work: F,
) -> F::Output {
    let Some(epoch) = owner.epoch() else {
        return work.await;
    };
    TRACE
        .scope(
            RefCell::new(Trace {
                owner,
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
    TRACE
        .try_with(|trace| {
            let trace = trace.borrow();
            trace.owner.epoch() == Some(trace.epoch)
        })
        .unwrap_or(false)
}

pub fn record_rustls_handshake(resumed: bool) {
    let _ = TRACE.try_with(|trace| {
        let trace = trace.borrow();
        if trace.owner.epoch() == Some(trace.epoch) {
            trace.owner.counters().record_rustls_handshake(resumed);
        }
    });
}

pub fn dns_family_wait() -> tun_telemetry::DnsFamilyWait {
    tun_telemetry::DnsFamilyWait::new(
        TRACE
            .try_with(|trace| {
                let trace = trace.borrow();
                (Arc::clone(trace.owner.counters()), trace.epoch)
            })
            .ok(),
    )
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
    let started = is_tracing().then(Instant::now);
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
