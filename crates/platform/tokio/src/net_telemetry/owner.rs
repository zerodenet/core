//! The mobile compatibility API has no owner parameter. Never guess when
//! several TUN roots are live. Actual producers always carry their own root.
use super::{FlowTiming, Ring, CAPACITY};
use std::sync::{Arc, Mutex};
use zero_traits::tun_telemetry::{TunPipelineSnapshot, TunPipelineTelemetry};
use zero_tun::packet_memory::{PacketBudgetObserver, PacketMemoryView};

struct Collector {
    counters: Arc<TunPipelineTelemetry>,
    budget: PacketBudgetObserver,
    ring: Mutex<Ring>,
}

static ACTIVE: Mutex<Vec<Arc<Collector>>> = Mutex::new(Vec::new());

pub struct Registration(Arc<Collector>);

pub fn register(view: &PacketMemoryView) -> Registration {
    let mut active = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
    let collector = active
        .iter()
        .find(|c| Arc::ptr_eq(&c.counters, view.telemetry()))
        .cloned()
        .unwrap_or_else(|| {
            Arc::new(Collector {
                counters: view.telemetry().clone(),
                budget: view.budget_observer(),
                ring: Mutex::new(Ring {
                    samples: [None; CAPACITY],
                    next: 0,
                }),
            })
        });
    active.push(collector.clone());
    Registration(collector)
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut active = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(index) = active.iter().position(|c| Arc::ptr_eq(c, &self.0)) {
            active.swap_remove(index);
            if !active.iter().any(|c| Arc::ptr_eq(c, &self.0)) {
                self.0.counters.set_enabled(false);
            }
        }
    }
}

#[derive(Clone, Default)]
pub struct Handle(Option<Arc<Collector>>);

pub fn global() -> Handle {
    let active = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
    Handle(
        active
            .first()
            .filter(|first| active.iter().all(|c| Arc::ptr_eq(c, first)))
            .cloned(),
    )
}

pub fn for_root(root: &Arc<TunPipelineTelemetry>) -> Handle {
    let active = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
    Handle(
        active
            .iter()
            .find(|c| Arc::ptr_eq(&c.counters, root))
            .cloned(),
    )
}

impl Handle {
    pub fn set_enabled(&self, enabled: bool) {
        if let Some(c) = &self.0 {
            let active = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
            if active.iter().any(|a| Arc::ptr_eq(a, c)) {
                c.counters.set_enabled(enabled);
            }
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.epoch().is_some()
    }

    pub fn snapshot(&self) -> TunPipelineSnapshot {
        self.0
            .as_ref()
            .and_then(|c| c.budget.snapshot())
            .unwrap_or_default()
    }

    pub fn recent_flows(&self) -> Vec<FlowTiming> {
        let Some(c) = &self.0 else { return Vec::new() };
        let ring = c.ring.lock().unwrap_or_else(|e| e.into_inner());
        (0..CAPACITY)
            .filter_map(|i| ring.samples[(ring.next + CAPACITY - 1 - i) % CAPACITY])
            .collect()
    }

    pub(super) fn epoch(&self) -> Option<u64> {
        self.0.as_ref()?.counters.enabled_epoch()
    }

    pub(super) fn counters(&self) -> &Arc<TunPipelineTelemetry> {
        &self.0.as_ref().expect("admitted TUN trace").counters
    }

    pub(super) fn publish(&self, epoch: u64, timing: FlowTiming) {
        let Some(c) = &self.0 else { return };
        let mut ring = c.ring.lock().unwrap_or_else(|e| e.into_inner());
        if self.epoch() == Some(epoch) {
            let index = ring.next;
            ring.samples[index] = Some(timing);
            ring.next = (index + 1) % CAPACITY;
        }
    }
}
