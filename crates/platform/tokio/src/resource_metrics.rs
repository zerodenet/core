//! Passive, Host-local accounting. The index only owns scalar samples, never a
//! component, its resources, a registration witness, or a callback into them.
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, Weak,
    },
    time::{Duration, Instant},
};
use zero_core::component::ComponentInstanceId;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    HostCarrier,
    Stream,
    DnsQuery,
    DnsBlocking,
    DohDriverTask,
    DnsQueryScope,
    DnsBlockingScope,
    DohDriverScope,
    DohDriver,
    Inbound,
    Task,
    Control,
}

#[derive(Debug, Clone, Copy)]
pub enum Rejection {
    Capacity,
    LocalGrant,
    Stopped,
    WaitTimeout,
}

pub const UPPER_US: [u64; 7] = [1, 10, 100, 1_000, 10_000, 100_000, 1_000_000];
pub type Histogram = [u64; 8];
fn record(buckets: &mut Histogram, elapsed: Duration) {
    let index = UPPER_US.partition_point(|&max| elapsed > Duration::from_micros(max));
    buckets[index] = buckets[index].saturating_add(1);
}

#[derive(Debug, Clone, Copy)]
pub struct Sample {
    pub owner: u64,
    pub kind: Kind,
    pub instance: Option<ComponentInstanceId>,
    pub limit: usize,
    pub current: usize,
    pub peak: usize,
    pub rejections: [u64; 4],
    pub last_rejected_by: Option<ComponentInstanceId>,
    pub phases: Option<[usize; 4]>,
    pub admission: Option<Histogram>,
    pub native_close: Histogram,
    pub caller_ack: Histogram,
    pub retired: bool,
}

/// One registration per physical budget, not per borrower. Cloning a recorder
/// does not keep the Host alive. No read or reset authority crosses this edge.
#[derive(Debug, Default, Clone)]
pub struct Recorder(Weak<Mutex<Index>>);

#[derive(Debug, Default)]
pub struct Registry(Arc<Mutex<Index>>);
#[derive(Debug, Default)]
struct Index {
    next: u64,
    host: Option<u64>,
    last_denied: Arc<AtomicU64>,
    live: BTreeMap<u64, Arc<Mutex<Sample>>>,
    recent: VecDeque<Sample>,
}
const HISTORY: usize = 8;

impl Registry {
    pub fn recorder(&self) -> Recorder {
        Recorder(Arc::downgrade(&self.0))
    }

    /// A size hint for prepaying a single bounded pass. Registration may race
    /// the hint; read never exceeds the caller's actual reservation.
    pub fn len_hint(&self) -> usize {
        let index = self.0.lock().unwrap();
        index.live.len() + index.recent.len()
    }

    /// Always prioritize the Host and most recent live refusing owner.
    /// No external callback or allocation while holding the index lock.
    pub fn snapshot(&self, limit: usize) -> std::io::Result<(Vec<Sample>, bool)> {
        let mut rows = Vec::new();
        rows.try_reserve_exact(limit)
            .map_err(std::io::Error::other)?;
        let index = self.0.lock().unwrap();
        let refused = index.last_denied.load(Ordering::Relaxed);
        let host = index.host.unwrap_or(0);
        let first = [host, if refused == host { 0 } else { refused }];
        let priority = first.iter().filter_map(|id| index.live.get(id));
        let others = index
            .live
            .iter()
            .filter_map(|(id, row)| (!first.contains(id)).then_some(row));
        for row in priority.chain(others).take(limit) {
            rows.push(*row.lock().unwrap());
        }
        for &row in index.recent.iter().take(limit.saturating_sub(rows.len())) {
            rows.push(row);
        }
        Ok((rows, index.live.len() + index.recent.len() > limit))
    }
}

impl Recorder {
    pub fn register(
        &self,
        kind: Kind,
        instance: Option<ComponentInstanceId>,
        limit: usize,
    ) -> Meter {
        let Some(index) = self.0.upgrade() else {
            return Meter::default();
        };
        let mut index = index.lock().unwrap();
        let Some(owner) = index.next.checked_add(1) else {
            return Meter::default();
        };
        index.next = owner;
        let sample = Arc::new(Mutex::new(Sample {
            owner,
            kind,
            instance,
            limit,
            current: 0,
            peak: 0,
            rejections: [0; 4],
            last_rejected_by: None,
            phases: (kind == Kind::Stream).then_some([0; 4]),
            admission: None,
            native_close: [0; 8],
            caller_ack: [0; 8],
            retired: false,
        }));
        index.live.insert(owner, sample.clone());
        if kind == Kind::HostCarrier {
            index.host = Some(owner);
        }
        Meter(Some(Arc::new(Registration {
            index: self.0.clone(),
            owner,
            sample,
            last_denied: index.last_denied.clone(),
        })))
    }
}

#[derive(Debug)]
struct Registration {
    last_denied: Arc<AtomicU64>,
    index: Weak<Mutex<Index>>,
    owner: u64,
    sample: Arc<Mutex<Sample>>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let Some(index) = self.index.upgrade() else {
            return;
        };
        let mut index = index.lock().unwrap();
        index.live.remove(&self.owner);
        let mut last = *self.sample.lock().unwrap();
        // Dropping a writer never creates a positive return receipt.
        last.retired = true;
        if index.recent.len() == HISTORY {
            index.recent.pop_back();
        }
        index.recent.push_front(last);
    }
}

/// Update only under the existing owner's serialization at a successful
/// ownership change or the exact refusing branch. This never grants capacity.
#[derive(Clone, Debug, Default)]
pub struct Meter(Option<Arc<Registration>>);

impl Meter {
    pub fn start(&self) -> Option<Instant> {
        self.0.as_ref().map(|_| Instant::now())
    }

    pub fn reject(&self, reason: Rejection, by: Option<ComponentInstanceId>) {
        if let Some(entry) = &self.0 {
            let mut sample = entry.sample.lock().unwrap();
            let count = &mut sample.rejections[reason as usize];
            *count = count.saturating_add(1);
            sample.last_rejected_by = by.or(sample.instance);
            entry.last_denied.store(entry.owner, Ordering::Relaxed);
        }
    }

    pub fn set(&self, current: usize, admitted: Option<Instant>) {
        if let Some(entry) = &self.0 {
            let mut sample = entry.sample.lock().unwrap();
            sample.current = current;
            sample.peak = current.max(sample.peak);
            if let Some(start) = admitted {
                record(sample.admission.get_or_insert_default(), start.elapsed());
            }
        }
    }

    pub fn stream(
        &self,
        phases: [usize; 4],
        admitted: Option<Instant>,
        native_close: Option<Duration>,
        caller_ack: Option<Duration>,
    ) {
        if let Some(entry) = &self.0 {
            let mut sample = entry.sample.lock().unwrap();
            sample.phases = Some(phases);
            sample.current = phases.iter().sum();
            sample.peak = sample.current.max(sample.peak);
            if let Some(start) = admitted {
                record(sample.admission.get_or_insert_default(), start.elapsed());
            }
            if let Some(elapsed) = native_close {
                record(&mut sample.native_close, elapsed);
            }
            if let Some(elapsed) = caller_ack {
                record(&mut sample.caller_ack, elapsed);
            }
        }
    }
}
