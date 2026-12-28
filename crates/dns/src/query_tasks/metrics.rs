//! Shared permits and per-Scope records have distinct return fences.
use super::*;
use zero_core::component::ComponentInstanceId;
use zero_platform_tokio::resource_metrics::{Kind, Meter, Recorder, Rejection};

#[derive(Debug)]
pub(super) struct Lane {
    permits: Arc<Semaphore>,
    limit: usize,
    meter: OnceLock<Meter>,
    // The semaphore has only synchronous try_acquire callers. Serialize the
    // permit edge and sample together so racing returns cannot inflate peak.
    edge: Mutex<()>,
}

impl Lane {
    pub(super) fn new(limit: NonZeroUsize) -> Arc<Self> {
        Arc::new(Self {
            permits: Arc::new(Semaphore::new(limit.get())),
            limit: limit.get(),
            meter: OnceLock::new(),
            edge: Mutex::new(()),
        })
    }

    fn bind(&self, recorder: &Recorder, kind: Kind) {
        self.meter
            .get_or_init(|| recorder.register(kind, None, self.limit));
    }

    pub(super) fn acquire(
        self: &Arc<Self>,
        by: Option<ComponentInstanceId>,
        message: &'static str,
    ) -> io::Result<Permit> {
        let admitted = self.meter.get().and_then(Meter::start);
        let _guard = self.edge.lock().unwrap();
        let permit = self.permits.clone().try_acquire_owned().map_err(|_| {
            if let Some(meter) = self.meter.get() {
                meter.reject(Rejection::Capacity, by);
            }
            io::Error::new(io::ErrorKind::WouldBlock, message)
        })?;
        if let Some(meter) = self.meter.get() {
            meter.set(self.limit - self.permits.available_permits(), admitted);
        }
        Ok(Permit {
            lane: self.clone(),
            permit: Some(permit),
        })
    }

    pub(super) fn available_permits(&self) -> usize {
        self.permits.available_permits()
    }
}

pub(super) struct Permit {
    lane: Arc<Lane>,
    permit: Option<OwnedSemaphorePermit>,
}

impl Drop for Permit {
    fn drop(&mut self) {
        let _guard = self.lane.edge.lock().unwrap();
        drop(self.permit.take());
        if let Some(meter) = self.lane.meter.get() {
            meter.set(
                self.lane.limit - self.lane.permits.available_permits(),
                None,
            );
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct ScopeMetrics {
    #[cfg(feature = "doh")]
    recorder: Recorder,
    pub(super) instance: Option<ComponentInstanceId>,
    local: [Meter; 3],
}

impl OwnedDnsQueryTasks {
    pub fn new_observed_critical_with_budget(
        registrar: &TaskRegistrar,
        max_queries: NonZeroUsize,
        budget: OwnedDnsQueryBudget,
        recorder: Recorder,
        instance: ComponentInstanceId,
    ) -> Self {
        budget.query.bind(&recorder, Kind::DnsQuery);
        budget.blocking.bind(&recorder, Kind::DnsBlocking);
        #[cfg(feature = "doh")]
        budget.driver.bind(&recorder, Kind::DohDriverTask);
        let register = |kind| recorder.register(kind, Some(instance), max_queries.get());
        let metrics = ScopeMetrics {
            instance: Some(instance),
            local: [
                register(Kind::DnsQueryScope),
                register(Kind::DnsBlockingScope),
                #[cfg(feature = "doh")]
                register(Kind::DohDriverScope),
                #[cfg(not(feature = "doh"))]
                Meter::default(),
            ],
            #[cfg(feature = "doh")]
            recorder,
        };
        Self::with_budget(registrar, max_queries, TaskClass::Critical, budget, metrics)
    }

    #[cfg(feature = "doh")]
    pub(crate) fn driver_meter(&self, limit: usize) -> Meter {
        self.0
            .metrics
            .recorder
            .register(Kind::DohDriver, self.0.metrics.instance, limit)
    }
}

impl State {
    pub(super) fn insert_record(
        &mut self,
        shared: &Shared,
        record: Arc<Record>,
        message: &'static str,
    ) -> io::Result<()> {
        let idx = record.kind as usize;
        let meter = &shared.metrics.local[idx];
        if self.counts[idx] >= shared.limit.get() {
            meter.reject(Rejection::Capacity, None);
            return Err(io::Error::new(io::ErrorKind::WouldBlock, message));
        }
        self.records.try_reserve(1).map_err(io::Error::other)?;
        self.records.push(record);
        self.counts[idx] += 1;
        meter.set(self.counts[idx], None);
        Ok(())
    }

    pub(super) fn remove_record(&mut self, shared: &Shared, index: usize) -> Arc<Record> {
        let record = self.records.remove(index);
        let idx = record.kind as usize;
        self.counts[idx] -= 1;
        shared.metrics.local[idx].set(self.counts[idx], None);
        record
    }
}
