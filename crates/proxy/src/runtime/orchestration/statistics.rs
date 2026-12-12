//! One retained blocking Scope; the orchestration loop polls the sampler inline.
//! Cancelling a poll or shutdown waiter retains the original native join.
mod device_load;

use std::{
    io,
    num::NonZeroUsize,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use zero_platform_tokio::contract::{
    scope::{TaskClass, TaskJoinWitness, TaskRegistrationBudget, TaskScope},
    ChannelError,
};

const TICK_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Default)]
pub(in crate::runtime) struct Sampler {
    task_budget: Arc<TaskRegistrationBudget>,
    state: tokio::sync::Mutex<Option<State>>,
    failure: Mutex<Option<Arc<ChannelError>>>,
    changed: tokio::sync::Notify,
    stopping: AtomicBool,
}
impl std::fmt::Debug for Sampler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sampler").finish_non_exhaustive()
    }
}
struct State {
    engine: zero_engine::Engine,
    scope: TaskScope,
    next_sample: Option<tokio::time::Instant>,
    seconds: u64,
    endpoint_offset: Arc<AtomicUsize>,
    device_baseline: Arc<Mutex<device_load::Baseline>>,
    last_device_sample: Option<Instant>,
    pending: Option<TaskJoinWitness>,
    closing: bool,
    closed: bool,
}
impl State {
    fn register(
        &mut self,
        work: impl FnOnce() -> Result<(), ChannelError> + Send + 'static,
    ) -> io::Result<()> {
        if self.closing || self.pending.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "the original statistics worker is retained",
            ));
        }
        let (_, witness) = self
            .scope
            .registrar()
            .spawn_blocking_tracked(TaskClass::Auxiliary, work)
            .map_err(io::Error::other)?;
        self.pending = Some(witness);
        Ok(())
    }
}
impl Sampler {
    pub(in crate::runtime) fn with_task_budget(task_budget: Arc<TaskRegistrationBudget>) -> Self {
        Self {
            task_budget,
            ..Self::default()
        }
    }
    pub(super) async fn start(&self, engine: zero_engine::Engine) -> io::Result<()> {
        let mut state = self.state.lock().await;
        if state.as_ref().is_some_and(|state| !state.closed) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "statistics sampling already has an original Scope",
            ));
        }
        let mut scope = TaskScope::new(
            tokio::runtime::Handle::current(),
            NonZeroUsize::new(1).unwrap(),
        );
        scope
            .bind_task_budget(self.task_budget.clone())
            .map_err(io::Error::other)?;
        *state = Some(State {
            engine,
            scope,
            next_sample: None,
            seconds: 0,
            endpoint_offset: Arc::default(),
            device_baseline: Arc::default(),
            last_device_sample: None,
            pending: None,
            closing: false,
            closed: false,
        });
        *self.failure.lock().expect("statistics failure poisoned") = None;
        self.stopping.store(false, Ordering::Release);
        self.changed.notify_waiters();
        Ok(())
    }
    fn remember_failure(&self, witness: &TaskJoinWitness) {
        let Some(joined) = witness.try_joined() else {
            return;
        };
        let Err(error) = joined.result() else {
            return;
        };
        self.failure
            .lock()
            .expect("statistics failure poisoned")
            .get_or_insert(error);
        self.changed.notify_waiters();
    }
    fn result(&self) -> io::Result<()> {
        match self
            .failure
            .lock()
            .expect("statistics failure poisoned")
            .clone()
        {
            Some(error) => Err(io::Error::other(error)),
            None => Ok(()),
        }
    }
    /// Drive alongside the same pinned orchestration future, including its
    /// reload/network awaits. No additional owner task or runtime is created.
    pub(super) async fn drive<T>(
        &self,
        mut operation: zero_platform_tokio::contract::BoxFuture<'_, T>,
    ) -> T {
        let mut sampling = true;
        loop {
            tokio::select! {
                result = &mut operation => return result,
                sample = self.sample(false), if sampling => {
                    if let Err(error) = sample {
                        // Actual worker failures already retain their original
                        // Arc. Preserve any registration error source as well.
                        self.failure.lock().expect("statistics failure poisoned").get_or_insert_with(|| {
                            Arc::new(ChannelError::new(
                                zero_platform_tokio::contract::Stage::Receive,
                                zero_platform_tokio::contract::Reason::Internal,
                                zero_platform_tokio::contract::Impact::Component,
                            ).with_source(error))
                        });
                        self.changed.notify_waiters();
                        sampling = false;
                    }
                }
            }
        }
    }
    pub(super) async fn observe_failure(&self) -> io::Error {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Err(error) = self.result() {
                return error;
            }
            changed.await;
        }
    }
    #[cfg(test)]
    async fn next_sample(&self) -> io::Result<()> {
        self.sample(true).await
    }

    async fn sample(&self, manual: bool) -> io::Result<()> {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let mut state = self.state.lock().await;
            if self.stopping.load(Ordering::Acquire)
                || state.as_ref().is_none_or(|state| state.closing)
            {
                // Cold startup and completed generations grant no work. Release
                // the owner lock so start/shutdown can change this same owner.
                drop(state);
                changed.await;
                continue;
            }
            if state.as_ref().unwrap().pending.is_none() {
                let engine = state.as_ref().unwrap().engine.clone();
                let mut readers = engine.telemetry_reader_activity();
                if !manual && !engine.has_telemetry_readers() {
                    // Active sessions update atomic counters inline and
                    // `stats_snapshot()` computes rates on demand; skip 1 Hz
                    // periodic aggregation when no telemetry readers exist.
                    let owner = state.as_mut().unwrap();
                    owner.next_sample = None;
                    drop(state);
                    tokio::select! {
                        _ = &mut changed => {},
                        _ = readers.changed() => {},
                    }
                    continue;
                }
                let state = state.as_mut().unwrap();
                let due = *state
                    .next_sample
                    .get_or_insert_with(tokio::time::Instant::now);
                let tick_at = tokio::select! {
                    _ = &mut changed => continue,
                    _ = readers.changed() => continue,
                    _ = tokio::time::sleep_until(due) => {
                        zero_traits::tun_telemetry::global().record_statistics_sampler_timer_wake();
                        due.into_std()
                    }
                };
                if self.stopping.load(Ordering::Acquire) {
                    continue;
                }
                let has_readers = manual || engine.has_telemetry_readers();
                if !has_readers {
                    continue;
                }
                let now = Instant::now();
                // The nominal tick stabilizes the cadence under ordinary scheduler jitter.
                // After a missed tick, anchor to actual time so no catch-up sample is due.
                let tick_at = if now.duration_since(tick_at) >= TICK_INTERVAL {
                    now
                } else {
                    tick_at
                };
                state.next_sample = Some(tokio::time::Instant::from_std(tick_at) + TICK_INTERVAL);
                let engine = state.engine.clone();
                let endpoint_due = state.seconds.is_multiple_of(10);
                let offset = state.endpoint_offset.clone();
                let device_interval_secs = engine
                    .config()
                    .runtime
                    .effective_device_load_sample_interval_seconds();
                let device_interval = Duration::from_secs(device_interval_secs);
                let device_due = device_interval_secs > 0
                    && has_readers
                    && zero_platform_tokio::device_load::SUPPORTED
                    && state
                        .last_device_sample
                        .is_none_or(|last| tick_at.duration_since(last) >= device_interval);
                let device_baseline = device_due.then(|| state.device_baseline.clone());
                let host_due = cfg!(feature = "host-network-stats")
                    && zero_platform_tokio::network_statistics::SUPPORTED;
                let registered = state.register(move || {
                    let has_readers = manual || engine.has_telemetry_readers();
                    let device_due = device_due && has_readers;
                    if host_due || device_due {
                        let resources = device_due.then(zero_platform_tokio::device_load::read);
                        let interfaces = if host_due {
                            zero_platform_tokio::network_statistics::read().ok()
                        } else {
                            None
                        };
                        let sampled_at = Instant::now();
                        let sampled_at_unix_ms = unix_ms();
                        if host_due {
                            sample_host_interfaces(
                                &engine,
                                interfaces.as_deref(),
                                sampled_at_unix_ms,
                            );
                            if has_readers {
                                engine.push_host_traffic_stats_sampled();
                            }
                        }
                        if let Some((baseline, resources)) = device_baseline.zip(resources) {
                            baseline
                                .lock()
                                .expect("device baseline lock poisoned")
                                .observe(
                                    &engine,
                                    sampled_at_unix_ms,
                                    sampled_at,
                                    device_interval,
                                    resources,
                                    interfaces,
                                );
                        }
                    }
                    if has_readers {
                        engine.push_stats_sampled();
                        engine.push_flow_updates();
                        if endpoint_due {
                            let next = engine
                                .push_endpoint_stats_sampled_page(offset.load(Ordering::Acquire));
                            offset.store(next, Ordering::Release);
                        }
                    } else {
                        engine.sample_telemetry_rates();
                    }
                    Ok(())
                });
                if let Err(error) = registered {
                    if error.get_ref().and_then(|source| {
                        source.downcast_ref::<zero_platform_tokio::contract::scope::SpawnError>()
                    }) == Some(&zero_platform_tokio::contract::scope::SpawnError::Capacity)
                    {
                        // No worker was created. Shared pressure must defer
                        // this sample rather than fault or evict active IO.
                        // Retry only on this same existing one-second tick.
                        // No new waiter registry, worker or timer is created.
                        continue;
                    }
                    return Err(error);
                }
                if device_due {
                    state.last_device_sample = Some(tick_at);
                }
                state.seconds = state.seconds.wrapping_add(1);
            }
            let state = state.as_mut().expect("started statistics Scope");
            let exit = tokio::select! {
                _ = &mut changed => continue,
                exit = state.scope.next_exit() => exit,
            }
            .ok_or_else(|| {
                io::Error::other("statistics Scope ended before its retained worker joined")
            })?;
            let witness = state
                .pending
                .take()
                .expect("worker retained before its first await");
            debug_assert_eq!(witness.task_id(), Some(exit.id));
            self.remember_failure(&witness);
            return self.result();
        }
    }
    /// A running blocking operation cannot be aborted. Join this same original
    /// before resources it reads are closed. Cancelling the waiter retains its
    /// Scope, pending witness and any consumed failure for the next attempt.
    pub(super) async fn shutdown(&self) -> io::Result<()> {
        // Wake an interval or join poll before waiting for its owner lock. A
        // tick cannot admit another job after observing this stop fence.
        self.stopping.store(true, Ordering::Release);
        self.changed.notify_waiters();
        let mut state = self.state.lock().await;
        let Some(state) = state.as_mut() else {
            return Ok(());
        };
        state.closing = true;
        state.scope.begin_shutdown();
        while state.scope.next_exit().await.is_some() {
            if let Some(witness) = state.pending.as_ref() {
                self.remember_failure(witness);
            }
        }
        state.pending = None;
        state.closed = true;
        self.result()
    }
}

#[cfg(test)]
#[path = "tests/statistics.rs"]
mod tests;

fn sample_host_interfaces(
    engine: &zero_engine::Engine,
    interfaces: Option<&[zero_platform_tokio::network_statistics::InterfaceStatistics]>,
    sampled_at_unix_ms: u64,
) {
    let Some(interfaces) = interfaces else {
        engine.observe_host_interfaces(None);
        return;
    };
    let samples = interfaces
        .iter()
        .map(|s| zero_engine::HostInterfaceSample {
            name: s.name.clone(),
            index: s.index,
            accounting_basis: s.accounting_basis,
            sampled_at_unix_ms,
            counters: [
                None,
                None,
                Some(s.rx_bytes),
                Some(s.tx_bytes),
                Some(s.rx_packets),
                Some(s.tx_packets),
                None,
                None,
                s.rx_dropped_packets,
                s.tx_dropped_packets,
                s.rx_errors,
                s.tx_errors,
            ],
        })
        .collect::<Vec<_>>();
    engine.observe_host_interfaces(Some(&samples));
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}
