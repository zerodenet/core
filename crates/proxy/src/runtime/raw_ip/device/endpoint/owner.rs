//! The candidate retains this original task owner before BuildNew can spawn.
use super::{EndpointStackRecipe, SharedRawIpDevice};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;
use zero_engine::EngineError;
use zero_platform_tokio::contract::{lifecycle::CloseReport, scope::WeakTaskRegistrar};

pub(crate) struct EndpointStackOwner {
    workers: Arc<super::super::workers::DeviceWorkers>,
    state: Mutex<State>,
    build_finished: Notify,
}
#[derive(Default)]
struct State {
    attempted: bool,
    building: bool,
    stopped: bool,
    device: Option<Arc<SharedRawIpDevice>>,
    failure: Option<Arc<EngineError>>,
}
impl EndpointStackOwner {
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn hold_returns(
        &self,
    ) -> (
        zero_platform_tokio::contract::CancellationToken,
        zero_platform_tokio::contract::CancellationToken,
    ) {
        let fence = self.workers.hold_returns();
        (fence.entered.clone(), fence.release.clone())
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn assert_worker_join_timeout(error: &(dyn std::error::Error + 'static)) {
        Self::assert_worker_join_timeout_contains(error, None);
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn assert_worker_join_timeout_contains(
        error: &(dyn std::error::Error + 'static),
        worker_role: Option<&str>,
    ) {
        fn has(error: &(dyn std::error::Error + 'static), worker_role: Option<&str>) -> bool {
            if let Some(timeout) = error.downcast_ref::<StackStopTimeout>() {
                return timeout.stage == "raw_ip_stack_worker_join"
                    && std::error::Error::source(timeout)
                        .is_some_and(|e| e.is::<tokio::time::error::Elapsed>())
                    && worker_role.is_none_or(|role| {
                        timeout
                            .workers
                            .as_deref()
                            .is_some_and(|workers| workers.contains(role))
                    });
            }
            if let Some(EngineError::Io(io)) = error.downcast_ref::<EngineError>() {
                if has(io, worker_role) {
                    return true;
                }
            }
            if let Some(io) = error.downcast_ref::<std::io::Error>() {
                if io.kind() == std::io::ErrorKind::TimedOut
                    && io.get_ref().is_some_and(|inner| has(inner, worker_role))
                {
                    return true;
                }
            }
            error.source().is_some_and(|next| has(next, worker_role))
        }
        assert!(
            has(error, worker_role),
            "expected actual original worker-join timeout cause (role={worker_role:?}): {error:?}"
        );
    }
    pub(crate) fn driver_witness(
        &self,
    ) -> Option<zero_platform_tokio::contract::scope::TaskJoinWitness> {
        self.workers.driver_witness()
    }

    pub(crate) const TASK_LIMIT: usize = super::super::workers::WORKER_LIMIT;
    /// Pure finite declaration. JoinSet construction requires no runtime and
    /// creates none of the actual driver, TCP control or retransmission tasks.
    #[cfg(test)]
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            workers: super::super::workers::DeviceWorkers::new(),
            state: Mutex::new(State::default()),
            build_finished: Notify::new(),
        })
    }
    /// Cold candidate declaration. Only its actual host may supply admission.
    pub(crate) fn suspended() -> Arc<Self> {
        Arc::new(Self {
            workers: super::super::workers::DeviceWorkers::suspended(),
            state: Mutex::new(State::default()),
            build_finished: Notify::new(),
        })
    }
    pub(crate) fn bind_scope(&self, registrar: WeakTaskRegistrar) -> Result<(), EngineError> {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.attempted || state.stopped {
            return Err(retired());
        }
        // Pure weak-authority installation; no Scope callback occurs here.
        self.workers.bind_scope(registrar)
    }
    pub(crate) fn start(
        &self,
        recipe: EndpointStackRecipe,
    ) -> Result<Arc<SharedRawIpDevice>, EngineError> {
        self.start_original(|| recipe.start_with_workers(self.workers.clone()))
    }
    pub(crate) fn start_wire(
        &self,
        recipe: super::super::wire::WireStackRecipe,
    ) -> Result<Arc<SharedRawIpDevice>, EngineError> {
        self.start_original(|| recipe.start_with_workers(self.workers.clone()))
    }
    fn start_original(
        &self,
        start: impl FnOnce() -> Result<Arc<SharedRawIpDevice>, EngineError>,
    ) -> Result<Arc<SharedRawIpDevice>, EngineError> {
        {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            if state.stopped || state.attempted {
                return Err(retired());
            }
            state.attempted = true;
            state.building = true;
        }
        // The same candidate retains all original tasks during this call, but
        // no resource lock spans host registration or its notification callbacks.
        let _attempt = BuildAttempt(self);
        match start() {
            Ok(device) => {
                let stopped = {
                    let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
                    state.device = Some(device.clone());
                    state.stopped
                };
                if stopped {
                    device.close_now();
                    return Err(retired());
                }
                Ok(device)
            }
            Err(error) => {
                // TcpTaskOwner's compatibility bool may have erased the
                // registration error from the stack constructor. Keep the
                // actual Scope source, already saved by this exact owner.
                let error = Arc::new(self.workers.first_scoped_failure().unwrap_or(error));
                self.state
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .failure = Some(error.clone());
                self.workers.abort();
                Err(EngineError::Io(std::io::Error::other(SharedFailure(error))))
            }
        }
    }
    /// Observe only this installed graph's transferred views and original
    /// business caller joins. This is independent of workers/native shutdown.
    pub(crate) async fn stop_users(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<CloseReport, EngineError> {
        self.revoke();
        match self.workers.flow_users() {
            Some(users) => users
                .shutdown(deadline)
                .await
                .map_err(|source| std::io::Error::other(source).into()),
            None => {
                let mut report = CloseReport::default();
                report
                    .unfinished
                    .push(zero_platform_tokio::contract::lifecycle::Unfinished::Io(
                        "legacy endpoint has no transferred-user owner".into(),
                    ));
                Ok(report)
            }
        }
    }
    pub(crate) fn is_open(&self) -> bool {
        !self
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .stopped
    }
    pub(crate) fn needs_cleanup(&self) -> bool {
        let attempted = self
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .attempted;
        attempted && !self.is_drained()
    }
    pub(crate) fn device(&self) -> Option<Arc<SharedRawIpDevice>> {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .device
            .clone()
    }
    pub(crate) fn owns(&self, device: &Arc<SharedRawIpDevice>) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .device
            .as_ref()
            .is_some_and(|owned| Arc::ptr_eq(owned, device))
    }
    /// This exact owner consumed all original handles; it may still retain an
    /// original task failure. It says nothing about listener/carrier closure.
    pub(crate) fn is_drained(&self) -> bool {
        let building = self
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .building;
        !building && self.workers.is_drained()
    }
    pub(crate) fn revoke(&self) {
        let device = {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            state.stopped = true;
            state.device.clone()
        };
        if let Some(device) = device {
            device.close_now();
        }
        self.workers.abort();
    }
    async fn wait_build(&self) {
        loop {
            let changed = self.build_finished.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if !self
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .building
            {
                return;
            }
            changed.await;
        }
    }
    /// Joins the exact original driver/control/retransmission handles. An
    /// endpoint stack has no native socket; its listener/carrier closes apart.
    /// Cancellation keeps this owner's device, source and JoinSet in place.
    pub(crate) async fn stop(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<CloseReport, EngineError> {
        self.revoke();
        let phase = std::sync::atomic::AtomicU8::new(0);
        let started = tokio::time::Instant::now();
        let remaining_at_start_ms = deadline.saturating_duration_since(started).as_millis() as u64;
        let joining = async {
            // A late registration admitted before revoke remains part of the
            // original attempt. Never acknowledge an empty owner ahead of it.
            tracing::debug!(
                stage = "raw_ip_stack_build_finish",
                outcome = "started",
                ?deadline,
                "waiting for original stack construction"
            );
            self.wait_build().await;
            tracing::debug!(
                stage = "raw_ip_stack_build_finish",
                outcome = "returned",
                "original stack construction finished"
            );
            let (device, failure) = {
                let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
                (state.device.clone(), state.failure.clone())
            };
            if let Some(device) = device {
                phase.store(1, std::sync::atomic::Ordering::Relaxed);
                tracing::debug!(
                    stage = "raw_ip_stack_tcp_stop",
                    outcome = "started",
                    ?deadline,
                    "waiting for original TCP stack shutdown"
                );
                device.tcp.shutdown().await;
                tracing::debug!(
                    stage = "raw_ip_stack_tcp_stop",
                    outcome = "returned",
                    "original TCP stack shutdown returned"
                );
            }
            phase.store(2, std::sync::atomic::Ordering::Relaxed);
            tracing::debug!(
                stage = "raw_ip_stack_worker_join",
                outcome = "started",
                ?deadline,
                "joining original stack workers"
            );
            let joined = self.workers.join().await;
            tracing::debug!(
                stage = "raw_ip_stack_worker_join",
                outcome = "returned",
                successful = joined.is_ok(),
                "original stack worker join returned"
            );
            match (failure, joined) {
                (None, result) => result,
                (Some(first), Ok(_)) => {
                    Err(EngineError::Io(std::io::Error::other(SharedFailure(first))))
                }
                (Some(first), Err(join)) => Err(EngineError::Io(std::io::Error::other(
                    BuildAndJoinFailure { first, join },
                ))),
            }
        };
        tokio::time::timeout_at(deadline, joining)
            .await
            .map_err(|source| {
                let stage = match phase.load(std::sync::atomic::Ordering::Relaxed) {
                    0 => "raw_ip_stack_build_finish",
                    1 => "raw_ip_stack_tcp_stop",
                    _ => "raw_ip_stack_worker_join",
                };
                let workers = self.workers.diagnostics();
                let worker_summary = workers.as_ref().map(ToString::to_string);
                tracing::warn!(
                    stage,
                    outcome = "deadline",
                    remaining_at_start_ms,
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    total_records = workers.as_ref().map(|d| d.total_records),
                    pending_registration = workers.as_ref().map(|d| d.pending_registration),
                    unjoined = workers.as_ref().map(|d| d.unjoined),
                    awaiting_host_ack = workers.as_ref().map(|d| d.awaiting_host_ack),
                    workers = worker_summary.as_deref(),
                    "original stack cleanup deadline elapsed; no native close proof"
                );
                EngineError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    StackStopTimeout {
                        stage,
                        remaining_at_start_ms,
                        workers: worker_summary,
                        source,
                    },
                ))
            })?
    }
}
#[derive(Debug)]
struct StackStopTimeout {
    stage: &'static str,
    remaining_at_start_ms: u64,
    workers: Option<String>,
    source: tokio::time::error::Elapsed,
}
impl std::fmt::Display for StackStopTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.workers {
            Some(workers) => write!(
                f,
                "original stack cleanup deadline at {} (remaining_at_start_ms={}, {}): {}",
                self.stage, self.remaining_at_start_ms, workers, self.source
            ),
            None => write!(
                f,
                "original stack cleanup deadline at {} (remaining_at_start_ms={}): {}",
                self.stage, self.remaining_at_start_ms, self.source
            ),
        }
    }
}
impl std::error::Error for StackStopTimeout {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}
struct BuildAttempt<'a>(&'a EndpointStackOwner);
impl Drop for BuildAttempt<'_> {
    fn drop(&mut self) {
        self.0
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .building = false;
        self.0.build_finished.notify_waiters();
    }
}
fn retired() -> EngineError {
    EngineError::Io(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "candidate endpoint stack already attempted or retired",
    ))
}
#[derive(Debug)]
struct SharedFailure(Arc<EngineError>);
impl std::fmt::Display for SharedFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
impl std::error::Error for SharedFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}
#[cfg(test)]
mod tests;

#[derive(Debug)]
struct BuildAndJoinFailure {
    first: Arc<EngineError>,
    join: EngineError,
}
impl std::fmt::Display for BuildAndJoinFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "endpoint construction: {}; actual worker join: {}",
            self.first, self.join
        )
    }
}
impl std::error::Error for BuildAndJoinFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.first.as_ref())
    }
}
