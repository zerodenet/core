//! Each original future enters the actual host Scope exactly once.
mod record;
use record::{Record, RecordState};
use std::{
    fmt,
    future::Future,
    sync::{Arc, Mutex},
};

#[derive(Debug, Clone, Default)]
pub(in crate::runtime::raw_ip::device) struct WorkerJoinDiagnostics {
    pub(in crate::runtime::raw_ip::device) total_records: usize,
    pub(in crate::runtime::raw_ip::device) pending_registration: usize,
    pub(in crate::runtime::raw_ip::device) unjoined: usize,
    pub(in crate::runtime::raw_ip::device) awaiting_host_ack: usize,
    pub(in crate::runtime::raw_ip::device) pending_workers: Vec<(&'static str, Option<TaskId>)>,
}

impl fmt::Display for WorkerJoinDiagnostics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "total={} pending_reg={} unjoined={} awaiting_ack={}",
            self.total_records, self.pending_registration, self.unjoined, self.awaiting_host_ack
        )?;
        if !self.pending_workers.is_empty() {
            f.write_str(" workers=[")?;
            for (index, (role, id)) in self.pending_workers.iter().take(8).enumerate() {
                if index > 0 {
                    f.write_str(",")?;
                }
                match id {
                    Some(id) => write!(f, "{role}:{}", id.0)?,
                    None => write!(f, "{role}:pending")?,
                }
            }
            if self.pending_workers.len() > 8 {
                write!(f, ",+{}", self.pending_workers.len() - 8)?;
            }
            f.write_str("]")?;
        }
        Ok(())
    }
}
use zero_core::component::TaskId;
use zero_platform_tokio::contract::CancellationToken;
use zero_platform_tokio::contract::{
    lifecycle::{CloseReport, ComponentError},
    scope::{SpawnError, TaskClass, TaskJoinWitness, TaskJoined, WeakTaskRegistrar},
    ChannelError, Impact, Reason, Stage,
};

pub(super) struct ScopedWorkers {
    registrar: WeakTaskRegistrar,
    cancel: CancellationToken,
    state: Mutex<State>,
    #[cfg(any(test, feature = "test-support"))]
    return_fence: Arc<Mutex<Option<Arc<crate::runtime::raw_ip::device::workers::ReturnFence>>>>,
}
#[derive(Default)]
struct State {
    records: Vec<Arc<Record>>,
    closing: bool,
    drained: bool,
    first: Option<Failure>,
    additional: usize,
}
#[derive(Clone)]
enum Failure {
    Task(TaskJoined),
    Admission(Arc<ChannelError>),
}
impl ScopedWorkers {
    pub(super) fn matches_scope(
        &self,
        scope: &zero_platform_tokio::contract::scope::TaskScopeIdentity,
    ) -> bool {
        self.registrar.scope_identity().same_scope(scope) && scope.resource_open()
    }

    pub(super) fn new(registrar: WeakTaskRegistrar) -> Self {
        Self {
            registrar,
            cancel: CancellationToken::new(),
            state: Mutex::new(State::default()),
            #[cfg(any(test, feature = "test-support"))]
            return_fence: Arc::default(),
        }
    }
    #[cfg(test)]
    pub(super) fn spawn(
        &self,
        future: impl Future<Output = Result<(), ComponentError>> + Send + 'static,
    ) -> Result<(), ChannelError> {
        self.spawn_named("worker", future)
    }
    pub(super) fn spawn_named(
        &self,
        role: &'static str,
        future: impl Future<Output = Result<(), ComponentError>> + Send + 'static,
    ) -> Result<(), ChannelError> {
        self.spawn_tracked_named(role, future).map(|_| ())
    }
    pub(super) fn spawn_tracked_named(
        &self,
        role: &'static str,
        future: impl Future<Output = Result<(), ComponentError>> + Send + 'static,
    ) -> Result<TaskJoinWitness, ChannelError> {
        self.reap();
        let record = Record::new(role);
        {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            if state.closing {
                return Err(failure(&state).unwrap_or_else(|| {
                    ChannelError::new(Stage::Prepare, Reason::Revoked, Impact::Component)
                }));
            }
            if state.records.len() >= super::WORKER_LIMIT {
                return Err(
                    ChannelError::new(Stage::Prepare, Reason::Capacity, Impact::Component)
                        .with_source(std::io::Error::new(
                            std::io::ErrorKind::WouldBlock,
                            "raw-IP original worker record limit exhausted",
                        )),
                );
            }
            state.records.push(record.clone());
        }
        let gate = record.clone();
        let cancelled = self.cancel.clone();
        // No resource lock spans the temporary Scope upgrade or callbacks.
        // If notification unwinds after acceptance, the Pending reservation is
        // retained as Unknown; it cannot refund budget or assert an empty join.
        #[cfg(any(test, feature = "test-support"))]
        let return_fence = self.return_fence.clone();
        let registered = self.registrar.spawn_tracked(TaskClass::Critical, async move {
            let running = async move {
                if gate.wait_registration().await.is_none() { return Ok(()); }
                future.await
            };
            let result = tokio::select! { biased; result = running => result, _ = cancelled.cancelled() => Ok(()) };
            // The original future has really returned/cancelled. Only tests can
            // delay this same registered task's return, never issue its ACK.
            #[cfg(any(test, feature = "test-support"))]
            {
                let fence = return_fence.lock().unwrap().clone();
                if let Some(fence) = fence {
                    fence.entered.cancel();
                    fence.release.cancelled().await;
                }
            }
            result
        });
        match registered {
            Ok((id, witness)) => {
                record.install(id, witness.clone());
                Ok(witness)
            }
            Err(source) => {
                record.reject(); // This Result guarantees no task was registered.
                let reason = match source {
                    SpawnError::Capacity => Reason::Capacity,
                    SpawnError::IdentityExhausted => Reason::Internal,
                    SpawnError::NotStarted | SpawnError::Closing => Reason::Revoked,
                };
                let error = Arc::new(
                    ChannelError::new(Stage::Prepare, reason, Impact::Component)
                        .with_source(source),
                );
                let (retired, first) = {
                    let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
                    state.closing = true;
                    if state.first.is_none() {
                        state.first = Some(Failure::Admission(error.clone()));
                    } else {
                        state.additional = state.additional.saturating_add(1);
                    }
                    let position = state
                        .records
                        .iter()
                        .position(|candidate| Arc::ptr_eq(candidate, &record))
                        .expect("reserved original worker");
                    (
                        state.records.remove(position),
                        failure(&state).expect("retained first admission or task failure"),
                    )
                };
                self.cancel.cancel();
                drop(retired);
                Err(first)
            }
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn hold_returns(&self) -> Arc<super::ReturnFence> {
        let fence = Arc::new(super::ReturnFence::default());
        assert!(self
            .return_fence
            .lock()
            .unwrap()
            .replace(fence.clone())
            .is_none());
        fence
    }
    pub(super) fn diagnostics(&self) -> WorkerJoinDiagnostics {
        let records = self
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .records
            .clone();
        let mut snapshot = WorkerJoinDiagnostics {
            total_records: records.len(),
            ..Default::default()
        };
        for record in records {
            match record.snapshot_state() {
                RecordState::Pending => {
                    snapshot.pending_registration += 1;
                    snapshot.pending_workers.push((record.role(), None));
                }
                RecordState::Unjoined(id) => {
                    snapshot.unjoined += 1;
                    snapshot.pending_workers.push((record.role(), Some(id)));
                }
                RecordState::AwaitingHostAck(id) => {
                    snapshot.awaiting_host_ack += 1;
                    snapshot.pending_workers.push((record.role(), Some(id)));
                }
                RecordState::Released | RecordState::Rejected => {}
            }
        }
        snapshot
    }
    pub(super) fn first_failure(&self) -> Option<ChannelError> {
        failure(&self.state.lock().unwrap_or_else(|error| error.into_inner()))
    }
    pub(super) fn revoke(&self) {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .closing = true;
        self.cancel.cancel();
    }
    pub(super) fn is_drained(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .drained
    }
    fn retain(state: &mut State, joined: &TaskJoined) {
        if joined.result().is_err() {
            if state.first.is_none() {
                state.first = Some(Failure::Task(joined.clone()));
            } else {
                state.additional = state.additional.saturating_add(1);
            }
            state.closing = true;
        }
    }
    fn reap(&self) {
        let (observed, released) = {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            let mut observed = Vec::new();
            let mut released = Vec::new();
            let mut index = 0;
            while index < state.records.len() {
                let registered = state.records[index].registered();
                if let Some((id, witness)) = registered {
                    if let Some(joined) = witness.try_joined() {
                        assert_eq!(id, joined.id(), "same original Scope task");
                        if state.records[index].observe_once() {
                            Self::retain(&mut state, &joined);
                            observed.push((state.records[index].clone(), witness, joined.clone()));
                        }
                        if joined.registration_released() {
                            released.push(state.records.remove(index));
                            continue;
                        }
                    }
                }
                index += 1;
            }
            (observed, released)
        };
        // Retain the original source before local delivery. All callbacks,
        // acknowledgement notifications and final drops are outside the lock.
        self.accept(observed);
        drop(released);
    }
    fn accept(&self, completed: Vec<(Arc<Record>, TaskJoinWitness, TaskJoined)>) {
        for (_record, witness, joined) in completed {
            // The persistent first failure was saved before local delivery.
            // Host acknowledgement still belongs to its original receipt.
            if joined.result().is_err()
                && !joined.failure_accepted()
                && !joined.registration_released()
            {
                witness
                    .acknowledge_hosted_failure(&joined)
                    .expect("same original failed task receipt");
            }
        }
        let closing = self
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .closing;
        if closing {
            self.cancel.cancel();
        }
    }
    pub(super) async fn join(&self) -> Result<CloseReport, ChannelError> {
        self.revoke();
        let records = self
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .records
            .clone();
        let mut report = CloseReport::default();
        for record in records {
            if let Some((id, witness)) = record.wait_registration().await {
                let joined = witness.wait().await;
                assert_eq!(id, joined.id(), "same original Scope task");
                // Local task completion is independent of the host's ACK.
                // Deliver faults first; waiting for ACK inside this lifecycle
                // could prevent its own real supervisor from acknowledging.
                self.reap();
                if record.report_once() {
                    report.exited_tasks.push(id);
                }
            }
        }
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        // This flag proves only every original worker actually joined. The
        // records still charge this peer's finite budget until the same host
        // registration ACK; its Scope and native provider close separately.
        state.drained = state.records.iter().all(|record| {
            record
                .registered()
                .is_some_and(|(_, witness)| witness.is_joined())
        });
        if let Some(error) = failure(&state) {
            return Err(error);
        }
        Ok(report)
    }
}
fn failure(state: &State) -> Option<ChannelError> {
    match &state.first {
        Some(Failure::Admission(error)) => Some(forward(error.clone())),
        Some(Failure::Task(joined)) => joined.result().err().map(forward),
        None => None,
    }
}
fn forward(source: Arc<ChannelError>) -> ChannelError {
    ChannelError::retained(source)
}
#[cfg(test)]
mod tests;
