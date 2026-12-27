//! Finite accounting for the actual root control servers. No worker, listener,
//! queue, replay store or subscriber is allocated by constructing this owner.
use std::{
    io,
    sync::{Arc, Mutex, Weak},
};

mod candidate;
mod source_memory;
pub(in crate::configuration) use source_memory::SourceNotifications;
mod capacity;
mod custody;
mod priority;
pub use custody::ControlCommandCustody;
mod connection;
pub use connection::{ControlConnectionBudget, ControlConnectionCharge, ControlConnectionPermit};
mod limits;
pub use limits::{ControlBudgetLimits, ControlMessageLimits};
mod rejection;
pub use rejection::ControlBudgetRejection;
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ControlBudgetUsage {
    pub connections: usize,
    pub subscriptions: usize,
    pub queued_event_bytes: usize,
    pub pipe_workspace_bytes: usize,
    pub request_bytes: usize,
    pub response_bytes: usize,
    pub pending_commands: usize,
    pub grpc_requests: usize,
}
#[derive(Clone, Copy)]
pub enum ControlCharge {
    Connection,
    Subscription,
    QueuedEventBytes(usize),
    PipeWorkspaceBytes(usize),
    RequestBytes(usize),
    ResponseBytes(usize),
    PendingCommand,
    GrpcRequest,
}
impl ControlCharge {
    fn counter(self, used: &mut ControlBudgetUsage) -> (&mut usize, usize) {
        match self {
            Self::Connection => (&mut used.connections, 1),
            Self::Subscription => (&mut used.subscriptions, 1),
            Self::QueuedEventBytes(bytes) => (&mut used.queued_event_bytes, bytes),
            Self::PipeWorkspaceBytes(bytes) => (&mut used.pipe_workspace_bytes, bytes),
            Self::RequestBytes(bytes) => (&mut used.request_bytes, bytes),
            Self::ResponseBytes(bytes) => (&mut used.response_bytes, bytes),
            Self::PendingCommand => (&mut used.pending_commands, 1),
            Self::GrpcRequest => (&mut used.grpc_requests, 1),
        }
    }
}
#[derive(Debug)]
struct Pending {
    serial: u64,
    started: std::time::Instant,
    identity: Arc<()>,
    limits: ControlBudgetLimits,
    scope_pause: Option<Arc<crate::embedded_commands::limits::CommandScopePause>>,
    committed: bool,
}
#[derive(Debug)]
struct State {
    limits: ControlBudgetLimits,
    used: ControlBudgetUsage,
    pending: Option<Pending>,
    closed: bool,
    candidate_serial: u64,
    connection_serial: u64,
    connections: std::collections::BTreeMap<u64, connection::Usage>,
}
#[derive(Debug)]
pub struct ControlBudget(
    Mutex<State>,
    Arc<tokio::sync::Notify>,
    Arc<crate::EmbeddedCommandOwner>,
    source_memory::Notifications,
    Arc<tokio::sync::Semaphore>,
);
/// Each live permit is retained by the actual original, not by a waiter. Its
/// owner releases it only after matching native close / real worker and queue
/// custody return, as appropriate to that charge.
pub struct ControlBudgetPermit {
    owner: Arc<ControlBudget>,
    charge: ControlCharge,
    role: PermitRole,
}
/// A permit can have only one original. Keep connection identity and its
/// task cell together instead of growing every byte ticket for each role.
enum PermitRole {
    Ordinary,
    Background,
    Command(Arc<()>),
    Connection(Arc<connection::Registration>),
}
impl PermitRole {
    fn storage(&self) -> Self {
        match self {
            Self::Background => Self::Background,
            Self::Ordinary => Self::Ordinary,
            _ => unreachable!("only storage permits can be split"),
        }
    }
}
/// Exact finite host attempt; Drop deliberately does not authorize publication
/// or retirement. The existing application attempt retains it across awaits.
pub struct ControlBudgetCandidate {
    owner: Weak<ControlBudget>,
    identity: Arc<()>,
    limits: ControlBudgetLimits,
}
const CAPACITY_EXHAUSTED: &str = "root control owner capacity exhausted";
fn capacity() -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, CAPACITY_EXHAUSTED)
}
fn fits(used: ControlBudgetUsage, limits: ControlBudgetLimits) -> bool {
    used.connections <= limits.connections
        && used.subscriptions <= limits.subscriptions
        && used.queued_event_bytes <= limits.queued_event_bytes
        && used.pipe_workspace_bytes <= limits.pipe_workspace_bytes
        && used.request_bytes <= limits.messages.request_bytes_total
        && used.response_bytes <= limits.messages.response_bytes_total
        && used.pending_commands <= limits.messages.pending_commands
        && used.grpc_requests <= limits.messages.grpc_requests
}
impl State {
    fn admit_charge(&self, charge: ControlCharge) -> io::Result<ControlBudgetUsage> {
        let mut used = self.used;
        let (counter, cost) = charge.counter(&mut used);
        *counter = counter
            .checked_add(cost)
            .ok_or_else(|| self.charge_rejected(charge))?;
        if !fits(used, self.limits)
            || self
                .pending
                .as_ref()
                .is_some_and(|pending| !fits(used, pending.limits))
        {
            return Err(self.charge_rejected(charge));
        }
        Ok(used)
    }
}
impl ControlBudget {
    pub fn command_owner(&self) -> Arc<crate::EmbeddedCommandOwner> {
        self.2.clone()
    }
    pub fn new(limits: ControlBudgetLimits) -> Arc<Self> {
        let commands = Arc::new(crate::EmbeddedCommandOwner::default());
        let owner = Arc::new(Self(
            Mutex::new(State {
                limits,
                used: ControlBudgetUsage::default(),
                pending: None,
                closed: false,
                candidate_serial: 0,
                connection_serial: 0,
                connections: Default::default(),
            }),
            Arc::new(tokio::sync::Notify::new()),
            commands.clone(),
            Default::default(),
            priority::snapshot_slots(),
        ));
        commands.bind_book(&owner);
        owner
    }
    pub fn limits(&self) -> ControlBudgetLimits {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .limits
    }
    pub fn usage(&self) -> ControlBudgetUsage {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .used
    }
    pub fn reserve(self: &Arc<Self>, charge: ControlCharge) -> io::Result<ControlBudgetPermit> {
        self.reserve_inner(charge, false)
    }
    fn reserve_inner(
        self: &Arc<Self>,
        charge: ControlCharge,
        background: bool,
    ) -> io::Result<ControlBudgetPermit> {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "root control admission closed",
            ));
        }
        let used = state.admit_charge(charge)?;
        if background {
            state.check_headroom(charge, used)?;
        }
        let role = match charge {
            ControlCharge::Connection => {
                let id = state
                    .connection_serial
                    .checked_add(1)
                    .ok_or_else(capacity)?;
                state.connection_serial = id;
                state.connections.insert(id, connection::Usage::default());
                PermitRole::Connection(connection::Registration::new(id))
            }
            ControlCharge::PendingCommand => PermitRole::Command(Arc::new(())),
            _ if background => PermitRole::Background,
            _ => PermitRole::Ordinary,
        };
        state.used = used;
        Ok(ControlBudgetPermit {
            owner: self.clone(),
            charge,
            role,
        })
    }
    pub fn validate(&self, limits: ControlBudgetLimits) -> io::Result<()> {
        let state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.pending.is_some() {
            return Err(io::Error::other("root control candidate still owned"));
        }
        if !fits(state.used, limits) || !connection::fits_all(&state, limits) {
            return Err(capacity());
        }
        Ok(())
    }
    pub fn candidate_wait(&self) -> Option<(u64, std::time::Duration, bool)> {
        let state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending = state.pending.as_ref()?;
        Some((pending.serial, pending.started.elapsed(), pending.committed))
    }
    pub fn prepare(
        self: &Arc<Self>,
        limits: ControlBudgetLimits,
    ) -> io::Result<ControlBudgetCandidate> {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed || state.pending.is_some() {
            return Err(io::Error::other(
                "root control candidate cannot replace an unresolved owner",
            ));
        }
        if !fits(state.used, limits) || !connection::fits_all(&state, limits) {
            return Err(capacity());
        }
        let serial = state
            .candidate_serial
            .checked_add(1)
            .ok_or_else(|| io::Error::other("control candidate serial exhausted"))?;
        let identity = Arc::new(());
        let scope_pause = self
            .2
            .pause_for_limit(limits.messages.pending_commands, &identity)?;
        state.candidate_serial = serial;
        state.pending = Some(Pending {
            serial,
            started: std::time::Instant::now(),
            identity: identity.clone(),
            limits,
            scope_pause,
            committed: false,
        });
        Ok(ControlBudgetCandidate {
            owner: Arc::downgrade(self),
            identity,
            limits,
        })
    }
    /// The application calls this only after its previous concrete servers were
    /// positively retired. Empty accounting is a separate prerequisite, never a
    /// replacement for their native/worker close receipts.
    pub fn reopen_after_retirement(&self) -> io::Result<()> {
        self.reopen_for_runtime(self.limits())
    }
    /// A real retired startup uses its actual Engine generation, including
    /// after an operation unwound between metadata commit and its wake duty.
    pub fn reopen_for_runtime(&self, limits: ControlBudgetLimits) -> io::Result<()> {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state.closed {
            return if state.limits == limits {
                Ok(())
            } else {
                Err(io::Error::other(
                    "live control owner differs from startup generation",
                ))
            };
        }
        if state.used != ControlBudgetUsage::default()
            || state.pending.is_some()
            || !self.2.retirement_complete()
        {
            return Err(capacity());
        }
        state.limits = limits;
        state.closed = false;
        drop(state);
        self.notify_capacity();
        Ok(())
    }
    pub fn close_admission(&self) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .closed = true;
        self.notify_capacity();
    }
    pub fn confirm_released(&self) -> io::Result<()> {
        let state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state.closed || state.used != ControlBudgetUsage::default() || state.pending.is_some() {
            return Err(io::Error::other(
                "root control original charges remain retained",
            ));
        }
        Ok(())
    }
}
impl Drop for ControlBudgetPermit {
    fn drop(&mut self) {
        let mut state = self
            .owner
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (counter, cost) = self.charge.counter(&mut state.used);
        *counter = counter
            .checked_sub(cost)
            .expect("same root control charge returned once");
        if let PermitRole::Connection(connection) = &self.role {
            connection::close(&mut state, connection);
        }
        drop(state);
        self.owner.notify_capacity();
    }
}
#[cfg(test)]
#[path = "../tests/control_budget.rs"]
mod tests;

impl Drop for ControlBudget {
    fn drop(&mut self) {
        // Active originals retain this same book via their real permission.
        // An idle kernel Drop may stop its receipt driver but issues no join or
        // native-close receipt; graceful callers use the explicit shutdown.
        self.2.begin_shutdown();
    }
}

mod json;
pub use json::{
    control_json_decoder_workspace, control_json_map_bound, control_json_response_storage_bound,
    control_json_storage_bound, control_json_typed_array_bound, ControlJsonStorage,
};

pub(in crate::configuration) use json::initial_storage;
