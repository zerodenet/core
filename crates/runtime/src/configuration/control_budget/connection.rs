//! Local holders belong to the connection reservation issued by this same Root.
use super::*;
#[derive(Clone, Copy, Debug)]
pub enum ControlConnectionCharge {
    PendingCommand,
    EventFrame,
    SseFrame,
    GrpcStream,
}
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Usage {
    commands: usize,
    events: usize,
    sse: usize,
    grpc: usize,
    closed: bool,
}
impl Usage {
    fn empty(self) -> bool {
        self.commands == 0 && self.events == 0 && self.grpc == 0 && self.sse == 0
    }
    fn fits(self, limits: ControlBudgetLimits) -> bool {
        self.commands <= limits.messages.ipc_pending_commands
            && self.events <= limits.messages.ipc_event_frames
            && self.sse <= limits.messages.sse_event_frames
            && self.grpc <= limits.messages.grpc_streams
    }
}
#[derive(Clone)]
pub struct ControlConnectionBudget {
    owner: Arc<ControlBudget>,
    original: Arc<Registration>,
}
pub(super) struct Registration {
    id: u64,
    command_task: std::sync::OnceLock<tokio::task::AbortHandle>,
}
impl Registration {
    pub(super) fn new(id: u64) -> Arc<Self> {
        Arc::new(Self {
            id,
            command_task: Default::default(),
        })
    }
}
pub struct ControlConnectionPermit {
    connection: ControlConnectionBudget,
    charge: ControlConnectionCharge,
    command_identity: Option<Arc<()>>,
}
impl ControlBudgetPermit {
    /// Only this actual Connection reservation can issue its shared local book.
    /// Repeated observations retain the same registration, not another allowance.
    pub fn connection_budget(&self) -> Option<ControlConnectionBudget> {
        let PermitRole::Connection(original) = &self.role else {
            return None;
        };
        Some(ControlConnectionBudget {
            owner: self.owner.clone(),
            original: original.clone(),
        })
    }
}
impl ControlConnectionBudget {
    /// Identifies this original for diagnostics within the same root owner.
    pub fn id(&self) -> u64 {
        self.original.id
    }

    pub fn reserve(&self, charge: ControlConnectionCharge) -> io::Result<ControlConnectionPermit> {
        self.reserve_inner(charge, false)
    }
    /// Diagnostic work cannot consume the last command slot on the same
    /// connection or at Root. Check both generations inside the admission lock.
    pub fn reserve_background_command(&self) -> io::Result<ControlConnectionPermit> {
        self.reserve_inner(ControlConnectionCharge::PendingCommand, true)
    }
    fn reserve_inner(
        &self,
        charge: ControlConnectionCharge,
        background: bool,
    ) -> io::Result<ControlConnectionPermit> {
        let mut state = self
            .owner
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "root control admission closed",
            ));
        }
        let Some(mut local) = state.connections.get(&self.original.id).copied() else {
            return Err(capacity());
        };
        if local.closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "original control connection retired",
            ));
        }
        let mut used = state.used;
        let counter = match charge {
            ControlConnectionCharge::PendingCommand => {
                used.pending_commands =
                    used.pending_commands.checked_add(1).ok_or_else(capacity)?;
                &mut local.commands
            }
            ControlConnectionCharge::EventFrame => &mut local.events,
            ControlConnectionCharge::SseFrame => &mut local.sse,
            ControlConnectionCharge::GrpcStream => {
                used.grpc_requests = used.grpc_requests.checked_add(1).ok_or_else(capacity)?;
                &mut local.grpc
            }
        };
        *counter = counter.checked_add(1).ok_or_else(capacity)?;
        let fits = |limits| {
            super::fits(used, limits)
                && local.fits(limits)
                && (!background
                    || (used.pending_commands
                        <= priority::background_limit(limits.messages.pending_commands)
                        && local.commands
                            <= priority::background_limit(limits.messages.ipc_pending_commands)))
        };
        if !fits(state.limits)
            || state
                .pending
                .as_ref()
                .is_some_and(|pending| !fits(pending.limits))
        {
            return Err(capacity());
        }
        state.used = used;
        state.connections.insert(self.original.id, local);
        Ok(ControlConnectionPermit {
            connection: self.clone(),
            charge,
            command_identity: matches!(charge, ControlConnectionCharge::PendingCommand)
                .then(|| Arc::new(())),
        })
    }
}
pub(super) fn fits_all(state: &State, limits: ControlBudgetLimits) -> bool {
    state.connections.values().all(|usage| usage.fits(limits))
}
pub(super) fn close(state: &mut State, connection: &Registration) {
    let Some(local) = state.connections.get_mut(&connection.id) else {
        return;
    };
    local.closed = true;
    if local.empty() {
        state.connections.remove(&connection.id);
    }
}
impl Drop for ControlConnectionPermit {
    fn drop(&mut self) {
        let mut state = self
            .connection
            .owner
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let local = state
            .connections
            .get_mut(&self.connection.original.id)
            .expect("same connection retained until last local holder");
        let counter = match self.charge {
            ControlConnectionCharge::PendingCommand => &mut local.commands,
            ControlConnectionCharge::EventFrame => &mut local.events,
            ControlConnectionCharge::SseFrame => &mut local.sse,
            ControlConnectionCharge::GrpcStream => &mut local.grpc,
        };
        *counter = counter
            .checked_sub(1)
            .expect("same original local holder returned once");
        if local.closed && local.empty() {
            state.connections.remove(&self.connection.original.id);
        }
        let counter = match self.charge {
            ControlConnectionCharge::PendingCommand => Some(&mut state.used.pending_commands),
            ControlConnectionCharge::EventFrame | ControlConnectionCharge::SseFrame => None,
            ControlConnectionCharge::GrpcStream => Some(&mut state.used.grpc_requests),
        };
        if let Some(counter) = counter {
            *counter = counter
                .checked_sub(1)
                .expect("same Root command or RPC returned once");
        }
        drop(state);
        self.connection.owner.notify_capacity();
    }
}

impl ControlConnectionPermit {
    pub fn command_custody(&self) -> Option<super::ControlCommandCustody> {
        Some(super::ControlCommandCustody {
            owner: Arc::downgrade(&self.connection.owner),
            live: Arc::downgrade(self.command_identity.as_ref()?),
        })
    }
}

impl ControlConnectionBudget {
    /// The original connection JoinSet installs its opaque actual registration
    /// before opening the original handler's start gate. No numeric ID setter.
    pub fn register_command_task(&self, task: tokio::task::AbortHandle) -> bool {
        self.original.command_task.set(task).is_ok()
    }
}
impl ControlConnectionPermit {
    pub fn command_owner(&self) -> Arc<crate::EmbeddedCommandOwner> {
        self.connection.owner.command_owner()
    }
    pub(crate) fn original_command_task(&self) -> Option<tokio::task::AbortHandle> {
        self.connection.original.command_task.get().cloned()
    }
}
