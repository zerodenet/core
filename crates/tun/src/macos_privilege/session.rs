//! Same-source finite helper responsibility; it owns no Host or task authority.
use super::{
    peer_effective_uid, process, tool,
    transfer::{Original, Transfer, TransferOwner},
    HelperProgram, HelperRequest, HelperResponse, HelperSocketGuard,
};
use crate::packet_memory::{PacketMemoryView, PacketMetadataArc, PacketMetadataWeak};
use std::{
    io,
    os::fd::{FromRawFd, RawFd},
    os::unix::net::UnixStream,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Condvar, Mutex,
    },
};
mod access;
pub(in crate::macos_privilege) use access::CommandMode;
pub use access::MacosHelperContext;
mod authorization;
pub(super) use access::current;
mod cleanup;
mod connection;
mod creation;
mod failures;
mod files;
pub(crate) use files::{
    has_owned_context, journal_encode, journal_lock, journal_lock_retained, journal_read,
    journal_sync_directory, journal_write, MacosRouteFileAccess, MacosRouteLock,
};
mod growth;
mod native;
mod progress;
mod query;
mod retire;
pub(crate) use query::{route_query, route_table};
mod rpc;
mod wake;
use failures::{Failures, Phase};

pub const MACOS_TUN_AUTHORIZATION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(35);
pub const MACOS_TUN_DEVICE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Clone)]
pub struct MacosHelperOwner(PacketMetadataArc<Session>);
#[derive(Clone)]
pub struct MacosHelperAccess(PacketMetadataWeak<Session>);
pub struct MacosHelperLease {
    owner: MacosHelperOwner,
}
struct Session {
    epochs: [Mutex<Epoch>; 2],
    files: Mutex<files::Files>,
    current: AtomicUsize,
    stopped: AtomicBool,
    route_held: AtomicBool,
    initial_driver_returned: AtomicBool,
    wake: Condvar,
    wake_io: Mutex<wake::Wake>,
    dedicated_worker: bool,
    wait: Mutex<wake::PendingSignals>,
    failures: PacketMetadataArc<Failures>,
    command_controls: [PacketMetadataArc<super::command::control::CommandControl>; 2],
    output_limit: usize,
    memory: PacketMemoryView,
}
struct Epoch {
    id: u64,
    native: native::Native,
    transfer: TransferOwner,
    tools: tool::Supervisor,
    rpc: rpc::Rpc,
    stage: Stage,
    command: u64,
    create_attempted: bool,
    startup_wait: Option<StartupWait>,
    shutdown_started: bool,
    local_tool: tool::ChildOriginal,
    local_file: Option<Original>,
    _peer_request: crate::packet_memory::PacketMetadataCredit,
    growth: Option<growth::Growth>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Cold,
    Accept,
    Hello,
    SupervisorRequest,
    SupervisorFd,
    SupervisorAck,
    Ready,
}

#[derive(Clone, Copy)]
struct StartupWait {
    deadline: std::time::Instant,
    timeout_message: &'static str,
}

#[cfg(test)]
#[path = "session/startup_tests.rs"]
mod startup_tests;

impl StartupWait {
    fn authorization() -> Self {
        Self {
            deadline: std::time::Instant::now() + MACOS_TUN_AUTHORIZATION_TIMEOUT,
            timeout_message: "waiting for macOS TUN authorization and helper connection timed out",
        }
    }

    fn device() -> Self {
        Self {
            deadline: std::time::Instant::now() + MACOS_TUN_DEVICE_TIMEOUT,
            timeout_message: "authorized macOS TUN device acquisition timed out",
        }
    }

    fn poll_timeout(self, max_ms: i32) -> io::Result<i32> {
        let remaining = self
            .deadline
            .saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                self.timeout_message,
            ));
        }
        Ok(remaining.as_millis().max(1).min(max_ms as u128) as i32)
    }
}
impl MacosHelperOwner {
    /// Concrete memory only, obtained from the same native provider's grant.
    /// All two-epoch fixed payloads/weak headers are paid before native IO.
    pub fn prepare(
        memory: &PacketMemoryView,
        output_limit: usize,
        dedicated_worker: bool,
        request_capacity: usize,
    ) -> io::Result<Self> {
        if output_limit == 0 {
            return Err(io::Error::other("helper output allowance is zero"));
        }
        let owner_layout = PacketMetadataArc::<Session>::layout().map_err(io::Error::other)?;
        let failures_layout = PacketMetadataArc::<Failures>::layout().map_err(io::Error::other)?;
        let control_layout = PacketMetadataArc::<super::command::control::CommandControl>::layout()
            .map_err(io::Error::other)?;
        let transfer_layout = PacketMetadataArc::<Transfer>::layout().map_err(io::Error::other)?;
        let output_layout = super::command::inline::Storage::layout().map_err(io::Error::other)?;
        if request_capacity < rpc::CAPACITY {
            return Err(io::Error::other(
                "helper request layout is smaller than bootstrap framing",
            ));
        }
        let request_layout = rpc::Request::layout(request_capacity);
        let all = owner_layout
            .checked_add(failures_layout)
            .and_then(|layout| layout.checked_add(transfer_layout))
            .and_then(|layout| layout.checked_add(transfer_layout))
            .and_then(|layout| layout.checked_add(request_layout))
            .and_then(|layout| layout.checked_add(request_layout))
            .and_then(|layout| layout.checked_add(request_layout))
            .and_then(|layout| layout.checked_add(request_layout))
            .map_err(io::Error::other)?;
        let all = all
            .checked_add(output_layout)
            .and_then(|layout| layout.checked_add(output_layout))
            .and_then(|layout| layout.checked_add(output_layout))
            .and_then(|layout| layout.checked_add(output_layout))
            .map_err(io::Error::other)?;
        let all = all
            .checked_add(control_layout)
            .and_then(|layout| layout.checked_add(control_layout))
            .map_err(io::Error::other)?;
        let mut credit = memory
            .reserve_driver_metadata(all)
            .map_err(io::Error::other)?;
        let command_controls = [
            PacketMetadataArc::from_prepaid(
                super::command::control::CommandControl::new(),
                credit.split(control_layout).map_err(io::Error::other)?,
            )
            .map_err(|(source, _, _)| io::Error::other(source))?,
            PacketMetadataArc::from_prepaid(
                super::command::control::CommandControl::new(),
                credit.split(control_layout).map_err(io::Error::other)?,
            )
            .map_err(|(source, _, _)| io::Error::other(source))?,
        ];
        let faults = PacketMetadataArc::from_prepaid(
            Failures::with_controls(command_controls.clone()),
            credit.split(failures_layout).map_err(io::Error::other)?,
        )
        .map_err(|(source, _, _)| io::Error::other(source))?;
        let mut epochs = [None, None];
        for (index, slot) in epochs.iter_mut().enumerate() {
            let id = super::UTUN_HELPER_SEQUENCE
                .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                    value.checked_add(1)
                })
                .map_err(|_| io::Error::other("helper original sequence exhausted"))?;
            let transfer = TransferOwner::from_prepaid(
                id,
                credit.split(transfer_layout).map_err(io::Error::other)?,
            )?;
            let mut rpc = rpc::Rpc::from_prepaid(
                request_capacity,
                credit.split(request_layout).map_err(io::Error::other)?,
            )?;
            rpc.bind_metadata(memory.clone(), output_limit)?;
            let outputs = [
                super::command::inline::Storage::from_prepaid(
                    credit.split(output_layout).map_err(io::Error::other)?,
                )?,
                super::command::inline::Storage::from_prepaid(
                    credit.split(output_layout).map_err(io::Error::other)?,
                )?,
            ];
            rpc.bind_output_storage(outputs);
            *slot = Some(Mutex::new(Epoch {
                id,
                native: native::Native::new(),
                transfer,
                tools: tool::Supervisor::from_source(command_controls[index].clone()),
                rpc,
                stage: Stage::Cold,
                command: 0,
                create_attempted: false,
                startup_wait: None,
                shutdown_started: false,
                local_tool: tool::ChildOriginal::new(),
                local_file: None,
                _peer_request: credit.split(request_layout).map_err(io::Error::other)?,
                growth: None,
            }));
        }
        let [first, second] = epochs;
        let session = Session {
            epochs: [first.unwrap(), second.unwrap()],
            files: Mutex::default(),
            current: AtomicUsize::new(0),
            stopped: AtomicBool::new(false),
            route_held: AtomicBool::new(false),
            initial_driver_returned: AtomicBool::new(!dedicated_worker),
            wake: Condvar::new(),
            wake_io: Mutex::new(wake::Wake::new()),
            dedicated_worker,
            wait: Mutex::new(wake::PendingSignals::default()),
            failures: faults,
            command_controls,
            output_limit,
            memory: memory.clone(),
        };
        PacketMetadataArc::from_prepaid(session, credit)
            .map(Self)
            .map_err(|(source, _, _)| io::Error::other(source))
    }
    pub fn access(&self) -> MacosHelperAccess {
        MacosHelperAccess(PacketMetadataArc::downgrade(&self.0))
    }
    pub fn stop(&self) {
        self.0.stopped.store(true, Ordering::Release);
        for original in &self.0.command_controls {
            original.request_stop();
        }
        self.0.notify();
    }
    /// Invoked only by the concrete runtime provider after matching its actual
    /// helper worker TaskJoined AND released registration/failure acceptance.
    /// Weak Access consumers cannot call this or install an unrelated witness.
    pub fn observe_initial_driver_returned(&self) {
        self.0
            .initial_driver_returned
            .store(true, Ordering::Release);
        self.0.notify();
    }
    pub fn lease_routes(&self) -> io::Result<MacosHelperLease> {
        if self.0.stopped.load(Ordering::Acquire) {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        if self.0.route_held.swap(true, Ordering::AcqRel) {
            return Err(io::Error::other(
                "same Source already has its route helper lease",
            ));
        }
        Ok(MacosHelperLease {
            owner: self.clone(),
        })
    }
    pub fn same_owner(&self, other: &Self) -> bool {
        PacketMetadataArc::ptr_eq(&self.0, &other.0)
    }
    pub fn require_closed(&self) -> io::Result<()> {
        self.0.require_closed()
    }
    pub fn failure(&self) -> Option<zero_traits::packet_metadata::PacketMetadataError> {
        self.0
            .failures
            .any()
            .then(|| self.0.failures.clone().into_error())
    }
}
impl Drop for MacosHelperLease {
    fn drop(&mut self) {
        self.owner.0.route_held.store(false, Ordering::Release);
        self.owner.0.notify();
    }
}
impl Session {
    fn retain(&self, epoch: usize, phase: Phase, source: io::Error) {
        if self.failures.retain(epoch, phase, source) {
            self.notify();
        }
    }
}
