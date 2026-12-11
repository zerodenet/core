//! Bounded original UDP ownership, including acquisition failure and rotation.
//! Dropping an I/O handle never releases its owner's native reservation.
mod acquire;
#[cfg(any(test, feature = "test-support"))]
pub mod registration_test;
mod source_totals;
mod totals;
pub use source_totals::SourceDatagramTotalsBinding;
pub use totals::BoundDatagramTotalsBinding;
pub(crate) use totals::BoundTotalsOriginal;
mod control;
pub use control::{
    ControlledDatagramClosed, ControlledDatagramControl, ControlledDatagramIdentity,
    DatagramControlObservation,
};
mod evidence;
mod flags;
mod io;
pub mod listener;
pub mod metadata;
pub mod metadata_pool;
mod observation;
pub mod provider;
mod report;
#[cfg(test)]
mod tests;
mod wake_relay;
use crate::{EgressInterface, TokioDatagramSocket};
use std::{
    collections::BTreeMap,
    fmt, io as std_io,
    num::NonZeroUsize,
    sync::{Arc, Mutex, MutexGuard},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DatagramReservationId(u64);
impl DatagramReservationId {
    pub fn get(self) -> u64 {
        self.0
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DatagramCloseReceipt {
    id: DatagramReservationId,
}
impl DatagramCloseReceipt {
    pub fn reservation(self) -> DatagramReservationId {
        self.id
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcquisitionOutcome {
    /// The operation never acquired a native handle.
    KnownNoNative,
    /// The original handle was explicitly closed, with a successful OS result.
    Closed(DatagramCloseReceipt),
    /// No close confirmation exists. This reservation stays charged.
    Unknown(DatagramReservationId),
}
#[derive(Debug)]
pub struct DatagramAcquisitionError {
    pub reservation: Option<DatagramReservationId>,
    pub outcome: AcquisitionOutcome,
    pub source: Arc<std_io::Error>,
    evidence: Option<evidence::AcquisitionEvidence>,
}
impl fmt::Display for DatagramAcquisitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.source.fmt(f)
    }
}
impl std::error::Error for DatagramAcquisitionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.source.as_ref())
    }
}
#[derive(Debug)]
pub struct UnconfirmedDatagram {
    pub reservation: DatagramReservationId,
    pub source: Arc<std_io::Error>,
    pub acquisition_source: Option<Arc<std_io::Error>>,
}
#[derive(Debug, Default)]
pub struct DatagramOwnerReport {
    pub confirmed_closed: u64,
    pub retained_live: usize,
    pub known_no_native: u64,
    /// Exact bounded original sources, including the native close source.
    pub unconfirmed: Vec<UnconfirmedDatagram>,
}
impl DatagramOwnerReport {
    pub fn is_complete(&self) -> bool {
        self.retained_live == 0 && self.unconfirmed.is_empty()
    }
}
/// The caller retains this owner for the actual resource's whole lifetime.
/// `limit` counts reserved, live, retiring and unknown originals together.
pub struct ControlledDatagramOwner {
    identity: Arc<()>,
    limit: NonZeroUsize,
    next: u64,
    entries: BTreeMap<DatagramReservationId, Arc<Entry>>,
    confirmed_closed: u64,
    known_no_native: u64,
    totals: Option<totals::BoundDatagramTotalsBinding>,
    source_totals: Option<SourceDatagramTotalsBinding>,
    #[cfg(any(test, feature = "test-support"))]
    registration_pause: Option<Arc<registration_test::Gate>>,
}
struct Entry {
    id: DatagramReservationId,
    view_live: std::sync::atomic::AtomicBool,
    source_charge: std::sync::OnceLock<source_totals::Charge>,
    listener_users: std::sync::OnceLock<Arc<listener::ListenerUsers>>,
    creation_running: std::sync::atomic::AtomicBool,
    source_failed: std::sync::atomic::AtomicBool,
    source_published: std::sync::atomic::AtomicBool,
    source_changed: Arc<tokio::sync::Notify>,
    closed_receipt: Arc<std::sync::OnceLock<DatagramCloseReceipt>>,
    provider: std::sync::OnceLock<provider::DatagramProviderRegistration>,
    retired: crate::contract::CancellationToken,
    native: Mutex<NativeHandleState>,
    // Prepared before the original fd exists; installed before consuming OS
    // registration/close calls, including panic or cancellation of the caller.
    uncertain: Arc<std_io::Error>,
    // One canonical actual close fault per original. Native Unknown separately
    // retains the latest retryable SOCKET source; never retry using this history.
    first_close_failure: std::sync::OnceLock<Arc<std_io::Error>>,
    close_running: std::sync::atomic::AtomicBool,
    control_issued: std::sync::atomic::AtomicBool,
    acquisition_failure: Mutex<Option<Arc<std_io::Error>>>,
    packet_failure: Mutex<Option<Arc<std_io::Error>>>,
    wake_relay: Arc<wake_relay::WakeRelay>,
}
enum NativeHandleState {
    Reserved,
    Raw(std::net::UdpSocket),
    Live(TokioDatagramSocket),
    Unknown(Arc<std_io::Error>),
    Closed,
    NoNative,
}
impl Entry {
    fn lock(&self) -> MutexGuard<'_, NativeHandleState> {
        self.native
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}
/// Unique non-cloneable I/O view. The persistent owner retains the original.
/// The caller must serialize native receive polling, just as for Tokio UDP.
pub struct ControlledDatagramSocket {
    entry: Arc<Entry>,
    interface: Option<EgressInterface>,
    egress_control: Option<crate::EgressInterfaceControl>,
    bound_protector: Option<crate::socket_protector::SocketProtectorHandle>,
    protected_at_bind: bool,
    acquiring: Option<AcquisitionGuard>,
}
impl ControlledDatagramSocket {
    pub(crate) fn bound_protector(
        &self,
    ) -> Option<&crate::socket_protector::SocketProtectorHandle> {
        self.bound_protector.as_ref()
    }
    pub(crate) fn is_protected_at_bind(&self) -> bool {
        self.protected_at_bind || self.bound_protector.is_some()
    }
}
impl fmt::Debug for ControlledDatagramOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlledDatagramOwner")
            .field("limit", &self.limit)
            .field("retained", &self.entries.len())
            .finish_non_exhaustive()
    }
}
impl fmt::Debug for ControlledDatagramSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ControlledDatagramSocket")
            .field(&self.entry.id)
            .finish()
    }
}
impl ControlledDatagramOwner {
    /// Pure census of originals not yet consumed from this actual owner. Closed
    /// but unharvested entries remain charged; no native state/poll is queried.
    pub fn retained_original_count(&self) -> usize {
        self.entries.len()
    }

    pub fn new(limit: NonZeroUsize) -> Self {
        Self {
            identity: Arc::new(()),
            limit,
            next: 0,
            entries: BTreeMap::new(),
            confirmed_closed: 0,
            known_no_native: 0,
            totals: None,
            source_totals: None,
            #[cfg(any(test, feature = "test-support"))]
            registration_pause: None,
        }
    }
    fn reap_confirmed(&mut self) {
        self.entries.retain(|_, entry| match &*entry.lock() {
            NativeHandleState::Closed => {
                self.confirmed_closed += 1;
                false
            }
            NativeHandleState::NoNative => {
                self.known_no_native += 1;
                false
            }
            _ => true,
        });
    }
    pub fn occupied(&mut self) -> usize {
        self.reap_confirmed();
        self.entries.len()
    }
    /// Whether this owner still retains the exact reservation. Confirmed
    /// entries are removed only after their receipts entered owner accounting.
    pub fn retains(&self, id: DatagramReservationId) -> bool {
        self.entries.contains_key(&id)
    }
    fn reserve(&mut self) -> Result<(Arc<Entry>, AcquisitionGuard), DatagramAcquisitionError> {
        self.reap_confirmed();
        let denied = |message| {
            self.acquisition_error(
                None,
                AcquisitionOutcome::KnownNoNative,
                Arc::new(std_io::Error::other(message)),
            )
        };
        // An unresolved original cannot be repaired by opening another one.
        if let Some((id, source)) = self
            .entries
            .values()
            .find_map(|entry| match &*entry.lock() {
                NativeHandleState::Unknown(source)
                    if !entry
                        .creation_running
                        .load(std::sync::atomic::Ordering::Acquire) =>
                {
                    Some((entry.id, entry.close_failure_source(source)))
                }
                _ => None,
            })
        {
            return Err(self.acquisition_error(Some(id), AcquisitionOutcome::Unknown(id), source));
        }
        if self.entries.len() >= self.limit.get() {
            return Err(denied("original UDP reservation capacity exhausted"));
        }
        let next = self
            .next
            .checked_add(1)
            .ok_or_else(|| denied("original UDP reservation identity exhausted"))?;
        let id = DatagramReservationId(self.next);
        let entry = Arc::new(Entry {
            id,
            view_live: std::sync::atomic::AtomicBool::new(false),
            creation_running: std::sync::atomic::AtomicBool::new(true),
            source_charge: std::sync::OnceLock::new(),
            listener_users: std::sync::OnceLock::new(),
            source_failed: std::sync::atomic::AtomicBool::new(false),
            source_published: std::sync::atomic::AtomicBool::new(false),
            source_changed: Arc::new(tokio::sync::Notify::new()),
            closed_receipt: Arc::new(std::sync::OnceLock::new()),
            provider: std::sync::OnceLock::new(),
            retired: crate::contract::CancellationToken::new(),
            native: Mutex::new(NativeHandleState::Reserved),
            first_close_failure: std::sync::OnceLock::new(),
            close_running: std::sync::atomic::AtomicBool::new(false),
            control_issued: std::sync::atomic::AtomicBool::new(false),
            uncertain: Arc::new(std_io::Error::other(
                "original UDP native operation remains unconfirmed",
            )),
            acquisition_failure: Mutex::new(None),
            packet_failure: Mutex::new(None),
            wake_relay: wake_relay::WakeRelay::new(),
        });
        let acquiring = AcquisitionGuard(entry.clone());
        if let Some(totals) = &self.totals {
            totals
                .root
                .reserve_bound(Arc::new(BoundTotalsOriginal::new(
                    entry.clone(),
                    totals.clone(),
                )))
                .map_err(|source| {
                    self.acquisition_error(
                        None,
                        AcquisitionOutcome::KnownNoNative,
                        Arc::new(std_io::Error::new(std_io::ErrorKind::WouldBlock, source)),
                    )
                })?;
        }
        if let Some(binding) = &self.source_totals {
            let charge = binding.reserve(&entry).map_err(|source| {
                self.acquisition_error(
                    None,
                    AcquisitionOutcome::KnownNoNative,
                    Arc::new(std_io::Error::new(std_io::ErrorKind::WouldBlock, source)),
                )
            })?;
            assert!(
                entry.source_charge.set(charge).is_ok(),
                "one sameRoot charge per original"
            );
        }
        self.entries.insert(id, entry.clone());
        self.next = next;
        Ok((entry, acquiring))
    }
    /// Report extraction does not clear unknown originals or their sources.
    /// The caller must persist returned successful receipts before suspension.
    pub fn take_report(&mut self) -> DatagramOwnerReport {
        self.reap_confirmed();
        let mut report = DatagramOwnerReport {
            confirmed_closed: std::mem::take(&mut self.confirmed_closed),
            retained_live: 0,
            known_no_native: std::mem::take(&mut self.known_no_native),
            unconfirmed: Vec::new(),
        };
        for entry in self.entries.values() {
            match &*entry.lock() {
                // The unlocked synchronous native operation still owns its
                // provisional unwind marker. A pending operation is retained
                // live; after its guard ends a real Unknown remains visible.
                NativeHandleState::Unknown(_)
                    if entry
                        .close_running
                        .load(std::sync::atomic::Ordering::Acquire)
                        || entry
                            .creation_running
                            .load(std::sync::atomic::Ordering::Acquire) =>
                {
                    report.retained_live += 1;
                }
                NativeHandleState::Unknown(source) => {
                    report.unconfirmed.push(UnconfirmedDatagram {
                        reservation: entry.id,
                        source: entry.close_failure_source(source),
                        acquisition_source: entry
                            .acquisition_failure
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .clone(),
                    })
                }
                _ => report.retained_live += 1,
            }
        }
        report
    }
    /// Call only after the actual consumer stopped using these originals.
    /// This reports real OS close outcomes, never a task-exit assertion.
    pub fn close_all(&mut self) -> DatagramOwnerReport {
        for entry in self.entries.values() {
            if entry
                .creation_running
                .load(std::sync::atomic::Ordering::Acquire)
            {
                // The protector may still borrow this raw FD. Revoke first;
                // the acquisition lease must return it before close.
                entry.retire_io();
            } else {
                let _ = entry.close();
            }
        }
        self.take_report()
    }
}
impl Entry {
    fn retire_io(&self) {
        // Mark before cancellation can invoke an external caller. No state
        // lock is held while cancellation or relay wake/drop code runs.
        self.wake_relay.mark_retired();
        self.retired.cancel();
        self.wake_relay.notify_all();
    }
    fn close(&self) -> Result<DatagramCloseReceipt, Arc<std_io::Error>> {
        self.retire_io();
        let _claim = NativeCloseClaim::acquire(&self.close_running)
            .ok_or_else(|| self.uncertain.clone())?
            .notify_on_release(&self.source_changed);
        self.close_locked(self.lock())
    }
    /// None is an actual in-progress native gate/close lease, never a receipt.
    fn try_close(&self) -> Option<Result<DatagramCloseReceipt, Arc<std_io::Error>>> {
        self.retire_io();
        if self
            .creation_running
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return None;
        }
        let _claim =
            NativeCloseClaim::acquire(&self.close_running)?.notify_on_release(&self.source_changed);
        let native = match self.native.try_lock() {
            Ok(native) => native,
            Err(std::sync::TryLockError::Poisoned(error)) => error.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return None,
        };
        Some(self.close_locked(native))
    }
    fn close_locked(
        &self,
        mut native: MutexGuard<'_, NativeHandleState>,
    ) -> Result<DatagramCloseReceipt, Arc<std_io::Error>> {
        // Detach the original under its state lock, then perform native close
        // and runtime deregistration outside it. Deregistration can drop/wake
        // an externally supplied I/O waker; it may synchronously reenter us.
        let original = {
            if matches!(&*native, NativeHandleState::Closed) {
                return Ok(DatagramCloseReceipt { id: self.id });
            }
            if matches!(
                &*native,
                NativeHandleState::Reserved | NativeHandleState::NoNative
            ) {
                *native = NativeHandleState::NoNative;
                return Err(Arc::new(std_io::Error::other(
                    "no native UDP socket was acquired",
                )));
            }
            if let NativeHandleState::Unknown(source) = &*native {
                if !TokioDatagramSocket::close_is_retryable(source) {
                    return Err(self.close_failure_source(source));
                }
            }
            std::mem::replace(
                &mut *native,
                NativeHandleState::Unknown(self.uncertain.clone()),
            )
        };
        drop(native);
        let result = match original {
            NativeHandleState::Raw(socket) => {
                crate::datagram::native_close(socket).map_err(Arc::new)
            }
            NativeHandleState::Live(socket) => socket.close().map_err(Arc::new),
            NativeHandleState::Unknown(source) => match TokioDatagramSocket::retry_close(&source) {
                Ok(true) => Ok(()),
                Ok(false) => Err(source),
                Err(source) => Err(Arc::new(source)),
            },
            _ => unreachable!("native state checked under same lock"),
        };
        let mut native = self.lock();
        match result {
            Ok(()) => {
                *native = NativeHandleState::Closed;
                let receipt = DatagramCloseReceipt { id: self.id };
                let _ = self.closed_receipt.set(receipt);
                Ok(receipt)
            }
            Err(source) => {
                // Keep the current exact retry owner in native state. The first
                // diagnostic alone cannot identify a later retained SOCKET.
                let first = self
                    .first_close_failure
                    .get_or_init(|| source.clone())
                    .clone();
                let old = std::mem::replace(&mut *native, NativeHandleState::Unknown(source));
                drop(native);
                // Foreign error payloads may reenter the owner in Drop.
                drop(old);
                Err(first)
            }
        }
    }
    fn close_failure_source(&self, current: &Arc<std_io::Error>) -> Arc<std_io::Error> {
        self.first_close_failure.get().unwrap_or(current).clone()
    }
}

/// One real native-close operation, including the unlocked OS call. If that
/// call unwinds, Unknown remains in Entry and the operation lease is released.
struct NativeCloseClaim<'a> {
    flag: &'a std::sync::atomic::AtomicBool,
    changed: Option<&'a tokio::sync::Notify>,
}
impl<'a> NativeCloseClaim<'a> {
    fn acquire(flag: &'a std::sync::atomic::AtomicBool) -> Option<Self> {
        flag.compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        )
        .ok()
        .map(|_| Self {
            flag,
            changed: None,
        })
    }
    fn notify_on_release(mut self, changed: &'a tokio::sync::Notify) -> Self {
        self.changed = Some(changed);
        self
    }
}
impl Drop for NativeCloseClaim<'_> {
    fn drop(&mut self) {
        self.flag.store(false, std::sync::atomic::Ordering::Release);
        // The operation lease must end before an original waiter is woken.
        // Report-only claims deliberately do not generate progress events.
        if let Some(changed) = self.changed {
            changed.notify_waiters();
        }
    }
}

/// This only excludes an external closer from synchronous create/setup/register.
/// Ending acquisition is neither native closure, user return nor a task receipt.
struct AcquisitionGuard(Arc<Entry>);
impl Drop for AcquisitionGuard {
    fn drop(&mut self) {
        self.0
            .creation_running
            .store(false, std::sync::atomic::Ordering::Release);
        self.0.source_changed.notify_waiters();
    }
}
