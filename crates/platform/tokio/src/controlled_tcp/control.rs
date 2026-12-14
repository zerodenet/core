use super::{socket::Socket, Shared, TokioSocket};
use crate::contract::{
    lifecycle::{ChannelControl, CloseReport, Unfinished},
    ChannelError, CloseReason, DeliveryState, Impact, Reason, Stage,
};
use std::{
    io,
    sync::{Arc, Weak},
};
use tokio::time::{sleep_until, Duration, Instant};

/// Retains the same original socket after I/O cancellation or close interruption.
/// A receipt covers this descriptor, not TLS notification or remote delivery.
pub struct ControlledTcpControl {
    pub(super) shared: Arc<Shared>,
    pub(super) reported: bool,
}
/// Read-only weak observation; it retains no original or close authority.
#[derive(Clone)]
pub(crate) struct ControlledTcpCloseObserver(Weak<Shared>);
pub(crate) struct TcpCloseObservation {
    pub(crate) closed: bool,
    pub(crate) first_fault: Option<Arc<io::Error>>,
    pub(crate) disposition_unknown: Option<Arc<io::Error>>,
    pub(crate) operation_pending: bool,
}
impl ControlledTcpControl {
    pub(crate) fn original_endpoints(
        &self,
    ) -> io::Result<(std::net::SocketAddr, std::net::SocketAddr)> {
        Ok((self.shared.local_addr()?, self.shared.peer_addr()?))
    }
    /// Stop observation only; it is never an original-close receipt.
    pub fn is_cancelled(&self) -> bool {
        self.shared.cancel.is_cancelled()
    }
    pub(crate) fn close_observer(&self) -> ControlledTcpCloseObserver {
        ControlledTcpCloseObserver(Arc::downgrade(&self.shared))
    }
}
impl ControlledTcpCloseObserver {
    // Call with no enclosing carrier/scope/resource lock. StateGuard may flush
    // an external pending waker after it releases the original native lock.
    pub(crate) fn observe(&self) -> Option<TcpCloseObservation> {
        let shared = self.0.upgrade()?;
        let state = shared.state();
        Some(TcpCloseObservation {
            closed: state.closed,
            first_fault: state.error.clone(),
            // A synchronous poll lease is pending I/O, not a close fault. The
            // actual close sentinel (including an unwound unknown disposition)
            // remains distinct from the first returned native-close error.
            disposition_unknown: (!state.polling && !state.closing)
                .then(|| state.unknown.clone())
                .flatten(),
            operation_pending: state.polling || state.closing || state.protecting,
        })
    }
}
#[cfg_attr(
    windows,
    expect(
        clippy::large_enum_variant,
        reason = "keep the original Windows socket and close custody inline without an unmetered allocation during failure cleanup"
    )
)]
enum CloseAction<'a> {
    Closed,
    Unfinished,
    Protecting,
    Fault(Arc<io::Error>),
    Original(Socket, CloseInFlight<'a>),
    Retry(Arc<io::Error>, CloseInFlight<'a>),
}
struct CloseInFlight<'a> {
    shared: &'a Shared,
    active: bool,
}
impl CloseInFlight<'_> {
    fn returned(mut self, result: io::Result<bool>) {
        self.active = false;
        self.shared.close_returned(result);
    }
}
impl Drop for CloseInFlight<'_> {
    fn drop(&mut self) {
        if self.active {
            // The synchronous close unwound without a disposition. Preserve
            // its original unknown source, but end the live-operation window.
            self.shared.state().closing = false;
        }
    }
}
impl Shared {
    fn close_action(&self, deadline: Instant) -> CloseAction<'_> {
        self.close_action_until(Some(deadline))
    }
    fn close_action_until(&self, deadline: Option<Instant>) -> CloseAction<'_> {
        // Prepare the unconfirmed disposition before taking the original. If
        // deregistration, socket conversion or close unwinds, it stays retained.
        let unknown = Arc::new(io::Error::other(
            "original TCP close did not return an observed disposition",
        ));
        let mut state = self.state();
        if state.closed {
            return CloseAction::Closed;
        }
        if state.polling {
            return CloseAction::Unfinished;
        }
        if state.protecting {
            return if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                CloseAction::Unfinished
            } else {
                CloseAction::Protecting
            };
        }
        if state.closing {
            return CloseAction::Unfinished;
        }
        if let Some(unknown) = &state.unknown {
            return CloseAction::Fault(unknown.clone());
        }
        if state.retry.is_none() {
            if let Some(source) = &state.error {
                return CloseAction::Fault(source.clone());
            }
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return CloseAction::Unfinished;
        }
        // The inflight marker cannot be mistaken for successful empty ownership
        // by another/reentrant close observer. There is no await in this window.
        state.closing = true;
        state.unknown = Some(unknown);
        if let Some(socket) = state.socket.take() {
            return CloseAction::Original(
                socket,
                CloseInFlight {
                    shared: self,
                    active: true,
                },
            );
        }
        if let Some(source) = state.retry.take() {
            return CloseAction::Retry(
                source,
                CloseInFlight {
                    shared: self,
                    active: true,
                },
            );
        }
        state.closing = false;
        CloseAction::Fault(state.unknown.as_ref().expect("installed unknown").clone())
    }
    fn close_returned(&self, result: io::Result<bool>) {
        // No original descriptor or external source object is dropped under the
        // state lock. The first real fault Arc stays stable across known-open
        // Windows retries; only that retry's exact retained SOCKET may be used.
        let result = result.map_err(Arc::new);
        let (unknown, old_retry, unused_error, confirmed) = {
            let mut state = self.state();
            state.closing = false;
            let unknown = state.unknown.take();
            let old_retry = state.retry.take();
            let unused_error = match result {
                Ok(true) => {
                    state.closed = true;
                    None
                }
                Ok(false) => {
                    // A retry with no known-open original is still unconfirmed.
                    state.unknown = unknown.clone();
                    None
                }
                Err(source) => {
                    state.error.get_or_insert_with(|| source.clone());
                    if TokioSocket::close_is_retryable(&source) {
                        state.retry = Some(source);
                        None
                    } else {
                        Some(source)
                    }
                }
            };
            (unknown, old_retry, unused_error, state.closed)
        };
        self.capture_close_sources();
        drop((unknown, old_retry, unused_error));
        if confirmed {
            let observer = self
                .observer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            // Native close disposition is already durable, even if this external
            // observer destructor re-enters control or panics.
            drop(observer);
        }
    }
}
pub(super) mod failures;
pub use failures::TcpCloseSources;
mod ready;
impl ChannelControl for ControlledTcpControl {
    fn cancel(&self, _: CloseReason) {
        self.shared.cancel.cancel();
    }
    async fn wait_closed(&mut self, deadline: Instant) -> Result<CloseReport, ChannelError> {
        if !self.close_without_receipt(deadline).await? {
            return Ok(CloseReport {
                unfinished: vec![Unfinished::Io(self.shared.label.clone())],
                ..Default::default()
            });
        }
        let mut report = CloseReport::default();
        if !self.reported {
            report.closed_io.push(self.shared.label.clone());
            self.reported = true;
        }
        Ok(report)
    }
}
impl ControlledTcpControl {
    /// Drive this same native original without consuming its close report.
    /// Failed connect preparation can prove non-submission while its retained
    /// owner still owes the original report, user return and Scope joins.
    pub(crate) async fn close_without_receipt(
        &mut self,
        deadline: Instant,
    ) -> Result<bool, ChannelError> {
        self.cancel(CloseReason::Shutdown);
        loop {
            let protect_done = self.shared.protect_done.notified();
            tokio::pin!(protect_done);
            protect_done.as_mut().enable();
            match self.shared.close_action(deadline) {
                CloseAction::Closed => {
                    if let Some(fault) = self.shared.unreceived_close_fault() {
                        return Err(fault);
                    }
                    return Ok(true);
                }
                CloseAction::Unfinished => return Ok(false),
                CloseAction::Protecting => {
                    tokio::select! {
                        biased;
                        _ = &mut protect_done => continue,
                        _ = sleep_until(deadline) => return Ok(false),
                    }
                }
                CloseAction::Fault(source) => {
                    return Err(self.shared.close_fault(source));
                }
                CloseAction::Original(socket, flight) => {
                    flight.returned(socket.close().map(|()| true))
                }
                CloseAction::Retry(source, flight) => {
                    flight.returned(TokioSocket::retry_close(&source))
                }
            }
            // Cancellation/deadline never disposes of a known-open original.
            // Native/observer/waker operations above and this timer run lock-free.
            let retry = { self.shared.state().retry.is_some() };
            if retry {
                sleep_until(deadline.min(Instant::now() + Duration::from_millis(10))).await;
            }
        }
    }
}
impl Drop for ControlledTcpControl {
    fn drop(&mut self) {
        self.shared.cancel.cancel();
    }
}

#[cfg(test)]
#[path = "../../tests/controlled_tcp/close_disposition.rs"]
mod tests;
