use super::*;
use std::{
    sync::atomic::Ordering,
    task::{Context, Waker},
    time::{SystemTime, UNIX_EPOCH},
};

impl Pool {
    fn record_capacity_wait(&self) {
        if self.capacity_wait_since_unix_ms.load(Ordering::Acquire) == 0 {
            let since = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_millis() as u64)
                .unwrap_or(1)
                .max(1);
            self.capacity_wait_count.fetch_add(1, Ordering::Relaxed);
            self.capacity_wait_since_unix_ms
                .store(since, Ordering::Release);
        }
    }

    fn admission_ready(&self) {
        self.capacity_wait_since_unix_ms.store(0, Ordering::Release);
    }
}

impl ControlledTcpListener {
    /// Same persistent owner; finite library opt-in. No handshake or task starts.
    pub async fn accept_owned(&mut self) -> Result<(AcceptedTcp, SocketAddr), ChannelError> {
        self.accept_owned_with(|| {}).await
    }
    /// Ordinary Source admission waits on the same original local/global books.
    /// The finite library rejection API remains available as accept_owned().
    pub async fn accept_owned_wait(&mut self) -> Result<(AcceptedTcp, SocketAddr), ChannelError> {
        self.accept_wait(false).await
    }

    /// TCP routing starts a process lookup before admitting the session. Pay
    /// its failure cell alongside the primary so lookahead cannot take it.
    pub(crate) async fn accept_routed(
        &mut self,
    ) -> Result<(AcceptedTcp, SocketAddr), ChannelError> {
        self.accept_wait(true).await
    }

    async fn accept_wait(
        &mut self,
        routed: bool,
    ) -> Result<(AcceptedTcp, SocketAddr), ChannelError> {
        loop {
            match self
                .accept_owned_admitted(|| Ok(()), || {}, || {}, routed)
                .await
            {
                Ok(accepted) => return Ok(accepted),
                Err(source)
                    if source.stage == Stage::Prepare
                        && source.reason == Reason::Capacity
                        && source.delivery == DeliveryState::NotSubmitted =>
                {
                    let pool = self.shared.accepted.as_ref().ok_or_else(|| {
                        failure(
                            Stage::Prepare,
                            Reason::Unsupported,
                            "accepted TCP authority was not installed",
                        )
                    })?;
                    pool.record_capacity_wait();
                    pool.wait_capacity().await?;
                }
                Err(source) => return Err(source),
            }
        }
    }
    /// Charge an actual native candidate immediately before polling accept.
    /// A known Pending/no-native result returns that charge. After acquisition,
    /// error or unwind, the caller keeps it until this original entry closes.
    /// Callbacks run outside the listener and relay locks.
    pub async fn accept_owned_with_admission(
        &mut self,
        before: impl FnMut() -> Result<(), ChannelError>,
        no_native: impl FnMut(),
    ) -> Result<(AcceptedTcp, SocketAddr), ChannelError> {
        self.accept_owned_admitted(before, no_native, || {}, false)
            .await
    }
    pub(super) async fn accept_owned_with(
        &mut self,
        installed: impl FnMut(),
    ) -> Result<(AcceptedTcp, SocketAddr), ChannelError> {
        self.accept_owned_admitted(|| Ok(()), || {}, installed, false)
            .await
    }
    async fn accept_owned_admitted(
        &mut self,
        mut before: impl FnMut() -> Result<(), ChannelError>,
        mut no_native: impl FnMut(),
        mut installed: impl FnMut(),
        routed: bool,
    ) -> Result<(AcceptedTcp, SocketAddr), ChannelError> {
        let pool = self.shared.accepted.clone().ok_or_else(|| {
            failure(
                Stage::Prepare,
                Reason::Unsupported,
                "accepted TCP authority was not installed",
            )
        })?;
        let reservation = pool.reserve()?;
        let waiter = pool.relay.waiter();
        let cancelled = self.shared.cancel.clone().cancelled_owned();
        tokio::pin!(cancelled);
        let lookup_book = pool.task_failures.get().filter(|_| routed);
        let reserve_lookup = || async {
            match lookup_book {
                Some(book) => book.reserve_wait().await.map(Some),
                None => Ok(None),
            }
        };
        let mut lookup_wait = std::pin::pin!(reserve_lookup());
        poll_fn(|cx| {
            waiter.publish(cx.waker());
            let waker = Waker::from(pool.relay.clone());
            let mut native_cx = Context::from_waker(&waker);
            if cancelled.as_mut().poll(&mut native_cx).is_ready() {
                return Poll::Ready(Err(failure(
                    Stage::Prepare,
                    Reason::Revoked,
                    "accepted TCP admission revoked",
                )));
            }
            // The native relay only wakes on IO. Poll the metadata wait with
            // the caller's own waker so a refund alone can resume admission.
            let lookup = match lookup_wait.as_mut().poll(cx) {
                Poll::Ready(result) => {
                    lookup_wait.set(reserve_lookup());
                    result?
                }
                Poll::Pending => {
                    pool.record_capacity_wait();
                    return Poll::Pending;
                }
            };
            if let Err(error) = before() {
                return Poll::Ready(Err(error));
            }
            let critical = pool.relay.enter();
            let state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.retired || self.shared.cancel.is_cancelled() {
                drop(state);
                drop(critical);
                no_native();
                return Poll::Ready(Err(failure(
                    Stage::Prepare,
                    Reason::Revoked,
                    "accepted TCP admission revoked",
                )));
            }
            let Some(listener) = state.listener.as_ref() else {
                drop(state);
                drop(critical);
                no_native();
                return Poll::Ready(Err(failure(
                    Stage::Prepare,
                    Reason::Revoked,
                    "native listener unavailable",
                )));
            };
            // Preinstalled before Tokio's native accept AND its consuming child
            // registration. An unwind leaves this same sentinel charged.
            let charge = {
                let mut entry = reservation.entry.state();
                entry.phase = Phase::Acquiring;
                match pool.reserve_original(&reservation.entry) {
                    Ok(charge) => charge,
                    Err(error) => {
                        entry.phase = Phase::Waiting;
                        drop(entry);
                        drop(state);
                        drop(critical);
                        no_native();
                        return Poll::Ready(Err(error));
                    }
                }
            };
            match listener.poll_accept(&mut native_cx) {
                Poll::Pending => {
                    reservation.entry.state().phase = Phase::Waiting;
                    drop(state);
                    drop(critical);
                    if let Some(charge) = charge {
                        charge.release_settled();
                    }
                    no_native();
                    pool.admission_ready();
                    Poll::Pending
                }
                Poll::Ready(Err(source)) if is_transient_accept_error(&source) => {
                    reservation.entry.state().phase = Phase::Waiting;
                    drop(state);
                    drop(critical);
                    if let Some(charge) = charge {
                        charge.release_settled();
                    }
                    no_native();
                    pool.admission_ready();
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                Poll::Ready(Err(source)) => {
                    let mut error =
                        ChannelError::new(Stage::Prepare, Reason::Io, Impact::Component)
                            .with_source(source);
                    error.delivery = DeliveryState::Unknown;
                    Poll::Ready(Err(pool.remember(&reservation.entry, error, true)))
                }
                Poll::Ready(Ok((socket, peer))) => {
                    let (io, control) = ControlledTcpStream::from_accepted(
                        socket,
                        reservation.entry.cancel.clone(),
                    );
                    let installed_control = reservation.entry.control.set(AsyncMutex::new(control));
                    assert!(
                        installed_control.is_ok(),
                        "one actual accepted control per reservation"
                    );
                    reservation.entry.state().phase = Phase::Installed;
                    let io = AcceptedTcpStream {
                        io,
                        _usage: reservation.entry.users.as_ref().map(|users| users.view()),
                    };
                    // No original getter, configuration or external code ran
                    // before installing this exact control in the same entry.
                    installed();
                    if let Err(source) = io.io.configure_accepted() {
                        let error =
                            ChannelError::new(Stage::Prepare, Reason::Io, Impact::Component)
                                .with_source(source);
                        return Poll::Ready(Err(pool.remember(&reservation.entry, error, false)));
                    }
                    if let (Some(users), Some(cell)) = (&reservation.entry.users, lookup) {
                        *users.first_lookup.lock().unwrap() = Some(cell);
                    }
                    pool.state().transferred = true;
                    pool.admission_ready();
                    Poll::Ready(Ok((
                        AcceptedTcp {
                            io,
                            claim: AcceptedTcpClaim {
                                entry: reservation.entry.clone(),
                            },
                        },
                        peer,
                    )))
                }
            }
        })
        .await
    }
}

fn is_transient_accept_error(error: &std::io::Error) -> bool {
    if matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::Interrupted
    ) {
        return true;
    }
    #[cfg(unix)]
    {
        matches!(
            error.raw_os_error(),
            Some(libc::ECONNABORTED | libc::ECONNRESET | libc::EPROTO | libc::EINTR)
        )
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Networking::WinSock::{WSAECONNABORTED, WSAECONNRESET};
        matches!(error.raw_os_error(), Some(WSAECONNABORTED | WSAECONNRESET))
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}
