//! Retire the one actual pool before admitting a replacement.
use super::*;
impl DriverOwner {
    /// Marks the real pool unavailable synchronously. The owner remains in the
    /// DNS registry until shutdown has joined every driver and affected user.
    pub(crate) fn retire(&self) {
        let clients = {
            let mut state = self.state.lock().expect("DoH driver owner poisoned");
            state.closing = true;
            state
                .records
                .values()
                .chain(state.native.iter())
                .cloned()
                .collect::<Vec<_>>()
        };
        self.cancel.cancel();
        for client in clients {
            client.retire();
        }
        self.changed.notify_waiters();
    }
    /// Passive positive inventory/receiver observation. Registry/cold-cache
    /// callers may hold their own locks, so this never consumes exits or wakes.
    pub(crate) fn drained(&self) -> bool {
        let physically_retired = {
            let state = self.state.lock().expect("DoH driver owner poisoned");
            state.tasks.is_empty() && state.users.is_empty() && state.native.is_empty()
        };
        physically_retired && self.retained_failures_received()
    }
    /// Waits for a standalone driver slot when existing slots are occupied by
    /// exclusive non-reusable connections or retiring drivers, preserving the
    /// configured endpoint slot limit without failing concurrent one-shot
    /// detour requests early. Active reusable connections are never waited on
    /// so genuine budget exhaustion errors remain explicit.
    pub(in super::super) async fn wait_for_slot(
        &self,
        egress: &zero_platform_tokio::EgressInterfaceControl,
        expected_generation: u64,
        deadline: Instant,
    ) -> io::Result<()> {
        let mut gen_changes = egress.subscribe_generation();
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            self.reap();
            {
                let state = self.state.lock().expect("DoH driver owner poisoned");
                if state.closing {
                    return Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "DoH pool is closing",
                    ));
                }
                if let Some(source) = &state.failure {
                    return Err(io::Error::other(faults::Retained {
                        first: source.clone(),
                        hosts: state.host_failures.clone(),
                    }));
                }
                if egress.generation() != expected_generation {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "DoH egress changed while waiting for an exclusive connection slot",
                    ));
                }
                let has_waitable_slot = state
                    .records
                    .values()
                    .any(|client| !client.reusable || client.cancel.is_cancelled());
                if state.records.len() < self.limit || !has_waitable_slot {
                    return Ok(());
                }
            }
            let next = std::future::poll_fn(|cx| {
                let mut state = self.state.lock().expect("DoH driver owner poisoned");
                if state.closing || state.records.len() < self.limit {
                    return Poll::Ready(());
                }
                match state.tasks.poll_join_next_with_id(cx) {
                    Poll::Ready(Some(result)) => {
                        let client = state.exit(result);
                        drop(state);
                        client.retire();
                        self.changed.notify_waiters();
                        Poll::Ready(())
                    }
                    _ => Poll::Pending,
                }
            });
            let wait_gen = async {
                loop {
                    if egress.generation() != expected_generation {
                        return;
                    }
                    if gen_changes.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            };
            tokio::time::timeout_at(deadline, async {
                tokio::select! {
                    biased;
                    _ = self.cancel.cancelled() => {},
                    _ = wait_gen => {},
                    _ = next => {},
                    _ = &mut changed => {},
                }
            })
            .await
            .map_err(|source| {
                self.slot_timeout();
                io::Error::new(io::ErrorKind::TimedOut, source)
            })?;
        }
    }
    /// Reaps actual exits during ordinary replacement, before a new socket is
    /// opened. Unchanged, usable endpoint slots are left running.
    pub(in super::super) async fn drain_retired(&self, deadline: Instant) -> io::Result<()> {
        loop {
            self.drain_native(deadline).await?;
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            self.reap();
            let next = std::future::poll_fn(|cx| {
                let mut state = self.state.lock().expect("DoH driver owner poisoned");
                let retired = state
                    .records
                    .values()
                    .any(|client| client.cancel.is_cancelled());
                if !retired && state.users.is_empty() {
                    return Poll::Ready(());
                }
                match state.tasks.poll_join_next_with_id(cx) {
                    Poll::Ready(Some(result)) => {
                        let client = state.exit(result);
                        drop(state);
                        client.retire();
                        self.changed.notify_waiters();
                        Poll::Ready(())
                    }
                    _ => Poll::Pending,
                }
            });
            tokio::time::timeout_at(deadline, async {
                tokio::select! {biased;_=next=>{},_=&mut changed=>{}}
            })
            .await
            .map_err(|source| crate::retirement_observation::deadline(source, ""))?;
            self.reap();
            let state = self.state.lock().expect("DoH driver owner poisoned");
            if !state
                .records
                .values()
                .any(|client| client.cancel.is_cancelled())
                && state.users.is_empty()
                && !state
                    .native
                    .iter()
                    .any(|client| client.cancel.is_cancelled())
            {
                let failure = state.failure.as_ref().map(|source| faults::Retained {
                    first: source.clone(),
                    hosts: state.host_failures.clone(),
                });
                drop(state);
                return match failure {
                    Some(source) if !self.retained_failures_received() => {
                        Err(io::Error::other(source))
                    }
                    _ => Ok(()),
                };
            }
        }
    }
    pub(crate) async fn shutdown(&self, deadline: Instant) -> io::Result<()> {
        self.retire();
        // The serialized open gate also covers inline TCP/TLS/H2 setup,
        // before a connection driver can be registered.
        let _opening = tokio::time::timeout_at(deadline, self.connect_lock.lock())
            .await
            .map_err(|source| crate::retirement_observation::deadline(source, ""))?;
        let clients = {
            let mut clients = tokio::time::timeout_at(deadline, self.clients.lock())
                .await
                .map_err(|source| crate::retirement_observation::deadline(source, ""))?;
            std::mem::take(&mut *clients)
        };
        drop(clients);
        let result = self.drain_retired(deadline).await;
        if let Some(source) = &self
            .state
            .lock()
            .expect("DoH driver owner poisoned")
            .transport_error
        {
            tracing::debug!(%source,"observed DoH transport failure before confirmed pool retirement");
        }
        result
    }
}
