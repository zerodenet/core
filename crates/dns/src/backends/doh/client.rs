//! HTTP/2 connection admission and retirement for one DoH backend.

use super::*;

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct ConnectionKey {
    addr: SocketAddr,
    generation: u64,
    detour: Option<String>,
}

#[derive(Clone)]
pub(super) enum RebuildOutcome {
    Connected,
    Exclusive,
    Failed {
        kind: io::ErrorKind,
        message: String,
    },
    LeaderCancelled,
}

pub(super) struct PendingRebuild {
    done: tokio::sync::watch::Sender<Option<RebuildOutcome>>,
}

pub(super) enum RebuildSlot {
    Leader(RebuildGuard),
    Follower(tokio::sync::watch::Receiver<Option<RebuildOutcome>>),
}

pub(super) struct RebuildGuard {
    rebuilds: Arc<StdMutex<HashMap<ConnectionKey, Arc<PendingRebuild>>>>,
    key: ConnectionKey,
    pending: Arc<PendingRebuild>,
    settled: bool,
}

impl RebuildGuard {
    fn remove_from_map(&self) {
        let mut map = self.rebuilds.lock().expect("DoH rebuild map poisoned");
        if map
            .get(&self.key)
            .is_some_and(|current| Arc::ptr_eq(current, &self.pending))
        {
            map.remove(&self.key);
        }
    }

    pub(super) fn finish_connected(mut self) {
        self.remove_from_map();
        self.settled = true;
        let _ = self.pending.done.send(Some(RebuildOutcome::Connected));
    }

    pub(super) fn finish_exclusive(mut self) {
        self.remove_from_map();
        self.settled = true;
        let _ = self.pending.done.send(Some(RebuildOutcome::Exclusive));
    }

    pub(super) fn finish_failed(mut self, error: &io::Error) {
        self.remove_from_map();
        self.settled = true;
        let _ = self.pending.done.send(Some(RebuildOutcome::Failed {
            kind: error.kind(),
            message: error.to_string(),
        }));
    }
}

impl Drop for RebuildGuard {
    fn drop(&mut self) {
        if !self.settled {
            self.remove_from_map();
            let _ = self
                .pending
                .done
                .send(Some(RebuildOutcome::LeaderCancelled));
        }
    }
}

impl ConnectionKey {
    fn ensure_current(
        &self,
        egress: &zero_platform_tokio::EgressInterfaceControl,
    ) -> io::Result<()> {
        if self.generation != egress.generation() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "DoH egress changed while preparing a connection",
            ));
        }
        Ok(())
    }
}

mod cache;
mod state;
pub(super) use state::ClientState;

pub(super) struct DohClient {
    key: ConnectionKey,
    sender: h2::client::SendRequest<Bytes>,
    state: Arc<ClientState>,
}
pub(super) struct ReadyClient {
    pub(super) sender: h2::client::SendRequest<Bytes>,
    pub(super) state: Arc<ClientState>,
    complete: bool,
}
impl ReadyClient {
    pub(super) fn new_exclusive(
        sender: h2::client::SendRequest<Bytes>,
        state: Arc<ClientState>,
    ) -> Self {
        state
            .leases
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Self {
            sender,
            state,
            complete: false,
        }
    }

    async fn ready(mut self) -> Result<Self, (io::Error, Arc<ClientState>)> {
        let state = self.state.clone();
        self.sender = match self.sender.clone().ready().await {
            Ok(sender) => sender,
            Err(error) => return Err((io::Error::other(error), state)),
        };
        if let Err(error) = self.state.ensure_current() {
            return Err((error, state));
        }
        Ok(self)
    }
    pub(super) fn complete(&mut self) -> io::Result<()> {
        self.state.ensure_current()?;
        self.complete = true;
        Ok(())
    }
}
impl Drop for ReadyClient {
    fn drop(&mut self) {
        if (!self.complete && self.state.native.get().is_none()) || !self.state.reusable {
            self.state.retire();
        }
        self.state
            .leases
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        self.state.changed.notify_waiters();
    }
}
impl Drop for DohClient {
    fn drop(&mut self) {
        self.state.retire();
    }
}
impl DohClient {
    pub(in super::super) fn has_state(&self, state: &Arc<ClientState>) -> bool {
        Arc::ptr_eq(&self.state, state)
    }

    fn lease(&self) -> ReadyClient {
        self.state
            .leases
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        ReadyClient {
            sender: self.sender.clone(),
            state: self.state.clone(),
            complete: false,
        }
    }

    fn try_lease(&self) -> Result<ReadyClient, bool> {
        self.state.try_lease()?;
        Ok(ReadyClient {
            sender: self.sender.clone(),
            state: self.state.clone(),
            complete: false,
        })
    }
}

impl DohDnsResolver {
    #[cfg(test)]
    pub(super) async fn ready_client(
        &self,
        addr: SocketAddr,
        detour: Option<&str>,
        connector: Option<&dyn crate::DnsOutboundConnector>,
    ) -> io::Result<ReadyClient> {
        self.ready_client_with_reuse(addr, detour, connector)
            .await
            .map(|(client, _)| client)
    }

    pub(super) fn claim_or_join_rebuild(&self, key: &ConnectionKey) -> RebuildSlot {
        let mut map = self.rebuilds.lock().expect("DoH rebuild map poisoned");
        if let Some(pending) = map.get(key) {
            return RebuildSlot::Follower(pending.done.subscribe());
        }
        let (tx, _rx) = tokio::sync::watch::channel(None);
        let pending = Arc::new(PendingRebuild { done: tx });
        map.insert(key.clone(), pending.clone());
        RebuildSlot::Leader(RebuildGuard {
            rebuilds: self.rebuilds.clone(),
            key: key.clone(),
            pending,
            settled: false,
        })
    }

    pub(super) async fn wait_for_rebuild(
        &self,
        key: &ConnectionKey,
        mut rx: tokio::sync::watch::Receiver<Option<RebuildOutcome>>,
        deadline: tokio::time::Instant,
    ) -> io::Result<RebuildOutcome> {
        let cancel = self.owner.cancellation();
        let mut gen_changes = self.egress.subscribe_generation();
        let wait_gen = async {
            loop {
                if self.egress.generation() != key.generation {
                    return;
                }
                if gen_changes.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "DoH pool closed while waiting for coalesced rebuild",
            )),
            _ = wait_gen => Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "DoH egress changed while waiting for coalesced rebuild",
            )),
            res = tokio::time::timeout_at(deadline, rx.wait_for(Option::is_some)) => {
                let guard = res
                    .map_err(|source| io::Error::new(io::ErrorKind::TimedOut, source))?
                    .map_err(|_| io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "DoH coalesced rebuild dropped without outcome",
                    ))?;
                Ok(guard.clone().expect("wait_for guarantees Some"))
            }
        }
    }

    pub(super) async fn ready_client_with_reuse(
        &self,
        addr: SocketAddr,
        detour: Option<&str>,
        connector: Option<&dyn crate::DnsOutboundConnector>,
    ) -> io::Result<(ReadyClient, bool)> {
        self.owner.ensure_open()?;
        let key = ConnectionKey {
            addr,
            generation: self.egress.generation(),
            detour: detour.map(ToOwned::to_owned),
        };
        let deadline = super::super::ATTEMPT_DEADLINE
            .try_with(|deadline| *deadline)
            .unwrap_or_else(|_| tokio::time::Instant::now() + DNS_TIMEOUT);
        if let Some(client) = self.cached_client(&key).await {
            match client.ready().await {
                Ok(client) => {
                    key.ensure_current(&self.egress)?;
                    self.stats
                        .connections_reused
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    tracing::debug!(
                        connection_id = client.state.id,
                        server = %addr,
                        detour = ?detour,
                        egress_generation = key.generation,
                        reused = true,
                        "selected cached DoH HTTP/2 connection"
                    );
                    return Ok((client, true));
                }
                Err((error, failed_state)) => {
                    tracing::debug!(
                        connection_id = failed_state.id,
                        server = %addr,
                        detour = ?detour,
                        egress_generation = key.generation,
                        %error,
                        "discarding stale DoH HTTP/2 connection"
                    );
                    self.evict_client(&failed_state, "ready_failed").await;
                    key.ensure_current(&self.egress)?;
                    self.owner.ensure_open()?;
                }
            }
        }
        const MAX_REBUILD_STALE_ATTEMPTS: usize = 2;
        let mut stale_attempts = 0usize;
        while stale_attempts < MAX_REBUILD_STALE_ATTEMPTS {
            if tokio::time::Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "DoH HTTP/2 connection rebuild timed out",
                ));
            }
            key.ensure_current(&self.egress)?;
            self.owner.ensure_open()?;
            let rebuild_guard = match self.claim_or_join_rebuild(&key) {
                RebuildSlot::Follower(rx) => {
                    match self.wait_for_rebuild(&key, rx, deadline).await? {
                        RebuildOutcome::Failed { kind, message } => {
                            return Err(io::Error::new(kind, message));
                        }
                        RebuildOutcome::LeaderCancelled | RebuildOutcome::Exclusive => continue,
                        RebuildOutcome::Connected => {
                            if let Some(client) = self.cached_client(&key).await {
                                match client.ready().await {
                                    Ok(client) => {
                                        key.ensure_current(&self.egress)?;
                                        self.stats
                                            .connections_reused
                                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                        tracing::debug!(
                                            connection_id = client.state.id,
                                            server = %addr,
                                            detour = ?detour,
                                            egress_generation = key.generation,
                                            reused = true,
                                            "selected coalesced cached DoH HTTP/2 connection"
                                        );
                                        return Ok((client, true));
                                    }
                                    Err((error, failed_state)) => {
                                        tracing::debug!(
                                            connection_id = failed_state.id,
                                            server = %addr,
                                            detour = ?detour,
                                            egress_generation = key.generation,
                                            %error,
                                            "replacing stale coalesced DoH HTTP/2 connection"
                                        );
                                        self.evict_client(&failed_state, "coalesced_ready_failed")
                                            .await;
                                        key.ensure_current(&self.egress)?;
                                        self.owner.ensure_open()?;
                                        if failed_state.is_binding_revoked() {
                                            return Err(error);
                                        }
                                        stale_attempts += 1;
                                        continue;
                                    }
                                }
                            }
                            stale_attempts += 1;
                            continue;
                        }
                    }
                }
                RebuildSlot::Leader(guard) => guard,
            };
            let connect_guard = tokio::time::timeout_at(deadline, self.connect_lock.lock())
                .await
                .map_err(|source| io::Error::new(io::ErrorKind::TimedOut, source))?;
            key.ensure_current(&self.egress)?;
            self.owner.ensure_open()?;
            if let Some(client) = self.cached_client(&key).await {
                // Publish Connected before dropping connect_lock so followers reuse it.
                rebuild_guard.finish_connected();
                drop(connect_guard);
                match client.ready().await {
                    Ok(client) => {
                        key.ensure_current(&self.egress)?;
                        self.stats
                            .connections_reused
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        tracing::debug!(
                            connection_id = client.state.id,
                            server = %addr,
                            detour = ?detour,
                            egress_generation = key.generation,
                            reused = true,
                            "selected cached DoH HTTP/2 connection inside rebuild lock"
                        );
                        return Ok((client, true));
                    }
                    Err((error, failed_state)) => {
                        tracing::debug!(
                            connection_id = failed_state.id,
                            server = %addr,
                            detour = ?detour,
                            egress_generation = key.generation,
                            %error,
                            "replacing stale DoH HTTP/2 connection"
                        );
                        self.evict_client(&failed_state, "lock_ready_failed").await;
                        key.ensure_current(&self.egress)?;
                        self.owner.ensure_open()?;
                        if failed_state.is_binding_revoked() {
                            return Err(error);
                        }
                        stale_attempts += 1;
                        continue;
                    }
                }
            }
            // This endpoint slot is being replaced. Stop its old cached users,
            // wait for any active exclusive one-shot connection to finish within
            // this deadline, and join retired drivers before dialing a new socket.
            self.retire_cached_clients(Some(key.addr), None).await;
            if let Err(error) = self
                .owner
                .wait_for_slot(&self.egress, key.generation, deadline)
                .await
            {
                if error.kind() != io::ErrorKind::TimedOut || tokio::time::Instant::now() < deadline
                {
                    rebuild_guard.finish_failed(&error);
                }
                return Err(error);
            }
            if let Err(error) = self.owner.drain_retired(deadline).await {
                if error.kind() != io::ErrorKind::TimedOut || tokio::time::Instant::now() < deadline
                {
                    rebuild_guard.finish_failed(&error);
                }
                return Err(error);
            }
            if let Err(error) = self.owner.ensure_open() {
                rebuild_guard.finish_failed(&error);
                return Err(error);
            }
            let cancel = self.owner.cancellation();
            let connected = tokio::select! { biased;
                _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::NotConnected, "DoH pool closed during inline setup")),
                result = self.connect_client(&key, connector) => result,
            };
            let client = match connected {
                Ok(client) => client,
                Err(error) => {
                    if error.kind() != io::ErrorKind::TimedOut
                        || tokio::time::Instant::now() < deadline
                    {
                        rebuild_guard.finish_failed(&error);
                    }
                    return Err(error);
                }
            };
            if client.state.reusable {
                rebuild_guard.finish_connected();
            } else {
                rebuild_guard.finish_exclusive();
            }
            drop(connect_guard);
            let client = match client.ready().await {
                Ok(client) => client,
                Err((error, failed_state)) => {
                    self.evict_client(&failed_state, "fresh_ready_failed").await;
                    return Err(error);
                }
            };
            key.ensure_current(&self.egress)?;
            tracing::debug!(
                connection_id = client.state.id,
                server = %addr,
                detour = ?detour,
                egress_generation = key.generation,
                reused = false,
                "established fresh DoH HTTP/2 connection"
            );
            return Ok((client, false));
        }
        Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "DoH HTTP/2 connection remained stale after bounded rebuild",
        ))
    }

    async fn cached_client(&self, key: &ConnectionKey) -> Option<ReadyClient> {
        self.retire_cached_clients(None, Some(self.egress.generation()))
            .await;
        let mut rollback_notify = None;
        let leased = {
            let clients = self.clients.lock().await;
            clients
                .iter()
                .find(|entry| entry.key == *key && entry.state.is_usable())
                .and_then(|entry| match entry.try_lease() {
                    Ok(lease) => Some(lease),
                    Err(notify) => {
                        if notify {
                            rollback_notify = Some(entry.state.clone());
                        }
                        None
                    }
                })
        };
        if let Some(state) = rollback_notify {
            state.changed.notify_waiters();
            self.evict_client(&state, "concurrent_retire").await;
        }
        leased
    }
}

mod connect;
mod native;

mod candidates;
