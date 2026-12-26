//! HTTP/2 connection admission and retirement for one DoH backend.

use super::*;

#[derive(Clone, PartialEq, Eq)]
struct ConnectionKey {
    addr: SocketAddr,
    generation: u64,
    detour: Option<String>,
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
        for _attempt in 0..2 {
            let connect_guard = self.connect_lock.lock().await;
            key.ensure_current(&self.egress)?;
            self.owner.ensure_open()?;
            if let Some(client) = self.cached_client(&key).await {
                // Release connect_lock before awaiting H2 stream readiness so
                // concurrent queries never serialize on MAX_CONCURRENT_STREAMS.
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
                            "replacing stale DoH HTTP/2 connection"
                        );
                        self.evict_client(&failed_state, "coalesced_ready_failed")
                            .await;
                        key.ensure_current(&self.egress)?;
                        self.owner.ensure_open()?;
                        if failed_state.is_binding_revoked() {
                            return Err(error);
                        }
                        continue;
                    }
                }
            }
            // This endpoint slot is being replaced. Stop its old users and join
            // the actual driver before allocating the replacement physical socket.
            self.retire_cached_clients(Some(key.addr), None).await;
            let deadline = super::super::ATTEMPT_DEADLINE
                .try_with(|deadline| *deadline)
                .unwrap_or_else(|_| tokio::time::Instant::now() + DNS_TIMEOUT);
            self.owner.drain_retired(deadline).await?;
            self.owner.ensure_open()?;
            let cancel = self.owner.cancellation();
            let client = tokio::select! { biased;
                _ = cancel.cancelled() => return Err(io::Error::new(io::ErrorKind::NotConnected, "DoH pool closed during inline setup")),
                result = self.connect_client(&key, connector) => result?,
            };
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
