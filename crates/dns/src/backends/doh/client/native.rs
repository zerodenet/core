//! Native setup and H2 driving occur under the same original registration.
use super::*;
use crate::{native::NativeDnsProvider, OwnedDnsQueryTasks};
use tokio::time::Instant;
impl DohDnsResolver {
    pub(in super::super) async fn ready_native_client(
        &self,
        addr: SocketAddr,
        detour: Option<&str>,
        provider: Arc<dyn NativeDnsProvider>,
        end: Instant,
        dynamic_candidates: Option<&[SocketAddr]>,
    ) -> io::Result<(ReadyClient, bool)> {
        self.owner.ensure_open()?;
        let key = ConnectionKey {
            addr,
            generation: self.egress.generation(),
            detour: detour.map(str::to_owned),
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
                        "selected cached native DoH HTTP/2 connection"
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
                        "discarding stale cached native DoH connection"
                    );
                    self.evict_client(&failed_state, "native_ready_failed")
                        .await;
                    key.ensure_current(&self.egress)?;
                    self.owner.ensure_open()?;
                }
            }
        }
        const MAX_REBUILD_STALE_ATTEMPTS: usize = 2;
        let mut stale_attempts = 0usize;
        while stale_attempts < MAX_REBUILD_STALE_ATTEMPTS {
            if Instant::now() >= end {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "native DoH HTTP/2 connection rebuild timed out",
                ));
            }
            key.ensure_current(&self.egress)?;
            self.owner.ensure_open()?;
            let rebuild_guard = match self.claim_or_join_rebuild(&key) {
                RebuildSlot::Follower(rx) => match self.wait_for_rebuild(&key, rx, end).await? {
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
                                        "selected coalesced native DoH HTTP/2 connection"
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
                                        "replacing stale coalesced native DoH connection"
                                    );
                                    self.evict_client(
                                        &failed_state,
                                        "native_coalesced_ready_failed",
                                    )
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
                },
                RebuildSlot::Leader(guard) => guard,
            };
            let opening_guard = tokio::time::timeout_at(end, self.connect_lock.lock())
                .await
                .map_err(|source| io::Error::new(io::ErrorKind::TimedOut, source))?;
            key.ensure_current(&self.egress)?;
            self.owner.ensure_open()?;
            if let Some(client) = self.cached_client(&key).await {
                rebuild_guard.finish_connected();
                drop(opening_guard);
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
                            "selected cached native DoH HTTP/2 connection inside rebuild lock"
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
                            "replacing stale native DoH connection"
                        );
                        self.evict_client(&failed_state, "native_lock_ready_failed")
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
            self.retire_cached_clients(Some(key.addr), None).await;
            if let Err(error) = self.owner.drain_retired(end).await {
                if error.kind() != io::ErrorKind::TimedOut || Instant::now() < end {
                    rebuild_guard.finish_failed(&error);
                }
                return Err(error);
            }
            if dynamic_candidates.is_some() {
                if let Err(error) = self.make_candidate_room(end).await {
                    if error.kind() != io::ErrorKind::TimedOut || Instant::now() < end {
                        rebuild_guard.finish_failed(&error);
                    }
                    return Err(error);
                }
            }
            if let Err(error) = self.owner.ensure_open() {
                rebuild_guard.finish_failed(&error);
                return Err(error);
            }
            #[cfg(feature = "test-support")]
            self.test_io_started
                .store(true, std::sync::atomic::Ordering::Release);
            let client = self
                .owner
                .client(None, true, self.egress.clone(), key.generation);
            if let Err(error) = client
                .native
                .set(super::super::native::NativeClient::new(provider.clone()))
                .map_err(|_| io::Error::other("DoH original installed twice"))
            {
                rebuild_guard.finish_failed(&error);
                return Err(error);
            }
            let (ready, answer) = tokio::sync::oneshot::channel();
            let tls = self.tls.clone();
            let name = self.server_name.clone();
            let egress = self.egress.clone();
            let opened = key.clone();
            let driver = client.clone();
            let tasks = provider.tasks();
            let job = async move {
                let setup = async {
                    let caller = OwnedDnsQueryTasks::current_witness()?;
                    let cancel = OwnedDnsQueryTasks::current_cancellation()?;
                    let (loan, binding) = match &opened.detour {
                        Some(outbound) => {
                            let (loan, binding) =
                                OwnedDnsQueryTasks::native_io(provider.detour_stream(
                                    outbound.clone(),
                                    opened.addr,
                                    caller,
                                    cancel,
                                    end,
                                ))
                                .await??;
                            (loan, Some(binding))
                        }
                        None => (
                            OwnedDnsQueryTasks::native_io(provider.stream(
                                opened.addr,
                                caller,
                                cancel,
                                end,
                            ))
                            .await??,
                            None,
                        ),
                    };
                    OwnedDnsQueryTasks::record_native(loan.owner.original())?;
                    let (io, owner) = (loan.io, loan.owner);
                    let native = driver.native.get().expect("installed DoH owner");
                    native.record_original(&owner)?;
                    // Retain the actual LoanOwner before TLS/H2 can suspend.
                    *native.original.lock().await = Some(owner);
                    native.mark_original_retained();
                    if let Some(binding) = binding {
                        driver.bind(binding)?;
                    }
                    drop(provider);
                    let stream = Box::pin(io) as zero_platform_tokio::contract::stream::BoxStream;
                    OwnedDnsQueryTasks::native_io(handshake(&opened, stream, tls, name, &egress))
                        .await?
                };
                match tokio::time::timeout_at(end, setup).await {
                    Ok(Ok((sender, connection))) => {
                        if ready.send(Ok(sender)).is_ok() {
                            let result = tokio::select! { biased;
                                _ = driver.cancel.cancelled() => Ok(()),
                                source = driver.revoked() => {
                                    driver.mark_binding_revoked_if_bound();
                                    Err(source)
                                },
                                result = OwnedDnsQueryTasks::native_io(connection) => result.and_then(|result| result.map_err(io::Error::other)),
                            };
                            if let Err(source) = result {
                                tracing::debug!(
                                    connection_id = driver.id,
                                    server = %opened.addr,
                                    detour = ?opened.detour,
                                    egress_generation = opened.generation,
                                    %source,
                                    "owned DoH driver ended"
                                );
                            }
                        }
                    }
                    Ok(Err(source)) => {
                        let _ = ready.send(Err(source));
                    }
                    Err(source) => {
                        let _ = ready.send(Err(io::Error::new(io::ErrorKind::TimedOut, source)));
                    }
                }
                driver.retire();
            };
            if let Err(error) = self
                .owner
                .spawn_native(&tasks, client.clone(), key.generation, job)
            {
                rebuild_guard.finish_failed(&error);
                return Err(error);
            }
            let mut opening = Opening(Some(client.clone()));
            let sender = match tokio::time::timeout_at(end, answer)
                .await
                .map_err(|source| io::Error::new(io::ErrorKind::TimedOut, source))
                .and_then(|res| res.map_err(io::Error::other))
                .and_then(std::convert::identity)
            {
                Ok(sender) => sender,
                Err(error) => {
                    if error.kind() != io::ErrorKind::TimedOut || Instant::now() < end {
                        rebuild_guard.finish_failed(&error);
                    }
                    return Err(error);
                }
            };
            if let Err(error) = key.ensure_current(&self.egress) {
                rebuild_guard.finish_failed(&error);
                return Err(error);
            }
            let entry = DohClient {
                key: key.clone(),
                sender,
                state: client.clone(),
            };
            let lease = match entry.lease().ready().await {
                Ok(lease) => lease,
                Err((error, _)) => {
                    drop(entry);
                    rebuild_guard.finish_failed(&error);
                    return Err(error);
                }
            };
            if !entry.state.is_usable() {
                drop(entry);
                let error = lease.state.ensure_current().unwrap_err();
                rebuild_guard.finish_failed(&error);
                return Err(error);
            }
            self.stats
                .connections_opened
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.clients.lock().await.push(entry);
            opening.0.take();
            rebuild_guard.finish_connected();
            drop(opening_guard);
            tracing::debug!(
                connection_id = lease.state.id,
                server = %addr,
                detour = ?detour,
                egress_generation = key.generation,
                reused = false,
                "established fresh native DoH HTTP/2 connection"
            );
            return Ok((lease, false));
        }
        Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "native DoH HTTP/2 connection remained stale after bounded rebuild",
        ))
    }
}

pub(super) async fn handshake(
    key: &ConnectionKey,
    stream: zero_platform_tokio::contract::stream::BoxStream,
    tls: Option<Arc<rustls::ClientConfig>>,
    name: String,
    egress: &zero_platform_tokio::EgressInterfaceControl,
) -> io::Result<(
    h2::client::SendRequest<Bytes>,
    h2::client::Connection<zero_platform_tokio::contract::stream::BoxStream, Bytes>,
)> {
    let stream = if let Some(tls) = tls {
        let name = rustls::pki_types::ServerName::try_from(name).map_err(io::Error::other)?;
        let stream = tokio_rustls::TlsConnector::from(tls)
            .connect(name, stream)
            .await
            .map_err(io::Error::other)?;
        Box::pin(stream) as zero_platform_tokio::contract::stream::BoxStream
    } else {
        stream
    };
    key.ensure_current(egress)?;
    h2::client::handshake(stream)
        .await
        .map_err(io::Error::other)
}

struct Opening(Option<Arc<ClientState>>);
impl Drop for Opening {
    fn drop(&mut self) {
        if let Some(client) = &self.0 {
            client.retire();
        }
    }
}
