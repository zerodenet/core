//! Genuine standalone requests retain their actual driver through retirement.
use super::*;
impl DohDnsResolver {
    pub(crate) async fn exchange(
        &self,
        query: &[u8],
        detour: Option<&str>,
        connector: Option<&dyn crate::DnsOutboundConnector>,
    ) -> io::Result<Vec<u8>> {
        self.exchange_tracked(query, detour, connector)
            .await
            .map(|(response, _)| response)
    }

    pub(crate) async fn exchange_tracked(
        &self,
        query: &[u8],
        detour: Option<&str>,
        connector: Option<&dyn crate::DnsOutboundConnector>,
    ) -> io::Result<(Vec<u8>, bool)> {
        let addrs = self.endpoint_addresses();
        let mut last_error = None;
        for addr in addrs {
            match self.exchange_with(addr, query, detour, connector).await {
                Ok((response, stale_recovered)) => {
                    return Ok((response, stale_recovered || last_error.is_some()))
                }
                // Only our own completed request + failed actual retirement
                // constructs this top-level sealed payload. Another candidate
                // cannot overtake that original owner or its retained source.
                Err(error)
                    if error
                        .get_ref()
                        .is_some_and(|source| source.is::<ExchangeCleanupFailure>()) =>
                {
                    return Err(error)
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "DoH backend has no endpoint")
        }))
    }

    async fn exchange_with(
        &self,
        addr: SocketAddr,
        query: &[u8],
        detour: Option<&str>,
        connector: Option<&dyn crate::DnsOutboundConnector>,
    ) -> io::Result<(Vec<u8>, bool)> {
        let initial_generation = self.egress.generation();
        let original_ceiling = tokio::time::Instant::now() + DNS_TIMEOUT;
        let deadline = super::super::ATTEMPT_DEADLINE
            .try_with(|deadline| *deadline)
            .unwrap_or(original_ceiling)
            .min(original_ceiling);
        let mut attempt_idx = 0usize;
        loop {
            let mut active_client: Option<(Arc<client::ClientState>, bool)> = None;
            let result = tokio::time::timeout_at(
                deadline,
                self.exchange_with_timeout(addr, query, detour, connector, &mut active_client),
            )
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "DoH request to {addr} timed out after {}ms",
                        DNS_TIMEOUT.as_millis()
                    ),
                )
            })
            .and_then(std::convert::identity);
            match result {
                Ok(response) => {
                    if active_client
                        .as_ref()
                        .is_some_and(|(state, _)| !state.reusable)
                    {
                        // Exclusive one-shot detour connections retire on
                        // ReadyClient::drop; join the driver within the same
                        // deadline so the slot is reclaimed immediately and no
                        // residual driver outlives the completed query.
                        if let Err(cleanup) = self.owner.drain_retired(deadline).await {
                            if cleanup.kind() == io::ErrorKind::TimedOut {
                                self.stats
                                    .native_close_timeouts
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                            return Err(cleanup);
                        }
                    }
                    if attempt_idx > 0 {
                        self.stats
                            .stale_retry_recoveries
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    return Ok((response, attempt_idx > 0));
                }
                Err(opening) => {
                    let mut can_retry_stale = false;
                    if let Some((failed_state, reused)) = active_client {
                        if opening.kind() != io::ErrorKind::InvalidData {
                            let reason = if opening.kind() == io::ErrorKind::TimedOut {
                                "standalone_attempt_timeout"
                            } else if is_http_status_error(&opening) {
                                "standalone_http_status"
                            } else {
                                "standalone_transport_failure"
                            };
                            self.evict_client(&failed_state, reason).await;
                        }
                        can_retry_stale = reused
                            && attempt_idx < MAX_STALE_CONNECTION_RETRIES
                            && tokio::time::Instant::now() < deadline
                            && is_retryable_stale_error(
                                &opening,
                                &failed_state,
                                &self.egress,
                                initial_generation,
                                &self.owner,
                            );
                    }
                    if can_retry_stale {
                        attempt_idx += 1;
                        self.stats
                            .stale_retries
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        tracing::debug!(
                            server = %addr,
                            detour = ?detour,
                            egress_generation = initial_generation,
                            attempt = attempt_idx,
                            error = %opening,
                            "retrying standalone DoH query after stale connection failure"
                        );
                        continue;
                    }
                    if opening.kind() == io::ErrorKind::WouldBlock {
                        self.stats
                            .budget_rejections
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    } else {
                        self.stats
                            .transport_failures
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    // The actual request frame/ReadyClient has returned above.
                    // Join its retired original driver and affected users inline,
                    // before handing the failure to a caller or another endpoint.
                    // Use this same deadline; do not manufacture a new grace period.
                    match self.owner.drain_retired(deadline).await {
                        Ok(()) => return Err(opening),
                        Err(cleanup) => {
                            if cleanup.kind() == io::ErrorKind::TimedOut {
                                self.stats
                                    .native_close_timeouts
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                            return Err(io::Error::new(
                                cleanup.kind(),
                                ExchangeCleanupFailure { opening, cleanup },
                            ));
                        }
                    }
                }
            }
        }
    }
    async fn exchange_with_timeout(
        &self,
        addr: SocketAddr,
        query: &[u8],
        detour: Option<&str>,
        connector: Option<&dyn crate::DnsOutboundConnector>,
        active_client: &mut Option<(Arc<client::ClientState>, bool)>,
    ) -> io::Result<Vec<u8>> {
        let (mut client, reused) = self
            .ready_client_with_reuse(addr, detour, connector)
            .await?;
        *active_client = Some((client.state.clone(), reused));
        let request = self.request(query.len())?;
        let (response, mut body) = client
            .sender
            .send_request(request, false)
            .map_err(|error| context_error("DoH send request failed", error))?;
        body.send_data(Bytes::copy_from_slice(query), true)
            .map_err(|error| context_error("DoH send body failed", error))?;

        let response = response
            .await
            .map_err(|error| context_error("DoH response failed", error))?;
        let response = read_response(response).await?;
        client.complete()?;
        Ok(response)
    }
}
/// Both actual errors remain owned if original retirement is still incomplete.
/// No mutable pool/receiver/controller is stored in this returned projection.
#[derive(Debug)]
struct ExchangeCleanupFailure {
    opening: io::Error,
    cleanup: io::Error,
}
impl std::fmt::Display for ExchangeCleanupFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}; original DoH retirement: {}",
            self.opening, self.cleanup
        )
    }
}
impl std::error::Error for ExchangeCleanupFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.opening)
    }
}
