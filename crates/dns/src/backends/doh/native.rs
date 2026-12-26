//! The existing DoH cache uses one original host driver, never a second pool.
use super::*;
use crate::native::{Attempt, NativeDnsProvider};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex, OnceLock,
};
use tokio::time::Instant;
use zero_platform_tokio::{contract::scope::TaskJoinWitness, controlled_carrier::loan::LoanOwner};

pub(super) struct NativeClient {
    pub(super) task: OnceLock<TaskJoinWitness>,
    pub(super) original: tokio::sync::Mutex<Option<LoanOwner>>,
    original_retained: AtomicBool,
    settle_lock: tokio::sync::Mutex<()>,
    provider: Mutex<Option<Arc<dyn NativeDnsProvider>>>,
    closed: AtomicBool,
    // Read-only facts copied only from this actual canonical provider/loan.
    host_instance: Option<zero_core::component::ComponentInstanceId>,
    origin: OnceLock<zero_platform_tokio::controlled_carrier::CarrierOrigin>,
}
impl NativeClient {
    pub(in super::super) fn retained_instances(
        &self,
    ) -> io::Result<Vec<zero_core::component::ComponentInstanceId>> {
        if self.retired() {
            return Ok(Vec::new());
        }
        let instance = self
            .host_instance
            .ok_or_else(|| io::Error::other("actual DoH host Scope unavailable"))?;
        let mut result = std::collections::BTreeSet::from([instance]);
        let mut parent = self.origin.get();
        while let Some(origin) = parent {
            result.insert(origin.instance());
            parent = origin.parent();
        }
        Ok(result.into_iter().collect())
    }
    pub(super) fn retired(&self) -> bool {
        self.closed()
            && self
                .provider
                .lock()
                .expect("DoH provider owner poisoned")
                .is_none()
            && self.task.get().is_some_and(|task| {
                task.try_joined().is_some_and(|joined| {
                    task.matches_joined(&joined) && joined.registration_released()
                })
            })
    }
    pub(in super::super) fn record_original(&self, owner: &LoanOwner) -> io::Result<()> {
        self.origin
            .set(owner.original().clone())
            .map_err(|_| io::Error::other("actual DoH loan origin already installed"))
    }
    pub(super) fn new(provider: Arc<dyn NativeDnsProvider>) -> Self {
        let host_instance = provider.host_scope().map(|(instance, _)| instance);
        Self {
            host_instance,
            origin: OnceLock::new(),
            task: OnceLock::new(),
            original: Default::default(),
            original_retained: AtomicBool::new(false),
            settle_lock: Default::default(),
            provider: Mutex::new(Some(provider)),
            closed: AtomicBool::new(false),
        }
    }
    pub(in super::super) fn mark_original_retained(&self) {
        self.original_retained.store(true, Ordering::Release);
    }
    pub(super) fn retains_live_original(&self) -> bool {
        let Some(task) = self.task.get() else {
            return false;
        };
        if task.is_joined() || self.closed() || !self.original_retained.load(Ordering::Acquire) {
            return false;
        }
        if !self
            .origin
            .get()
            .is_some_and(|origin| origin.closed().is_none())
        {
            return false;
        }
        let provider = self
            .provider
            .lock()
            .expect("DoH provider owner poisoned")
            .clone();
        let Some(provider) = provider else {
            return false;
        };
        provider.tasks().retains_live_task(task)
    }
    pub(super) fn closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
    pub(super) async fn settle(&self, end: Instant) -> io::Result<()> {
        if self.retired() {
            return Ok(());
        }
        let _settling = tokio::time::timeout_at(end, self.settle_lock.lock())
            .await
            .map_err(|source| crate::retirement_observation::deadline(source, ""))?;
        if self.retired() {
            return Ok(());
        }
        let task = self
            .task
            .get()
            .ok_or_else(|| io::Error::other("DoH driver registration is not bound"))?;
        let joined = tokio::time::timeout_at(end, task.wait())
            .await
            .map_err(|source| crate::retirement_observation::deadline(source, ""))?;
        let provider = self
            .provider
            .lock()
            .expect("DoH provider owner poisoned")
            .clone()
            .ok_or_else(|| {
                io::Error::other("DoH original provider was lost before confirmation")
            })?;
        if !self.closed() {
            let mut original = tokio::time::timeout_at(end, self.original.lock())
                .await
                .map_err(|source| crate::retirement_observation::deadline(source, ""))?;
            if let Some(owner) = original.as_mut() {
                let report = owner.close(end).await.map_err(io::Error::other)?;
                if !report.is_complete()
                    || !owner.closed().is_some_and(|closed| closed.matches(owner))
                {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "DoH original loan custody is not returned",
                    ));
                }
            }
            provider.close_stream_originals(task.clone(), end).await?;
            // This is the positive physical inventory alone. A failed original
            // still keeps the exact canonical provider until its real receiver
            // has accepted the source and the Host has released registration.
            let retired_original = original.take();
            self.original_retained.store(false, Ordering::Release);
            self.closed.store(true, Ordering::Release);
            drop(original);
            drop(retired_original);
        }
        if let Err(source) = joined.result() {
            if !task.matches_joined(&joined)
                || !joined.failure_accepted()
                || !provider.tasks().retains_query_failure(task, None)
            {
                // Repeated settlement must not use physical closed as a way
                // around missing fault delivery. The provider stays retained.
                return Err(io::Error::other(source));
            }
        }
        let released = tokio::time::timeout_at(end, task.wait_registration_released())
            .await
            .map_err(|source| crate::retirement_observation::deadline(source, ""))?;
        if !task.matches_joined(&released) || !released.registration_released() {
            return Err(io::Error::other("DoH original registration ACK is unknown"));
        }
        // The same original fault stays with canonical QueryFaults / the Slot
        // CloseReport. It is no longer an outstanding IO/receiver obligation.
        let retired_provider = self
            .provider
            .lock()
            .expect("DoH provider owner poisoned")
            .take();
        drop(retired_provider);
        Ok(())
    }
}
/// Logical exchange completion or confirmed retirement of its actual pool
/// owners. This is deliberately not a native-close receipt.
pub(crate) struct NativeCompletion {
    recovered_from_stale: bool,
}
impl NativeCompletion {
    pub(crate) fn is_settled(&self) -> bool {
        true
    }
    pub(crate) fn recovered_from_stale(&self) -> bool {
        self.recovered_from_stale
    }
}
impl DohDnsResolver {
    pub(crate) async fn exchange_native(
        &self,
        provider: Arc<dyn NativeDnsProvider>,
        detour: Option<&str>,
        query: &[u8],
        end: Instant,
    ) -> Attempt {
        self.exchange_native_with_peers(provider, detour, query, end, None)
            .await
    }
    pub(crate) async fn exchange_native_at(
        &self,
        provider: Arc<dyn NativeDnsProvider>,
        query: &[u8],
        end: Instant,
        peers: &[SocketAddr],
    ) -> Attempt {
        self.exchange_native_with_peers(provider, None, query, end, Some(peers))
            .await
    }
    async fn exchange_native_with_peers(
        &self,
        provider: Arc<dyn NativeDnsProvider>,
        detour: Option<&str>,
        query: &[u8],
        end: Instant,
        peers: Option<&[SocketAddr]>,
    ) -> Attempt {
        let provider = match self.owner.select_host(provider) {
            Ok(provider) => provider,
            Err(source) => return Attempt::blocked(source),
        };
        let initial_generation = self.egress.generation();
        let mut last = None;
        let addresses = peers
            .map(<[SocketAddr]>::to_vec)
            .unwrap_or_else(|| self.endpoint_addresses());
        for addr in addresses {
            let mut attempt_idx = 0usize;
            loop {
                let mut active_client: Option<(Arc<client::ClientState>, bool)> = None;
                let timed = tokio::time::timeout_at(end, async {
                    let (mut client, reused) = self
                        .ready_native_client(addr, detour, provider.clone(), end, peers)
                        .await?;
                    active_client = Some((client.state.clone(), reused));
                    let request = self.request(query.len())?;
                    let (response, body) = client
                        .sender
                        .send_request(request, false)
                        .map_err(io::Error::other)?;
                    let mut request = NativeRequest {
                        body,
                        complete: false,
                    };
                    request
                        .body
                        .send_data(
                            Bytes::from_owner(crate::DnsWireResponse::copy(
                                query,
                                crate::OwnedDnsQueryTasks::current_wire_memory().as_ref(),
                            )?),
                            true,
                        )
                        .map_err(io::Error::other)?;
                    let answer =
                        read_native_response(response.await.map_err(io::Error::other)?).await?;
                    crate::message::parse_response(query, &answer)?;
                    client.complete()?;
                    request.complete = true;
                    // The same actual lease is dropped here before evidence of
                    // logical completion can be handed to the retry policy.
                    drop(request);
                    drop(client);
                    Ok(answer)
                })
                .await;
                let result = timed
                    .map_err(|source| io::Error::new(io::ErrorKind::TimedOut, source))
                    .and_then(std::convert::identity);
                match result {
                    Ok(answer) => {
                        if attempt_idx > 0 {
                            self.stats
                                .stale_retry_recoveries
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        return Attempt::pooled(
                            Ok(answer),
                            Some(NativeCompletion {
                                recovered_from_stale: attempt_idx > 0 || last.is_some(),
                            }),
                        );
                    }
                    Err(opening) => {
                        let mut can_retry_stale = false;
                        if let Some((failed_state, reused)) = active_client {
                            // Evict & retire unhealthy connection immediately so no new
                            // query can lease it (pure DNS wire parse errors leave the
                            // H2 transport intact).
                            if opening.kind() != io::ErrorKind::InvalidData {
                                let reason = if opening.kind() == io::ErrorKind::TimedOut {
                                    "native_attempt_timeout"
                                } else if is_http_status_error(&opening) {
                                    "native_http_status"
                                } else {
                                    "native_transport_failure"
                                };
                                self.evict_client(&failed_state, reason).await;
                            }
                            can_retry_stale = reused
                                && attempt_idx < MAX_STALE_CONNECTION_RETRIES
                                && Instant::now() < end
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
                            self.stats.stale_retries.fetch_add(1, Ordering::Relaxed);
                            tracing::debug!(
                                server = %addr,
                                detour = ?detour,
                                egress_generation = initial_generation,
                                attempt = attempt_idx,
                                error = %opening,
                                "retrying native DoH query after stale connection failure"
                            );
                            continue;
                        }
                        if opening.kind() == io::ErrorKind::WouldBlock {
                            self.stats.budget_rejections.fetch_add(1, Ordering::Relaxed);
                        } else {
                            self.stats
                                .transport_failures
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        if let Err(cleanup) = self.owner.drain_retired(end).await {
                            if cleanup.kind() == io::ErrorKind::TimedOut {
                                self.stats
                                    .native_close_timeouts
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            return Attempt::cleanup_failed(opening, cleanup);
                        }
                        last = Some(opening);
                        break;
                    }
                }
            }
            if Instant::now() >= end {
                break;
            }
        }
        Attempt::pooled(
            Err(last.unwrap_or_else(|| io::Error::other("DoH has no original endpoint"))),
            Some(NativeCompletion {
                recovered_from_stale: false,
            }),
        )
    }
}

// A cancelled logical request resets only its actual H2 stream. The host's
// independent driver and carrier owner remain available to other/future users.
struct NativeRequest {
    body: h2::SendStream<Bytes>,
    complete: bool,
}
impl Drop for NativeRequest {
    fn drop(&mut self) {
        if !self.complete {
            self.body.send_reset(h2::Reason::CANCEL);
        }
    }
}
