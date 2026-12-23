//! Execute a standard source using its original accepted entries and host Scope.
use crate::runtime::inbound_operation::diagnostics::{InboundOperation, InboundOperationError};
use crate::runtime::route_runtime::InboundListenerRuntime;
#[cfg(feature = "managed-datagram-runtime")]
mod peer;
use futures_util::{stream::FuturesUnordered, StreamExt};
use zero_engine::EngineError;
use zero_platform_tokio::contract::{
    context::AcceptContext, inbound::DynInboundSource, lifecycle::TaskClass, CancellationToken,
    ChannelError, DeliveryState, Impact, Reason, Stage,
};

const DEFAULT_RECLAIM_CLOSE_BUDGET_MS: u64 = 5_000;

#[cfg(test)]
static TEST_RECLAIM_CLOSE_BUDGET_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(DEFAULT_RECLAIM_CLOSE_BUDGET_MS);

fn reclaim_close_budget() -> std::time::Duration {
    #[cfg(test)]
    let ms = TEST_RECLAIM_CLOSE_BUDGET_MS.load(std::sync::atomic::Ordering::Acquire);
    #[cfg(not(test))]
    let ms = DEFAULT_RECLAIM_CLOSE_BUDGET_MS;
    std::time::Duration::from_millis(ms.max(1))
}

#[cfg(test)]
pub(crate) struct ReclaimCloseBudgetGuard(u64);

#[cfg(test)]
impl Drop for ReclaimCloseBudgetGuard {
    fn drop(&mut self) {
        TEST_RECLAIM_CLOSE_BUDGET_MS.store(self.0, std::sync::atomic::Ordering::Release);
    }
}

#[cfg(test)]
pub(crate) fn override_reclaim_close_budget_for_test(
    budget: std::time::Duration,
) -> ReclaimCloseBudgetGuard {
    let ms = (budget.as_millis() as u64).max(1);
    let previous = TEST_RECLAIM_CLOSE_BUDGET_MS.swap(ms, std::sync::atomic::Ordering::AcqRel);
    ReclaimCloseBudgetGuard(previous)
}

pub(in crate::runtime) async fn run(
    mut source: Box<dyn DynInboundSource>,
    runtime: InboundListenerRuntime,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    limit: std::num::NonZeroUsize,
    protocol: &'static str,
) -> Result<(), EngineError> {
    let source_host = runtime.host_control();
    // The actual Host revokes native acceptance before its watch notification
    // can be observed on another worker. The Source follows that same original
    // stop token; its child guard never cancels the containing Host.
    let cancel = source_host
        .map(|host| host.cancellation().child_token())
        .unwrap_or_default();
    let _stop = cancel.clone().drop_guard();
    let factory = runtime.route_factory();
    let acquisition = source_host.map(|host| host.acquisition());
    let mut closing = FuturesUnordered::new();
    let work = async {
        loop {
            if cancel.is_cancelled() || *shutdown.borrow() {
                return Ok(());
            }
            let idle =
                closing.is_empty() && source_host.is_none_or(|host| host.peer_groups_quiescent());
            if let Some(acquisition) = &acquisition {
                acquisition.observe_idle(idle);
            }
            tokio::select! { biased;
                _ = cancel.cancelled() => return Ok(()),
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() { return Ok(()); }
                }
                result = closing.next(), if !closing.is_empty() => {
                    if let Some(result) = result { result?; }
                }
                request = async { match &acquisition { Some(acquisition)=>acquisition.requested().await, None=>std::future::pending().await } } => {
                    // Only this next() acquisition was dropped. The original
                    // accepted scopes, IO and cleanup futures remain running.
                    let acquisition=acquisition.as_ref().unwrap();
                    // Cleanup can finish while next() is genuinely Pending;
                    // never ACK the value captured before entering select.
                    let idle = closing.is_empty() && source_host.is_none_or(|host| host.peer_groups_quiescent());
                    acquisition.observe_idle(idle);
                    acquisition.acknowledge(request,idle);
                    loop {
                        tokio::select! { biased;
                            _ = cancel.cancelled() => return Ok(()),
                            changed=shutdown.changed()=>if changed.is_err() || *shutdown.borrow() {return Ok(());},
                            _=acquisition.resumed(request)=>break,
                            result=closing.next(),if !closing.is_empty()=>{if let Some(result)=result {result?;}},
                        }
                    }
                }
                _ = async { match &acquisition { Some(acquisition) => acquisition.peer_cleanup_changed().await, None => std::future::pending().await } } => {},
                pending = source.next(AcceptContext { deadline: None, cancel: cancel.clone() }), if closing.len() < limit.get() => {
                    let pending = match pending {
                        Ok(pending) => pending,
                        Err(source) if stopped_receive(&source, &cancel, &shutdown) => return Ok(()),
                        Err(source) => {
                            return Err(std::io::Error::other(InboundOperationError::new(
                                InboundOperation::Accept,
                                source,
                            ))
                            .into())
                        }
                    };
                    let Some(pending) = pending else { return Ok(()); };
                    if cancel.is_cancelled() || *shutdown.borrow() {
                        drop(pending); // Custody return only; original cleanup still follows.
                        return Ok(());
                    }
                    #[cfg(feature = "raw-ip-runtime")]
                    if pending.packet_listener().is_some() || pending.packet_device().is_some() {
                        let context=runtime.take_packet_source().ok_or_else(||std::io::Error::other("packet source lacks actual original context"))?;
                        // Keep Packet's concrete run state out of every TCP
                        // Source poll frame, on the same original caller.
                        return Box::pin(super::raw_ip::run(pending,context,runtime.clone(),shutdown.clone())).await;
                    }
                    #[cfg(feature = "managed-datagram-runtime")]
                    if pending.carrier_facts().is_some() {
                        if let Err(source) = peer::spawn_carrier(&runtime,&factory,pending,cancel.clone()) {
                            if crate::transport::channel_failure(&source)
                                .is_some_and(|error| stopped_admission(error, &cancel, &shutdown)) {
                                return Ok(());
                            }
                            return Err(source);
                        }
                        continue;
                    }
                    #[cfg(feature = "managed-datagram-runtime")]
                    if pending.datagram_peer().is_some() {
                        if let Err(source) = peer::spawn(&runtime, &factory, pending, cancel.clone()) {
                            if crate::transport::channel_failure(&source)
                                .is_some_and(|error| stopped_admission(error, &cancel, &shutdown)) {
                                return Ok(());
                            }
                            return Err(source);
                        }
                        continue;
                    }
                    let (claim, receiver) = pending.accepted_tcp().ok_or_else(|| std::io::Error::other(
                        "TCP source omitted its original accepted entry"))?;
                    let facts = pending.connection_facts().cloned().ok_or_else(|| std::io::Error::other(
                        "TCP source omitted actual connection facts"))?;
                    let route = factory.for_connection(facts.effective_source).with_local_addr(facts.local_endpoint);
                    #[cfg(all(test, feature = "managed-stream-runtime", feature = "managed-datagram-runtime"))]
                    let route = {
                        let mut route = route;
                        route.accepted_observer = acquisition.as_ref().map(std::sync::Arc::downgrade);
                        route
                    };
                    let accepted_cancel = cancel.clone();
                    let tag = factory.inbound_tag().to_owned();
                    let spawned = pending.spawn(TaskClass::Auxiliary, move |pending, tasks| async move {
                        let route = route.with_accepted_tasks(tasks)?;
                        let result = route.complete_request(pending, accepted_cancel).await;
                        if let Err(error) = &result {
                            tracing::debug!(?error,"standard inbound accepted request failed");
                            crate::logging::log_listener_connection_error(
                                crate::logging::INBOUND_ACCEPT_ROUTE_STAGE, protocol, &tag,
                                &facts.effective_source, error);
                        }
                        result.map_err(|source| ChannelError::new(Stage::Receive, Reason::Io, Impact::Session).with_source(source))
                    });
                    let (_, witness) = match spawned {
                        Ok(spawned) => spawned,
                        Err(source) if stopped_admission(&source, &cancel, &shutdown) => return Ok(()),
                        Err(source) => {
                            return Err(std::io::Error::other(InboundOperationError::new(
                                InboundOperation::RegisterTask,
                                source,
                            ))
                            .into())
                        }
                    };
                    #[cfg(test)]
                    let accepted_original = acquisition.clone();
                    let closing_cancel = cancel.clone();
                    let mut closing_shutdown = shutdown.clone();
                    let closing_tag = factory.inbound_tag().to_owned();
                    closing.push(async move {
                        let _original_join = witness.wait().await;
                        // Drop local TaskJoined/TaskJoinWitness clones before
                        // handoff & reap so exclusive header retirement can
                        // reclaim bounded historical failures immediately.
                        drop((_original_join, witness));
                        let mut warned = false;
                        let started = tokio::time::Instant::now();
                        let closed = loop {
                            if closing_cancel.is_cancelled() || *closing_shutdown.borrow() {
                                // Stopping the listener transfers remaining native
                                // closure directly to the persistent Pool::shutdown
                                // path without fabricating completion here.
                                return Ok::<(), EngineError>(());
                            }
                            let deadline = tokio::time::Instant::now() + reclaim_close_budget();
                            let outcome = tokio::select! { biased;
                                _ = closing_cancel.cancelled() => return Ok::<(), EngineError>(()),
                                changed = closing_shutdown.changed() => {
                                    if changed.is_err() || *closing_shutdown.borrow() {
                                        return Ok::<(), EngineError>(());
                                    }
                                    continue;
                                }
                                outcome = receiver.close(&claim, deadline) => outcome,
                            };
                            match outcome {
                                Ok(Some(closed)) => break closed,
                                Ok(None) => {
                                    if !warned {
                                        warned = true;
                                        tracing::warn!(
                                            inbound_tag = %closing_tag,
                                            protocol,
                                            operation = InboundOperation::ReclaimConnection.as_str(),
                                            elapsed_ms = started.elapsed().as_millis() as u64,
                                            "accepted connection reclaim exceeded single close budget; continuing to wait for original receipt without terminating listener or refunding capacity"
                                        );
                                    }
                                }
                                Err(source) => {
                                    if (closing_cancel.is_cancelled() || *closing_shutdown.borrow())
                                        && matches!(source.reason, Reason::Cancelled | Reason::Revoked)
                                        && source.impact != Impact::Host
                                    {
                                        return Ok(());
                                    }
                                    return Err(std::io::Error::other(InboundOperationError::new(
                                        InboundOperation::ReclaimConnection,
                                        source,
                                    ))
                                    .into());
                                }
                            }
                        };
                        let handoff_deadline = tokio::time::Instant::now() + reclaim_close_budget();
                        let _ = receiver
                            .handoff_closed_failures(&claim, &closed, handoff_deadline)
                            .await;
                        #[cfg(test)]
                        if let Some(original) = accepted_original {
                            original.record_accepted_closed(claim, closed);
                        }
                        #[cfg(not(test))]
                        drop((claim, closed));
                        receiver.reap_task_failures();
                        Ok(())
                    });
                }
            }
        }
    };
    // A pending first accept is readiness, never a fabricated native-close seal.
    let ready = if runtime.has_packet_source() {
        None
    } else {
        runtime.readiness()
    };
    let result = crate::runtime::inbound_owners::InboundReady::poll_optional(ready, work).await;
    if let Some(host) = source_host {
        // Keep the real source, route cancellation guard and original Scope
        // alive on unfinished retirement. Host shutdown exposes the same debt;
        // a timeout cannot drop the donor underneath a cached consumer driver.
        loop {
            if host
                .drain_accepted_consumers(
                    tokio::time::Instant::now() + std::time::Duration::from_secs(5),
                )
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }
    result
}

// This only classifies a rejected admission while the same Source is stopping.
// Close/IO errors, submitted work and unrelated revocations remain failures.
// The caller still drains original users and the containing Host consumes every
// actual native and Scope receipt; this grants no retirement completion.
fn stopped_admission(
    error: &ChannelError,
    cancel: &CancellationToken,
    shutdown: &tokio::sync::watch::Receiver<bool>,
) -> bool {
    (cancel.is_cancelled() || *shutdown.borrow())
        && error.stage == Stage::Prepare
        && matches!(error.reason, Reason::Revoked | Reason::Cancelled)
        && error.delivery == DeliveryState::NotSubmitted
}

// Only next() may report an expected receive cancellation after a real stop.
// This ends acquisition, not an accepted request, native close or Scope debt.
fn stopped_receive(
    error: &ChannelError,
    cancel: &CancellationToken,
    shutdown: &tokio::sync::watch::Receiver<bool>,
) -> bool {
    stopped_admission(error, cancel, shutdown)
        || ((cancel.is_cancelled() || *shutdown.borrow())
            && error.stage == Stage::Receive
            && error.reason == Reason::Cancelled
            && error.impact == Impact::Component
            && error.session.is_none())
}

#[cfg(test)]
#[path = "source/tests/stop.rs"]
mod stop_tests;
