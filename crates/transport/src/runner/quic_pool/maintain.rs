//! Periodic idle expiry, failed-entry reaping, and outer UDP port hopping.

use super::*;

#[cfg(test)]
#[path = "maintain/tests.rs"]
mod tests;

impl<P: QuicPoolProtocol> QuicPoolGeneration<P> {
    pub(super) fn maintenance_loop(
        self: &Arc<Self>,
    ) -> impl std::future::Future<Output = Result<(), ChannelError>> + Send + 'static {
        let weak = Arc::downgrade(self);
        let stop = self.cancel.clone();
        let entry_changed = self.entry_changed.clone();
        async move {
            let mut immediate = false;
            loop {
                // Arm before checking the map so first admission cannot
                // race an empty pool to sleep. Do not hold the generation
                // alive while waiting, and schedule no timer when empty.
                let changed = entry_changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                let Some(generation) = weak.upgrade() else {
                    return Ok(());
                };
                let empty = generation.entries.lock().unwrap().is_empty();
                drop(generation);
                if empty {
                    immediate = false;
                    tokio::select! {
                        biased;
                        _ = stop.cancelled() => return Ok(()),
                        _ = &mut changed => continue,
                    }
                }
                if immediate {
                    tokio::select! {
                        biased;
                        _ = stop.cancelled() => return Ok(()),
                        _ = tokio::task::yield_now() => {}
                    }
                } else {
                    tokio::select! {
                        biased;
                        _ = stop.cancelled() => return Ok(()),
                        _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                    }
                }
                let Some(generation) = weak.upgrade() else {
                    return Ok(());
                };
                immediate = tokio::select! {
                    biased;
                    _ = stop.cancelled() => return Ok(()),
                    result = generation.maintain(Instant::now() + Duration::from_secs(5)) => result?,
                };
            }
        }
    }

    pub(super) async fn maintain(self: &Arc<Self>, end: Instant) -> Result<bool, ChannelError> {
        let mut entries = self
            .entries
            .lock()
            .unwrap()
            .iter()
            .map(|(key, entry)| (key.clone(), entry.clone()))
            .collect::<Vec<_>>();
        entries.sort_by_key(|(key, _)| key.profile);
        let cursor = *self.maintenance_cursor.lock().unwrap();
        let pivot = entries.partition_point(|(key, _)| key.profile < cursor);
        entries.rotate_left(pivot);
        for (key, entry) in entries {
            let Ok(_initialization) = entry.initialization.try_lock() else {
                continue;
            };
            let Ok(state) = entry.state.try_lock() else {
                continue;
            };
            if state.initializing {
                continue;
            }
            let idle = state.idle();
            let expired = entry.touched.lock().unwrap().elapsed()
                >= P::profile_max_idle_timeout(&self.profiles[key.profile]);
            let failed = state.attempted && state.session.is_none();
            let retiring = entry.cancel.is_cancelled();
            let hop = state.next_hop.is_some_and(|time| Instant::now() >= time);
            drop(state);
            let worked = if retiring || failed || (idle && expired) {
                let closed = if retiring || failed {
                    entry.close(end).await.map(|()| true)
                } else {
                    entry.close_if_idle(end).await
                };
                match closed {
                    Ok(true) => {
                        self.remove_entry(&key, &entry).await?;
                        true
                    }
                    Ok(false) => false,
                    Err(source) if close::is_close_timeout(&source) => {
                        return Ok(false);
                    }
                    Err(source) => return Err(source),
                }
            } else if hop {
                self.setup_hop(&entry, key.profile, end).await?
            } else {
                false
            };
            if worked {
                *self.maintenance_cursor.lock().unwrap() = if key.profile + 1 == self.profiles.len()
                {
                    0
                } else {
                    key.profile + 1
                };
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) async fn rotate(
        &self,
        profile: usize,
        entry: &Entry<P>,
        end: Instant,
    ) -> Result<bool, ChannelError> {
        let options = &self.profiles[profile];
        let Some(hop) = P::profile_udp_hop(options) else {
            return Ok(false);
        };
        let mut state = tokio::time::timeout_at(end, entry.state.lock())
            .await
            .map_err(|source| error(Stage::Close, Reason::Timeout).with_source(source))?;
        if entry.cancel.is_cancelled() || state.closed {
            return Err(error(Stage::Prepare, Reason::Revoked));
        }
        let selected = state
            .selected_candidate
            .ok_or_else(|| error(Stage::Prepare, Reason::StalePlan))?;
        if state
            .candidates
            .as_ref()
            .and_then(|candidates| candidates.peer(selected))
            .is_none()
        {
            return Ok(false);
        }
        if state.receipt.is_none() {
            let segment = state
                .segment
                .as_mut()
                .ok_or_else(|| error(Stage::Close, Reason::Internal))?;
            let (queues, receipt) = segment.retire(end).await?;
            state.queues = Some(queues);
            state.receipt = Some(receipt);
        }
        let original = state.origin.as_ref().unwrap();
        let closed = tokio::time::timeout_at(
            end,
            original.close_native_wire_original(state.receipt.as_ref().unwrap(), &self.tasks),
        )
        .await
        .map_err(|source| entry.close_timeout("previous hop native receipt", Some(source)))?
        .and_then(|closed| closed.ok_or_else(|| error(Stage::Close, Reason::Timeout)));
        drop(state);
        entry.receive_native_failure().await?;
        closed?;
        let mut state = entry.state.lock().await;
        let failure = state
            .segment
            .as_ref()
            .and_then(|segment| segment.task_exit())
            .filter(|exit| exit.joined.result().is_err())
            .map(|exit| exit.joined.clone());
        drop(state.segment.take());
        if state.anchor_permit.is_none() {
            state.anchor_permit = state.permit.take();
            state.anchor_receipt = state.receipt.clone();
        } else {
            let permit = state.permit.as_ref().unwrap();
            tokio::time::timeout_at(
                end,
                permit.close_original(state.receipt.as_ref(), &self.tasks),
            )
            .await
            .map_err(|source| entry.close_timeout("previous hop registration", Some(source)))??;
            state.previous_permit = state.permit.take();
        }
        state.retiring_registrations = state.receipt.take();
        if let Some(failure) = failure {
            state.retired_application.push(failure.clone());
            return Err(error(Stage::Close, Reason::Io)
                .with_source(OriginalChannel(failure.result().unwrap_err())));
        }
        drop(state);
        entry.wait_endpoint_ack(end).await?;
        let mut state = tokio::time::timeout_at(end, entry.state.lock())
            .await
            .map_err(|source| error(Stage::Prepare, Reason::Timeout).with_source(source))?;
        if entry.cancel.is_cancelled() || state.closed {
            return Err(error(Stage::Prepare, Reason::Revoked));
        }
        let permit = self.metadata[profile]
            .grants()
            .reserve(state.caller.as_ref().unwrap())?;
        state.native_sources = permit.origin().original_sources();
        state.origin = Some(permit.origin());
        state.permit = Some(permit);
        let (peer, grant) = state
            .candidates
            .as_ref()
            .ok_or_else(|| error(Stage::Prepare, Reason::StalePlan))?
            .open_metadata_async(
                state
                    .selected_candidate
                    .ok_or_else(|| error(Stage::Prepare, Reason::StalePlan))?,
                Some(hop.next_port()),
                state.permit.as_ref().unwrap(),
                state.caller.as_ref().unwrap(),
                end,
            )
            .await?;
        state.unbound = Some(grant);
        let queues = state
            .queues
            .take()
            .ok_or_else(|| error(Stage::Close, Reason::Internal))?;
        let segment = match PacketSegment::prepare(
            state.unbound.take().unwrap(),
            queues,
            self.tasks.clone(),
            peer,
            state.logical.unwrap(),
        ) {
            Ok(segment) => segment,
            Err(rejected) => {
                let rejected = *rejected;
                state.unbound = Some(rejected.grant);
                state.queues = Some(rejected.queues);
                return Err(error(Stage::Prepare, Reason::Io).with_source(rejected.error));
            }
        };
        state.segment = Some(segment);
        state.segment.as_mut().unwrap().start()?;
        let received = state
            .owner
            .as_ref()
            .unwrap()
            .prepare_native_endpoint_continuation_receiver(
                state.segment.as_ref().unwrap(),
                state.protocol_origin.as_ref().unwrap(),
                state.origin.as_ref().unwrap(),
                state.retirement.as_ref().unwrap(),
            )?;
        received.confirm()?;
        drop(state.previous_permit.take());
        state.next_hop = Some(Instant::now() + hop.next_interval());
        Ok(true)
    }
}

impl<P: QuicPoolProtocol> EntryState<P> {
    pub(super) fn idle(&self) -> bool {
        self.session.as_ref().is_some_and(P::is_session_idle)
    }
}
