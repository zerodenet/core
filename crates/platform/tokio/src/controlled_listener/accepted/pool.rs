use super::*;
impl Pool {
    pub(super) fn new(limit: NonZeroUsize, cancel: CancellationToken) -> Self {
        Self {
            changed: tokio::sync::Notify::new(),
            identity: Arc::new(()),
            limit,
            cancel,
            relay: Arc::new(relay::AcceptRelay::new()),
            graph: None,
            originals: OnceLock::new(),
            task_failures: OnceLock::new(),
            logical_custody: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            capacity_waiting: std::sync::atomic::AtomicBool::new(false),
            capacity_wait_count: std::sync::atomic::AtomicU64::new(0),
            capacity_wait_since_unix_ms: std::sync::atomic::AtomicU64::new(0),
            state: Mutex::new(PoolState {
                next: 0,
                entries: BTreeMap::new(),
                closed: 0,
                reported: 0,
                child_reports: graph::resources::ChildReports::default(),
                transferred: false,
                first_failure: None,
                first_close_failure: None,
                first_user_failure: None,
            }),
        }
    }
    pub(super) fn state(&self) -> std::sync::MutexGuard<'_, PoolState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    pub(super) fn reserve(self: &Arc<Self>) -> Result<Reservation, ChannelError> {
        if self.cancel.is_cancelled() {
            return Err(failure(
                Stage::Prepare,
                Reason::Revoked,
                "accepted TCP admission revoked",
            ));
        }
        // Pay this actual primary liability before polling native accept.
        // The same Source receiver already owns every future filled cell.
        let primary = self
            .task_failures
            .get()
            .map(AcceptedTaskFailures::reserve)
            .transpose()?;
        let mut state = self.state();
        if self.cancel.is_cancelled() {
            return Err(failure(
                Stage::Prepare,
                Reason::Revoked,
                "accepted TCP admission revoked",
            ));
        }
        for entry in state.entries.values() {
            let status = entry.state();
            if matches!(status.phase, Phase::Unknown | Phase::Acquiring) {
                return Err(retained(
                    status
                        .unknown
                        .clone()
                        .unwrap_or_else(|| entry.uncertain.clone()),
                ));
            }
        }
        if state.entries.len() == self.limit.get() {
            return Err(failure(
                Stage::Prepare,
                Reason::Capacity,
                "accepted TCP originals exhausted",
            ));
        }
        let id = state.next.checked_add(1).ok_or_else(|| {
            failure(
                Stage::Prepare,
                Reason::Capacity,
                "accepted TCP identity exhausted",
            )
        })?;
        state.next = id;
        let mut uncertain = failure(
            Stage::Prepare,
            Reason::Io,
            "accepted TCP acquisition did not return an observed native outcome",
        );
        uncertain.delivery = DeliveryState::Unknown;
        let cancel = self.cancel.child_token();
        let entry = Arc::new_cyclic(|entry| Entry {
            id,
            identity: self.identity.clone(),
            state: Mutex::new(EntryState {
                phase: Phase::Waiting,
                native_counted: false,
                failure: None,
                unknown: None,
            }),
            control: OnceLock::new(),
            original_return: Mutex::default(),
            protocol_receiver: Mutex::default(),
            protocol_changed: tokio::sync::Notify::new(),
            uncertain: Arc::new(uncertain),
            users: self.graph.as_ref().map(|authority| {
                Arc::new(graph::Users::new(
                    authority.clone(),
                    entry.clone(),
                    Arc::downgrade(self),
                    cancel.clone(),
                    self.task_failures.get().cloned(),
                    primary,
                ))
            }),
            cancel,
        });
        state.entries.insert(id, entry.clone());
        Ok(Reservation {
            pool: self.clone(),
            entry,
        })
    }
    pub(super) fn remember(
        &self,
        entry: &Entry,
        source: ChannelError,
        unknown: bool,
    ) -> ChannelError {
        let source = Arc::new(source);
        {
            let mut state = entry.state();
            state.failure.get_or_insert_with(|| source.clone());
            if unknown {
                state.phase = Phase::Unknown;
                state.unknown.get_or_insert_with(|| source.clone());
            }
        }
        {
            let mut state = self.state();
            state.first_failure.get_or_insert_with(|| source.clone());
            if source.stage == Stage::Close {
                state
                    .first_close_failure
                    .get_or_insert_with(|| source.clone());
            }
        }
        retained(source)
    }
    pub(super) fn evidence(&self) -> AcceptedTcpEvidence {
        let (entries, transferred, closed, first_failure, first_close_failure, first_user_failure) = {
            let state = self.state();
            (
                state.entries.values().cloned().collect::<Vec<_>>(),
                state.transferred,
                state.closed,
                state.first_failure.clone(),
                state.first_close_failure.clone(),
                state.first_user_failure.clone(),
            )
        };
        let unknown = entries
            .iter()
            .filter_map(|entry| {
                let state = entry.state();
                matches!(state.phase, Phase::Unknown | Phase::Acquiring).then(|| {
                    (
                        entry.id,
                        state
                            .unknown
                            .clone()
                            .unwrap_or_else(|| entry.uncertain.clone()),
                    )
                })
            })
            .collect();
        let users = if !transferred {
            AcceptedTcpUsers::NoTransfer
        } else if self.graph.is_none() {
            AcceptedTcpUsers::Unaccounted
        } else {
            let mut status = AcceptedTcpUsers::Confirmed;
            for entry in &entries {
                match entry.users.as_ref().map(|users| users.status()) {
                    None | Some(AcceptedTcpUsers::Unaccounted) => {
                        status = AcceptedTcpUsers::Unaccounted;
                        break;
                    }
                    Some(AcceptedTcpUsers::Pending) => status = AcceptedTcpUsers::Pending,
                    _ => {}
                }
            }
            status
        };
        AcceptedTcpEvidence {
            admission_closed: self.cancel.is_cancelled(),
            retained: entries.len(),
            unknown,
            confirmed_native_closes: closed,
            users,
            first_failure,
            first_close_failure,
            first_user_failure,
        }
    }
    pub(super) fn take_report(&self) -> CloseReport {
        let mut received = CloseReport::default();
        let mut after = 0;
        // Explicit library delivery: one actual entry at a time, no snapshot
        // table. Pure fault metadata stays charged to the original entry N
        // until this owning caller really takes its terminal report.
        loop {
            let next = self
                .state()
                .entries
                .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
                .next()
                .map(|(id, entry)| (*id, entry.clone()));
            let Some((id, entry)) = next else { break };
            after = id;
            if entry.state().phase != Phase::Closed {
                continue;
            }
            if let Some(users) = &entry.users {
                if !users.has_task_failure_receiver() && users.complete() {
                    received.append(users.take_received_failures());
                    self.confirm(&entry);
                }
            }
        }
        let mut state = self.state();
        let count = state.closed - state.reported;
        state.reported = state.closed;
        let mut report = state.child_reports.take();
        if count != 0 {
            report.closed_io.push(format!(
                "{count} accepted TCP originals explicitly closed (native only)"
            ));
        }
        report.append(received);
        report
    }
    pub(super) fn confirm(&self, entry: &Arc<Entry>) {
        if let Some(users) = &entry.users {
            users.prune_original_acks();
        }
        let reclaim = entry
            .users
            .as_ref()
            .is_none_or(|users| users.complete() && users.original_acks().iter().all(acked));
        let reclaim = reclaim
            && entry.users.as_ref().is_none_or(|users| {
                users.has_task_failure_receiver() || !users.has_received_failures()
            });
        let mut new_closed = false;
        let removed = {
            let mut state = self.state();
            if state
                .entries
                .get(&entry.id)
                .is_some_and(|actual| Arc::ptr_eq(actual, entry))
            {
                let mut status = entry.state();
                if !status.native_counted {
                    status.native_counted = true;
                    state.closed += 1;
                    new_closed = true;
                }
                drop(status);
                if reclaim {
                    state.entries.remove(&entry.id)
                } else {
                    None
                }
            } else {
                None
            }
        };
        let changed = removed.is_some();
        drop(removed);
        // Newly positive native/user closure lets the original waiter bind a
        // passive ACK observation. It is not yet capacity if ACK is pending.
        if changed || new_closed {
            // Return this exact global liability after all provider/graph locks
            // and removed records have been released. A recursive confirmation
            // observes no transition, so it cannot recurse or refund twice.
            let returner = entry
                .original_return
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(returner) = returner {
                returner.release_settled();
            }
            self.changed.notify_waiters();
        }
    }
}
pub(super) struct Reservation {
    pub(super) pool: Arc<Pool>,
    pub(super) entry: Arc<Entry>,
}
impl Drop for Reservation {
    fn drop(&mut self) {
        let unused = self.entry.state().phase == Phase::Waiting;
        let removed = if unused {
            let mut state = self.pool.state();
            if state
                .entries
                .get(&self.entry.id)
                .is_some_and(|actual| Arc::ptr_eq(actual, &self.entry))
            {
                state.entries.remove(&self.entry.id)
            } else {
                None
            }
        } else {
            None
        };
        let changed = removed.is_some();
        drop(removed);
        if changed {
            self.pool.changed.notify_waiters();
        }
        // Acquiring, live originals and Unknown remain retained. No Drop receipt.
    }
}

pub(super) fn acked(witness: &crate::contract::scope::TaskJoinWitness) -> bool {
    witness
        .try_joined()
        .is_some_and(|joined| witness.matches_joined(&joined) && joined.registration_released())
}
