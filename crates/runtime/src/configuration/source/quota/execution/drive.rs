//! Main polls this same Source owner while its original application is pinned.
use super::*;
use std::future::Future;

struct Polling<'a> {
    owner: &'a Execution,
    standard: Option<standard::Actor>,
    scoped: Option<scoped::Actor>,
    slot: Option<task::Slot>,
    standard_failure: Option<standard::FailureSlot>,
}
impl<'a> Polling<'a> {
    fn take(owner: &'a Execution) -> Option<Self> {
        let mut state = owner
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if state.polling || state.creating {
            return None;
        }
        state.polling = true;
        Some(Self {
            owner,
            standard: state.standard.take(),
            scoped: state.scoped.take(),
            slot: state.slot.take(),
            standard_failure: state.standard_failure.take(),
        })
    }
}
impl Drop for Polling<'_> {
    fn drop(&mut self) {
        let mut state = self
            .owner
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state.standard = self.standard.take();
        state.scoped = self.scoped.take();
        state.slot = self.slot.take();
        state.standard_failure = self.standard_failure.take();
        state.polling = false;
    }
}
impl OwnedQuotaStorage {
    pub(super) fn poll_writer(&self, cx: &mut Context<'_>) -> io::Result<()> {
        let Some(mut current) = Polling::take(&self.execution) else {
            return Ok(());
        };
        let (tasks, producer, gate, stopping) = {
            let state = self
                .execution
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            (
                state.tasks.clone(),
                state.producer.clone(),
                state.gate.clone(),
                state.stopping,
            )
        };
        if let Some(worker) = current.standard.as_mut() {
            if tasks.is_some() || stopping {
                worker.signal.shutdown();
            }
            if !worker.is_finished() {
                return Ok(());
            }
            worker.collect(
                current
                    .standard_failure
                    .as_mut()
                    .expect("prepared std fault custody"),
                self.retained_lease_failure(),
            )?;
            // Actual std.join and matching originals, never a Scope watcher.
            if let Some(Err(original)) = &worker.joined {
                self.receive_worker_failure(original.clone(), false)?;
                let mut state = self
                    .execution
                    .state
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                state.terminal.get_or_insert_with(|| original.clone());
                drop(state);
                self.execution.changed.notify_waiters();
            }
            self.confirm_closed()?;
            if let Some(source) = self.source.upgrade() {
                source.io.ensure_available()?;
            }
            if !worker.collect_signal() {
                return Ok(());
            }
            if tasks.is_none()
                || self
                    .execution
                    .state
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .terminal
                    .is_some()
            {
                return Ok(());
            }
            let retired = current.standard.take();
            drop(retired);
            self.execution
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .final_done = false;
        }
        let (configured, terminal) = {
            let state = self
                .execution
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            (state.producer.is_some(), state.terminal.is_some())
        };
        if stopping
            && current.standard.is_none()
            && current.scoped.is_none()
            && (!configured || terminal)
        {
            // No task has native custody; cold failure/unused storage still
            // consumes the same actual lease close instead of leaking it.
            self.close_lease()?;
            return Ok(());
        }
        let Some(tasks) = tasks else {
            return Ok(());
        };
        let Some(producer) = producer else {
            return Ok(());
        };
        let gate = gate.ok_or_else(|| io::Error::other("quota controller gate missing"))?;
        if current.scoped.is_none() {
            let slot = current
                .slot
                .take()
                .ok_or_else(|| io::Error::other("quota task liability missing"))?;
            current.scoped = Some(scoped::Actor::new(tasks, slot)?);
        }
        let actor = current.scoped.as_mut().unwrap();
        actor.progress(self, cx)?;
        let (pending, final_done, terminal, ready_at) = {
            let state = self
                .execution
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            (
                state.pending,
                state.final_done,
                state.terminal.is_some(),
                state.ready_at,
            )
        };
        if terminal || (stopping && final_done && actor.idle()) {
            actor.seal();
            actor.progress(self, cx)?;
            return Ok(());
        }
        if !actor.idle() || (!pending && !stopping) {
            return Ok(());
        }
        // Preserve the genuine writer's bounded batching interval. Dirty
        // notification wakes supervision, not a new fsync for every packet.
        // Final flush never waits for ordinary debounce.
        if !stopping && ready_at.is_some_and(|at| std::time::Instant::now() < at) {
            return Ok(());
        }
        let Some(cell) = self.execution.take_write_cell(stopping)? else {
            if !stopping {
                self.execution
                    .state
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .ready_at = Some(std::time::Instant::now() + Duration::from_millis(50));
            }
            return Ok(());
        };
        {
            let mut state = self
                .execution
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            state.pending = false;
            state.ready_at = None;
        }
        match actor.launch(self, producer, gate, cell, stopping) {
            Ok(()) => {
                // Arm HostedScope exit waking immediately for the newly
                // launched blocking job so the driver wakes on completion
                // without relying on a background polling interval.
                actor.progress(self, cx)?;
                Ok(())
            }
            Err((error, cell)) => {
                let returned = {
                    let mut state = self
                        .execution
                        .state
                        .lock()
                        .unwrap_or_else(|error| error.into_inner());
                    state.pending = true;
                    if !stopping {
                        state.ready_at =
                            Some(std::time::Instant::now() + Duration::from_millis(50));
                    }
                    let cells = if stopping {
                        &mut state.final_cells
                    } else {
                        &mut state.business
                    };
                    if let Some(slot) = cells.iter_mut().find(|slot| slot.is_none()) {
                        *slot = Some(cell);
                        None
                    } else {
                        Some(cell)
                    }
                };
                drop(returned);
                if error.kind() == io::ErrorKind::WouldBlock {
                    Ok(())
                } else {
                    Err(error)
                }
            }
        }
    }
}
#[derive(Default)]
struct WriterWake {
    woken: std::sync::atomic::AtomicBool,
    notify: tokio::sync::Notify,
}
impl std::task::Wake for WriterWake {
    fn wake(self: Arc<Self>) {
        self.woken.store(true, std::sync::atomic::Ordering::Release);
        self.notify.notify_waiters();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.woken.store(true, std::sync::atomic::Ordering::Release);
        self.notify.notify_waiters();
    }
}

impl ConfigurationSource {
    /// Inline progress only: this future never spawns a monitor or owns a
    /// second Scope/Host. It continues through startup/reload/shutdown awaits.
    pub async fn drive_quota_writer<T>(&self, operation: impl Future<Output = T>) -> T {
        tokio::pin!(operation);
        let mut scope_wake: Option<Arc<WriterWake>> = None;
        loop {
            let slot_changed = self.quota.changed.notified();
            tokio::pin!(slot_changed);
            slot_changed.as_mut().enable();
            let storage = self
                .quota
                .current
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let Some(owned::StorageEntry::Owned(storage)) = storage else {
                // No Owned quota storage: do not create any timer or interval;
                // wake only when the driven operation progresses or storage is installed.
                tokio::select! { biased;
                    result = &mut operation => return result,
                    _ = &mut slot_changed => continue,
                }
            };
            let wake = scope_wake.get_or_insert_with(|| Arc::new(WriterWake::default()));
            // Arm notifications before polling so concurrent state/exit updates
            // cannot race between poll_writer and the select wait.
            let changed = storage.execution.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let scope_notified = wake.notify.notified();
            tokio::pin!(scope_notified);
            scope_notified.as_mut().enable();
            wake.woken
                .store(false, std::sync::atomic::Ordering::Release);

            let poll_result = {
                let waker = std::task::Waker::from(wake.clone());
                let mut local_cx = Context::from_waker(&waker);
                storage.poll_writer(&mut local_cx)
            };
            if let Err(error) = poll_result {
                storage.execution.receive_driver_failure(error);
            }
            if wake.woken.swap(false, std::sync::atomic::Ordering::AcqRel) {
                continue;
            }

            let (ready_at, needs_recheck) = {
                let state = storage
                    .execution
                    .state
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                let ready_at = if state.standard.is_none()
                    && state.scoped.as_ref().is_some_and(scoped::Actor::idle)
                    && state.pending
                    && !state.stopping
                    && state.terminal.is_none()
                {
                    state.ready_at
                } else {
                    None
                };
                // Only arm a short bounded recheck during transient retirement
                // windows that do not have an async wake source (OS thread join
                // or post-exit header release). Idle storage arms no timer.
                let std_migrating =
                    state.standard.is_some() && (state.tasks.is_some() || state.stopping);
                let scoped_retiring = state
                    .scoped
                    .as_ref()
                    .is_some_and(scoped::Actor::needs_retirement_recheck);
                let stopping_pending = state.stopping
                    && !state.final_done
                    && state.terminal.is_none()
                    && state.standard.is_none()
                    && state.scoped.as_ref().is_some_and(scoped::Actor::idle);
                (
                    ready_at,
                    std_migrating || scoped_retiring || stopping_pending,
                )
            };

            let wake_at = match (ready_at, needs_recheck) {
                (Some(at), true) => {
                    let at = tokio::time::Instant::from_std(at);
                    let recheck = tokio::time::Instant::now() + Duration::from_millis(10);
                    Some(at.min(recheck))
                }
                (Some(at), false) => Some(tokio::time::Instant::from_std(at)),
                (None, true) => Some(tokio::time::Instant::now() + Duration::from_millis(10)),
                (None, false) => None,
            };

            tokio::select! { biased;
                _ = async {
                    match wake_at {
                        Some(at) => {
                            tokio::time::sleep_until(at).await;
                            zero_traits::tun_telemetry::global().record_quota_driver_timer_wake();
                        }
                        None => std::future::pending::<()>().await,
                    }
                } => {},
                result = &mut operation => return result,
                _ = &mut changed => {},
                _ = &mut scope_notified => {},
                _ = &mut slot_changed => {},
            }
        }
    }
}
