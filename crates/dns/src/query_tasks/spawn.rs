//! Persist the exact original registration before opening its task start gate.
use super::*;
impl OwnedDnsQueryTasks {
    pub(super) fn spawn_kind(
        &self,
        job: impl Future<Output = ()> + Send + 'static,
        cancel: CancellationToken,
        network: Option<u64>,
        kind: TaskKind,
    ) -> io::Result<TaskJoinWitness> {
        self.spawn_kind_original(job, cancel, network, kind, None)
            .map(|(witness, _)| witness)
    }
    pub(super) fn spawn_kind_original(
        &self,
        job: impl Future<Output = ()> + Send + 'static,
        cancel: CancellationToken,
        network: Option<u64>,
        kind: TaskKind,
        published: Option<&crate::wire_call::Registration>,
    ) -> io::Result<(TaskJoinWitness, Arc<Retirement>)> {
        self.ensure_open()?;
        #[cfg(feature = "doh")]
        let ancestors = if kind == TaskKind::Driver {
            Vec::new()
        } else {
            self.inherited_tasks()?
        };
        #[cfg(not(feature = "doh"))]
        let ancestors = self.inherited_tasks()?;
        let retirement = Retirement::new(
            kind,
            ancestors.clone(),
            self.0.budget.reserve(kind)?,
            self.0.finalizer.get().cloned(),
        );
        let cold = retirement.preparing();
        // Only a DNS Query builds/owns wire buffers. A persistent transport
        // driver must not pin the initializer's provisional memory authority;
        // its actual task/native/Scope responsibilities remain independent.
        let memory = if kind == TaskKind::Query {
            self.0
                .wire_memory
                .get()
                .map(|memory| memory.for_new_query())
                .transpose()?
        } else {
            None
        };
        let record = Arc::new(Record {
            wire_memory: Mutex::new(memory),
            budget: self.0.budget.clone(),
            // Only persistent physical drivers inherit an explicit endpoint;
            // nested bootstrap queries retain their own configured targets.
            ech: Mutex::new(if matches!(kind, TaskKind::Query | TaskKind::Blocking) {
                None
            } else {
                QUERY_RECORD
                    .try_with(|record| record.ech.lock().expect("DNS ECH target poisoned").clone())
                    .ok()
                    .flatten()
            }),
            retirement: retirement.clone(),
            kind,
            ancestors,
            network: network.map(OnceLock::from).unwrap_or_default(),
            registration: retirement.registration.clone(),
            bound: Notify::new(),
            cancel,
            io_pending: Default::default(),
            original: Mutex::new(None),
            metadata: Mutex::new(None),
        });
        self.0
            .budget
            .retained
            .lock()
            .expect("DNS budget poisoned")
            .push(retirement.clone());
        {
            let mut state = self.0.state.lock().expect("DNS query tasks poisoned");
            if state.closing || self.0.parent.is_cancelled() {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "DNS query admission retired",
                ));
            }
            if state.pauses != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "actual DNS query admission paused",
                ));
            }
            if state
                .records
                .iter()
                .filter(|record| record.kind == kind)
                .count()
                >= self.0.limit.get()
            {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "DNS query task capacity exhausted",
                ));
            }
            state.records.try_reserve(1).map_err(io::Error::other)?;
            // Install before the original actual spawn; an unjoined record is
            // never discarded by cancellation or a shutdown waiter timeout.
            state.records.push(record.clone());
        }
        let (sender, receiver) = oneshot::channel::<TaskJoinWitness>();
        let parent = self.0.parent.clone();
        let cancellation = record.cancel.clone();
        let query_record = record.clone();
        let callbacks = self.0.registrar.defer_callbacks();
        let finalizer = self.0.finalizer.get().cloned();
        let original_retirement = retirement.clone();
        cold.submitting();
        // Capture before registration: even an unpolled original future's
        // destruction returns only memory authority, never native/join/ACK.
        let wire_return = WireReturn(query_record.clone());
        let spawned = self.0.registrar.spawn_tracked(self.0.class, async move {
            let _wire_return = wire_return;
            let Ok(witness) = receiver.await else {
                return Ok(());
            };
            let caller = witness.clone();
            let previous = {
                let mut memory = query_record
                    .wire_memory
                    .lock()
                    .expect("DNS wire memory poisoned");
                let rebound = memory
                    .as_ref()
                    .map(|memory| memory.at_registered_query(witness.scope_identity()));
                std::mem::replace(&mut *memory, rebound)
            };
            drop(previous);
            // No original resolution/native I/O can run before the same spawn's
            // witness has been persisted and delivered by its original caller.
            QUERY_RECORD
                .scope(
                    query_record,
                    QUERY_CANCEL.scope(
                        cancellation.clone(),
                        QUERY_ORIGIN.scope(witness, async move {
                            tokio::select! { biased;
                                _ = parent.cancelled() => {},
                                _ = cancellation.cancelled() => {},
                                _ = job => {},
                            }
                        }),
                    ),
                )
                .await;
            // This stays in the original registered task, outside the cancelled
            // work future. Actual caller join is published only after cleanup.
            if let Some(finalizer) = finalizer {
                let provider = finalizer.upgrade().ok_or_else(|| {
                    ChannelError::new(
                        zero_platform_tokio::contract::Stage::Close,
                        zero_platform_tokio::contract::Reason::Revoked,
                        zero_platform_tokio::contract::Impact::Component,
                    )
                })?;
                let cleanup = provider.finish_query(caller.clone()).await;
                let native_complete =
                    cleanup.is_ok() || provider.query_native_retirement_complete(&caller);
                if native_complete {
                    original_retirement.returned_native();
                }
                match cleanup {
                    Ok(()) => {}
                    Err(source)
                        if native_complete
                            && crate::retirement_observation::is_pending(&source)
                            && provider.tasks().has_only_pending_descendants(&caller) =>
                    {
                        // All native carriers owned by this query are closed; only
                        // an already-registered descendant (such as a non-cancellable
                        // blocking OS lookup) remains owned by `OwnedDnsQueryTasks`,
                        // `OwnedDnsQueryBudget`, and the Host `TaskScope`. Do not
                        // convert this observation deadline into a permanent critical
                        // worker fault on the shared DNS owner.
                        tracing::warn!(
                            kind = "cleanup_pending",
                            error = %source,
                            "DNS query cleanup observation deadline elapsed while original descendant remains pending; retaining task and budget ownership until actual completion"
                        );
                    }
                    Err(source) => {
                        let source = original_retirement.retain_cleanup_failure(source);
                        return Err(ChannelError::new(
                            zero_platform_tokio::contract::Stage::Close,
                            zero_platform_tokio::contract::Reason::Io,
                            zero_platform_tokio::contract::Impact::Component,
                        )
                        .with_source(source));
                    }
                }
            }
            Ok(())
        });
        match spawned {
            Ok((id, witness)) => {
                record
                    .registration
                    .set(Some(QueryRegistration {
                        id,
                        witness: witness.clone(),
                    }))
                    .expect("query bound once");
                if let Some(published) = published {
                    published.hosted(witness.clone(), retirement.clone(), self);
                }
                record.bound.notify_waiters();
                let _ = sender.send(witness.clone());
                drop(callbacks);
                Ok((witness, retirement))
            }
            Err(source) => {
                // Failed synchronous registration never started a task/native.
                record
                    .registration
                    .set(None)
                    .expect("failed query registration settled once");
                if let Some(published) = published {
                    published.no_worker();
                }
                record.bound.notify_waiters();
                let retired = {
                    let mut state = self.0.state.lock().expect("DNS query tasks poisoned");
                    let index = state
                        .records
                        .iter()
                        .position(|current| Arc::ptr_eq(current, &record));
                    index.map(|index| state.records.remove(index))
                };
                record.cancel.cancel();
                drop(retired);
                drop(callbacks);
                Err(io::Error::other(source))
            }
        }
    }
}

/// The same original task returns allocation authority after its body/inline
/// cleanup ends (also on panic). Actual bytes retain their independent credits;
/// native originals, real task join and Host registration ACK remain separate.
struct WireReturn(Arc<Record>);
impl Drop for WireReturn {
    fn drop(&mut self) {
        let returned = self
            .0
            .wire_memory
            .lock()
            .expect("DNS wire memory poisoned")
            .take();
        drop(returned);
    }
}
