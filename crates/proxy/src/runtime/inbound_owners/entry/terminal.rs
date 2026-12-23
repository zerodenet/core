//! Physical proof contains only identity, counters and original failure evidence.
use super::*;
#[derive(Debug, Clone)]
pub(crate) struct InboundTaskFailure {
    pub(crate) id: TaskId,
    pub(crate) class: TaskClass,
    pub(crate) source: SharedError,
}
#[derive(Debug)]
pub(crate) struct InboundTerminal {
    identity: ComponentInstanceId,
    observation: Arc<observation::ObservationDisposition>,
    joined_tasks: usize,
    closed_io_receipts: usize,
    failure: Option<RetainedError>,
    tasks: Box<[InboundTaskFailure]>,
    client_failure: Option<zero_platform_tokio::contract::scope::TaskJoined>,
    native_bound_failures: Box<[RetainedError]>,
    resource_failures: Box<[Arc<zero_platform_tokio::contract::lifecycle::ResourceFailure>]>,
    // Original liability outlives every same-source diagnostic above.
    client_task_failures: Option<zero_platform_tokio::AcceptedTaskFailures>,
}
impl InboundTerminal {
    pub(in crate::runtime::inbound_owners) fn publish(&self) {
        self.observation.publish();
        for failure in &self.resource_failures {
            failure.confirm_reported();
        }
    }
    pub(crate) fn identity(&self) -> ComponentInstanceId {
        self.identity
    }
    pub(crate) fn failure(&self) -> Option<RetainedError> {
        self.failure.clone()
    }
    pub(crate) fn native_bound_failures(&self) -> &[RetainedError] {
        &self.native_bound_failures
    }
    pub(crate) fn client_failure(
        &self,
    ) -> Option<zero_platform_tokio::contract::scope::TaskJoined> {
        self.client_failure.clone()
    }
    pub(crate) fn task_failures(&self) -> &[InboundTaskFailure] {
        &self.tasks
    }
    pub(crate) fn client_failures(
        &self,
    ) -> impl Iterator<Item = zero_platform_tokio::AcceptedTaskFailureView> + '_ {
        self.client_failure_receiver()
            .into_iter()
            .flat_map(|actual| actual.iter())
    }
    pub(in crate::runtime::inbound_owners) fn client_failure_receiver(
        &self,
    ) -> Option<&zero_platform_tokio::AcceptedTaskFailures> {
        self.client_task_failures.as_ref()
    }
    pub(crate) fn joined_tasks(&self) -> usize {
        self.joined_tasks
    }
    pub(crate) fn closed_io_receipts(&self) -> usize {
        self.closed_io_receipts
    }
}
/// A caller may own a capability, but only the registry can issue/consume it.
/// It never holds the old owner, configuration, engine or resource handles.
#[derive(Debug)]
pub(crate) struct ClosedInboundReceipt {
    pub(in crate::runtime::inbound_owners) tag: String,
    pub(in crate::runtime::inbound_owners) terminal: Arc<InboundTerminal>,
}
impl ClosedInboundReceipt {
    pub(crate) fn terminal(&self) -> &InboundTerminal {
        &self.terminal
    }
    /// Same immutable original evidence, without the registry release/ACK
    /// capability. Cloning it cannot release an owner or issue another receipt.
    pub(crate) fn terminal_handle(&self) -> Arc<InboundTerminal> {
        self.terminal.clone()
    }
}
impl InboundOwner {
    /// Returns whether this actual exit is a component/listener failure.
    /// Ordinary accepted Auxiliary rejections have an explicit local receiver.
    pub(super) fn record(&self, exit: TaskExit) -> bool {
        // Acknowledge callbacks run before taking host report/resource
        // locks. The same entry persisted its real TaskJoined before delivery.
        let accepted = self
            .accepted_receiver
            .lock()
            .unwrap()
            .iter()
            .find_map(|receiver| receiver.observe_joined(exit.id));
        #[cfg(feature = "managed-datagram-runtime")]
        let accepted = accepted.or_else(|| {
            let groups = self.peers.lock().unwrap().clone();
            let joined = groups.iter().find_map(|g| g.observe_peer_joined(exit.id));
            // Primary peer exits still retire the retained peer lifecycle.
            if joined.as_ref().is_some_and(|j| j.result().is_ok()) {
                for group in &groups {
                    group.joined(exit.id, exit.class, None);
                }
            }
            joined
        });
        #[cfg(test)]
        {
            // This method is called only after the real containing Scope
            // consumed TaskExit. Simple Direct UDP peers have no nested peer
            // scope; observe their original spawn_tracked witness as well.
            #[cfg(feature = "managed-datagram-runtime")]
            let actual = accepted.clone().or_else(|| {
                self.peers
                    .lock()
                    .unwrap()
                    .iter()
                    .find_map(|group| group.observe_primary_joined_for_test(exit.id))
            });
            #[cfg(not(feature = "managed-datagram-runtime"))]
            let actual = accepted.clone();
            if let Some(joined) = actual {
                *self.last_accepted_join.lock().unwrap() = Some(joined);
            }
        }
        if let Some(joined) = &accepted {
            if joined.result().is_err() {
                self.client_failure.get_or_init(|| joined.clone());
            }
        }
        if accepted
            .as_ref()
            .is_some_and(|joined| joined.class() == TaskClass::Auxiliary || joined.result().is_ok())
        {
            let mut count = self
                .joined_count
                .lock()
                .expect("inbound joined count poisoned");
            *count = count.saturating_add(1);
            drop(count);
            self.ready.wake();
            return false;
        }
        let mut report = self.report.lock().expect("inbound close report poisoned");
        let mut joined = self
            .joined_count
            .lock()
            .expect("inbound joined count poisoned");
        *joined = joined.saturating_add(1);
        drop(joined);
        let failed = exit.result.is_err();
        let failure = if let Err(mut error) = exit.result {
            let diag = crate::runtime::inbound_operation::diagnostics::extract_failure_diagnostics(
                &error,
                crate::runtime::inbound_operation::diagnostics::InboundOperation::ListenerExit,
            );
            tracing::debug!(
                component = ?self.identity,
                task = ?exit.id,
                operation = diag.operation.as_str(),
                stage = ?diag.stage,
                reason = ?diag.reason,
                impact = ?diag.impact,
                io_kind = ?diag.io_kind,
                os_error = diag.os_error,
                cause_chain = %diag.cause_chain,
                "actual inbound task failure retained"
            );
            error.component.get_or_insert(self.identity.component);
            let error = Arc::new(error);
            self.task_failures
                .lock()
                .expect("inbound task faults poisoned")
                .insert(
                    exit.id,
                    InboundTaskFailure {
                        id: exit.id,
                        class: exit.class,
                        source: error.clone(),
                    },
                );
            self.failure
                .lock()
                .expect("inbound failure poisoned")
                .get_or_insert(error.clone().into());
            report.failed_tasks.push(TaskFailure {
                id: exit.id,
                class: exit.class,
                error: retained(error.clone()),
            });
            Some(error)
        } else {
            None
        };
        #[cfg(feature = "managed-datagram-runtime")]
        let peer = self
            .peers
            .lock()
            .expect("peer owners poisoned")
            .iter()
            .any(|group| group.joined(exit.id, exit.class, failure.clone()));
        #[cfg(not(feature = "managed-datagram-runtime"))]
        let peer = {
            let _ = failure;
            false
        };
        // A successful dynamic peer's actual exit is consumed by its group;
        // keep only bounded active IDs and sticky failed receipts, not history.
        if !peer || failed {
            report.exited_tasks.push(exit.id);
        }
        drop(report);
        self.ready.wake();
        if self.driver.get() == Some(&exit.id) {
            self.driver_finished.store(true, Ordering::Release);
            self.ready.wake();
        }
        failed
    }
    pub(crate) fn identity(&self) -> ComponentInstanceId {
        self.identity
    }
    pub(super) fn retain_resource_failures(&self, report: &mut CloseReport) {
        for failure in &report.resource_failures {
            // These are actual nested Slot controller faults, not synthetic
            // TaskFailure IDs. The same report remains strongly retained by
            // this Source and later its physical terminal.
            self.failure
                .lock()
                .expect("inbound failure poisoned")
                .get_or_insert_with(|| failure.source.clone());
        }

        for task in std::mem::take(&mut report.failed_tasks) {
            let source = Arc::new(task.error);
            self.failure
                .lock()
                .expect("inbound failure poisoned")
                .get_or_insert(source.clone().into());
            self.task_failures
                .lock()
                .expect("inbound task faults poisoned")
                .entry(task.id)
                .or_insert(InboundTaskFailure {
                    id: task.id,
                    class: task.class,
                    source: source.clone(),
                });
            report.failed_tasks.push(TaskFailure {
                id: task.id,
                class: task.class,
                error: retained(source),
            });
        }
    }
    pub(super) fn confirm_physical_close(&self) -> bool {
        if self.physically_closed.load(Ordering::Acquire) {
            return true;
        }
        #[cfg(test)]
        let pending = self
            .pending_native_bound
            .lock()
            .expect("pending native listener poisoned");
        #[cfg(test)]
        if let Some(pending) = pending.as_ref() {
            if !pending.is_closed() {
                return false;
            }
            // A second shutdown caller can see the native close before the
            // original waiter resumes. Transfer its durable evidence under
            // the same report lock before sealing a terminal receipt.
            self.report
                .lock()
                .expect("inbound close report poisoned")
                .append(pending.take_report());
            self.retain_pending_native_faults(pending);
        }
        if !self.installation_complete.load(Ordering::Acquire)
            || !self.cancel.is_cancelled()
            || !self.scope_closed.load(Ordering::Acquire)
        {
            return false;
        }
        #[cfg(test)]
        drop(pending);
        if self
            .resources
            .lock()
            .expect("inbound resources poisoned")
            .iter()
            .any(|resource| !resource.stopped.load(Ordering::Acquire))
        {
            return false;
        }
        #[cfg(feature = "managed-datagram-runtime")]
        if self
            .peers
            .lock()
            .expect("peer owners poisoned")
            .iter()
            .any(|group| !group.physically_closed())
        {
            return false;
        }
        self.physically_closed.store(true, Ordering::Release);
        if let Some(host) = self.carrier_host.get().and_then(std::sync::Weak::upgrade) {
            host.components().release_accepted_source(self.identity);
        }
        true
    }
    #[cfg(test)]
    pub(crate) fn accepted_join_for_test(
        &self,
    ) -> Option<zero_platform_tokio::contract::scope::TaskJoined> {
        self.last_accepted_join.lock().unwrap().clone()
    }

    /// Snapshot only of the existing original report; no new task registration
    /// or exit consumer is installed by this observer.
    #[cfg(test)]
    pub(crate) fn original_task_exits_for_test(&self) -> (TaskId, Vec<TaskId>) {
        (
            *self.driver.get().expect("original Source driver"),
            self.report.lock().unwrap().exited_tasks.clone(),
        )
    }

    /// Observes this same original Source's registrar, without acquiring users.
    #[cfg(test)]
    pub(crate) fn original_scope_for_test(
        &self,
    ) -> zero_platform_tokio::contract::scope::TaskScopeIdentity {
        self.registrar.scope_identity()
    }
    #[cfg(test)]
    pub(crate) fn terminal_for_test(&self) -> Option<Arc<InboundTerminal>> {
        self.terminal()
    }

    /// Read only: issued solely after this original owner's actual Scope,
    /// users and native controllers have all confirmed physical completion.
    pub(crate) fn terminal(&self) -> Option<Arc<InboundTerminal>> {
        if !self.physically_closed.load(Ordering::Acquire) {
            return None;
        }
        Some(
            self.terminal
                .get_or_init(|| {
                    let closed_io_receipts = self
                        .report
                        .lock()
                        .expect("inbound close report poisoned")
                        .closed_io
                        .len();
                    #[cfg(feature = "managed-datagram-runtime")]
                    let closed_io_receipts = self
                        .peers
                        .lock()
                        .expect("peer owners poisoned")
                        .iter()
                        .fold(closed_io_receipts, |total, group| {
                            total.saturating_add(group.closed_io_receipts_count())
                        });
                    #[cfg(test)]
                    let native_bound_failures = self
                        .pending_native_bound
                        .lock()
                        .expect("pending native listener poisoned")
                        .as_ref()
                        .map_or_else(
                            || Vec::new().into_boxed_slice(),
                            |pending| pending.failures(),
                        )
                        .into_vec();
                    #[cfg(not(test))]
                    let native_bound_failures: Vec<SharedError> = Vec::new();
                    let mut native_bound_failures: Vec<RetainedError> =
                        native_bound_failures.into_iter().map(Into::into).collect();
                    native_bound_failures.extend(
                        self.resources
                            .lock()
                            .expect("inbound resources poisoned")
                            .iter()
                            .flat_map(|resource| resource.cleanup_failures())
                            .map(Into::into),
                    );
                    let resource_failures = self
                        .report
                        .lock()
                        .expect("inbound close report poisoned")
                        .resource_failures
                        .clone()
                        .into_boxed_slice();
                    native_bound_failures
                        .extend(resource_failures.iter().map(|fault| fault.source.clone()));
                    Arc::new(InboundTerminal {
                        resource_failures,
                        native_bound_failures: native_bound_failures.into_boxed_slice(),
                        client_failure: self.client_failure.get().cloned(),
                        client_task_failures: self.client_task_failures.get().cloned(),
                        identity: self.identity,
                        observation: self.observation.clone(),
                        joined_tasks: *self
                            .joined_count
                            .lock()
                            .expect("inbound joined count poisoned"),
                        closed_io_receipts,
                        failure: self
                            .failure
                            .lock()
                            .expect("inbound failure poisoned")
                            .clone(),
                        tasks: self
                            .task_failures
                            .lock()
                            .expect("inbound task faults poisoned")
                            .values()
                            .cloned()
                            .collect(),
                    })
                })
                .clone(),
        )
    }
}
