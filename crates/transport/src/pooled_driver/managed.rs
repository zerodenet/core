use super::{
    failure,
    opening::{Connection, Prepare},
    physical::{Body, Opening},
    Driver, Physical, PoolOptions,
};
use std::{
    future::Future,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
};
use tokio::{sync::Notify, time::Instant};
use zero_core::component::ComponentInstanceId;
use zero_platform_tokio::{
    contract::{
        network::{CarrierContext, PendingCarrierObserver, UpstreamBinding, UpstreamTransport},
        scope::{TaskClass, TaskRegistrar},
        CancellationToken, Reason, Stage,
    },
    controlled_carrier::{CarrierGrants, CarrierIo},
};
pub struct ManagedPool {
    pub(super) instance: ComponentInstanceId,
    pub(super) stream_dependency: Option<ComponentInstanceId>,
    pub(super) options: Arc<PoolOptions>,
    pub(super) upstream: UpstreamTransport,
    pub(super) tasks: TaskRegistrar,
    pub(super) resources:
        std::sync::Weak<dyn zero_platform_tokio::contract::component::ResourceAccess>,
    pub(super) grants: CarrierGrants,
    pub(super) cancel: CancellationToken,
    pub(super) ready: AtomicBool,
    pub(super) records: Mutex<Vec<Arc<Physical>>>,
    pub(super) changed: Notify,
    pub(super) connecting: tokio::sync::Mutex<()>,
    pub(super) openings:
        Mutex<std::collections::HashMap<UpstreamBinding, std::sync::Weak<tokio::sync::Mutex<()>>>>,
    pub(super) epoch: Mutex<super::epoch::EpochState>,
    pub(super) settled: Mutex<zero_platform_tokio::contract::lifecycle::CloseReport>,
    pub(super) operations: AtomicUsize,
}
impl ManagedPool {
    pub fn operation(self: &Arc<Self>) -> Result<Operation, crate::RuntimeError> {
        if !self.ready() {
            return Err(std::io::Error::other(failure(
                self.instance,
                Stage::Prepare,
                Reason::Revoked,
            ))
            .into());
        }
        let mut current = self.operations.load(Ordering::Acquire);
        loop {
            let next = current.checked_add(1).ok_or_else(|| {
                std::io::Error::other(failure(self.instance, Stage::Prepare, Reason::Capacity))
            })?;
            match self.operations.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
        Ok(Operation(self.clone()))
    }
    /// Read-only exact actual lower-stream dependency. This is neither a loan
    /// nor authority; acquisition still validates and adopts the strong owner.
    pub fn stream_dependency(&self) -> Option<ComponentInstanceId> {
        self.stream_dependency
    }
    pub fn stream_dependency_for(&self, binding: &UpstreamBinding) -> Option<ComponentInstanceId> {
        self.stream_dependency
            .filter(|_| self.options.stream_dependency_for(binding).is_some())
    }
    pub(super) fn ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
            && !self.cancel.is_cancelled()
            && !self.tasks.cancellation().is_cancelled()
    }
    pub(super) fn stop(&self) {
        self.ready.store(false, Ordering::Release);
        self.cancel.cancel();
        self.changed.notify_waiters();
    }
    /// Fixed resourceful library callers retain inline setup. Their original
    /// protocol driver still belongs to their actual supplied TaskScope.
    pub async fn open_owned<C, F, Fut>(
        self: &Arc<Self>,
        profile: &str,
        binding: &UpstreamBinding,
        prepare: F,
    ) -> Result<(C, Arc<Physical>), crate::RuntimeError>
    where
        C: Send + 'static,
        F: FnOnce(CarrierIo) -> Fut + Send + 'static,
        Fut: Future<Output = Result<(C, Driver), crate::RuntimeError>> + Send + 'static,
    {
        self.open_observed(
            profile,
            binding,
            CarrierContext {
                session: None,
                deadline: None,
                cancel: self.cancel.child_token(),
            },
            None,
            prepare,
        )
        .await
    }
    /// Actual protocol caller supplies its cancellation/deadline and weak
    /// waiting ledger. The pool owns the separate BackgroundControl setup task;
    /// a successfully installed shared driver never inherits the first caller.
    pub async fn open_observed<C, F, Fut>(
        self: &Arc<Self>,
        profile: &str,
        binding: &UpstreamBinding,
        mut call: CarrierContext,
        waiting: Option<PendingCarrierObserver>,
        prepare: F,
    ) -> Result<(C, Arc<Physical>), crate::RuntimeError>
    where
        C: Send + 'static,
        F: FnOnce(CarrierIo) -> Fut + Send + 'static,
        Fut: Future<Output = Result<(C, Driver), crate::RuntimeError>> + Send + 'static,
    {
        self.check(profile)?;
        let rejected = if call.cancel.is_cancelled() {
            Some(Reason::Cancelled)
        } else if call.deadline.is_some_and(|end| Instant::now() >= end) {
            Some(Reason::Timeout)
        } else {
            None
        };
        if let Some(reason) = rejected {
            let mut error = failure(self.instance, Stage::Prepare, reason);
            error.delivery = zero_platform_tokio::contract::DeliveryState::NotSubmitted;
            return Err(std::io::Error::other(error).into());
        }
        let deadline = Instant::now()
            .checked_add(self.options.open_budget)
            .ok_or_else(|| std::io::Error::other("carrier deadline overflow"))?;
        call.deadline = Some(
            call.deadline
                .map_or(deadline, |actual| actual.min(deadline)),
        );
        // Only the one-shot protocol handshake and its result are typed. Do
        // not specialize the entire retry, setup task and driver publication
        // graph per protocol. No erased value escapes to stream or packet IO.
        let prepare: Prepare = Box::new(move |io| super::opening::handshake(prepare(io)));
        let (connection, record) = self
            .open_shared(profile, binding, call, waiting, prepare)
            .await?;
        let connection = connection.downcast::<C>().map_err(|_| {
            std::io::Error::other(failure(self.instance, Stage::Prepare, Reason::Internal))
        })?;
        Ok((*connection, record))
    }

    #[inline(never)]
    fn open_shared<'a>(
        self: &'a Arc<Self>,
        profile: &'a str,
        binding: &'a UpstreamBinding,
        call: CarrierContext,
        waiting: Option<PendingCarrierObserver>,
        prepare: Prepare,
    ) -> impl Future<Output = Result<(Connection, Arc<Physical>), crate::RuntimeError>> + 'a {
        crate::local_poll(self.open_physical(profile, binding, call, waiting, prepare))
    }

    async fn open_physical(
        self: &Arc<Self>,
        profile: &str,
        binding: &UpstreamBinding,
        call: CarrierContext,
        waiting: Option<PendingCarrierObserver>,
        prepare: Prepare,
    ) -> Result<(Connection, Arc<Physical>), crate::RuntimeError> {
        let deadline = call.deadline.unwrap();
        let candidates =
            (binding.prefix.is_empty() && self.stream_dependency.is_none()).then(|| {
                super::candidates::Candidates::new(CarrierContext {
                    session: None,
                    deadline: call.deadline,
                    cancel: call.cancel.clone(),
                })
            });
        let prepare = Arc::new(Mutex::new(Some(prepare)));
        loop {
            self.reap_ready().map_err(std::io::Error::other)?;
            let (grant, record) = self
                .install_original(binding, self.options.scoped_preparation)
                .map_err(std::io::Error::other)?;
            let opening = Opening(record.clone());
            let waiting = waiting
                .clone()
                .or_else(|| self.upstream.observed_pending_carrier());
            if let Some(waiting) = &waiting {
                waiting
                    .retain(record.original.clone())
                    .map_err(std::io::Error::other)?;
            }
            let owner = self.clone();
            let original = record.clone();
            let selected = binding.clone();
            let context = call.clone();
            let actual_prepare = prepare.clone();
            let actual_candidates = candidates.clone();
            let operation = move |caller| {
                owner.prepare_original(
                    super::opening::OriginalOpening {
                        physical: original,
                        binding: selected,
                        call: context,
                        grant,
                        waiting,
                        caller,
                        candidates: actual_candidates,
                    },
                    actual_prepare,
                )
            };
            let preparing = async {
                if self.options.scoped_preparation {
                    super::setup::run(self, &record, move |caller| operation(Some(caller))).await
                } else {
                    operation(None).await
                }
            };
            let scope_cancel = self.tasks.cancellation();
            let result = tokio::select! {biased;
                _=self.cancel.cancelled()=>Err(failure(self.instance,Stage::Prepare,Reason::Revoked)),
                _=scope_cancel.cancelled()=>Err(failure(self.instance,Stage::Prepare,Reason::Revoked)),
                _=call.cancel.cancelled()=>Err(failure(self.instance,Stage::Prepare,Reason::Cancelled)),
                result=tokio::time::timeout_at(deadline,preparing)=>result.unwrap_or_else(|source|Err(failure(self.instance,Stage::Prepare,Reason::Timeout).with_source(source))),
            };
            match result {
                Ok(tagged) => {
                    let (connection, driver) = tagged.split(|parts| parts);
                    let body = Body(record.clone());
                    let cancel = record.stop.clone();
                    let (_, witness) = record
                        .original
                        .spawn_driver(
                            &self.tasks,
                            TaskClass::Auxiliary,
                            driver,
                            |driver| async move {
                                let _body = body;
                                tokio::select! {biased;_=cancel.cancelled()=>{},_=driver=>{}}
                                Ok(())
                            },
                        )
                        .map_err(std::io::Error::other)?;
                    *record.witness.lock().unwrap() = Some(witness.clone());
                    self.publish_prepared_driver(&record, &witness)
                        .map_err(std::io::Error::other)?;
                    record.registered.store(true, Ordering::Release);
                    if let Some(children) = &record.protocols {
                        if let Err(source) = children.receive_driver(&record.original) {
                            record.original.request_retirement();
                            children.request_return();
                            return Err(std::io::Error::other(source).into());
                        }
                    }
                    drop(opening);
                    self.check(profile)?;
                    return Ok((connection, record));
                }
                Err(source) => {
                    drop(opening);
                    if let Some(delay) = record.rejected_delay.get() {
                        // Job ownership was sealed before returning this real
                        // auth error. Caller delay/cancellation does not revoke
                        // the independent same-Scope original job.
                        tokio::select! {biased;
                            _=call.cancel.cancelled()=>{},
                            _=tokio::time::sleep_until(deadline)=>{},
                            _=tokio::time::sleep(*delay)=>{},
                        }
                        return Err(std::io::Error::other(source).into());
                    }
                    let unused_prepare = { prepare.lock().unwrap().is_some() };
                    let retry =
                        zero_platform_tokio::controlled_carrier::original_connect_error(&source)
                            .is_some()
                            && unused_prepare
                            && match &candidates {
                                Some(candidates) => candidates.has_next().await,
                                None => false,
                            };
                    if !retry {
                        return Err(std::io::Error::other(source).into());
                    }
                    self.settle_failed(&record, deadline)
                        .await
                        .map_err(std::io::Error::other)?;
                    if !record.closed() {
                        return Err(std::io::Error::other(
                            failure(self.instance, Stage::Close, Reason::Capacity)
                                .with_source(source),
                        )
                        .into());
                    }
                }
            }
        }
    }
}
mod operation;
pub use operation::Operation;
