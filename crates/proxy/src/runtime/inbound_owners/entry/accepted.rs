//! Actual owning receiver, original Scope identity and exit dispatch.
use super::*;
impl InboundOwner {
    /// Retain the original raw caller's error before its ordinary local
    /// acceptance. The original Scope remains the sole TaskExit consumer.
    pub(super) fn record_scoped(&self, scope: &TaskScope, exit: TaskExit) -> bool {
        #[cfg(all(feature = "raw-ip-runtime", feature = "datagram-route-runtime"))]
        if let Some(native) = self.packet_native.get().and_then(std::sync::Weak::upgrade) {
            match native.receive_ordinary_connect_rejection(scope, &exit) {
                Ok(true) => {
                    let mut joined = self
                        .joined_count
                        .lock()
                        .expect("inbound joined count poisoned");
                    *joined = joined.saturating_add(1);
                    drop(joined);
                    self.report
                        .lock()
                        .expect("inbound close report poisoned")
                        .exited_tasks
                        .push(exit.id);
                    self.ready.wake();
                    return false;
                }
                Ok(false) => {}
                Err(source) => tracing::warn!(
                    ?source,
                    "actual Packet initializer result receiver rejected exit"
                ),
            }
        }
        #[cfg(feature = "managed-datagram-runtime")]
        let witness = self
            .peers
            .lock()
            .unwrap()
            .iter()
            .find_map(|group| group.original_caller_witness(exit.id));
        #[cfg(feature = "managed-datagram-runtime")]
        let helper_rejected = {
            let mut index = 0;
            loop {
                // One existing group at a time, with no allocated snapshot or
                // Source lock held through the receiver's notifications.
                let group = self.peers.lock().unwrap().get(index).cloned();
                let Some(group) = group else {
                    break false;
                };
                if let Some(received) = group.receive_process_exit(scope, &exit) {
                    break received.is_err();
                }
                index += 1;
            }
        };
        let id = exit.id;
        let failed = self.record(exit);
        #[cfg(feature = "managed-datagram-runtime")]
        if helper_rejected {
            self.stop();
            return true;
        }
        #[cfg(feature = "managed-datagram-runtime")]
        if let Some(witness) = witness {
            let retained = self
                .task_failures
                .lock()
                .unwrap()
                .get(&id)
                .map(|actual| actual.source.clone());
            if let (Some(retained), Some(joined)) = (retained, witness.try_joined()) {
                if joined.result().is_err()
                    && scope
                        .accept_retained_failure(&witness, &joined, retained.as_ref())
                        .is_err()
                {
                    self.stop();
                    return true;
                }
            }
        }
        #[cfg(not(feature = "managed-datagram-runtime"))]
        let _ = (scope, id);
        failed
    }
    pub(in crate::runtime::inbound_owners) fn preparation_tasks(
        &self,
    ) -> Result<TaskRegistrar, EngineError> {
        if self.cancel.is_cancelled() || *self.shutdown.borrow() {
            return Err(self.ready_stopped());
        }
        self.scope
            .try_lock()
            .map_err(|_| std::io::Error::other("preparation Scope is already joining"))?
            .enable_registration()
            .map_err(std::io::Error::other)?;
        Ok(self.registrar.clone())
    }
    pub(in crate::runtime::inbound_owners) async fn join_preparation(
        &self,
        witness: &zero_platform_tokio::contract::scope::TaskJoinWitness,
    ) -> Result<(), EngineError> {
        let mut scope = self.scope.lock().await;
        while !witness.is_joined() {
            let exit = scope.next_exit().await.ok_or_else(|| {
                std::io::Error::other("actual preparation task has no join receipt")
            })?;
            if self.record_scoped(&scope, exit) {
                self.stop();
            }
        }
        Ok(())
    }
    pub(in crate::runtime::inbound_owners) fn accepted_registrar(&self) -> &TaskRegistrar {
        &self.registrar
    }
    pub(in crate::runtime::inbound_owners) fn install_accepted_receiver(
        &self,
        receiver: zero_platform_tokio::AcceptedTcpTaskReceiver,
    ) -> Result<(), EngineError> {
        let mut receivers = self.accepted_receiver.lock().unwrap();
        if receivers.len() >= 3 {
            return Err(std::io::Error::other("declared accepted listener limit exceeded").into());
        }
        receivers.push(receiver);
        Ok(())
    }
    pub(crate) async fn observe_driver(&self) -> Result<(), EngineError> {
        if self.driver.get().is_none() {
            return Err(std::io::Error::other("inbound driver was not accepted").into());
        }
        let mut scope = self.scope.lock().await;
        #[cfg(feature = "managed-datagram-runtime")]
        {
            self.observe_peer_driver(&mut scope).await
        }
        #[cfg(not(feature = "managed-datagram-runtime"))]
        {
            while !self.driver_finished.load(Ordering::Acquire) {
                let exit = scope.next_exit().await.ok_or_else(|| {
                    std::io::Error::other("listener driver exit remains unobserved")
                })?;
                let failed = self.record_scoped(&scope, exit); // persist the actual ID/source before any next await
                if failed {
                    self.stop();
                }
            }
            self.result()
        }
    }
}

impl InboundOwner {
    /// The production listener observer outlives its orchestration borrower.
    /// A primary driver's exit alone cannot discard active peers' join handles.
    pub(crate) async fn observe_listener(&self) -> Result<(), EngineError> {
        self.observe_listener_inner(
            #[cfg(feature = "raw-ip-runtime")]
            None,
        )
        .await
    }
    #[cfg(feature = "raw-ip-runtime")]
    pub(in crate::runtime::inbound_owners) async fn observe_system_tun(
        &self,
        projection: Option<crate::inbound::tun::exit::SystemTunExitProjection>,
    ) -> Result<(), EngineError> {
        self.observe_listener_inner(projection).await
    }
    async fn observe_listener_inner(
        &self,
        #[cfg(feature = "raw-ip-runtime")] projection: Option<
            crate::inbound::tun::exit::SystemTunExitProjection,
        >,
    ) -> Result<(), EngineError> {
        #[cfg_attr(not(feature = "raw-ip-runtime"), allow(unused_mut))]
        let mut result = self.observe_driver().await;
        if result.is_ok() && !self.driver_was_stopping.get().copied().unwrap_or(false) {
            // Preserve the old unexpected-success supervision behavior while
            // this same observer continues to join remaining actual children.
            let mut source = ChannelError::new(Stage::Close, Reason::Internal, Impact::Component)
                .with_source(EngineError::InboundTaskExited);
            source.component = Some(self.identity.component);
            self.failure
                .lock()
                .expect("inbound failure poisoned")
                .get_or_insert_with(|| Arc::new(source).into());
            // This is a listener supervision fault, not a fabricated failed
            // TaskExit. The real successful task receipt remains unchanged.
            self.ready.wake();
        }
        #[cfg(feature = "raw-ip-runtime")]
        if let Some(projection) = projection {
            // Keep the original retained-error Arc/source chain in the event;
            // the compatibility string is only a status projection.
            let failure = self.result().err().or_else(|| {
                // Observer infrastructure failures may have no retained task
                // failure. Publish that original error too, without dropping
                // the observer result or reducing it to text.
                if result.is_err() {
                    let Err(source) = std::mem::replace(&mut result, Ok(())) else {
                        unreachable!("checked observer error")
                    };
                    let source = Arc::new(source);
                    result = Err(std::io::Error::other(source.clone()).into());
                    Some(std::io::Error::other(source).into())
                } else {
                    None
                }
            });
            // This shares the original terminal observation disposition: a
            // queued event can prove retirement only after that same owner
            // publishes real closure, never by consulting a newer generation.
            let failure = failure.map(|source| Arc::new(self.observer_error(source)));
            projection.record(self.identity(), failure.as_ref());
        }
        self.stop();
        {
            let mut scope = self.scope.lock().await;
            scope.begin_shutdown();
            while let Some(exit) = scope.next_exit().await {
                self.record_scoped(&scope, exit); // exact native exit persisted before the next await
            }
            self.scope_closed.store(true, Ordering::Release);
        }
        // Scope completion proves only actual tasks. Retained native and
        // transferred-user owners still require their separate close receipts.
        let retained = self.result();
        match retained {
            // A later Critical Host failure joined above must not be hidden by
            // the driver's earlier safe first fault on the left of Result::and.
            Err(source)
                if !zero_runtime::component::catalog::supervision::safe_component_source(
                    &source,
                ) =>
            {
                Err(source)
            }
            retained => result.and(retained),
        }
    }
}
