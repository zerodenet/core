use super::*;
use tokio::time::timeout_at;
impl InboundOwner {
    pub(crate) async fn shutdown(&self, deadline: Instant) -> Result<(), EngineError> {
        self.stop();
        self.task_access()
            .drain_accepted_consumers(deadline)
            .await?;
        self.stop();
        let resources = self
            .resources
            .lock()
            .expect("inbound resources poisoned")
            .clone();
        let close_resources = async {
            let mut failure = None;
            for resource in resources.into_iter().rev() {
                if resource.stopped.load(Ordering::Acquire) {
                    continue;
                }
                let Ok(mut owner) = timeout_at(deadline, resource.owner.lock()).await else {
                    failure.get_or_insert_with(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            format!("{:?} native resource owner lock pending", resource.identity),
                        )
                    });
                    continue;
                };
                if resource.stopped.load(Ordering::Acquire) {
                    continue;
                }
                owner.revoke(CloseReason::Shutdown);
                let mut report = match owner.shutdown(deadline).await {
                    Ok(report) => report,
                    Err(mut error) => {
                        tracing::warn!(
                            source_identity = ?self.identity,
                            resource_identity = ?resource.identity,
                            %error,
                            "inbound resource shutdown failed"
                        );
                        #[cfg(test)]
                        eprintln!("actual Source {:?} original resource {:?} shutdown failure: {error:#?}", self.identity, resource.identity);
                        error.component.get_or_insert(resource.identity.component);
                        let error =
                            resource.receive_cleanup_failure(error, cleanup_fault::Phase::Shutdown);
                        self.failure
                            .lock()
                            .expect("inbound failure poisoned")
                            .get_or_insert(error.clone().into());
                        failure.get_or_insert_with(|| std::io::Error::other(retained(error)));
                        continue;
                    }
                };
                self.retain_resource_failures(&mut report);
                let complete = report.is_complete();
                let unfinished_detail = (!complete)
                    .then(|| {
                        report
                            .unfinished
                            .iter()
                            .map(|item| match item {
                                zero_platform_tokio::contract::lifecycle::Unfinished::Task(id) => {
                                    format!("task {}", id.0)
                                }
                                zero_platform_tokio::contract::lifecycle::Unfinished::Io(label)
                                | zero_platform_tokio::contract::lifecycle::Unfinished::Resource(
                                    label,
                                )
                                | zero_platform_tokio::contract::lifecycle::Unfinished::ReliableState(
                                    label,
                                )
                                | zero_platform_tokio::contract::lifecycle::Unfinished::Recovery(
                                    label,
                                ) => label.clone(),
                            })
                            .collect::<Vec<_>>()
                            .join("; ")
                    })
                    .filter(|detail| !detail.is_empty());
                // A current unfinished resource is represented by its actual
                // retained owner/stopped flag. Do not grow deadline history
                // on each retry or keep an old timeout after confirmed close.
                report.unfinished.clear();
                self.report
                    .lock()
                    .expect("inbound close report poisoned")
                    .append(report);
                if complete {
                    resource.stopped.store(true, Ordering::Release);
                } else {
                    tracing::warn!(
                        source_identity = ?self.identity,
                        resource_identity = ?resource.identity,
                        unfinished = unfinished_detail.as_deref().unwrap_or("unknown"),
                        "inbound resource cleanup remains unconfirmed"
                    );
                    failure.get_or_insert_with(|| {
                        let message = match unfinished_detail {
                            Some(detail) => {
                                format!("inbound carrier cleanup remains unconfirmed: {detail}")
                            }
                            None => "inbound carrier cleanup remains unconfirmed".into(),
                        };
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            format!("{:?} {message}", resource.identity),
                        )
                    });
                }
            }
            failure.map_or(Ok::<(), std::io::Error>(()), Err)
        };
        let close_tasks = async {
            let started = Instant::now();
            tracing::debug!(instance=?self.identity, stage="task_scope", remaining_ms=deadline.saturating_duration_since(started).as_millis() as u64, "inbound task collection started");
            let mut scope = timeout_at(deadline, self.scope.lock()).await.map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("{:?} task_scope collector busy", self.identity),
                )
            })?;
            scope.begin_shutdown();
            loop {
                match timeout_at(deadline, scope.next_exit()).await {
                    Ok(Some(exit)) => {
                        self.record_scoped(&scope, exit);
                    }
                    Ok(None) => {
                        tracing::debug!(instance=?self.identity, stage="task_scope", elapsed_ms=started.elapsed().as_millis() as u64, remaining_ms=deadline.saturating_duration_since(Instant::now()).as_millis() as u64, "inbound task collection complete");
                        self.scope_closed.store(true, Ordering::Release);
                        return Ok::<(), std::io::Error>(());
                    }
                    Err(_) => return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!(
                            "{:?} task_scope after {} ms: inbound tasks remain unconfirmed (driver {:?})",
                            self.identity,
                            started.elapsed().as_millis(),
                            self.driver.get()
                        ),
                    )),
                }
                // Dispatch each actual receipt before the next await. Dynamic
                // peer drivers may be waiting for precisely this joined exit;
                // collecting an all-tasks report first would deadlock them.
            }
        };
        let close_peers = async {
            #[cfg(feature = "managed-datagram-runtime")]
            {
                let groups = self.peers.lock().expect("peer owners poisoned").clone();
                let mut failure = None;
                for group in groups {
                    match timeout_at(deadline, group.wait_closed()).await {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => {
                            failure.get_or_insert_with(|| std::io::Error::other(error));
                        }
                        Err(_) => {
                            failure.get_or_insert_with(|| {
                                std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "inbound peer groups remain unconfirmed",
                                )
                            });
                            break;
                        }
                    }
                    // A group's physical completion must not erase its
                    // actual sticky task source when no live observer remains.
                    if let Some(source) = group.first_fault() {
                        self.failure
                            .lock()
                            .expect("inbound failure poisoned")
                            .get_or_insert(source.into());
                    }
                }
                if let Some(error) = failure {
                    return Err(error);
                }
            }
            Ok::<(), std::io::Error>(())
        };
        // Each branch internally enforces `deadline`, avoiding an outer
        // `timeout_at(deadline, ...)` race that discards detailed
        // `close_resources` diagnostics when both expire together.
        let result = {
            // The raw unexecuted-bound inventory is constructed only by the
            // retained-original test fixture. Production resources keep their
            // existing independent real Scope/native/peer cleanup branches.
            #[cfg(test)]
            {
                let (resources, tasks, peers, bound) = tokio::join!(
                    close_resources,
                    close_tasks,
                    close_peers,
                    self.close_pending_bound(deadline)
                );
                resources.and(tasks).and(peers).and(bound)
            }
            #[cfg(not(test))]
            {
                let (resources, tasks, peers) =
                    tokio::join!(close_resources, close_tasks, close_peers);
                resources.and(tasks).and(peers)
            }
        };
        if self.confirm_physical_close() {
            // Failure reporting and actual physical completion are independent.
            return self.result();
        }
        // A retained pre-execution native listener has no close receipt yet.
        // Empty Scope completion cannot clear its original Unknown source.
        self.pending_native_result()?;
        match result {
            Err(error) => Err(error.into()),
            Ok(()) => {
                self.result()?;
                Err(std::io::Error::other("inbound physical confirmation is incomplete").into())
            }
        }
    }
}
