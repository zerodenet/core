//! Start borrows lifecycle control; the installed host join owner remains independent.
use super::*;

impl ComponentSlot {
    pub async fn start(&self, deadline: Instant) -> Result<(), ChannelError> {
        self.start_inner(deadline, true).await
    }

    /// Plan-level activation defers the per-slot task scan to one batched
    /// `ComponentPlan::scan_tasks` pass instead of one global supervisor pass
    /// per slot (which made startup quadratic in configured outbounds).
    pub(in crate::component) async fn start_for_plan(
        &self,
        deadline: Instant,
    ) -> Result<(), ChannelError> {
        self.start_inner(deadline, false).await
    }

    async fn start_inner(
        &self,
        deadline: Instant,
        scan_after_start: bool,
    ) -> Result<(), ChannelError> {
        if let Some(failure) = self.observe_resource_fault() {
            return Err(retained(failure.source.clone()));
        }
        if let Some(failure) = self.task_fault() {
            return Err(failure.error());
        }
        if self.cancel.is_cancelled() {
            return Err(self.failure(Reason::Revoked, "component was stopped"));
        }
        if Instant::now() >= deadline {
            return Err(self.failure(Reason::Timeout, "component start deadline elapsed"));
        }
        self.check_host_installation()?;
        #[cfg(any(unix, windows))]
        {
            let _admission = self
                .owned_start_gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.pay_process_admission()?;
        }
        if let Some(result) = self.live.get() {
            match result {
                Ok(live) if live.started.get().is_none() => {}
                _ => {
                    if scan_after_start
                        && matches!(result, Ok(live) if matches!(live.started.get(), Some(Ok(()))))
                    {
                        self.scan_tasks(deadline).await?;
                    }
                    return started(self.id, result);
                }
            }
        }
        // An exhausted waiter cannot fault the initializer or acquire its I/O.
        let _starting = tokio::time::timeout_at(deadline, self.start_gate.lock())
            .await
            .map_err(|_| self.failure(Reason::Timeout, "component start deadline elapsed"))?;
        if self.cancel.is_cancelled() {
            return Err(self.failure(Reason::Revoked, "component was stopped"));
        }
        if Instant::now() >= deadline {
            return Err(self.failure(Reason::Timeout, "component start deadline elapsed"));
        }
        self.check_host_installation()?;
        let live = self
            .live
            .get_or_init(|| async {
                // No await or resource acquisition inside this initializer. The
                // persistent slot owns Live before any start future can suspend.
                let runtime = tokio::runtime::Handle::current();
                let originals = self.original_budgets_for_start().map_err(Arc::new)?;
                let mut tasks = TaskScope::suspended_hosted(runtime, self.recipe.spec().task_limit);
                tasks
                    .bind_task_budget(originals.component_tasks.clone())
                    .map_err(|source| {
                        Arc::new(
                            self.failure(
                                Reason::Capacity,
                                "actual component task-root binding failed",
                            )
                            .with_source(source),
                        )
                    })?;
                let resources = HostResources::new_hosted_with_packet_source(
                    self.instance_id(),
                    &self.recipe.spec().resources,
                    self.cancel.clone(),
                    tasks.registrar().downgrade(),
                    originals.clone(),
                    self.declared_failures.clone(),
                    self.protocol_failures.clone(),
                    self.packet_source.clone(),
                )
                .map_err(Arc::new)?;
                resources.bind_protocol_supervision(self.admission.get().map(Arc::downgrade));
                resources.bind_dependency_slots(
                    self.dependency_slots.get().cloned().unwrap_or_default(),
                );
                if let Some(source) = self.node_dns_source.get() {
                    resources.bind_node_dns_source(source.clone());
                }
                #[cfg(any(unix, windows))]
                if let Some(paid) = self.prepaid_process.get() {
                    resources
                        .install_prepaid_process(paid.clone())
                        .map_err(Arc::new)?;
                }
                self.recipe
                    .bind_native_datagrams(
                        self.instance_id(),
                        &resources,
                        &tasks.registrar(),
                        self.cancel.clone(),
                    )
                    .map_err(Arc::new)?;
                let context = BuildContext {
                    component: self.id,
                    generation: self.generation,
                    dependencies: self.dependencies.clone(),
                    roles: ComponentRoleIds {
                        outbound: self
                            .recipe
                            .spec()
                            .roles
                            .iter()
                            .any(|role| {
                                matches!(role,
                                zero_platform_tokio::contract::component::RoleKind::Stream
                                | zero_platform_tokio::contract::component::RoleKind::Datagram)
                            })
                            .then_some(OutboundId(self.id.0)),
                        endpoint: self
                            .recipe
                            .spec()
                            .roles
                            .contains(&zero_platform_tokio::contract::component::RoleKind::Packet)
                            .then_some(EndpointId(self.id.0)),
                        ..Default::default()
                    },
                    resources: resources.clone(),
                    tasks: tasks.registrar(),
                    cancel: self.cancel.child_token(),
                    background_carrier: None,
                };
                tracing::debug!(
                    identity = ?self.instance_id(),
                    "component original build admitted"
                );
                let instance = self.recipe.build(context).map_err(Arc::new)?;
                let protocol_failures = resources.protocol_failure_receiver();
                if let Some(provider)=&instance.roles.accepted_carriers {
                    if self.recipe.spec().task_limit.is_some() || !matches!(self.recipe.spec().resources.as_slice(),[zero_platform_tokio::contract::component::ResourceDeclaration::AcceptedCarrierSources{..}])
                        || instance.roles.stream.is_none() || instance.roles.datagram.is_none()
                        || instance.roles.inbound.is_some() || instance.roles.packet.is_some() {
                        return Err(Arc::new(self.failure(Reason::StalePlan,"accepted provider publication differs from actual logical roles")));
                    }
                    resources.bind_accepted_carriers(provider.clone()).map_err(Arc::new)?;
                }
                Ok(Live {
                    accepted_carriers: instance.roles.accepted_carriers.clone(),
                    resources,
                    stream: instance
                        .roles
                        .stream
                        .clone()
                        .map(|inner| match self.admission.get() {
                            Some(host) => Arc::new(crate::component::admission::FencedStream {
                                inner: Arc::downgrade(&inner),
                                host: host.clone(),
                                instance: self.instance_id(),
                                owner: self.admission_owner.clone(),
                                users: self.user_roots.get().cloned().unwrap_or_default(),
                            })
                                as Arc<dyn DynStreamOutbound>,
                            None => inner,
                        }),
                    datagram: instance.roles.datagram.clone().map(|inner| {
                        match self.admission.get() {
                            Some(host) => Arc::new(crate::component::admission::FencedDatagram {
                                inner: Arc::downgrade(&inner),
                                host: host.clone(),
                                instance: self.instance_id(),
                                owner: self.admission_owner.clone(),
                                users: self.user_roots.get().cloned().unwrap_or_default(),
                            })
                                as Arc<dyn DynDatagramOutbound>,
                            None => inner,
                        }
                    }),
                    packet: instance
                        .roles
                        .packet
                        .clone()
                        .map(|inner| match self.admission.get() {
                            Some(host) => Arc::new(crate::component::admission::FencedPacket {
                                inner: Arc::downgrade(&inner),
                                host: host.clone(),
                                instance: self.instance_id(),
                                owner: self.admission_owner.clone(),
                                users: self.user_roots.get().cloned().unwrap_or_default(),
                            })
                                as Arc<dyn DynPacketOutbound>,
                            None => inner,
                        }),
                    started: OnceLock::new(),
                    owner: Mutex::new(Owner {
                        protocol_failures,
                        instance,
                        pending_close: None,
                        protocol_closed: false,
                    }),
                    tasks: TaskMonitor::new(tasks),
                })
            })
            .await;
        if let Ok(live) = live {
            self.wake_supervision();
            if live.started.get().is_none() {
                let mut owner = live.owner.lock().await;
                let mut cancellation = StartCancellation {
                    slot: self,
                    armed: true,
                };
                let started = match live.resources.activate(deadline) {
                    Ok(_access) => {
                        // The installed join owner is independent of the borrowed
                        // lifecycle. Never hold it across protocol start await.
                        let registration = live.tasks.enable_registration();
                        match registration {
                            Ok(()) => tokio::select! {
                            biased;
                            failure = live.tasks.failed() => Err(failure.error()),
                            _ = self.cancel.cancelled() => Err(self.failure(Reason::Revoked, "component was stopped")),
                            result = tokio::time::timeout_at(deadline, owner.instance.lifecycle.start(deadline)) => result.unwrap_or_else(|_| Err(self.failure(Reason::Timeout, "component start deadline elapsed"))),
                                },
                            Err(source) => Err(self
                                .failure(Reason::Revoked, "component task registration is closed")
                                .with_source(source)),
                        }
                    }
                    Err(error) => Err(error),
                };
                let started = match started {
                    Ok(()) if self.recipe.spec().task_limit.is_some() && scan_after_start => {
                        live.tasks.scan(deadline, || self.wake_supervision()).await
                    }
                    other => other,
                };
                // Plan-level start defers the global scan, but still performs
                // one bounded local poll of this slot's just-started tasks so an
                // immediate critical failure aborts before the next slot starts.
                let started = if !scan_after_start && started.is_ok() {
                    if let Some(budget) = self.recipe.spec().task_limit {
                        live.tasks.poll_local(self.instance_id(), budget.get());
                    }
                    self.wake_supervision();
                    started
                } else {
                    started
                };
                let started = match live.tasks.fault() {
                    Some(failure) => Err(failure.error()),
                    None => started,
                };
                if started.is_err() {
                    owner.instance.lifecycle.revoke(CloseReason::Shutdown);
                }
                live.started
                    .set(started.map_err(Arc::new))
                    .expect("component start is serialized");
                cancellation.armed = false;
            }
        }
        if let Some(failure) = self.task_fault() {
            Err(failure.error())
        } else {
            started(self.id, live)
        }
    }
    fn check_host_installation(&self) -> Result<(), ChannelError> {
        // Existing zero-resource role access may build a cold handle, whose
        // actual invocation is still fenced. A task/native owner may start
        // only after the host installs that exact generation/token.
        if self.recipe.spec().task_limit.is_some() || !self.recipe.spec().resources.is_empty() {
            if let Some(host) = self.admission.get() {
                host.check_installed(self.instance_id(), &self.admission_owner)?;
            }
        }
        Ok(())
    }
}

impl ComponentSlot {
    pub(in crate::component) fn check_dependency_loan_start(&self) -> Result<(), ChannelError> {
        self.check_host_installation()?;
        if !self.has_started() {
            return Err(self.failure(
                Reason::StalePlan,
                "actual dependency has not successfully started",
            ));
        }
        Ok(())
    }
}
