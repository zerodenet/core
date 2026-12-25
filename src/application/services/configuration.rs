use super::*;

#[async_trait::async_trait]
impl ConfigApplyReconciler for ApplicationServices {
    fn validate(&self, current: &RuntimeConfig, candidate: &RuntimeConfig) -> Result<(), String> {
        // This executes before Proxy/DNS prepare. An unresolved application
        // original cannot authorize another candidate in a different component.
        let mut state = self.state.try_lock().map_err(|_| {
            "application preparation/retirement is still owned by its current operation".to_owned()
        })?;
        let hook_errors = [
            (
                CleanupOwner::Hooks,
                state
                    .hooks
                    .as_ref()
                    .and_then(|hooks| hooks.confirm_original_io_closed().err()),
            ),
            (
                CleanupOwner::PreparedHooks,
                state
                    .pending_hooks
                    .as_ref()
                    .and_then(|hooks| hooks.confirm_original_io_closed().err()),
            ),
        ];
        for (owner, error) in hook_errors {
            if let Some(error) = error {
                state.remember_cleanup_failure(owner, Arc::new(error));
            }
        }
        if let Some(error) = &state.cleanup_fault {
            return Err(format!(
                "original application cleanup is unresolved: {error}"
            ));
        }
        if state
            .attempt
            .as_ref()
            .is_some_and(|attempt| self.engine.config().as_ref() != attempt.target.as_ref())
        {
            return Err("application candidate still requires confirmed retirement".to_owned());
        }
        drop(state);
        if let Some(logging) = &self.logging {
            logging
                .validate_limits(&candidate.runtime.log)
                .map_err(|error| error.to_string())?;
        }
        let limits =
            zero_runtime::configuration::ControlBudgetLimits::from_runtime(&candidate.runtime);
        if self.control_budget.limits() != limits {
            self.control_budget
                .validate(limits)
                .map_err(|error| error.to_string())?;
        }
        if passive_control_changed(&current.api.control, &candidate.api.control) {
            return Err(
                "`api.control` cannot be changed by live config.apply; keep the active control endpoint and restart explicitly to replace its listener or credentials"
                    .to_owned(),
            );
        }

        #[cfg(not(feature = "connector"))]
        if candidate.api.control.connect.is_some() {
            return Err("`api.control.connect` requires Cargo feature `connector`".to_owned());
        }

        #[cfg(not(feature = "event-dispatcher"))]
        if dispatcher_enabled(candidate) {
            return Err(
                "`api.event_sinks`, `api.dead_letter_path`, and `api.outbox_path` require Cargo feature `event-dispatcher`"
                    .to_owned(),
            );
        }

        Ok(())
    }

    async fn prepare_carrier_budget(
        &self,
        current: &RuntimeConfig,
        target: Arc<RuntimeConfig>,
    ) -> Result<Option<ConfigReconcileResult>, String> {
        let needs_pre_stop = super::dispatcher::shared_network_budget_changed(current, &target)
            || super::dispatcher::webhook_detour_targets_changed(current, &target);
        if !needs_pre_stop || !(dispatcher_enabled(current) || dispatcher_enabled(&target)) {
            return Ok(None);
        }
        // The existing dispatcher is prepared paused: old native/task custody
        // and Scope ACKs return before either shared Host total changes.
        // Target delivery cannot acquire a new original until the host commit.
        self.reconcile(target).await.map(Some)
    }

    async fn reconcile(&self, target: Arc<RuntimeConfig>) -> Result<ConfigReconcileResult, String> {
        let mut state = self.state.lock().await;
        if let Some(attempt) = &state.attempt {
            if attempt.target.as_ref() != target.as_ref() {
                if self.engine.config().as_ref() == attempt.target.as_ref() {
                    self.publish_prepared_hooks(&mut state);
                    #[cfg(feature = "event-dispatcher")]
                    if let Some(dispatcher) = state.dispatcher.as_mut() {
                        if let Err(error) = dispatcher.activate() {
                            let message = error.to_string();
                            state.remember_cleanup_failure(
                                CleanupOwner::DispatcherActivation,
                                Arc::new(error),
                            );
                            return Err(message);
                        }
                    }
                    if let Some(candidate) = state
                        .attempt
                        .as_ref()
                        .and_then(|attempt| attempt.control_budget.as_ref())
                    {
                        candidate.commit().map_err(|error| error.to_string())?;
                    }
                    let mut previous = state
                        .attempt
                        .take()
                        .expect("same accepted application attempt");
                    #[cfg(feature = "connector")]
                    if let (Some(link), Some(prepared)) =
                        (self.control_link(), previous.control_link_prepared.take())
                    {
                        link.apply_prepared(prepared);
                    }
                    if let Some(candidate) = &mut previous.logging_budget {
                        candidate.commit_deferred();
                    }
                    drop(state);
                    if let Some(candidate) = &previous.logging_budget {
                        candidate.publish_committed();
                    }
                    drop(previous);
                    state = self.state.lock().await;
                } else {
                    return Err(
                        "another application attempt still requires confirmed retirement"
                            .to_owned(),
                    );
                }
            }
        }
        state.attempt.get_or_insert_with(|| ApplicationAttempt {
            target: target.clone(),
            dispatcher_touched: false,
            hooks_touched: false,
            logging_budget: None,
            control_budget: None,
            #[cfg(feature = "event-dispatcher")]
            reported_dispatcher_preparation: None,
            #[cfg(feature = "connector")]
            control_link_prepared: None,
        });
        let limits =
            zero_runtime::configuration::ControlBudgetLimits::from_runtime(&target.runtime);
        let attempt = state.attempt.as_mut().unwrap();
        #[cfg(feature = "connector")]
        if attempt.control_link_prepared.is_none()
            && self.engine.config().api.control.connect != target.api.control.connect
        {
            if let Some(link) = self.control_link() {
                attempt.control_link_prepared = Some(
                    link.prepare_reconfigure(
                        target.api.control.connect.as_ref(),
                        target.source_dir(),
                    )
                    .map_err(|error| error.to_string())?,
                );
            }
        }
        if attempt.logging_budget.is_none() {
            attempt.logging_budget = self
                .prepare_logging(&target.runtime.log)
                .map_err(|error| error.to_string())?;
        }
        if self.proxy_control_budget {
            // The same Proxy accepted operation owns this exact candidate;
            // the application neither prepares nor commits a second one.
            self.control_budget
                .candidate_for_publication(limits)
                .map_err(|error| error.to_string())?;
        } else if attempt.control_budget.is_none() && self.control_budget.limits() != limits {
            attempt.control_budget = Some(
                self.control_budget
                    .prepare(limits)
                    .map_err(|error| error.to_string())?,
            );
        }
        if let Some(candidate) = attempt.control_budget.as_ref() {
            candidate
                .retire_command_scope(
                    tokio::time::Instant::now() + std::time::Duration::from_secs(5),
                )
                .await
                .map_err(|error| error.to_string())?;
        }
        self.install_target(&mut state, target).await
    }

    async fn retire_candidate(&self, target: Arc<RuntimeConfig>) -> Result<(), String> {
        let mut state = self.state.lock().await;
        let Some(attempt) = &state.attempt else {
            return Ok(());
        };
        if attempt.target.as_ref() != target.as_ref() {
            return Err("application retirement differs from its actual prepared attempt".into());
        }
        let touched = attempt.dispatcher_touched;
        let hooks_touched = attempt.hooks_touched;
        #[cfg(feature = "event-dispatcher")]
        let dispatcher = if touched {
            self.stop_active_services(&mut state).await
        } else {
            Ok(())
        };
        #[cfg(not(feature = "event-dispatcher"))]
        let dispatcher = {
            let _ = touched;
            Ok::<(), String>(())
        };
        let hooks = if hooks_touched {
            self.retire_hooks(&mut state)
        } else {
            Ok(())
        };
        dispatcher?;
        hooks?;
        if let Some(error) = &state.cleanup_fault {
            return Err(format!(
                "original application cleanup is unresolved: {error}"
            ));
        }
        if let Some(candidate) = state
            .attempt
            .as_ref()
            .and_then(|attempt| attempt.control_budget.as_ref())
        {
            candidate.retire().map_err(|error| error.to_string())?;
        }
        let retired = state.attempt.take();
        drop(state);
        drop(retired);
        Ok(())
    }

    async fn committed(&self, target: Arc<RuntimeConfig>) -> Result<(), String> {
        let mut state = self.state.lock().await;
        if state
            .attempt
            .as_ref()
            .is_some_and(|attempt| attempt.target.as_ref() != target.as_ref())
        {
            return Err("application commit differs from its actual prepared attempt".to_owned());
        }
        self.publish_prepared_hooks(&mut state);
        #[cfg(feature = "event-dispatcher")]
        if let Some(dispatcher) = state.dispatcher.as_mut() {
            if let Err(error) = dispatcher.activate() {
                let message = error.to_string();
                state.remember_cleanup_failure(CleanupOwner::DispatcherActivation, Arc::new(error));
                return Err(message);
            }
        }
        if let Some(candidate) = state
            .attempt
            .as_ref()
            .and_then(|attempt| attempt.control_budget.as_ref())
        {
            candidate.commit().map_err(|error| error.to_string())?;
        }
        let mut committed = state.attempt.take();
        #[cfg(feature = "connector")]
        if let (Some(link), Some(prepared)) = (
            self.control_link(),
            committed
                .as_mut()
                .and_then(|attempt| attempt.control_link_prepared.take()),
        ) {
            link.apply_prepared(prepared);
        }
        if let Some(candidate) = committed
            .as_mut()
            .and_then(|attempt| attempt.logging_budget.as_mut())
        {
            candidate.commit_deferred();
        }
        drop(state);
        if let Some(candidate) = committed
            .as_ref()
            .and_then(|attempt| attempt.logging_budget.as_ref())
        {
            candidate.publish_committed();
        }
        drop(committed);
        Ok(())
    }
}

fn passive_control_changed(
    current: &zero_config::ControlApiConfig,
    candidate: &zero_config::ControlApiConfig,
) -> bool {
    current.enabled != candidate.enabled
        || current.listen != candidate.listen
        || current.api_key != candidate.api_key
        || current.api_key_env != candidate.api_key_env
        || current.grpc != candidate.grpc
}
