//! Explicit cleanup of an exact rejected device pass, preserving current users.
use super::*;
impl ComponentCatalog {
    /// Finite actual retained candidates for compensation, including a candidate
    /// that differs from the requested last-good target. No admission is granted.
    pub fn pending_candidates(&self) -> Vec<Arc<RuntimeConfig>> {
        let state = self.state.lock().expect("component catalog poisoned");
        let mut configs: Vec<Arc<RuntimeConfig>> = Vec::new();
        for entry in state.staged.iter().chain(state.cold.iter()) {
            if !configs
                .iter()
                .any(|config| Arc::ptr_eq(config, &entry.config))
            {
                configs.push(entry.config.clone());
            }
        }
        configs
    }
    /// Retain the candidate in catalog state across every join/close await.
    /// Only exclusive candidate slots are retired; shared healthy current slots
    /// retain their exact Arc, Scope and transferred business users.
    pub async fn discard_device_candidate(
        &self,
        config: &Arc<RuntimeConfig>,
        deadline: tokio::time::Instant,
    ) -> Result<(), ChannelError> {
        self.drive_supervised(self.discard_device_inner(config, deadline))
            .await
    }
    async fn discard_device_inner(
        &self,
        config: &Arc<RuntimeConfig>,
        deadline: tokio::time::Instant,
    ) -> Result<(), ChannelError> {
        let _transition = self
            .configuration_transition(deadline, "candidate cleanup transition remains owned")
            .await?;
        let (plans, keep, replacement) = {
            let state = self.state.lock().expect("component catalog poisoned");
            if state.maintenance {
                return Err(invalid(
                    Reason::StalePlan,
                    "maintenance still owns the component transition",
                ));
            }
            let mut plans: Vec<Arc<ComponentPlan>> = Vec::new();
            for entry in state
                .cold
                .iter()
                .chain(state.staged.iter())
                .filter(|entry| entry.matches(config))
            {
                if let Ok(plan) = &entry.plan {
                    if !plans.iter().any(|known| Arc::ptr_eq(known, plan)) {
                        plans.push(plan.clone());
                    }
                }
            }
            let replacement = state
                .replacement
                .as_ref()
                .filter(|pending| {
                    plans
                        .iter()
                        .any(|plan| Arc::ptr_eq(plan, &pending.candidate))
                })
                .cloned();
            if state
                .replacement
                .as_ref()
                .is_some_and(|pending| !pending.released() && replacement.is_none())
            {
                return Err(invalid(
                    Reason::StalePlan,
                    "another original replacement remains unconfirmed",
                ));
            }
            (
                plans,
                state.current.as_ref().map(|entry| entry.ready().clone()),
                replacement,
            )
        };
        if let Some(pending) = &replacement {
            if let Err(error) = Self::finish_replacement(pending, deadline, |terminal| {
                self.receive_declared_terminal(terminal)
            })
            .await
            {
                // When the retiring originals have now confirmed closure and the
                // original terminal fault was published to the Host receiver,
                // finish discarding this candidate instead of leaving a released
                // replacement stranded for another backoff cycle.
                if !pending.released() {
                    return Err(error);
                }
            }
        }
        for plan in &plans {
            plan.shutdown_except(deadline, keep.as_deref()).await?;
        }
        let mut state = self.state.lock().expect("component catalog poisoned");
        if state
            .cold
            .as_ref()
            .is_some_and(|entry| entry.matches(config))
        {
            state.cold = None;
        }
        if state
            .staged
            .as_ref()
            .is_some_and(|entry| entry.matches(config))
        {
            state.staged = None;
        }
        if replacement.as_ref().is_some_and(|original| {
            state
                .replacement
                .as_ref()
                .is_some_and(|pending| Arc::ptr_eq(pending, original))
        }) {
            state.replacement = None;
        }
        state.prune_issued();
        Ok(())
    }
}
