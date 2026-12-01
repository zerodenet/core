use std::{io, time::Instant};

use zero_runtime::configuration::ControlBudgetRejection;

pub(super) struct SubscriptionDiagnostics<'a> {
    pub(super) core_instance_id: &'a str,
    pub(super) connection_id: u64,
}

impl SubscriptionDiagnostics<'_> {
    pub(super) fn rejected(&self, stage: &'static str, error: &io::Error) {
        if let Some(rejection) = error
            .get_ref()
            .and_then(|source| source.downcast_ref::<ControlBudgetRejection>())
        {
            // WARN events are bridged back into the Engine event stream. Keep
            // this diagnostic out of the event queue whose pressure it records.
            tracing::info!(
                core_instance_id = self.core_instance_id,
                connection_id = self.connection_id,
                stage,
                charge = rejection.charge,
                used = rejection.used,
                requested = rejection.requested,
                limit = rejection.limit,
                active_limit = rejection.active_limit,
                pending_limit = rejection.pending_limit,
                "IPC subscription budget rejected"
            );
        }
    }

    pub(super) fn acquired(&self) {
        tracing::info!(
            core_instance_id = self.core_instance_id,
            connection_id = self.connection_id,
            "IPC subscription budget acquired"
        );
    }

    pub(super) fn disconnected(&self, reason: &'static str) -> Instant {
        let started = Instant::now();
        tracing::info!(
            core_instance_id = self.core_instance_id,
            connection_id = self.connection_id,
            reason,
            "IPC subscription cleanup started"
        );
        started
    }

    pub(super) fn released(
        &self,
        started: Instant,
        inline_settled: Instant,
        events_settled: Instant,
        subscription_released: Instant,
        response_workspace_bytes: usize,
    ) {
        tracing::info!(
            core_instance_id = self.core_instance_id,
            connection_id = self.connection_id,
            inline_settled_ms = inline_settled.duration_since(started).as_millis() as u64,
            event_workers_settled_ms = events_settled.duration_since(started).as_millis() as u64,
            subscription_released_ms =
                subscription_released.duration_since(started).as_millis() as u64,
            response_workspace_released_ms = started.elapsed().as_millis() as u64,
            response_workspace_bytes,
            "IPC subscription budget released"
        );
    }
}
