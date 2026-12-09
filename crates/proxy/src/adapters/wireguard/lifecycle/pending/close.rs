//! Join the candidate's actual virtual stacks; native receipts stay with Source.
use super::*;
use zero_platform_tokio::contract::lifecycle::CloseReport;

pub(in crate::adapters::wireguard) struct PendingPeerCloseReport {
    pub(in crate::adapters::wireguard) workers_drained: bool,
    pub(in crate::adapters::wireguard) stacks: Vec<CloseReport>,
    expected_stacks: usize,
    pub(in crate::adapters::wireguard) failures: Vec<Arc<EngineError>>,
}
impl PendingPeerCloseReport {
    pub(in crate::adapters::wireguard) fn is_complete(&self) -> bool {
        self.workers_drained
            && self.stacks.len() == self.expected_stacks
            && self.stacks.iter().all(CloseReport::is_complete)
    }
}
impl PeerResources {
    /// This graph owns the virtual clients, not the listener or outer carriers.
    /// Source shutdown separately consumes its original views, wire/reconnect
    /// joins and complete actual donor/controller/native attempt book.
    pub(in crate::adapters::wireguard) async fn stop_peer_resources(
        &self,
        deadline: tokio::time::Instant,
    ) -> PendingPeerCloseReport {
        if !self.owned {
            return PendingPeerCloseReport {
                workers_drained: false,
                stacks: Vec::new(),
                expected_stacks: self.peer_stacks.len(),
                failures: vec![Arc::new(super::super::invalid(
                    "linked graph has no candidate stack owner",
                ))],
            };
        }
        let started = tokio::time::Instant::now();
        tracing::debug!(
            stage = "wireguard_peer_cleanup",
            outcome = "started",
            stack_count = self.peer_stacks.len(),
            ?deadline,
            "stopping original WireGuard peer resources"
        );
        self.cancelled.cancel();
        for stack in &self.peer_stacks {
            stack.revoke();
        }
        let mut stacks = Vec::with_capacity(self.peer_stacks.len());
        let mut failures = Vec::new();
        let outcomes = futures_util::future::join_all(self.peer_stacks.iter().enumerate().map(
            |(peer_stack, stack)| async move {
                let stack_started = tokio::time::Instant::now();
                tracing::debug!(
                    stage = "wireguard_peer_stack_stop",
                    outcome = "started",
                    peer_stack,
                    ?deadline,
                    "waiting for original virtual stack cleanup"
                );
                let result = stack.stop(deadline).await;
                (peer_stack, stack_started.elapsed(), result)
            },
        ))
        .await;
        for (peer_stack, elapsed, outcome) in outcomes {
            match outcome {
                Ok(report) => {
                    tracing::debug!(
                        stage = "wireguard_peer_stack_stop",
                        outcome = "returned",
                        peer_stack,
                        complete = report.is_complete(),
                        elapsed_ms = elapsed.as_millis() as u64,
                        "original virtual stack cleanup returned"
                    );
                    stacks.push(report);
                }
                Err(error) => {
                    tracing::warn!(
                        stage = "wireguard_peer_stack_stop",
                        outcome = "failed",
                        peer_stack,
                        elapsed_ms = elapsed.as_millis() as u64,
                        error = %error,
                        "original virtual stack cleanup failed; original receipts remain pending"
                    );
                    failures.push(Arc::new(error));
                }
            }
        }
        let workers_drained = self.peer_stacks.iter().all(|stack| stack.is_drained());
        tracing::debug!(
            stage = "wireguard_peer_cleanup",
            outcome = "returned",
            workers_drained,
            returned_stacks = stacks.len(),
            expected_stacks = self.peer_stacks.len(),
            failed_stacks = failures.len(),
            elapsed_ms = started.elapsed().as_millis() as u64,
            "original WireGuard peer cleanup pass returned"
        );
        PendingPeerCloseReport {
            workers_drained,
            stacks,
            expected_stacks: self.peer_stacks.len(),
            failures,
        }
    }
}
