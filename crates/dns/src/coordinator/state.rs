use super::*;

#[derive(Debug)]
pub(super) struct CoordinatorState<T> {
    pub(super) closing: bool,
    pub(super) observed_egress_generation: Option<u64>,
    pub(super) in_flight: HashMap<QueryKey, Arc<Flight<T>>>,
    pub(super) failure_expiry: crate::sweep::Sweep,
    pub(super) failures: HashMap<QueryKey, CachedFailure>,
    // The coordinator owns every actual worker join handle, including after
    // the last caller cancels. Abort requests never stand in for an actual join.
    pub(super) tasks: JoinSet<()>,
    pub(super) task_failure: Option<SharedError>,
    #[cfg(test)]
    pub(super) spawn_gate: Option<super::tests::SpawnGate>,
}

// Negative entries can retain a complete wire query and its metadata.
// Cap each coordinator independently of whether a success cache is enabled.
// A full cache preserves existing backoff; new flights still coalesce.
const MAX_FAILURES: usize = 256;

impl<T> CoordinatorState<T> {
    pub(super) fn prune_failures(&mut self, now: Instant) {
        self.failure_expiry
            .prune(&mut self.failures, now, |entry| entry.expires_at);
    }

    pub(super) fn remember_failure(&mut self, key: QueryKey, error: SharedError) {
        // A transient budget rejection must be retryable immediately.
        if error.kind() == io::ErrorKind::WouldBlock || self.failures.len() >= MAX_FAILURES {
            return;
        }
        let expires_at = Instant::now() + negative_ttl(error.kind());
        self.failure_expiry.include(expires_at);
        self.failures
            .insert(key, CachedFailure { error, expires_at });
    }

    pub(super) fn observe_exit(&mut self, result: Result<(), tokio::task::JoinError>) {
        if let Err(source) = result {
            if !source.is_cancelled() {
                let error = SharedError::from(io::Error::other(source));
                for flight in self.in_flight.drain().map(|(_, flight)| flight) {
                    flight.cancel(error.to_io_error());
                }
                self.task_failure = Some(error);
            }
        }
    }
    pub(super) fn reap_finished(&mut self) {
        while let Some(result) = self.tasks.try_join_next() {
            self.observe_exit(result);
        }
    }
}

#[derive(Debug)]
pub(super) struct CachedFailure {
    pub(super) error: SharedError,
    pub(super) expires_at: Instant,
}
