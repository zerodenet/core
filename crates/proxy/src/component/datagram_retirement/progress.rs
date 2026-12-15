//! Normal UDP drivers use the same retained consumer without stopping admission.
use super::*;
use tokio::time::{timeout_at, Instant};
impl RetiredDatagrams {
    /// Advance retired Datagram controllers concurrently alongside a pinned
    /// orchestration future (including `reconcile_reload`, `reconcile_outbound_network`,
    /// and component `StopOld`) without spawning an extra task.
    pub(crate) async fn drive<T>(
        &self,
        mut operation: zero_platform_tokio::contract::BoxFuture<'_, T>,
    ) -> T {
        let mut progress = Box::pin(self.progress_retired(Instant::now() + PROGRESS_BUDGET));
        loop {
            tokio::select! {
                biased;
                result = &mut operation => return result,
                retired = &mut progress => {
                    match retired {
                        Ok(report) if !report.closed_io.is_empty() || !report.unfinished.is_empty() => {
                            tracing::debug!(
                                closed = report.closed_io.len(),
                                unfinished = report.unfinished.len(),
                                "advanced retired Datagram controllers"
                            );
                        }
                        Ok(_) => {}
                        Err(error) => {
                            tracing::warn!(error = %error, "retired Datagram close remains owned");
                        }
                    }
                    progress = Box::pin(self.progress_retired(Instant::now() + PROGRESS_BUDGET));
                }
            }
        }
    }

    pub(crate) async fn progress_retired(
        &self,
        deadline: Instant,
    ) -> Result<CloseReport, ChannelError> {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let (stopping, available) = {
                let state = self.state.lock().expect("Datagram owner poisoned");
                if state.stopping {
                    (true, false)
                } else {
                    let available = state.entries.values().any(|entry| {
                        let entry = entry.lock().expect("Datagram entry poisoned");
                        !entry.reserved && !entry.active
                    });
                    (false, available)
                }
            };
            if stopping {
                // Global `wait_closed` owns the final drain once `retire_all`
                // marks this owner stopping; yield without taking `self.waiter`.
                if timeout_at(deadline, changed).await.is_err() {
                    return Ok(CloseReport::default());
                }
                continue;
            }
            if available {
                break;
            }
            if timeout_at(deadline, changed).await.is_err() {
                return Ok(CloseReport::default());
            }
        }
        let Ok(_waiter) = timeout_at(deadline, self.waiter.lock()).await else {
            return Ok(self.snapshot_retired(false));
        };
        let target = Arc::new(WaitTarget::default());
        match timeout_at(
            deadline,
            std::future::poll_fn(|cx| self.poll_entries(cx, &target, deadline, true)),
        )
        .await
        {
            Ok(Err(source)) => Err(super::super::instance::retained(source)),
            Ok(Ok(())) | Err(_) => Ok(self.snapshot_retired(true)),
        }
    }
}
