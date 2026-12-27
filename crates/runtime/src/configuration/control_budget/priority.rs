//! Admission only. The original Root, local connection, candidate and
//! retirement receipts still account for every byte, command and subscriber.
use super::*;

pub(super) fn snapshot_slots() -> Arc<tokio::sync::Semaphore> {
    // Bound simultaneous synchronous freezes, not the number of readers.
    // A current-thread runtime still needs to be able to serve one snapshot.
    let workers =
        tokio::runtime::Handle::try_current().map_or(1, |handle| handle.metrics().num_workers());
    Arc::new(tokio::sync::Semaphore::new(
        workers.saturating_sub(1).clamp(1, 4),
    ))
}

pub(super) fn background_limit(limit: usize) -> usize {
    limit.saturating_sub(1).max(1)
}

impl State {
    pub(super) fn check_headroom(
        &self,
        charge: ControlCharge,
        used: ControlBudgetUsage,
    ) -> io::Result<()> {
        let (name, before, after, limit): (_, _, _, fn(ControlBudgetLimits) -> usize) = match charge
        {
            ControlCharge::Subscription => (
                "IpcSubscription",
                self.used.subscriptions,
                used.subscriptions,
                |limits| background_limit(limits.connections),
            ),
            ControlCharge::ResponseBytes(_) => (
                "SnapshotResponseBytes",
                self.used.response_bytes,
                used.response_bytes,
                |limits| {
                    // Leave room for one writer workspace and small
                    // status/ACKs. Scale down for tiny embedded books.
                    let cap = limits.messages.response_bytes_total;
                    cap - (cap / 8).min(32768)
                },
            ),
            _ => return Ok(()),
        };
        let active_limit = limit(self.limits);
        let pending_limit = self.pending.as_ref().map(|p| limit(p.limits));
        let limit = active_limit.min(pending_limit.unwrap_or(active_limit));
        // A zero-byte workspace is just an issuer. Its actual growth, not
        // constructor order, determines the refusal and diagnostic cost.
        if after > before && after > limit {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                ControlBudgetRejection {
                    charge: name,
                    used: before,
                    requested: after - before,
                    limit,
                    active_limit,
                    pending_limit,
                },
            ));
        }
        Ok(())
    }
}

impl ControlBudget {
    pub fn reserve_ipc_subscription(self: &Arc<Self>) -> io::Result<ControlBudgetPermit> {
        self.reserve_inner(ControlCharge::Subscription, true)
    }
    pub fn reserve_snapshot_bytes(
        self: &Arc<Self>,
        bytes: usize,
    ) -> io::Result<ControlBudgetPermit> {
        self.reserve_inner(ControlCharge::ResponseBytes(bytes), true)
    }
    /// Fail fast rather than queue DTOs or wait under an Engine guard.
    pub fn try_snapshot(&self) -> io::Result<tokio::sync::OwnedSemaphorePermit> {
        self.4
            .clone()
            .try_acquire_owned()
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "IPC snapshot workers busy"))
    }
}
