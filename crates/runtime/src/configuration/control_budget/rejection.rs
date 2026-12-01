//! A sample taken under the same lock that refused the charge.
use super::*;

#[derive(Debug)]
pub struct ControlBudgetRejection {
    pub charge: &'static str,
    pub used: usize,
    pub requested: usize,
    pub limit: usize,
    pub active_limit: usize,
    pub pending_limit: Option<usize>,
}

impl std::fmt::Display for ControlBudgetRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Keep the existing control API error independent of diagnostics.
        f.write_str(CAPACITY_EXHAUSTED)
    }
}

impl std::error::Error for ControlBudgetRejection {}

impl State {
    pub(super) fn charge_rejected(&self, charge: ControlCharge) -> io::Error {
        let (name, limit): (_, fn(ControlBudgetLimits) -> usize) = match charge {
            ControlCharge::Subscription => ("Subscription", |limits| limits.subscriptions),
            ControlCharge::QueuedEventBytes(_) => {
                ("QueuedEventBytes", |limits| limits.queued_event_bytes)
            }
            ControlCharge::ResponseBytes(_) => ("ResponseBytes", |limits| {
                limits.messages.response_bytes_total
            }),
            _ => return capacity(),
        };
        let mut usage = self.used;
        let (used, requested) = charge.counter(&mut usage);
        let active_limit = limit(self.limits);
        let pending_limit = self.pending.as_ref().map(|pending| limit(pending.limits));
        io::Error::new(
            io::ErrorKind::WouldBlock,
            ControlBudgetRejection {
                charge: name,
                used: *used,
                requested,
                limit: active_limit.min(pending_limit.unwrap_or(active_limit)),
                active_limit,
                pending_limit,
            },
        )
    }
}
