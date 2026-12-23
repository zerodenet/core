//! Proxy orchestration facade.
//!
//! The root stays as a facade so startup, reload coordination, task loop
//! control, and runtime logging do not regrow into one implementation bucket.

mod apply;
mod completion;
#[cfg(feature = "raw-ip-runtime")]
mod devices;
mod endpoint;
pub(in crate::runtime) mod inbound_recovery;
mod lifecycle;
mod logging;
#[cfg(feature = "raw-ip-runtime")]
mod network_change;
mod pending_dns;
pub(super) mod reconcile;
pub(in crate::runtime) use reconcile::budget_barrier::{
    carrier_budget_changed, source_total_resources, ss_source_budget_changed,
};
#[cfg(feature = "raw-ip-runtime")]
pub(in crate::runtime) use reconcile::budget_barrier::{
    packet_budget_changed, raw_source_work_changed,
};
mod startup;
mod state;
pub(super) mod statistics;
pub(super) mod supervision;
#[cfg(test)]
mod tests;

pub(super) use lifecycle::run_until;

#[cfg(test)]
pub(in crate::runtime) fn handle_listener_result_for_test(
    result: Option<Result<Result<(), zero_engine::EngineError>, tokio::task::JoinError>>,
) -> Result<(), zero_engine::EngineError> {
    lifecycle::handle_listener_result(result, false, &mut 0)
}
