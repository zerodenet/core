//! Per-connection live registration. Keep the original charge until both
//! event workers and outstanding command deliveries have been joined.
use super::*;

pub(super) struct Subscription {
    pub(super) charge: Option<ControlBudgetPermit>,
    pub(super) jobs: events::EventJobs,
}

impl Subscription {
    pub(super) fn new() -> Self {
        Self {
            charge: None,
            jobs: events::EventJobs::new(),
        }
    }
    pub(super) async fn start<W: tokio::io::AsyncWrite + Unpin + Send + 'static>(
        &mut self,
        id: Option<serde_json::Value>,
        events: Option<Vec<String>>,
        source: (&ProxyHandle, &diagnostics::SubscriptionDiagnostics<'_>),
        capacity: (
            &Arc<ControlBudget>,
            &zero_runtime::configuration::ControlConnectionBudget,
        ),
        writer: &Arc<TokioMutex<BufWriter<W>>>,
        stop: &CancellationToken,
    ) -> io::Result<()> {
        let (handle, diagnostics) = source;
        let (budget, local) = capacity;
        if self.charge.is_some() {
            let resp = ipc_error(
                id,
                "already_subscribed",
                "this connection is already subscribed to events",
            );
            frames::write_response_until(writer, &resp, budget, stop).await?;
            return Ok(());
        }

        let charge = match budget.reserve_ipc_subscription() {
            Ok(charge) => charge,
            Err(error) => {
                diagnostics.rejected("subscription", &error);
                let resp = ipc_error(id, "resource_exhausted", error.to_string());
                frames::write_response_until(writer, &resp, budget, stop).await?;
                return Ok(());
            }
        };
        let mut filter = EventFilter::default();
        if let Some(types) = events {
            filter.event_types = types;
        }

        // Ack only after the subscription actually succeeds, so the
        // request `id` is moved exactly once (no clone) and
        // "subscribed" truthfully reflects engine state.
        let (subscriber, wants_snapshot) =
            match handle.engine_handle().subscribe_control_live(filter) {
                Ok(actual) => actual,
                Err(error) => {
                    let code = if error.code == zero_api::ApiErrorCode::Conflict {
                        "resource_exhausted"
                    } else {
                        "subscribe_failed"
                    };
                    let resp = ipc_error(id, code, error.to_string());
                    frames::write_response_until(writer, &resp, budget, stop).await?;
                    return Ok(());
                }
            };
        let initial = if wants_snapshot {
            let initial_slot = match local
                .reserve(zero_runtime::configuration::ControlConnectionCharge::EventFrame)
            {
                Ok(slot) => slot,
                Err(error) => {
                    let resp = ipc_error(id, "resource_exhausted", error.to_string());
                    frames::write_response_until(writer, &resp, budget, stop).await?;
                    return Ok(());
                }
            };
            match budget.try_snapshot().and_then(|_slot| {
                super::super::owner::prepare_initial_snapshot(
                    handle.engine_handle(),
                    budget,
                    super::super::owner::EventFraming::Ipc,
                    0,
                )
            }) {
                Ok((frame, _)) => Some((frame, initial_slot)),
                Err(error) => {
                    diagnostics.rejected("initial_snapshot", &error);
                    let resp = ipc_error(id, "resource_exhausted", error.to_string());
                    frames::write_response_until(writer, &resp, budget, stop).await?;
                    return Ok(());
                }
            }
        } else {
            None
        };
        {
            self.charge = Some(charge);
            diagnostics.acquired();
            let resp = ipc_ok(id, "subscribed");
            frames::write_response_until(writer, &resp, budget, stop).await?;
            self.jobs.start(
                subscriber,
                initial,
                writer.clone(),
                stop.clone(),
                budget.clone(),
                (local.clone(), diagnostics.core_instance_id.into()),
            );
        }
        Ok(())
    }
}
