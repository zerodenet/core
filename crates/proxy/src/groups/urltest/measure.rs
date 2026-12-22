use std::time::Duration;

use crate::runtime::tcp_dispatch::TcpDispatchIntent;
use futures_util::stream::{FuturesUnordered, StreamExt};
use std::collections::HashMap;
use tokio::time::{sleep_until, Instant};
use zero_engine::{
    shared_probe::{Batch, Path},
    TargetId,
};
use zero_platform_tokio::contract::CancellationToken;

use crate::runtime::outbound_probe::{
    Measurement, OutboundProbeRequest, MAX_CONCURRENT_OUTBOUND_PROBES,
};

use super::UrlTestRuntime;

const CAPACITY_RECHECK_DELAYS_MS: [u64; 4] = [25, 100, 400, 1_600];

struct CapacityRecheck {
    deadline: Instant,
    rejection: Measurement,
}

impl UrlTestRuntime {
    pub(super) fn measure_members<'a>(
        &'a self,
        members: &'a [Path],
        probe: &'a OutboundProbeRequest,
        intent: TcpDispatchIntent,
        stop: &'a CancellationToken,
        batch: &'a mut Batch<'_>,
    ) -> futures_util::future::BoxFuture<'a, HashMap<TargetId, Measurement>> {
        Box::pin(self.measure_round(members, probe, intent, stop, batch))
    }

    async fn measure_round(
        &self,
        members: &[Path],
        probe: &OutboundProbeRequest,
        intent: TcpDispatchIntent,
        stop: &CancellationToken,
        batch: &mut Batch<'_>,
    ) -> HashMap<TargetId, Measurement> {
        let runtime_snapshot = self.services.snapshot();
        let timeout = Duration::from_millis(self.outbound_probe.probe_deadline().timeout_ms);
        let egress = self.services.upstream().egress_control();
        let generation = egress.generation();
        let still_current = || {
            egress.generation() == generation
                && self
                    .services
                    .engine()
                    .runtime_snapshot()
                    .same_committed_baseline(runtime_snapshot)
        };

        let mut remaining = members.iter().map(|p| p.target).enumerate();
        let mut running = FuturesUnordered::new();
        let mut rechecks = 0;
        let mut results = HashMap::with_capacity(members.len());
        let start = |index, member, recheck: Option<CapacityRecheck>| {
            let still_current = &still_current;
            async move {
                match recheck {
                    Some(recheck) => (
                        index,
                        member,
                        None,
                        self.recheck_member(member, probe, recheck, still_current, intent, stop)
                            .await,
                    ),
                    None => {
                        let deadline = Instant::now() + timeout;
                        let result = self
                            .outbound_probe
                            .measure(member, probe, intent, Some(stop), None)
                            .await;
                        (index, member, Some(deadline), result)
                    }
                }
            }
        };
        loop {
            // Let already waiting members try reclaimed capacity before
            // admitting fresh members from this group. Other in-flight probes
            // keep running and cannot delay a bounded recheck.
            if rechecks == 0 && !stop.is_cancelled() && still_current() {
                while running.len() < MAX_CONCURRENT_OUTBOUND_PROBES {
                    let Some((index, member)) = remaining.next() else {
                        break;
                    };
                    running.push(start(index, member, None));
                }
            }
            let Some((index, member, first_deadline, result)) = running.next().await else {
                break;
            };
            match (first_deadline, result) {
                (Some(deadline), rejection)
                    if rejection
                        .result
                        .as_ref()
                        .is_err_and(|e| e.lacked_local_admission_capacity())
                        && !stop.is_cancelled() =>
                {
                    rechecks += 1;
                    running.push(start(
                        index,
                        member,
                        Some(CapacityRecheck {
                            deadline,
                            rejection,
                        }),
                    ));
                }
                (deadline, result) => {
                    rechecks -= usize::from(deadline.is_none());
                    if !stop.is_cancelled()
                        && still_current()
                        && batch.record(
                            &members[index],
                            result.invocation,
                            result.completed,
                            result.outcome(),
                        )
                    {
                        results.insert(member, result);
                    }
                }
            }
        }

        results
    }

    async fn recheck_member(
        &self,
        member: TargetId,
        probe: &OutboundProbeRequest,
        CapacityRecheck {
            deadline,
            rejection,
        }: CapacityRecheck,
        still_current: impl Fn() -> bool,
        intent: TcpDispatchIntent,
        stop: &CancellationToken,
    ) -> Measurement {
        // The short backoff lets different original owners settle their close
        // receipts, even when an unrelated probe completes sooner.
        for delay_ms in CAPACITY_RECHECK_DELAYS_MS {
            let next = Instant::now() + Duration::from_millis(delay_ms);
            if next >= deadline || !still_current() {
                break;
            }
            tokio::select! {_=sleep_until(next)=>{},_=stop.cancelled()=>break}
            if Instant::now() >= deadline || !still_current() {
                break;
            }
            // Acquire a fresh probe inside the member's original budget. Its
            // measured latency excludes the backoff and other failed attempts.
            let measurement = self
                .outbound_probe
                .measure(member, probe, intent, Some(stop), Some(deadline))
                .await;
            match &measurement.result {
                Ok(_) => return measurement,
                Err(error) if error.lacked_local_admission_capacity() => {}
                // A shortened recheck may itself be inconclusive. Retain the
                // original observation unless the recheck measured the member.
                Err(_) => break,
            }
        }
        rejection
    }
}
