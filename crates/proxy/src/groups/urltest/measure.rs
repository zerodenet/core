use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt};
use tokio::time::{sleep_until, Instant};
use zero_engine::{EngineRuntimeSnapshot, TargetId};

use crate::runtime::outbound_probe::{
    OutboundProbeError, OutboundProbeRequest, MAX_CONCURRENT_OUTBOUND_PROBES,
};

use super::UrlTestRuntime;

const CAPACITY_RECHECK_DELAYS_MS: [u64; 4] = [25, 100, 400, 1_600];

type Measurement = (usize, TargetId, Result<u64, OutboundProbeError>);

struct CapacityRecheck {
    deadline: Instant,
    rejection: OutboundProbeError,
}

impl UrlTestRuntime {
    pub(super) async fn measure_members(
        &self,
        members: &[TargetId],
        probe: &OutboundProbeRequest,
        runtime_snapshot: &EngineRuntimeSnapshot,
    ) -> Vec<Measurement> {
        let timeout = Duration::from_millis(self.outbound_probe.probe_deadline().timeout_ms);
        let egress = self.services.upstream().egress_control();
        let generation = egress.generation();
        let still_current = || {
            egress.generation() == generation
                && self
                    .services
                    .engine()
                    .runtime_snapshot()
                    .same_committed_publication(runtime_snapshot)
        };

        let mut remaining = members.iter().copied().enumerate();
        let mut running = FuturesUnordered::new();
        let mut rechecks = 0;
        let mut results = Vec::with_capacity(members.len());
        let start = |index, member, recheck: Option<CapacityRecheck>| {
            let still_current = &still_current;
            async move {
                match recheck {
                    Some(recheck) => (
                        index,
                        member,
                        None,
                        self.recheck_member(member, probe, recheck, still_current)
                            .await,
                    ),
                    None => {
                        let deadline = Instant::now() + timeout;
                        let result = self
                            .outbound_probe
                            .probe_target_shared(member, probe, None)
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
            if rechecks == 0 {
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
                (Some(deadline), Err(rejection)) if rejection.lacked_local_admission_capacity() => {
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
                    results.push((index, member, result));
                }
            }
        }
        results.sort_by_key(|(index, _, _)| *index);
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
    ) -> Result<u64, OutboundProbeError> {
        // The short backoff lets different original owners settle their close
        // receipts, even when an unrelated probe completes sooner.
        for delay_ms in CAPACITY_RECHECK_DELAYS_MS {
            let next = Instant::now() + Duration::from_millis(delay_ms);
            if next >= deadline || !still_current() {
                break;
            }
            sleep_until(next).await;
            if Instant::now() >= deadline || !still_current() {
                break;
            }
            // Acquire a fresh probe inside the member's original budget. Its
            // measured latency excludes the backoff and other failed attempts.
            match self
                .outbound_probe
                .probe_target_shared(member, probe, Some(deadline))
                .await
            {
                Ok(latency) => return Ok(latency),
                Err(error) if error.lacked_local_admission_capacity() => {}
                // A shortened recheck may itself be inconclusive. Retain the
                // original observation unless the recheck measured the member.
                Err(_) => break,
            }
        }
        Err(rejection)
    }
}
