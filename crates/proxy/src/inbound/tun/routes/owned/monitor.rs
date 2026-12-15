//! The original route-monitor task drives the single retained SDK job lane.
use super::*;
use futures_util::FutureExt;
use std::panic::AssertUnwindSafe;
pub(super) async fn run(
    original: PacketMetadataArc<Shared>,
    recovery: mpsc::Receiver<oneshot::Sender<io::Result<()>>>,
) -> Result<(), ChannelError> {
    let result = AssertUnwindSafe(run_inner(&original, recovery))
        .catch_unwind()
        .await;
    original.closing.store(true, Ordering::Release);
    original.cancel.cancel();
    let _ = original.jobs.try_send(Job::Close);
    match result {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}
async fn run_inner(
    original: &PacketMetadataArc<Shared>,
    mut recovery: mpsc::Receiver<oneshot::Sender<io::Result<()>>>,
) -> Result<(), ChannelError> {
    let interface = tokio::select! { biased;
        _ = original.cancel.cancelled()=>return Ok(()),
        result=original.metadata.wait_acquired(&original.cancel)=>match result {
            Ok(interface)=>interface,
            Err(_) if original.cancel.is_cancelled()=>return Ok(()),
            Err(error)=>return Err(error),
        },
    };
    let mut monitor_error = None;
    let first = request(original, |done| Job::Install(interface.to_string(), done)).await;
    let initial = match first {
        Ok(mut snapshot) => {
            match acquire_monitor(original).await {
                Ok(()) => {}
                Err(source) if strict(original) => {
                    publish_ready(original, Err(source.clone()));
                    return Err(channel(source));
                }
                Err(source) => {
                    monitor_error = Some(source.to_string());
                    snapshot.error = Some(source.to_string());
                    snapshot.healthy = false;
                }
            }
            Ok(snapshot)
        }
        Err(source) => Err(source),
    };
    publish_ready(original, initial.clone());
    let mut snapshot = initial.map_err(channel)?;
    let mut was_healthy = snapshot.healthy;
    publish(
        original,
        &snapshot,
        ReconcileTrigger::Retry,
        was_healthy,
        !snapshot.healthy,
    );
    let mut retry = (!snapshot.healthy).then_some(0usize);
    let mut recovery_open = true;
    loop {
        let mut acknowledgement = None;
        let trigger = tokio::select! { biased;
            _ = original.cancel.cancelled()=>return Ok(()),
            request=recovery.recv(), if recovery_open=>{
                match request {
                    Some(reply) if reply.is_closed() => continue,
                    Some(reply)=>{acknowledgement=Some(reply);ReconcileTrigger::Manual}
                    None=>{recovery_open=false;continue;}
                }
            },
            changed=monitor_changed(original)=>{
                if let Err(source)=changed {
                    monitor_error=Some(source.to_string());
                    snapshot.error=Some(source.to_string());snapshot.healthy=false;
                    publish(original,&snapshot,ReconcileTrigger::Retry,was_healthy,false);
                    was_healthy = false;
                    // Another registration is forbidden until this original
                    // has explicitly closed, even after a receive error.
                    original.monitor_io.lock().await.close().map_err(|source| channel(Arc::new(source)))?;
                }
                ReconcileTrigger::PlatformEvent
            },
            _=tokio::time::sleep(retry.map_or(ROUTE_WATCHDOG_INTERVAL,|index|ROUTE_RETRY_DELAYS[index]))=>{
                if retry.is_some(){ReconcileTrigger::Retry}else{ReconcileTrigger::Watchdog}
            },
        };
        if trigger.should_debounce() {
            tokio::select! {biased;_ = original.cancel.cancelled()=>return Ok(()),_ = tokio::time::sleep(ROUTE_EVENT_DEBOUNCE)=>{}}
            let mut monitor = original.monitor_io.lock().await;
            if !monitor.is_closed() {
                if let Err(source) = monitor.coalesce() {
                    monitor
                        .close()
                        .map_err(|source| channel(Arc::new(source)))?;
                    monitor_error = Some(source.to_string());
                    snapshot.error = Some(source.to_string());
                    snapshot.healthy = false;
                }
            }
        }
        if original.monitor_io.lock().await.is_closed() {
            monitor_error = acquire_monitor(original)
                .await
                .err()
                .map(|source| source.to_string());
        }
        match request(original, |done| {
            Job::Reconcile(original.engine.config(), done)
        })
        .await
        {
            Ok(current) => {
                snapshot = current;
                if let Some(source) = &monitor_error {
                    snapshot.error = Some(source.clone());
                    snapshot.healthy = false;
                }
                // `native.reconcile()` succeeded and already published the
                // authoritative per-family egress (and updated strict-route
                // leak protection). Do not wipe a live egress just because a
                // transient monitor or host-DNS discovery error is still
                // retrying.
                publish(original, &snapshot, trigger, was_healthy, false);
                was_healthy = snapshot.healthy;
                acknowledge_recovery(
                    &mut acknowledgement,
                    if snapshot.healthy {
                        Ok(())
                    } else {
                        Err(io::Error::other(snapshot.error.clone().unwrap_or_else(
                            || "TUN route recovery remains incomplete".into(),
                        )))
                    },
                );
                retry = if snapshot.healthy {
                    None
                } else {
                    Some(next_retry_for_trigger(trigger, retry))
                };
            }
            Err(source) => {
                snapshot.v4 = None;
                snapshot.v6 = None;
                snapshot.error = Some(source.to_string());
                snapshot.healthy = false;
                publish(
                    original,
                    &snapshot,
                    ReconcileTrigger::Retry,
                    was_healthy,
                    true,
                );
                was_healthy = false;
                acknowledge_recovery(
                    &mut acknowledgement,
                    Err(io::Error::new(source.kind(), source.to_string())),
                );
                retry = Some(next_retry_for_trigger(trigger, retry));
            }
        }
    }
}
async fn request(
    original: &Shared,
    job: impl FnOnce(oneshot::Sender<Result<Snapshot, SourceError>>) -> Job,
) -> Result<Snapshot, SourceError> {
    let (completed, result) = oneshot::channel();
    original
        .jobs
        .send(job(completed))
        .await
        .map_err(|mpsc::error::SendError(_)| {
            Arc::new(io::Error::other(mpsc::error::SendError(())))
        })?;
    tokio::select! {biased;
        _=original.cancel.cancelled()=>Err(Arc::new(io::Error::new(io::ErrorKind::Interrupted,"original route operation stopped"))),
        result=result=>result.map_err(|source|Arc::new(io::Error::other(source)))?,
    }
}
async fn acquire_monitor(original: &Shared) -> Result<(), SourceError> {
    let mut monitor = original.monitor_io.lock().await;
    if monitor.is_closed() {
        *monitor = RouteChangeMonitor::prepare();
    }
    match monitor.acquire() {
        Ok(()) => Ok(()),
        Err(source) => {
            let source = Arc::new(source);
            monitor.close().map_err(Arc::new)?;
            Err(source)
        }
    }
}
async fn monitor_changed(original: &Shared) -> io::Result<()> {
    let mut monitor = original.monitor_io.lock().await;
    if monitor.is_closed() {
        std::future::pending().await
    } else {
        monitor.changed().await
    }
}
fn strict(original: &Shared) -> bool {
    original
        .native
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .spec
        .strict_route
}
fn publish_ready(original: &Shared, result: Result<Snapshot, SourceError>) {
    original
        .observed
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .ready = Some(result);
    original.changed.notify_waiters();
}
fn channel(source: SourceError) -> ChannelError {
    error(Reason::Io, "original route monitor failed").with_source(SharedError(source))
}
fn publish(
    original: &Shared,
    snapshot: &Snapshot,
    trigger: ReconcileTrigger,
    was_healthy: bool,
    fail_closed_egress: bool,
) {
    original
        .observed
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .latest = Some(snapshot.clone());
    let native = original
        .native
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let spec = &native.spec;
    if trigger.should_invalidate_network(snapshot.outcome, was_healthy, snapshot.healthy) {
        let before = original.egress_interface.generation();
        original.egress_interface.invalidate_network();
        crate::inbound::tun::log_tun_generation_change(
            &original.egress_interface,
            before,
            if !was_healthy && !trigger.invalidates_network(snapshot.outcome) {
                "tun_recovered_from_unhealthy"
            } else {
                "source_route_reconcile"
            },
            Some(snapshot.outcome.invalidates_network() || !was_healthy),
        );
    } else if snapshot.healthy && snapshot.outcome.routes_repaired {
        tracing::info!(
            event_type = "tun_routes_repaired_locally",
            tun_name = %spec.tun_name,
            generation = original.egress_interface.generation(),
            ?trigger,
            "TUN capture or leak routes repaired locally with unchanged physical egress; preserving network generation"
        );
    }
    let mut info = original.tun_info.lock().unwrap();
    let Some(info) = info.as_mut().filter(|info| info.id == spec.id) else {
        return;
    };
    info.egress_interface_v4 = snapshot.v4.clone();
    info.egress_interface_v6 = snapshot.v6.clone();
    info.egress_interface = if spec.primary_ipv6 {
        snapshot.v6.clone().or_else(|| snapshot.v4.clone())
    } else {
        snapshot.v4.clone().or_else(|| snapshot.v6.clone())
    };
    info.route_exclusions = snapshot.exclusions.clone();
    info.healthy = snapshot.healthy;
    info.last_error = snapshot.error.clone();
    if spec.strict_route && fail_closed_egress && !snapshot.healthy {
        let (v4, v6) = spec.managed_families();
        if v4 {
            original.egress_interface.mark_unavailable_for(
                false,
                snapshot
                    .error
                    .as_deref()
                    .unwrap_or("TUN routes unavailable"),
            );
        }
        if v6 {
            original.egress_interface.mark_unavailable_for(
                true,
                snapshot
                    .error
                    .as_deref()
                    .unwrap_or("TUN routes unavailable"),
            );
        }
    }
}

fn acknowledge_recovery(
    acknowledgement: &mut Option<oneshot::Sender<io::Result<()>>>,
    result: io::Result<()>,
) {
    if let Some(reply) = acknowledgement.take() {
        let _ = reply.send(result);
    }
}
