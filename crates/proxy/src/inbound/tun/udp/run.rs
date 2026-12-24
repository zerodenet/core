//! The shared UDP loop; raw-IP supplies persistent child sets.
use super::*;

pub(super) async fn run_inner(
    runtime: UdpIngressRuntime,
    stack: Arc<UserUdpStack>,
    inbound_tag: String,
    dns_hijack: bool,
    dns_hijacked_queries: Arc<AtomicU64>,
    #[cfg(feature = "raw-ip-runtime")] owned: Option<OwnedTunUdpTasks>,
    #[cfg(feature = "raw-ip-runtime")] scratch: Option<super::scratch::UdpScratch>,
) -> Result<(), EngineError> {
    #[cfg(feature = "raw-ip-runtime")]
    let mut buffer = match (&owned, scratch) {
        (Some(_), Some(scratch)) if scratch.is_owned() => scratch,
        #[cfg(test)]
        (None, None) => super::scratch::UdpScratch::library(),
        _ => {
            return Err(std::io::Error::other(
                "hosted UDP dispatcher lacks its original prepaid working buffer",
            )
            .into())
        }
    };
    #[cfg(not(feature = "raw-ip-runtime"))]
    let mut buffer = super::scratch::UdpScratch::library();
    let mut next_id = 1_u64;
    #[cfg(feature = "raw-ip-runtime")]
    let (max_associations, max_dns) = owned.as_ref().map_or(
        (
            association::MAX_ACTIVE_ASSOCIATIONS,
            MAX_CONCURRENT_DNS_QUERIES,
        ),
        |actual| (actual.max_associations, actual.max_dns),
    );
    #[cfg(not(feature = "raw-ip-runtime"))]
    let (max_associations, max_dns) = (
        association::MAX_ACTIVE_ASSOCIATIONS,
        MAX_CONCURRENT_DNS_QUERIES,
    );
    let mut associations = AssociationRegistry::with_limit(max_associations);
    // Bounded live exhaustion channel: each association holds at most one
    // in-flight signal via its atomic guard, so capacity scales cleanly with
    // `max_associations` without blocking producers or starving peers.
    let (pressure_tx, mut pressure_rx) =
        mpsc::channel::<LiveExhaustionSignal>(max_associations.saturating_mul(2).max(16));
    #[cfg(test)]
    let mut legacy_tasks = JoinSet::new();
    #[cfg(test)]
    let mut legacy_dns = JoinSet::new();
    #[cfg(feature = "raw-ip-runtime")]
    let admission = match &owned {
        Some(owner) => Some(owner.source_admission().await?),
        None => None, // Explicit library/test executor, outside a hosted Source.
    };
    #[cfg(feature = "raw-ip-runtime")]
    let mut tasks = match &owned {
        Some(owner) => task_set::TunTasks::Scoped(super::scoped::ScopedTasks {
            scope: owner.scope.get().cloned().ok_or_else(|| {
                std::io::Error::other("actual raw-IP association Scope was not installed")
            })?,
            completed: owner.completed.clone(),
            lost: super::owned::lost_completion,
            receiver: owner.receiver.lock().await,
        }),
        #[cfg(test)]
        None => task_set::TunTasks::Legacy(&mut legacy_tasks),
        #[cfg(not(test))]
        None => unreachable!("actual Source storage and ownership checked above"),
    };
    #[cfg(not(feature = "raw-ip-runtime"))]
    let mut tasks = task_set::TunTasks::Legacy(&mut legacy_tasks);
    #[cfg(feature = "raw-ip-runtime")]
    let mut dns_tasks = match &owned {
        Some(owner) => {
            task_set::TunTasks::Owned(owner.dns.lock().await.map_err(std::io::Error::other)?)
        }
        #[cfg(test)]
        None => task_set::TunTasks::Legacy(&mut legacy_dns),
        #[cfg(not(test))]
        None => unreachable!("actual Source storage and ownership checked above"),
    };
    #[cfg(not(feature = "raw-ip-runtime"))]
    let mut dns_tasks = task_set::TunTasks::Legacy(&mut legacy_dns);
    let mut last_dns_pressure_log = None;

    loop {
        tokio::select! {
            received = async {
                #[cfg(feature = "raw-ip-runtime")]
                if let Some(admission) = &admission {
                    let admitted = crate::runtime::raw_ip::tasks::input::admitted(
                        stack.recv_datagram_with_peer(), admission,
                    ).await.map_err(std::io::Error::other)?;
                    return Ok::<_, EngineError>(admitted.map(|(received, acquisition)| (received, Some(acquisition))));
                }
                let received = stack.recv_datagram_with_peer().await;
                #[cfg(feature = "raw-ip-runtime")]
                let acquisition = None;
                #[cfg(not(feature = "raw-ip-runtime"))]
                let acquisition = ();
                Ok::<_, EngineError>(Some((received, acquisition)))
            } => {
                // Retain the actual dequeue acquisition across reserve and
                // synchronous spawn_bound/spawn. The same child records own
                // every admitted datagram before this branch releases it.
                let Some((received, _acquisition)) = received? else {
                    return Ok(());
                };
                let Some(zero_stack::udp::UdpStackDatagram { data: payload, source, destination, peer_identity }) = received else {
                    return Ok(());
                };
                let size = payload.len();
                buffer[..size].copy_from_slice(&payload);
                if dns_hijack && destination.port == 53 {
                    dns_hijacked_queries.fetch_add(1, Ordering::Relaxed);
                    let now = Instant::now();
                    if dns_tasks.len() >= max_dns {
                        if pressure_log_due(&mut last_dns_pressure_log, now) {
                            tracing::warn!(
                                ?source,
                                ?destination,
                                active_dns_queries = dns_tasks.len(),
                                "dropping TUN DNS query at the concurrency limit"
                            );
                        }
                        drop(payload); // The rejected input is no longer read by this reply.
                        let response = runtime.resolver().busy_response(&buffer[..size]);
                        match response {
                            Ok(response)=>stack.send_to(&response, destination, source).await,
                            Err(error)=>tracing::warn!(%error, "rejected DNS request has no admitted failure-frame storage"),
                        }
                        continue;
                    }
                    let query_runtime = runtime.clone();
                    let query_stack = Arc::clone(&stack);
                    let query = payload;
                    #[cfg(feature = "raw-ip-runtime")]
                    let mut native = match &owned {
                        Some(owner) => match owner.native.reserve_reclaimed(
                            crate::runtime::inbound_operation::raw_ip::native_obligations::ChildKind::Dns,
                            tokio::time::Instant::now() + Duration::from_secs(5),
                        ).await {
                            Ok(native) => Some(native),
                            Err(error) if crate::runtime::raw_ip::tasks::capacity::before_work(&error) => {
                                drop(query); // No child accepted or still borrows this original.
                                let response = runtime.resolver().busy_response(&buffer[..size]);
                                match response {
                            Ok(response)=>stack.send_to(&response, destination, source).await,
                            Err(error)=>tracing::warn!(%error, "rejected DNS request has no admitted failure-frame storage"),
                        }
                                continue;
                            }
                            Err(error) => return Err(std::io::Error::other(error).into()),
                        },
                        None => None,
                    };
                    let registered = dns_tasks.spawn_with_witness(move |witness| async move {
                        let resolver = query_runtime.resolver();
                        let (call, work) = resolver.prepare_udp_query(&query);
                        #[cfg(feature = "raw-ip-runtime")]
                        if let Some(native) = &mut native {
                            let witness = witness.ok_or_else(|| std::io::Error::other("DNS child has no actual Source registration"))?;
                            native.bind_dns_call(call,
                                crate::runtime::inbound_operation::raw_ip::native_obligations::DnsSourceCaller::DatagramChild(witness),
                            ).map_err(std::io::Error::other)?;
                        }
                        #[cfg(not(feature = "raw-ip-runtime"))]
                        let _ = (call, witness);
                        let response = work.await;
                        // The original query work has returned. Release its
                        // actual input before a response needs same-Root TX;
                        // retaining dead input here could wait on ourselves.
                        drop(query);
                        // The original Auxiliary output keeps query failures;
                        // the actual call token separately proves cleanup.
                        // A normal failed query cannot poison all later calls
                        // after its matching originals have really closed.
                        let response = response?;
                        query_stack.send_to(&response, destination, source).await;
                        Ok::<(), std::io::Error>(())
                    });
                    if let Err(error) = registered {
                        #[cfg(feature = "raw-ip-runtime")]
                        if crate::runtime::raw_ip::tasks::capacity::before_work(&error) {
                            let response = runtime.resolver().busy_response(&buffer[..size]);
                            match response {
                            Ok(response)=>stack.send_to(&response, destination, source).await,
                            Err(error)=>tracing::warn!(%error, "rejected DNS request has no admitted failure-frame storage"),
                        }
                            continue;
                        }
                        return Err(std::io::Error::other(error).into());
                    }
                    continue;
                }
                let datagram = TunDatagram {
                    peer_identity,
                    destination,
                    payload,
                };
                let now = Instant::now();
                tracing::trace!(
                    ?source,
                    ?destination,
                    association_id = associations.association_id(source),
                    active_associations = associations.active_count(),
                    "TUN UDP ingress"
                );
                match associations.deliver(source, datagram) {
                    Delivery::Delivered => {}
                    Delivery::Missing(datagram) => {
                        drain_live_exhaustion(&mut associations, &mut pressure_rx, now);
                        #[cfg(feature = "raw-ip-runtime")]
                        if owned.is_some() && tasks.len() >= max_associations {
                            log_pressure_drop(&mut associations, now, source, datagram.destination,
                                AdmissionRejection::ActiveLimit,
                                stack.send_unreachable(&datagram.payload, source, datagram.destination));
                            continue;
                        }
                        match associations.admit(source, now) {
                            Ok(()) => {
                                let id = next_id;
                                #[cfg(feature = "raw-ip-runtime")]
                                let native = match &owned {
                                    Some(owner) => match owner.native.reserve_reclaimed(
                                        crate::runtime::inbound_operation::raw_ip::native_obligations::ChildKind::Udp,
                                        tokio::time::Instant::now() + Duration::from_secs(5),
                                    ).await {
                                        Ok(native) => Some(native),
                                        Err(error) if crate::runtime::raw_ip::tasks::capacity::before_work(&error) => {
                                            log_pressure_drop(&mut associations, now, source, destination,
                                                AdmissionRejection::ScopeLimit, stack.send_unreachable(&datagram.payload, source, destination));
                                            continue;
                                        }
                                        Err(error) => return Err(std::io::Error::other(error).into()),
                                    },
                                    None => None,
                                };
                                let registered = spawn_association(
                                    &mut tasks,
                                    &mut associations,
                                    AssociationStart {
                                        runtime: runtime.clone(),
                                        stack: Arc::clone(&stack),
                                        inbound_tag: inbound_tag.clone(),
                                        source,
                                        id,
                                        first: datagram,
                                        pressure_tx: pressure_tx.clone(),
                                        #[cfg(feature = "raw-ip-runtime")]
                                        native,
                                    },
                                );
                                if let Err(error) = registered {
                                    #[cfg(feature = "raw-ip-runtime")]
                                    if crate::runtime::raw_ip::tasks::capacity::source_admission(&error) {
                                        log_pressure_drop(&mut associations, now, source, destination,
                                            AdmissionRejection::ScopeLimit, stack.send_unreachable(&buffer[..size], source, destination));
                                        continue;
                                    }
                                    return Err(error);
                                }
                                tracing::trace!(
                                    ?source,
                                    ?destination,
                                    association_id = id,
                                    active_associations = associations.active_count(),
                                    "TUN UDP association started"
                                );
                                next_id = next_id.wrapping_add(1).max(1);
                            }
                            Err(reason) => log_pressure_drop(
                                &mut associations,
                                now,
                                source,
                                datagram.destination,
                                reason,
                                stack.send_unreachable(&datagram.payload, source, datagram.destination),
                            ),
                    }
                    },
                    Delivery::Full(datagram) => {
                        let feedback_sent = stack.send_unreachable(
                            &datagram.payload,
                            source,
                            datagram.destination,
                        );
                        if associations.should_log_pressure(now) {
                            tracing::warn!(
                                ?source,
                                ?destination,
                                feedback_sent,
                                active_associations = associations.active_count(),
                                "dropping TUN UDP datagram because its association queue is full"
                            );
                        }
                    }
                    Delivery::Closed(datagram) => {
                        let feedback_sent = stack.send_unreachable(
                            &datagram.payload,
                            source,
                            datagram.destination,
                        );
                        apply_closed_delivery(&mut associations, source, now);
                        if associations.should_log_pressure(now) {
                            tracing::warn!(
                                ?source,
                                ?destination,
                                feedback_sent,
                                active_associations = associations.active_count(),
                                "TUN UDP association closed; applying recreate backoff"
                            );
                        }
                    }
                }
            }
            Some(signal) = pressure_rx.recv() => {
                let now = Instant::now();
                apply_live_exhaustion(&mut associations, signal, now);
                drain_live_exhaustion(&mut associations, &mut pressure_rx, now);
            }
            Some(completed) = tasks.next_completion(), if !tasks.is_empty() => {
                let now = Instant::now();
                drain_live_exhaustion(&mut associations, &mut pressure_rx, now);
                match completed {
                    Ok((source, id, outcome)) => {
                        apply_association_exit(
                            &mut associations,
                            source,
                            id,
                            outcome,
                            now,
                        );
                    }
                    Err(error) => {
                        #[cfg(feature = "raw-ip-runtime")]
                        if owned.is_some() {
                            // Scope owns the actual TaskExit; this metadata facade cannot invent one.
                            return Err(std::io::Error::other(error).into());
                        }
                        tracing::warn!(error = %error, "TUN UDP association task panicked");
                    },
                }
            }
            Some(completed) = dns_tasks.next_completion(), if !dns_tasks.is_empty() => {
                match completed {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => tracing::warn!(error = %error, "TUN DNS query failed"),
                    Err(error) => {
                        #[cfg(feature = "raw-ip-runtime")]
                        if let Some(owner) = &owned {
                            return Err(std::io::Error::other(owner.dns.remember(error)).into());
                        }
                        tracing::warn!(error = %error, "TUN DNS task panicked");
                    },
                }
            }
        }
    }
}

fn drain_live_exhaustion(
    associations: &mut AssociationRegistry,
    pressure_rx: &mut mpsc::Receiver<LiveExhaustionSignal>,
    now: Instant,
) {
    while let Ok(signal) = pressure_rx.try_recv() {
        apply_live_exhaustion(associations, signal, now);
    }
}

fn apply_live_exhaustion(
    associations: &mut AssociationRegistry,
    signal: LiveExhaustionSignal,
    now: Instant,
) -> Option<Duration> {
    let observed_seq = signal.take_observed_seq();
    let backoff =
        associations.record_live_resource_exhaustion(signal.source, signal.id, observed_seq, now);
    if let Some(backoff) = backoff {
        if associations.should_log_pressure(now) {
            tracing::warn!(
                error = %signal.message,
                source = ?signal.source,
                association_id = signal.id,
                backoff_ms = backoff.as_millis() as u64,
                active_associations = associations.active_count(),
                "active TUN UDP association hit OS socket buffer exhaustion; applying global admission backoff"
            );
        }
    }
    backoff
}

fn apply_closed_delivery(
    associations: &mut AssociationRegistry,
    source: SocketAddress,
    now: Instant,
) -> bool {
    if associations.mark_closed(source) {
        associations.record_failure(source, now);
        true
    } else {
        false
    }
}

fn apply_association_exit(
    associations: &mut AssociationRegistry,
    source: SocketAddress,
    id: u64,
    outcome: Result<AssociationOutcome, EngineError>,
    now: Instant,
) {
    let Some(exited) = associations.take_exiting(source, id) else {
        // Stale or superseded association completion; never clobber a
        // replacement association or re-trigger global exhaustion.
        return;
    };
    match outcome {
        Ok(AssociationOutcome::Completed) => {
            if exited.was_active {
                associations.clear_failure(source);
                associations.clear_resource_exhaustion(now);
            }
        }
        Ok(AssociationOutcome::DispatchFailed {
            message,
            resource_exhausted,
            established_any,
            exhaustion_seq,
        }) => {
            if exited.was_active && !established_any {
                associations.record_failure(source, now);
            }
            if resource_exhausted {
                let unreported = exhaustion_seq > exited.exhaustion.last_seq;
                if unreported
                    && !associations
                        .is_exhaustion_window_active(exited.exhaustion.last_window_id, now)
                {
                    let backoff = associations.record_resource_exhaustion(now);
                    if associations.should_log_pressure(now) {
                        tracing::warn!(
                            error = %message,
                            ?source,
                            backoff_ms = backoff.as_millis() as u64,
                            active_associations = associations.active_count(),
                            "TUN UDP association hit OS socket buffer exhaustion; applying global admission backoff"
                        );
                    }
                } else if established_any {
                    associations.clear_resource_exhaustion(now);
                }
            } else {
                tracing::debug!(
                    error = %message,
                    ?source,
                    "TUN UDP association dispatch failed; applying recreate backoff"
                );
            }
        }
        Err(error) => {
            let resource_exhausted = association::is_resource_exhausted_error(&error);
            if exited.was_active {
                associations.record_failure(source, now);
            }
            if resource_exhausted {
                if !associations.is_exhaustion_window_active(exited.exhaustion.last_window_id, now)
                {
                    let backoff = associations.record_resource_exhaustion(now);
                    if associations.should_log_pressure(now) {
                        tracing::warn!(
                            error = %error,
                            ?source,
                            backoff_ms = backoff.as_millis() as u64,
                            active_associations = associations.active_count(),
                            "TUN UDP association hit OS socket buffer exhaustion; applying global admission backoff"
                        );
                    }
                }
            } else {
                tracing::warn!(error = %error, ?source, "TUN UDP association failed");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zero_traits::IpAddress;

    fn source(port: u16) -> SocketAddress {
        SocketAddress::new(IpAddress::V4([10, 0, 0, 2]), port)
    }

    fn datagram() -> TunDatagram {
        TunDatagram {
            peer_identity: None,
            destination: SocketAddress::new(IpAddress::V4([203, 0, 113, 53]), 53),
            payload: vec![1].into(),
        }
    }

    #[test]
    fn closed_before_exhausted_completion_preserves_global_pressure_without_double_backoff() {
        let mut associations = AssociationRegistry::new();
        let now = Instant::now();
        let failing = source(51_000);
        let healthy = source(51_001);
        let fresh = source(51_002);

        let (failing_tx, _failing_rx) = mpsc::channel(2);
        let (healthy_tx, mut healthy_rx) = mpsc::channel(2);
        associations.insert(failing, 1, failing_tx);
        associations.insert(healthy, 2, healthy_tx);

        // Ordering A: Delivery::Closed arrives before tasks.next_completion().
        assert!(apply_closed_delivery(&mut associations, failing, now));
        assert_eq!(associations.association_id(failing), None);

        // Subsequent completion carries resource_exhausted = true for the same id.
        apply_association_exit(
            &mut associations,
            failing,
            1,
            Ok(AssociationOutcome::DispatchFailed {
                message: "WSAENOBUFS".to_owned(),
                resource_exhausted: true,
                established_any: false,
                exhaustion_seq: 1,
            }),
            now,
        );

        // Cross-source global exhaustion signal MUST NOT be lost even though
        // Closed already removed the association before completion arrived.
        assert!(matches!(
            associations.admit(fresh, now),
            Err(AdmissionRejection::ResourceExhausted(_))
        ));

        // Existing healthy association keeps delivering packets.
        assert!(matches!(
            associations.deliver(healthy, datagram()),
            Delivery::Delivered
        ));
        assert!(healthy_rx.try_recv().is_ok());

        // Per-source failure backoff must NOT have been double-counted (initial
        // 250ms, not escalated to 500ms).
        let after_initial = now + Duration::from_millis(250);
        assert!(
            associations.admit(failing, after_initial).is_ok(),
            "Closed + matching DispatchFailed must not double-count per-source backoff"
        );
        assert!(associations.admit(fresh, after_initial).is_ok());
    }

    #[test]
    fn completion_before_closed_and_stale_id_do_not_clobber_new_association() {
        let mut associations = AssociationRegistry::new();
        let now = Instant::now();
        let src = source(52_000);
        let other = source(52_001);

        let (tx1, _rx1) = mpsc::channel(2);
        associations.insert(src, 10, tx1);

        // Ordering B: DispatchFailed completion arrives directly.
        apply_association_exit(
            &mut associations,
            src,
            10,
            Ok(AssociationOutcome::DispatchFailed {
                message: "underlay unavailable".to_owned(),
                resource_exhausted: false,
                established_any: false,
                exhaustion_seq: 0,
            }),
            now,
        );
        assert_eq!(associations.association_id(src), None);
        assert!(matches!(
            associations.admit(src, now),
            Err(AdmissionRejection::Backoff(_))
        ));
        // Non-exhausted per-source failure does not block unrelated sources.
        assert!(associations.admit(other, now).is_ok());

        // After backoff expires, a new association id=11 is admitted for the same source.
        let recovered = now + Duration::from_millis(250);
        assert!(associations.admit(src, recovered).is_ok());
        let (tx2, mut rx2) = mpsc::channel(2);
        associations.insert(src, 11, tx2);

        // A delayed completion or live signal for stale id=10 must neither
        // remove id=11 nor record/clear failures or global exhaustion.
        assert!(apply_live_exhaustion(
            &mut associations,
            LiveExhaustionSignal::for_test(src, 10, 1, "stale live exhaustion"),
            recovered + Duration::from_millis(1),
        )
        .is_none());
        assert!(
            associations
                .admit(source(52_003), recovered + Duration::from_millis(1))
                .is_ok(),
            "stale live exhaustion signal must not block new sources"
        );

        apply_association_exit(
            &mut associations,
            src,
            10,
            Ok(AssociationOutcome::Completed),
            recovered + Duration::from_millis(1),
        );
        assert_eq!(associations.association_id(src), Some(11));

        apply_association_exit(
            &mut associations,
            src,
            10,
            Ok(AssociationOutcome::DispatchFailed {
                message: "stale failure".to_owned(),
                resource_exhausted: true,
                established_any: false,
                exhaustion_seq: 1,
            }),
            recovered + Duration::from_millis(2),
        );
        assert_eq!(associations.association_id(src), Some(11));
        assert!(
            associations
                .admit(source(52_002), recovered + Duration::from_millis(2))
                .is_ok(),
            "stale superseded completion must not trigger global resource exhaustion"
        );

        apply_association_exit(
            &mut associations,
            src,
            10,
            Err(EngineError::Io(std::io::Error::other("stale driver error"))),
            recovered + Duration::from_millis(3),
        );
        assert_eq!(associations.association_id(src), Some(11));

        // New association id=11 continues receiving datagrams unaffected.
        assert!(matches!(
            associations.deliver(src, datagram()),
            Delivery::Delivered
        ));
        assert!(rx2.try_recv().is_ok());
    }

    #[test]
    fn live_exhaustion_deduplicates_with_closed_and_completion_across_orderings() {
        // Ordering 1: Live -> Closed -> Completion.
        let mut associations = AssociationRegistry::new();
        let now = Instant::now();
        let src = source(53_100);
        let fresh = source(53_101);
        let (tx, _rx) = mpsc::channel(2);
        associations.insert(src, 1, tx);

        assert_eq!(
            apply_live_exhaustion(
                &mut associations,
                LiveExhaustionSignal::for_test(src, 1, 1, "ENOBUFS"),
                now,
            ),
            Some(Duration::from_millis(250))
        );
        assert!(apply_closed_delivery(&mut associations, src, now));
        apply_association_exit(
            &mut associations,
            src,
            1,
            Ok(AssociationOutcome::DispatchFailed {
                message: "ENOBUFS".to_owned(),
                resource_exhausted: true,
                established_any: false,
                exhaustion_seq: 1,
            }),
            now,
        );
        assert!(matches!(
            associations.admit(fresh, now + Duration::from_millis(200)),
            Err(AdmissionRejection::ResourceExhausted(_))
        ));
        // Must NOT have escalated to 500ms; 250ms window must expire on time.
        assert!(associations
            .admit(fresh, now + Duration::from_millis(250))
            .is_ok());
        assert!(associations
            .admit(src, now + Duration::from_millis(250))
            .is_ok());

        // Ordering 2: Closed -> Live -> Completion.
        let mut associations = AssociationRegistry::new();
        let (tx, _rx) = mpsc::channel(2);
        associations.insert(src, 2, tx);
        assert!(apply_closed_delivery(&mut associations, src, now));
        assert_eq!(
            apply_live_exhaustion(
                &mut associations,
                LiveExhaustionSignal::for_test(src, 2, 1, "ENOBUFS"),
                now,
            ),
            Some(Duration::from_millis(250))
        );
        apply_association_exit(
            &mut associations,
            src,
            2,
            Ok(AssociationOutcome::DispatchFailed {
                message: "ENOBUFS".to_owned(),
                resource_exhausted: true,
                established_any: false,
                exhaustion_seq: 1,
            }),
            now,
        );
        assert!(associations
            .admit(fresh, now + Duration::from_millis(250))
            .is_ok());

        // Ordering 3: Completion -> delayed Live signal.
        let mut associations = AssociationRegistry::new();
        let (tx, _rx) = mpsc::channel(2);
        associations.insert(src, 3, tx);
        apply_association_exit(
            &mut associations,
            src,
            3,
            Ok(AssociationOutcome::DispatchFailed {
                message: "ENOBUFS".to_owned(),
                resource_exhausted: true,
                established_any: false,
                exhaustion_seq: 1,
            }),
            now,
        );
        // Delayed live signal arriving after completion (even after recovery)
        // must be ignored completely.
        assert!(apply_live_exhaustion(
            &mut associations,
            LiveExhaustionSignal::for_test(src, 3, 1, "ENOBUFS"),
            now + Duration::from_millis(300),
        )
        .is_none());
        assert!(associations
            .admit(fresh, now + Duration::from_millis(300))
            .is_ok());
    }

    #[test]
    fn active_association_burst_coalesces_and_later_exit_does_not_block_recovery() {
        let mut associations = AssociationRegistry::new();
        let now = Instant::now();
        let active = source(53_200);
        let fresh = source(53_201);
        let (tx, mut rx) = mpsc::channel(4);
        associations.insert(active, 7, tx);

        // First live exhaustion triggers initial 250ms global backoff immediately.
        assert_eq!(
            apply_live_exhaustion(
                &mut associations,
                LiveExhaustionSignal::for_test(active, 7, 1, "ENOBUFS"),
                now,
            ),
            Some(Duration::from_millis(250))
        );
        // Burst from the same live association within the active window is
        // coalesced and does not escalate 250ms -> 500ms.
        assert!(apply_live_exhaustion(
            &mut associations,
            LiveExhaustionSignal::for_test(active, 7, 2, "ENOBUFS"),
            now + Duration::from_millis(10),
        )
        .is_none());
        assert!(matches!(
            associations.admit(fresh, now + Duration::from_millis(200)),
            Err(AdmissionRejection::ResourceExhausted(_))
        ));
        // Existing active association still receives queued datagrams.
        assert!(matches!(
            associations.deliver(active, datagram()),
            Delivery::Delivered
        ));
        assert!(rx.try_recv().is_ok());

        // After the 250ms window expires, fresh sources recover.
        let recovered = now + Duration::from_millis(300);
        assert!(associations.admit(fresh, recovered).is_ok());

        // If the established association later exits cleanly without any new
        // exhaustion event, it must NOT re-trigger global backoff or block recovery.
        apply_association_exit(
            &mut associations,
            active,
            7,
            Ok(AssociationOutcome::DispatchFailed {
                message: "ENOBUFS".to_owned(),
                resource_exhausted: true,
                established_any: true,
                exhaustion_seq: 2,
            }),
            recovered + Duration::from_millis(50),
        );
        assert!(associations
            .admit(source(53_202), recovered + Duration::from_millis(50))
            .is_ok());
        assert!(associations
            .admit(active, recovered + Duration::from_millis(50))
            .is_ok());

        // Conversely, a live association that encounters a fresh exhaustion
        // after a prior window expired immediately opens a new backoff window.
        let (tx2, _rx2) = mpsc::channel(4);
        associations.insert(active, 8, tx2);
        let t1 = recovered + Duration::from_millis(100);
        assert_eq!(
            apply_live_exhaustion(
                &mut associations,
                LiveExhaustionSignal::for_test(active, 8, 1, "ENOBUFS"),
                t1,
            ),
            Some(Duration::from_millis(250))
        );
        let t2 = t1 + Duration::from_millis(300);
        assert!(associations.admit(source(53_203), t2).is_ok());
        assert_eq!(
            apply_live_exhaustion(
                &mut associations,
                LiveExhaustionSignal::for_test(active, 8, 2, "ENOBUFS"),
                t2 + Duration::from_millis(10),
            ),
            Some(Duration::from_millis(500))
        );
    }
}
