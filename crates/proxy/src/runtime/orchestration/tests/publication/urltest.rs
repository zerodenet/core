//! Real Ready candidates retain their startup probe until the final publication.
use super::*;
use zero_api::{event_type, EventFilter, EventSource, PolicyProbeCompletedPayload};
use zero_engine::TargetId;

fn candidate(address: std::net::SocketAddr) -> RuntimeConfig {
    RuntimeConfig::parse(
        &serde_json::json!({
            "outbounds": [{"tag": "node", "protocol": {"type": "direct"}}],
            "outbound_groups": [{
                "tag": "auto", "type": "url_test", "outbounds": ["node"],
                "url": format!("http://{address}/publication"), "interval_seconds": 300
            }],
            "route": {"final": {"type": "direct"}}
        })
        .to_string(),
    )
    .unwrap()
}

fn assert_unmeasured(snapshot: &EngineRuntimeSnapshot, group: TargetId) {
    let state = snapshot.urltest_state(group).unwrap();
    assert!(state.last_checked_unix_ms.is_none());
    assert!(state.latency_ms.is_none());
    assert!(state.selection.is_none());
    assert_eq!(state.members.len(), 1);
    let member = &state.members[0];
    assert!(member.last_checked_unix_ms.is_none());
    assert!(member.latency_ms.is_none());
    assert!(member.last_error.is_none());
    assert!(!member.healthy);
}

#[tokio::test]
async fn ready_urltest_candidate_waits_for_commit_then_accounts_its_first_real_204() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let proxy = Proxy::new(config(serde_json::json!([]))).unwrap();
        let mut state = OrchestrationState::new(&proxy).await.unwrap();
        let previous = proxy.engine().runtime_snapshot();
        let events = proxy
            .engine()
            .subscribe(EventFilter {
                event_types: vec![event_type::POLICY_PROBE_COMPLETED.to_owned()],
                ..EventFilter::default()
            })
            .unwrap();
        // The production reconciliation returns the real Ready ACK, while
        // Engine still exposes the previous generation (checked by pending).
        let snapshot = pending(&proxy, &mut state, candidate(address)).await;
        let group = snapshot.plan().target_id("auto").unwrap();
        assert_eq!(state.urltests.len(), 1);
        let shutdown = state.shutdown_tx.clone();
        {
            // Keep this exact orchestration continuation across Ready, commit,
            // the native response and shutdown; do not replace it with a mock.
            let work = state.urltests.join_next();
            tokio::pin!(work);
            assert_pending(&mut work).await;
            assert_pending(listener.accept()).await;
            assert_unmeasured(&snapshot, group);
            assert!(events.try_recv().is_none());
            assert!(proxy
                .engine()
                .probe_trigger_registry()
                .get("auto")
                .is_none());
            assert!(Arc::ptr_eq(&proxy.engine().runtime_snapshot(), &previous));

            commit(&proxy, snapshot.clone()).await;
            assert!(snapshot.configuration_publication().is_committed());
            assert!(Arc::ptr_eq(&proxy.engine().runtime_snapshot(), &snapshot));
            let completed = proxy
                .protocols
                .drive_component_supervision(async {
                    let peer = async {
                        let (mut io, _) = listener.accept().await.unwrap();
                        let mut headers = Vec::new();
                        while !headers.ends_with(b"\r\n\r\n") {
                            assert!(headers.len() < 16384);
                            headers.push(io.read_u8().await.unwrap());
                        }
                        assert!(headers.starts_with(b"HEAD /publication HTTP/1.1\r\n"));
                        // No release gate: the first real request gets an
                        // immediate real HTTP success, never a synthetic result.
                        io.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                            .await
                            .unwrap();
                        io.shutdown().await.unwrap();
                    };
                    let completion = std::future::poll_fn(|cx| {
                        assert!(
                            work.as_mut().poll(cx).is_pending(),
                            "the original schedule must remain live after its startup round"
                        );
                        // Completion is published inline by that same poll.
                        // Pending relies on its real I/O/task/timer wakeups;
                        // there is no sleep or self-waking observation loop.
                        match events.try_recv() {
                            Some(event) => Poll::Ready(event),
                            None => Poll::Pending,
                        }
                    });
                    let ((), event) = tokio::join!(peer, completion);
                    event
                })
                .await;
            let payload: PolicyProbeCompletedPayload =
                serde_json::from_value(completed.payload).unwrap();
            assert_eq!(payload.trigger, "startup");
            assert!(payload.operation_id.starts_with("probe-"));
            assert!(!snapshot.same_committed_baseline(&previous));
            assert_eq!(payload.core_instance_id, proxy.engine().core_instance_id());
            assert_eq!(payload.policy_tag, "auto");
            assert_eq!(payload.url, format!("http://{address}/publication"));
            assert_eq!(payload.terminal_status, "succeeded");
            assert_eq!(payload.selected.as_deref(), Some("node"));
            assert_eq!(payload.members.len(), 1);
            let measured = snapshot.urltest_state(group).unwrap();
            let member = &measured.members[0];
            assert!(member.healthy && payload.members[0].healthy);
            assert_eq!(payload.members[0].target_tag, "node");
            assert_eq!(payload.members[0].latency_ms, member.latency_ms);
            assert!(member.latency_ms.is_some());
            assert!(member.last_error.is_none());
            assert!(payload.members[0].error.is_none());
            // The member is stamped by the physical measurement, before the
            // group settles. The startup event must identify that exact sample.
            let observations = proxy.engine().probe_snapshot(
                &snapshot,
                proxy.egress_interface.generation(),
                &payload.url,
                &zero_api::command::ProbeSnapshot {
                    target_tags: vec!["node".into()],
                    operation_id: Some(payload.operation_id.clone()),
                    url: None,
                    history: false,
                },
            );
            let sample = &observations["targets"][0]["latest"];
            assert_eq!(sample["operation_id"], payload.operation_id);
            assert_eq!(sample["source"], "startup");
            let completed_ms = sample["completed_at_unix_ms"].as_u64().unwrap();
            assert_eq!(member.last_checked_unix_ms, Some(completed_ms));
            let checked = measured.last_checked_unix_ms.unwrap();
            assert!(completed_ms >= payload.started_at_unix_ms);
            assert!(checked >= completed_ms);
            assert!(checked <= payload.completed_at_unix_ms);
            assert_eq!(measured.selected, member.member_id);
            assert_eq!(measured.latency_ms, member.latency_ms);
            assert_pending(listener.accept()).await;
            assert!(
                events.try_recv().is_none(),
                "exactly one startup completion"
            );
            // The outer 10s failure bound is far below the 300s schedule:
            // neither the response nor its state can come from a later round.
            shutdown.send(true).unwrap();
            work.await.unwrap().unwrap().unwrap();
        }
        assert!(
            state.urltests.is_empty(),
            "original continuation really joined"
        );
        state.finish(&proxy, Ok(())).await.unwrap();
        assert!(events.try_recv().is_none());
    })
    .await
    .expect("Ready -> commit -> immediate startup accounting -> real shutdown");
}

#[tokio::test]
async fn unpublished_ready_urltest_candidate_shutdown_joins_without_a_probe_or_completion() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = Proxy::new(config(serde_json::json!([]))).unwrap();
        let mut state = OrchestrationState::new(&proxy).await.unwrap();
        let previous = proxy.engine().runtime_snapshot();
        let events = proxy
            .engine()
            .subscribe(EventFilter {
                event_types: vec![event_type::POLICY_PROBE_COMPLETED.to_owned()],
                ..EventFilter::default()
            })
            .unwrap();
        let snapshot = pending(
            &proxy,
            &mut state,
            candidate(listener.local_addr().unwrap()),
        )
        .await;
        let group = snapshot.plan().target_id("auto").unwrap();
        assert_eq!(state.urltests.len(), 1);
        let shutdown = state.shutdown_tx.clone();
        {
            let work = state.urltests.join_next();
            tokio::pin!(work);
            // Establish that shutdown interrupts the actual publication wait,
            // not a future that has never been polled or an already done task.
            assert_pending(&mut work).await;
            assert_pending(listener.accept()).await;
            assert_unmeasured(&snapshot, group);
            assert!(events.try_recv().is_none());
            assert!(proxy
                .engine()
                .probe_trigger_registry()
                .get("auto")
                .is_none());
            shutdown.send(true).unwrap();
            work.await.unwrap().unwrap().unwrap();
        }
        assert!(
            state.urltests.is_empty(),
            "cancelled original task really joined"
        );
        assert!(!snapshot.configuration_publication().is_committed());
        assert!(Arc::ptr_eq(&proxy.engine().runtime_snapshot(), &previous));
        assert_unmeasured(&snapshot, group);
        assert_pending(listener.accept()).await;
        assert!(events.try_recv().is_none());
        state.finish(&proxy, Ok(())).await.unwrap();
        assert!(!snapshot.configuration_publication().is_committed());
        assert_unmeasured(&snapshot, group);
        assert_pending(listener.accept()).await;
        assert!(events.try_recv().is_none());
    })
    .await
    .expect("unpublished Ready candidate shuts down and joins without network work");
}
