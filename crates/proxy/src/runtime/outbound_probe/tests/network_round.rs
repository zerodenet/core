use super::super::{global_shared_probes, SharedProbeFuture};
use crate::Proxy;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use zero_api::{event_type, EventFilter, EventSource, PolicyProbeCompletedPayload};

async fn head(io: &mut TcpStream, prefix: &[u8]) {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        assert!(bytes.len() < 16384);
        bytes.push(io.read_u8().await.unwrap());
    }
    assert!(bytes.starts_with(prefix));
}

async fn request(listener: &TcpListener, tunnel: bool) -> TcpStream {
    let (mut io, _) = listener.accept().await.unwrap();
    if tunnel {
        head(&mut io, b"CONNECT ").await;
        io.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
    }
    head(&mut io, b"HEAD /generation HTTP/1.1\r\n").await;
    io
}

async fn success(mut io: TcpStream) {
    io.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
}

#[tokio::test]
async fn network_change_isolates_partially_completed_urltest_round() {
    tokio::time::timeout(Duration::from_secs(20), exercise_rounds(false))
        .await
        .expect("controlled two-generation URLTest exceeded deadline");
}

#[tokio::test]
async fn network_round_waker_and_tracing_reenter_after_state_and_event_publication() {
    tokio::time::timeout(Duration::from_secs(20), exercise_rounds(true))
        .await
        .expect("reentrant network control exceeded original round deadline");
}

async fn exercise_rounds(reentrant: bool) {
    let direct = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tunnel = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/generation", direct.local_addr().unwrap());
    let config = zero_config::RuntimeConfig::parse(&serde_json::json!({
            "outbounds": [ {"tag":"held", "protocol":{"type":"http", "server":"127.0.0.1", "port":tunnel.local_addr().unwrap().port()}},
                           {"tag":"done", "protocol":{"type":"direct"}} ],
            "outbound_groups":[{"tag":"auto", "type":"url_test", "outbounds":if reentrant { ["done","held"] } else { ["held","done"] }, "url":url, "interval_seconds":3600}],
            "route":{"final":{"type":"route", "outbound":"auto"}}
        }).to_string()).unwrap();
    let proxy = Proxy::new(config).unwrap();
    let engine = proxy.engine();
    let events = engine
        .subscribe(EventFilter {
            event_types: vec![event_type::POLICY_PROBE_COMPLETED.to_owned()],
            ..Default::default()
        })
        .unwrap();
    let running = proxy.spawn();
    let (a, b) = tokio::join!(request(&direct, false), request(&tunnel, true));
    let snapshot = engine.runtime_snapshot();
    let group = snapshot.plan().target_id("auto").unwrap();
    let held = snapshot.plan().target_id("held").unwrap();
    let done = snapshot.plan().target_id("done").unwrap();
    let route = |id| engine.resolve_target_id(id).unwrap().0;
    let initial_route = route(group);
    let initial_state = snapshot.urltest_state(group).unwrap();
    assert_eq!(initial_route, route(if reentrant { done } else { held }));
    let old = proxy.network_generation();
    // Clones are observation-only: peek never polls or completes the original.
    let calls = global_shared_probes();
    let observe = |tag: &str, generation| -> SharedProbeFuture {
        calls
            .lock()
            .unwrap()
            .iter()
            .find(|(k, _)| k.url == url && k.target_tag == tag && k.egress_generation == generation)
            .unwrap()
            .1
            .future
            .clone()
    };
    let completed = observe("done", old);
    let pending = observe("held", old);
    success(a).await;
    while completed.peek().is_none() {
        tokio::task::yield_now().await;
    }
    let old_ms = completed.peek().unwrap().as_ref().unwrap().latency_ms();
    assert!(pending.peek().is_none());
    assert!(events.try_recv().is_none());
    let new = proxy.notify_network_changed();
    assert!(new > old);
    assert!(Arc::ptr_eq(&snapshot, &engine.runtime_snapshot()));
    // Release the old pending read with actual peer EOF. Queue a fresh round.
    drop(b);
    let ack = engine
        .trigger_urltest_probe("auto", Some("fresh-control"))
        .unwrap();
    assert!(!ack.coalesced);
    let (a, b) = tokio::join!(request(&direct, false), request(&tunnel, true));
    let fresh = observe("held", new);
    let _fresh_direct = observe("done", new);
    // A production fence may cancel or discard the entire old round.
    assert!(pending.peek().is_none_or(Result::is_err));
    // Both fresh requests are still held: intermediate state can only be old.
    let middle = snapshot.urltest_state(group).unwrap();
    // Equality includes all member fields, both timestamps, full selection and
    // latency history. A discarded all-failure round must not stamp new state.
    assert_eq!(middle, initial_state);
    assert_eq!(route(group), initial_route);
    let old_row = middle.members.iter().find(|m| m.member_id == done).unwrap();
    let old_ms_published = old_row.latency_ms == Some(old_ms) && old_row.healthy;
    let selected_old = middle.selected != initial_state.selected;
    let routed_old = route(group) != initial_route;
    let startup = events
        .try_recv()
        .map(|e| serde_json::from_value::<PolicyProbeCompletedPayload>(e.payload).unwrap());
    assert!(
        startup.is_none(),
        "discarded round must publish no completion, including all-failure events"
    );
    let old_event_sample = startup.as_ref().is_some_and(|e| {
        e.trigger == "startup"
            && e.members
                .iter()
                .any(|m| m.target_tag == "done" && m.healthy && m.latency_ms == Some(old_ms))
    });
    let old_event_selection = startup
        .as_ref()
        .is_some_and(|e| e.selected.as_deref() == Some("done"));
    let callbacks = reentrant.then(|| {
        Arc::new(super::reentrant::Callbacks {
            engine: engine.clone(),
            egress: proxy.egress_interface_control(),
            operation: ack.operation_id.clone(),
            order: std::sync::Mutex::new(Vec::new()),
        })
    });
    let mut changed = snapshot.group_selection_binding(group).unwrap().changed();
    if let Some(callbacks) = &callbacks {
        use std::{
            future::Future,
            pin::Pin,
            task::{Context, Waker},
        };
        let waker = Waker::from(callbacks.clone());
        assert!(Pin::new(&mut changed)
            .poll(&mut Context::from_waker(&waker))
            .is_pending());
    }
    // With just one dispatch, tracing-core caches the first caller's thread-local
    // interest. A parallel round without a subscriber could disable this callsite.
    // Keep a second dispatch alive without installing it on any thread.
    let _other_dispatch =
        reentrant.then(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()));
    // This current-thread runtime keeps the real production refresh task under
    // the same dispatcher while its completion log calls back into topology.
    let _trace = callbacks.as_ref().map(|callbacks| {
        tracing::subscriber::set_default(super::reentrant::Trace(callbacks.clone()))
    });
    // Opposite outcome under the new generation identifies fresh state even if ms values coincide.
    drop(a);
    success(b).await;
    let event = loop {
        if let Some(e) = events.try_recv() {
            break e;
        }
        tokio::task::yield_now().await;
    };
    let event: PolicyProbeCompletedPayload = serde_json::from_value(event.payload).unwrap();
    let new_ms = fresh.peek().unwrap().as_ref().unwrap().latency_ms();
    assert_eq!(event.operation_id, ack.operation_id);
    assert_eq!(event.trigger, "manual");
    assert_eq!(event.selected.as_deref(), Some("held"));
    assert_eq!(event.members.len(), 2);
    assert!(event
        .members
        .iter()
        .any(|m| m.target_tag == "held" && m.healthy && m.latency_ms == Some(new_ms)));
    assert!(event
        .members
        .iter()
        .any(|m| m.target_tag == "done" && !m.healthy && m.latency_ms.is_none()));
    let end = snapshot.urltest_state(group).unwrap();
    assert_eq!(end.selected, held);
    assert!(end
        .members
        .iter()
        .any(|m| m.member_id == held && m.healthy && m.latency_ms == Some(new_ms)));
    assert!(end
        .members
        .iter()
        .any(|m| m.member_id == done && !m.healthy && m.latency_ms.is_none()));
    assert_eq!(route(group), route(held));
    assert!(events.try_recv().is_none());
    if let Some(callbacks) = &callbacks {
        assert_eq!(*callbacks.order.lock().unwrap(), ["selection", "tracing"]);
        assert!(proxy.network_generation() >= new + 2);
    }
    running.shutdown().await.unwrap();
    assert!(!(old_ms_published || selected_old || routed_old || old_event_sample || old_event_selection),
            "old_ms={old_ms} new_ms={new_ms} old_member={old_ms_published} old_selected={selected_old} old_route={routed_old} old_event_sample={old_event_sample} old_event_selection={old_event_selection}");
}
