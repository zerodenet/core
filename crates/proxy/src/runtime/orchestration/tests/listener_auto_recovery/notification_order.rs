use super::*;
use crate::runtime::inbound_owners::InboundOwner;
use tokio::net::UdpSocket;
use zero_runtime::component::catalog::supervision::{SupervisionFailure, SupervisionFailureKind};

fn component(owner: &InboundOwner) -> SupervisionFailure {
    SupervisionFailure {
        instance: Some(owner.identity()),
        kind: SupervisionFailureKind::Host,
        isolated: false,
        source: Arc::new(ChannelError::new(
            Stage::Close,
            Reason::Io,
            Impact::Component,
        )),
    }
}

fn exit(owner: &InboundOwner) -> EngineError {
    owner.observer_error(
        std::io::Error::other(InboundOperationError::new(
            InboundOperation::Accept,
            ChannelError::new(Stage::Receive, Reason::Io, Impact::Component),
        ))
        .into(),
    )
}

async fn udp_echo(port: u16, upstream: &UdpSocket) {
    timeout(Duration::from_secs(3), async {
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"ping", ("127.0.0.1", port)).await.unwrap();
        let mut bytes = [0; 16];
        let (n, peer) = upstream.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..n], b"ping");
        upstream.send_to(b"pong", peer).await.unwrap();
        let (n, _) = client.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..n], b"pong");
    })
    .await
    .expect("UDP forwarding");
}

#[tokio::test]
async fn both_notification_orders_and_duplicates_recover_tcp_udp_once_per_generation() {
    let _guard = RECLAIM_TEST_LOCK.lock().await;
    let _policy =
        override_recovery_policy_for_test(Duration::from_millis(10), Duration::from_millis(20), 5);
    let (upstream, server) = spawn_echo_server().await;
    let udp = UdpSocket::bind(("127.0.0.1", upstream)).await.unwrap();
    let a = crate::socket_fixture::tcp_udp();
    let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_a = a.0.local_addr().unwrap().port();
    let port_b = b.local_addr().unwrap().port();
    let mut config = two_direct_tcp_config(port_a, upstream, port_b, upstream);
    config.inbounds[0].udp.enabled = true;
    let proxy = Proxy::new(config).unwrap();
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone());
    drop((a, b));
    let mut state = OrchestrationState::new(&proxy).await.unwrap();
    let sibling = proxy.inbound_owners.owner("entry-b").unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", port_b)).await.unwrap();
    roundtrip_existing(&mut stream, b"before").await;
    roundtrip_new(port_a, b"initial").await;
    udp_echo(port_a, &udp).await;

    for (round, component_first) in [true, false, true].into_iter().enumerate() {
        let old = proxy.inbound_owners.owner("entry-a").unwrap();
        let notify = |is_component| {
            if is_component {
                component_failure(&proxy, component(&old)).unwrap()
            } else {
                listener_failure(&proxy, exit(&old)).unwrap()
            }
        };
        let first = notify(component_first);
        state.inbound_recovery.schedule(&proxy, first);
        let due = state
            .inbound_recovery
            .next_deadline()
            .expect("first event schedules recovery");
        assert!(!old.is_externally_isolated());
        // The last round delivers the exit only after confirmed replacement.
        if round < 2 {
            for event in [!component_first, component_first, !component_first] {
                state.inbound_recovery.schedule(&proxy, notify(event));
                assert_eq!(state.inbound_recovery.next_deadline(), Some(due));
            }
        }
        roundtrip_existing(&mut stream, b"isolated").await;
        tokio::time::sleep_until(due).await;
        assert_eq!(state.inbound_recovery.due_tags(Instant::now()), ["entry-a"]);
        let (result, ()) = tokio::join!(
            state.reconcile_isolated_inbounds(&proxy),
            roundtrip_existing(&mut stream, b"rebuilding")
        );
        result.unwrap();
        let terminal = old.terminal_for_test().expect("confirmed original close");
        assert_eq!(terminal.identity(), old.identity());
        assert!(terminal.joined_tasks() > 0);
        assert!(terminal.closed_io_receipts() > 0);
        let current = proxy.inbound_owners.owner("entry-a").unwrap();
        assert_ne!(current.identity(), old.identity());
        assert!(current.is_ready() && current.is_running());
        for event in [true, false] {
            assert_eq!(notify(event), SourceFailureDisposition::RetiredConfirmed);
        }
        let mut fatal = component(&old);
        fatal.source = Arc::new(ChannelError::new(Stage::Close, Reason::Io, Impact::Host));
        assert!(component_failure(&proxy, fatal).is_err());
        assert!(state.inbound_recovery.next_deadline().is_none());
        assert!(Arc::ptr_eq(
            &sibling,
            &proxy.inbound_owners.owner("entry-b").unwrap()
        ));
        roundtrip_new(port_a, b"recovered").await;
        udp_echo(port_a, &udp).await;
        roundtrip_existing(&mut stream, b"after").await;
        let health = query_health_with_budget_parity(&handle);
        let row = health
            .inbound_listeners
            .iter()
            .find(|row| row.tag == "entry-a")
            .unwrap();
        assert_eq!(
            row.recovery.as_ref().unwrap().recovery_count,
            round as u64 + 1
        );
        assert_eq!(
            row.last_failure.as_ref().unwrap().stage,
            if component_first { "close" } else { "receive" }
        );
    }
    drop(stream);
    // As in the running host, keep original carrier retirement polled while
    // listener observers wait for their last accepted users during shutdown.
    proxy
        .protocols
        .drive_component_supervision(Box::pin(state.finish(&proxy, Ok(()))))
        .await
        .unwrap();
    assert!(sibling.terminal_for_test().is_some());
    server.abort();
}

#[tokio::test]
async fn external_fence_before_or_after_scheduling_keeps_original_fault_until_shutdown() {
    let _guard = RECLAIM_TEST_LOCK.lock().await;
    for early in [true, false] {
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let proxy = Proxy::new(single_direct_tcp_config("entry-a", port, 80)).unwrap();
        drop(socket);
        let mut state = OrchestrationState::new(&proxy).await.unwrap();
        let old = proxy.inbound_owners.owner("entry-a").unwrap();
        let fence = || {
            assert!(proxy.inbound_owners.isolate_source_failure(
                old.identity(),
                Arc::new(ChannelError::new(
                    Stage::Prepare,
                    Reason::Revoked,
                    Impact::Component
                ))
            ))
        };
        if early {
            fence();
        }
        let disposition = component_failure(&proxy, component(&old)).unwrap();
        state.inbound_recovery.schedule(&proxy, disposition);
        assert_eq!(state.inbound_recovery.next_deadline().is_some(), !early);
        if !early {
            fence();
        }
        assert!(old.is_externally_isolated());
        state
            .inbound_recovery
            .schedule(&proxy, listener_failure(&proxy, exit(&old)).unwrap());
        state.reconcile_isolated_inbounds(&proxy).await.unwrap();
        assert!(state.inbound_recovery.next_deadline().is_none());
        assert!(Arc::ptr_eq(
            &old,
            &proxy.inbound_owners.owner("entry-a").unwrap()
        ));
        assert_eq!(proxy.inbound_owners.recovery_count("entry-a"), 0);
        assert!(state.finish(&proxy, Ok(())).await.is_err());
        let terminal = old.terminal_for_test().unwrap();
        assert_eq!(
            terminal.failure().unwrap().stage,
            if early { Stage::Prepare } else { Stage::Close }
        );
    }
}

#[tokio::test]
async fn same_tag_new_port_does_not_inherit_exhausted_recovery_budget() {
    let _guard = RECLAIM_TEST_LOCK.lock().await;
    let _policy =
        override_recovery_policy_for_test(Duration::from_millis(10), Duration::from_millis(20), 1);
    let (upstream, server) = spawn_echo_server().await;
    let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let first_port = first.local_addr().unwrap().port();
    let second_port = second.local_addr().unwrap().port();
    let proxy = Proxy::new(single_direct_tcp_config("entry-a", first_port, upstream)).unwrap();
    drop(first);
    let mut state = OrchestrationState::new(&proxy).await.unwrap();
    let mut reserved = Some(second);
    for port in [first_port, second_port] {
        if port == second_port {
            let previous = proxy.inbound_owners.owner("entry-a").unwrap();
            proxy
                .engine
                .stage_runtime_config(single_direct_tcp_config("entry-a", port, upstream))
                .unwrap();
            drop(reserved.take());
            state.reconcile_reload(&proxy).await;
            assert!(previous.terminal_for_test().is_some());
        }
        roundtrip_new(port, b"before fault").await;
        let owner = proxy.inbound_owners.owner("entry-a").unwrap();
        state.inbound_recovery.schedule(
            &proxy,
            component_failure(&proxy, component(&owner)).unwrap(),
        );
        state.reconcile_isolated_inbounds(&proxy).await.unwrap();
        assert!(owner.terminal_for_test().is_some());
        let next = proxy
            .inbound_owners
            .owner("entry-a")
            .expect("new port has its own retry");
        assert_ne!(owner.identity(), next.identity());
        roundtrip_new(port, b"after recovery").await;
    }
    proxy
        .protocols
        .drive_component_supervision(Box::pin(state.finish(&proxy, Ok(()))))
        .await
        .unwrap();
    server.abort();
}
