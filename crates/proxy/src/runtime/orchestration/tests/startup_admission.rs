//! One run_until invocation, after the real scan and outside the catalog lock.
use crate::runtime::Proxy;
use std::{
    future::Future,
    sync::{
        atomic::{AtomicUsize, Ordering::Relaxed},
        Arc, Mutex,
    },
    task::Poll,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::oneshot,
    time::timeout,
};

mod audit;
use audit::*;
// Gate Pending, poll_accept, acquired, view returned, pool reserve, lookup reserve.
type Counts = Arc<[AtomicUsize; 6]>;
#[derive(Clone, Copy, PartialEq)]
pub(in crate::runtime::orchestration) enum Action {
    Publish,
    Drain,
    CommitError,
    AfterError,
    Stop,
    Revoke,
    SourceStop,
    SourceAndHostStop,
    LateStop,
    LateRevoke,
    BindError,
}
impl Action {
    pub(in crate::runtime::orchestration) fn commit(&self) -> Result<(), String> {
        if matches!(self, Self::CommitError) {
            return Err("cold commit injection".into());
        }
        Ok(())
    }
    pub(in crate::runtime::orchestration) fn after_commit(&self) -> std::io::Result<()> {
        if matches!(self, Self::AfterError) {
            return Err(std::io::Error::other("cold post-commit injection"));
        }
        Ok(())
    }
}
struct Barrier {
    arrived: oneshot::Sender<()>,
    release: oneshot::Receiver<Action>,
    counts: Counts,
    first_only: bool,
}
tokio::task_local! { static CHECKPOINT: Mutex<Option<Barrier>>; }
pub(in crate::runtime::orchestration) fn observe(
    view: &mut zero_platform_tokio::ControlledTcpListener,
) {
    let _ = CHECKPOINT.try_with(|b| {
        if let Some(barrier) = b.lock().unwrap().as_ref() {
            AUDIT.with(|audit| audit.attach(view, &barrier.counts));
        }
    });
}
pub(in crate::runtime::orchestration) async fn after_listener() {
    if CHECKPOINT
        .try_with(|b| b.lock().unwrap().as_ref().is_some_and(|b| b.first_only))
        .unwrap_or(false)
    {
        checkpoint().await;
    }
}
pub(in crate::runtime::orchestration) async fn checkpoint() -> Action {
    let Some(barrier) = CHECKPOINT
        .try_with(|b| b.lock().unwrap().take())
        .ok()
        .flatten()
    else {
        return Action::Publish;
    };
    barrier.arrived.send(()).unwrap();
    barrier.release.await.expect("lost cold startup release")
}
pub(in crate::runtime::orchestration) async fn before_publish() {
    if let Ok(Some((tx, rx))) = AUDIT.try_with(|a| a.barrier.lock().unwrap().take()) {
        tx.send(()).unwrap();
        if rx.await.expect("lost final release") == Action::LateRevoke {
            // No yield between cancellation and publication. The Source cannot
            // have observed the native cancellation yet on this runtime.
            AUDIT.with(|a| a.revoke());
        }
    }
}
pub(in crate::runtime::orchestration) fn published(index: usize) {
    let _ = AUDIT.try_with(|a| a.events[index].fetch_add(1, Relaxed));
}
async fn pending(future: impl Future) {
    tokio::pin!(future);
    std::future::poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}
async fn closed(client: &mut TcpStream) {
    match client.read(&mut [0]).await {
        Ok(0) => (),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            ) =>
        {
            ()
        }
        result => panic!("unexpected early response: {result:?}"),
    }
}
const FIRST: &[u8] = b"\x00cold\xff";
#[tokio::test]
async fn first_connection() {
    timeout(Duration::from_secs(5), exercise(false, Action::Publish))
        .await
        .unwrap();
}
#[tokio::test]
async fn graceful_flows_refund_all_cells() {
    timeout(Duration::from_secs(5), exercise(false, Action::Drain))
        .await
        .unwrap();
}
#[tokio::test]
async fn pair_udp_wins_without_opening_tcp() {
    timeout(Duration::from_secs(5), exercise(true, Action::Publish))
        .await
        .unwrap();
}
#[tokio::test]
async fn public_stop_before_commit() {
    timeout(Duration::from_secs(5), exercise(false, Action::Stop))
        .await
        .unwrap();
}
#[tokio::test]
async fn revoke_original_while_first_connection_is_queued() {
    timeout(Duration::from_secs(5), exercise(false, Action::Revoke))
        .await
        .unwrap();
}
#[tokio::test]
async fn source_and_host_stop_together() {
    timeout(
        Duration::from_secs(5),
        exercise(false, Action::SourceAndHostStop),
    )
    .await
    .unwrap();
}
#[tokio::test]
async fn independent_source_stop() {
    timeout(Duration::from_secs(5), exercise(false, Action::SourceStop))
        .await
        .unwrap();
}
#[tokio::test]
async fn post_commit_stop() {
    timeout(Duration::from_secs(5), exercise(false, Action::LateStop))
        .await
        .unwrap();
}
#[tokio::test]
async fn post_commit_native_revoke() {
    timeout(Duration::from_secs(5), exercise(false, Action::LateRevoke))
        .await
        .unwrap();
}
#[tokio::test]
async fn failure_before_and_after_commit() {
    for action in [Action::BindError, Action::CommitError, Action::AfterError] {
        timeout(Duration::from_secs(5), exercise(false, action))
            .await
            .unwrap();
    }
}
async fn frame(peer: &mut TcpStream, client: &mut TcpStream, data: &[u8], reply: &[u8]) {
    let mut bytes = vec![0; data.len()];
    peer.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, data);
    peer.write_all(reply).await.unwrap();
    bytes.resize(reply.len(), 0);
    client.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, reply);
}
async fn exercise(pair: bool, action: Action) {
    let (tcp, udp) = crate::socket_fixture::tcp_udp();
    tcp.set_nonblocking(true).unwrap();
    udp.set_nonblocking(true).unwrap();
    let target = TcpListener::from_std(tcp).unwrap();
    let udp_target = UdpSocket::from_std(udp).unwrap();
    // Only the paired listener requires a shared numeric TCP/UDP port.
    let reserved = pair.then(crate::socket_fixture::tcp_udp);
    let port = reserved
        .as_ref()
        .map_or(0, |(tcp, _)| tcp.local_addr().unwrap().port());
    let mut inbound = serde_json::json!({"tag":"first","listen":{"address":"127.0.0.1","port":port},
        "protocol":{"type":"direct","target":"127.0.0.1","port":target.local_addr().unwrap().port()}});
    if !pair {
        inbound["udp"] = serde_json::json!({"enabled":false});
    }
    let mut inbounds = vec![inbound];
    let multi = matches!(
        action,
        Action::LateStop | Action::LateRevoke | Action::AfterError | Action::SourceStop
    );
    if multi {
        let mut other = inbounds[0].clone();
        other["tag"] = "second".into();
        other["listen"]["address"] = "::1".into();
        inbounds.push(other);
    }
    if action == Action::BindError {
        let mut occupied = inbounds[0].clone();
        occupied["tag"] = "second".into();
        occupied["listen"]["port"] = target.local_addr().unwrap().port().into();
        inbounds.push(occupied);
    }
    let proxy = Proxy::new(
        zero_config::RuntimeConfig::parse(
            &serde_json::json!({"inbounds":inbounds,"route":{"final":{"type":"direct"}},
                "runtime":{"carrier_max_total_originals":16,"component_total_max_tasks":16,"inbound_max_accepted_sockets":3}})
                .to_string(),
        )
        .unwrap(),
    )
    .unwrap();
    let (arrived, at_scan) = oneshot::channel();
    let (publish, release) = oneshot::channel();
    let (stop, shutdown) = oneshot::channel();
    let run = proxy.clone();
    let counts: Counts = Default::default();
    let roots = proxy.host.original_budgets();
    let baseline = usage(&roots);
    let (tx, committed) = oneshot::channel();
    let (resume, rx) = oneshot::channel();
    let success = matches!(action, Action::Publish | Action::Drain);
    let late = success || matches!(action, Action::LateStop | Action::LateRevoke);
    let audit = Arc::new(Audit::new(late.then_some((tx, rx))));
    let driver = tokio::spawn(AUDIT.scope(
        audit.clone(),
        CHECKPOINT.scope(
            Mutex::new(Some(Barrier {
                arrived,
                release,
                counts: counts.clone(),
                first_only: action == Action::BindError,
            })),
            async move {
                drop(reserved);
                run.run_until(async { shutdown.await.unwrap() }).await
            },
        ),
    ));
    if at_scan.await.is_err() {
        panic!("startup exited before the barrier: {:?}", driver.await);
    }
    let owner = proxy.inbound_owners.owner("first").unwrap();
    let second = proxy.inbound_owners.owner("second");
    assert_eq!(second.is_some(), multi);
    assert_eq!(
        proxy.inbound_owners.identities().len(),
        1 + usize::from(multi)
    );
    let scope = owner
        .task_access()
        .peer_registrar()
        .retirement_observation()
        .unwrap();
    assert!(!scope.is_drained());
    assert!(owner.is_ready() && owner.is_running());
    let config = proxy.engine().config();
    let catalog = proxy.host.components();
    let plan = catalog.prepared_candidate(&config).unwrap().unwrap();
    assert!(catalog.current(&config).is_none());
    assert!(proxy
        .engine()
        .runtime_snapshot()
        .configuration_publication()
        .is_committed());
    let mut ready = proxy.orchestration_readiness();
    assert!(!*ready.borrow());
    let address = *owner.original_listener_address.get().unwrap();
    let mut client = TcpStream::connect(address).await.unwrap();
    let local = client.local_addr().unwrap();
    client.write_all(FIRST).await.unwrap();
    let pause = owner
        .pause_acquisition_if_idle(tokio::time::Instant::now() + Duration::from_secs(2))
        .await
        .unwrap()
        .unwrap();
    let before = counts[0].load(Relaxed);
    assert!(before > 0);
    drop(pause);
    while counts[0].load(Relaxed) == before {
        tokio::task::yield_now().await;
    }
    assert!(owner.accepted_join_for_test().is_none());
    if pair {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp.send_to(b"early", address).await.unwrap();
        assert!(owner.wait_accepted_join_for_test().await.result().is_ok());
        pending(udp_target.recv_from(&mut [0; 16])).await;
    }
    let prior = owner.accepted_join_for_test().map(|join| join.id());
    let direct = plan.direct(None).unwrap();
    let carrier = direct.original_carrier_owner(0).unwrap();
    assert!(carrier
        .observe()
        .unwrap()
        .slots()
        .iter()
        .all(|s| !s.physical_view_live()));
    assert_eq!(counts[1].load(Relaxed), 0);
    assert_eq!(counts[2].load(Relaxed), 0);
    pending(client.read(&mut [0])).await;
    pending(target.accept()).await;
    audit.check(0);
    let bound = usage(&roots);
    assert_eq!(roots.carrier.snapshot().limit.get(), 16);
    assert_eq!(roots.component_tasks.usage().limit, 16);
    assert_eq!(baseline, (0, 0));
    assert!(bound.0 > baseline.0 && bound.1 > baseline.1);
    audit.queued(pair);
    let mut release = Some(publish);
    if late {
        assert!(release.take().unwrap().send(action).is_ok());
        committed.await.unwrap();
        assert!(Arc::ptr_eq(&plan, &catalog.current(&config).unwrap()));
        assert!(!*ready.borrow());
        audit.check(0);
        audit.queued(pair);
        pending(target.accept()).await;
    }
    if success {
        assert!(resume.send(action).is_ok());
        ready.wait_for(|open| *open).await.unwrap();
        audit.check(1);
        let current = catalog.current(&config).unwrap();
        assert!(Arc::ptr_eq(&plan, &current));
        assert!(Arc::ptr_eq(&direct, &current.direct(None).unwrap()));
        assert!(Arc::ptr_eq(
            &owner,
            &proxy.inbound_owners.owner("first").unwrap()
        ));
        let (mut peer, _) = target.accept().await.unwrap();
        frame(&mut peer, &mut client, FIRST, b"reply-1").await;
        audit.live();
        let live = usage(&roots);
        assert!(live.0 > bound.0 && live.1 > bound.1);
        client.write_all(b"second").await.unwrap();
        frame(&mut peer, &mut client, b"second", b"reply-2").await;
        assert_eq!(
            (client.local_addr().unwrap(), client.peer_addr().unwrap()),
            (local, address)
        );
        assert_eq!(counts[2].load(Relaxed), 1);
        pending(target.accept()).await;
        let outbound = carrier
            .observe()
            .unwrap()
            .slots()
            .iter()
            .find(|s| s.physical_view_live())
            .unwrap()
            .original()
            .clone();
        client.shutdown().await.unwrap();
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        peer.shutdown().await.unwrap();
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        while owner.accepted_closed_for_test().is_none() {
            tokio::task::yield_now().await;
        }
        let (claim, closed) = owner.accepted_closed_for_test().unwrap();
        assert!(closed.matches(&claim));
        let joined = owner.accepted_join_for_test().unwrap();
        assert_ne!(Some(joined.id()), prior);
        assert!(joined.registration_released() && joined.result().is_ok());
        let receipt = outbound.closed().unwrap();
        assert!(outbound.matches_closed(&receipt) && receipt.had_native_acquisition());
        let mut next = TcpStream::connect(address).await.unwrap();
        next.write_all(b"new").await.unwrap();
        let (mut other, _) = target.accept().await.unwrap();
        frame(&mut other, &mut next, b"new", b"live").await;
        assert_eq!(counts[2].load(Relaxed), 2);
        if action == Action::Drain {
            next.shutdown().await.unwrap();
            assert_eq!(other.read(&mut [0]).await.unwrap(), 0);
            other.shutdown().await.unwrap();
            assert_eq!(next.read(&mut [0]).await.unwrap(), 0);
            loop {
                let (second, receipt) = owner.accepted_closed_for_test().unwrap();
                if second.id() != claim.id() {
                    assert!(receipt.matches(&second));
                    break;
                }
                tokio::task::yield_now().await;
            }
        }
        stop.send(()).unwrap();
        driver.await.unwrap().unwrap();
    } else {
        if matches!(action, Action::SourceStop | Action::SourceAndHostStop) {
            owner.request_stop();
            assert!(owner.task_access().cancellation().is_cancelled());
        }
        if action == Action::Revoke {
            audit.revoke();
        }
        let mut stop = Some(stop);
        if matches!(
            action,
            Action::Stop | Action::LateStop | Action::SourceAndHostStop
        ) {
            stop.take().unwrap().send(()).unwrap();
            while !proxy.host.apply().is_closing() {
                tokio::task::yield_now().await;
            }
        }
        if matches!(action, Action::Revoke | Action::SourceStop) {
            while {
                let (id, exits) = owner.original_task_exits_for_test();
                !exits.contains(&id)
            } {
                tokio::task::yield_now().await;
            }
            assert_eq!(counts[3].load(Relaxed), 1);
            assert!(!owner.is_running());
            if let Some(second) = &second {
                assert!(second.is_running());
            }
            assert!(!proxy.host.apply().is_closing());
        }
        if let Some(release) = release {
            assert!(release.send(action).is_ok());
        } else {
            assert!(resume.send(action).is_ok());
        }
        // Even a broken startup must be joined. Stop only AFTER a false publication.
        while !driver.is_finished() && audit.events[1].load(Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
        if audit.events[1].load(Relaxed) != 0 {
            if let Some(stop) = stop {
                let _ = stop.send(());
            }
        }
        let result = driver.await.unwrap();
        audit.check(0);
        match action {
            Action::Stop | Action::LateStop | Action::SourceAndHostStop => result.unwrap(),
            Action::SourceStop | Action::Revoke | Action::LateRevoke => assert!(result.is_err()),
            Action::BindError => assert!(format!("{result:?}").contains("AddrInUse"), "{result:?}"),
            Action::CommitError => assert!(result
                .unwrap_err()
                .to_string()
                .contains("cold commit injection")),
            Action::AfterError => assert!(result
                .unwrap_err()
                .to_string()
                .contains("cold post-commit injection")),
            Action::Publish | Action::Drain => unreachable!(),
        }
        closed(&mut client).await;
        assert!(!*ready.borrow());
        assert_eq!(counts[1].load(Relaxed), 0);
        assert!(owner.accepted_closed_for_test().is_none());
        assert!(owner.accepted_join_for_test().is_none());
    }
    pending(target.accept()).await;
    pending(udp_target.recv_from(&mut [0; 16])).await;
    let terminal = owner.terminal().unwrap();
    assert!(scope.is_drained());
    assert_eq!(terminal.identity(), owner.identity());
    assert!(terminal.closed_io_receipts() > 0);
    let (id, exits) = owner.original_task_exits_for_test();
    assert!(exits.contains(&id));
    assert!(proxy.inbound_owners.owner("first").is_none());
    assert!(proxy.inbound_owners.identities().is_empty());
    if let Some(second) = second {
        let (id, exits) = second.original_task_exits_for_test();
        assert!(exits.contains(&id));
        assert_eq!(second.terminal().unwrap().identity(), second.identity());
    }
    audit.check(usize::from(success));
    assert_eq!(usage(&roots), baseline);
    if action == Action::AfterError {
        // Same tag and port, different Host. Only a fresh payload may arrive.
        let mut restart = (*config).clone();
        restart.inbounds[0].listen.port = address.port();
        let replacement = Proxy::new(restart).unwrap();
        let fresh_roots = replacement.host.original_budgets();
        let fresh_baseline = usage(&fresh_roots);
        let mut ready = replacement.orchestration_readiness();
        let run = replacement.clone();
        let (stop, shutdown) = oneshot::channel();
        let driver =
            tokio::spawn(async move { run.run_until(async { shutdown.await.unwrap() }).await });
        ready.wait_for(|open| *open).await.unwrap();
        let fresh = replacement.inbound_owners.owner("first").unwrap();
        assert!(!Arc::ptr_eq(&owner, &fresh));
        let mut new = TcpStream::connect(address).await.unwrap();
        new.write_all(b"fresh").await.unwrap();
        let (mut peer, _) = target.accept().await.unwrap();
        frame(&mut peer, &mut new, b"fresh", b"reply").await;
        assert_eq!(counts[1].load(Relaxed), 0);
        stop.send(()).unwrap();
        driver.await.unwrap().unwrap();
        assert!(fresh.terminal().is_some());
        assert!(replacement.inbound_owners.identities().is_empty());
        assert_eq!(usage(&fresh_roots), fresh_baseline);
        pending(target.accept()).await;
    }
    // A stopped live relay may retain a real failure receipt. This is not
    // an idle lookup reservation. Match it to the original joined task.
    let failures = terminal.client_failures().count();
    eprintln!("terminal failures={failures}");
    if failures != 0 {
        assert!(action == Action::Publish);
        assert_eq!(failures, 1);
        let joined = terminal.client_failure().unwrap();
        let fault = terminal.client_failures().next().unwrap();
        assert!(
            fault.matches_joined(&joined)
                && fault.result().is_err()
                && joined.registration_released()
        );
    }
    // Release the test-only last accepted claim only after checking receipts.
    drop(owner);
    audit.retired(failures);
}
