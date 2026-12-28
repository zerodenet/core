//! A stalled real close cannot turn a sibling's dial into its cleanup waiter.
use super::{loopback::*, *};
use std::{future::Future, task::Poll, time::Duration};
use tokio::{net::TcpStream, time::timeout};

async fn exchange(loan: &mut StreamLoan, peer: &mut TcpStream) {
    loan.io.write_all(b"ping").await.unwrap();
    let mut bytes = [0; 4];
    peer.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, *b"ping");
    peer.write_all(b"pong").await.unwrap();
    loan.io.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, *b"pong");
}
async fn full(f: &Loopback) {
    let rejected = f
        .role
        .connect_carrier(f.request(), f.service())
        .await
        .err()
        .unwrap();
    assert_eq!(rejected.reason, Reason::Capacity);
    assert_eq!(f.totals.snapshot().charged, f.role.limit.get());
    assert_eq!(f.owner.retained(), f.role.limit.get());
}

#[tokio::test]
async fn deferred_business_ack_does_not_stall_live_or_new_service_sockets() {
    timeout(Duration::from_secs(8), async {
        let f = Loopback::new(3, 1).await;
        let mut caller =
            TaskScope::suspended_hosted(tokio::runtime::Handle::current(), NonZeroUsize::new(1));
        caller.enable_registration().unwrap();
        let (send, receive) = tokio::sync::oneshot::channel::<BoxStream>();
        let (_, witness) = caller
            .registrar()
            .spawn_tracked(
                zero_platform_tokio::contract::lifecycle::TaskClass::Critical,
                async move {
                    let mut io = receive.await.unwrap();
                    io.write_all(b"b").await.unwrap();
                    drop(io);
                    Ok(())
                },
            )
            .unwrap();
        let facts = facts(&f.role.endpoint);
        let demand = Arc::new(Demand(CancellationToken::new(), None));
        let binding = f.transport.binding().clone();
        let root = Arc::new(Root {
            bound: f.owner.registration().bound().unwrap(),
            host: f.host.clone(),
            peer: f.listener.local_addr().unwrap(),
            native_connect_timeout: None,
            binding: binding.clone(),
            egress: f.egress.clone(),
            caller: witness.clone(),
            demand: demand.clone(),
            facts: facts.clone(),
        });
        let io = f
            .role
            .connect(
                f.request(),
                OpenContext {
                    identity: RequestIdentity::Business(facts),
                    deadline: None,
                    cancel: demand.0.clone(),
                    upstream: UpstreamTransport::new(binding, root),
                    observer: None,
                },
            )
            .await
            .unwrap()
            .io;
        let (mut business_peer, _) = f.listener.accept().await.unwrap();
        let old = f.role.transfers.lock().snapshot()[0].clone();
        let (mut sibling, mut peer) = f.open().await;
        send.send(io)
            .unwrap_or_else(|_| panic!("Business caller must own its IO"));
        let receipt = caller.next_receipt().await.unwrap();
        assert!(receipt.result().is_ok());
        let mut bytes = [0];
        business_peer.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, *b"b");
        let native = old.adoption.retire_native(deadline()).await.unwrap();
        assert!(native.closed().unwrap().matches(&old.adoption));
        assert!(native.closed().unwrap().had_native_acquisition());
        assert_eq!(business_peer.read(&mut bytes).await.unwrap(), 0);
        assert!(old
            .adoption
            .users_closed()
            .unwrap()
            .matches_caller(&witness));
        let deferred = caller.defer_callbacks();
        caller.acknowledge(&receipt).unwrap();
        let mut retirement = Box::pin(old.adoption.retire(deadline()));
        std::future::poll_fn(|cx| {
            assert!(retirement.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert!(!old.adoption.is_retired());
        assert_eq!(f.role.transfers.lock().counts(), [0, 1, 0, 1]);
        assert_eq!(f.stream_sample().phases, Some([0, 1, 0, 1]));
        let (new, remote) = timeout(Duration::from_secs(1), async {
            let (pair, ()) = tokio::join!(
                async {
                    let (mut fresh, mut socket) = f.open().await;
                    exchange(&mut fresh, &mut socket).await;
                    full(&f).await;
                    (fresh, socket)
                },
                async {
                    for _ in 0..8 {
                        exchange(&mut sibling, &mut peer).await;
                    }
                }
            );
            pair
        })
        .await
        .expect("a dial with credit must never wait on a different registration");
        assert!(!witness.try_joined().unwrap().registration_released());
        drop(deferred);
        assert!(retirement.await.unwrap().is_complete());
        assert!(witness
            .wait_registration_released()
            .await
            .registration_released());
        assert!(old.adoption.is_retired());
        let after_ack = f.stream_sample();
        assert_eq!(after_ack.caller_ack.iter().sum::<u64>(), 1);
        assert_eq!(after_ack.current, 2);
        let (mut replacement, mut next) = f.open().await;
        for _ in 0..3 {
            old.refresh();
            assert!(old.adoption.try_retire().unwrap().is_complete());
        }
        assert_eq!(f.role.transfers.lock().counts(), [0, 3, 0, 0]);
        assert_eq!(f.stream_sample().phases, Some([0, 3, 0, 0]));
        full(&f).await;
        exchange(&mut replacement, &mut next).await;
        close(replacement, next).await;
        close(new, remote).await;
        close(sibling, peer).await;
        assert_eq!(f.role.transfers.lock().len(), 0);
        caller.begin_shutdown();
        assert!(caller.is_drained());
        f.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn held_service_view_blocks_retirement_not_its_sibling_and_stop_old_fences_reuse() {
    timeout(Duration::from_secs(8), async {
        let mut f = Loopback::new(2, 7).await;
        let (held, mut peer) = f.open().await;
        let old = f.role.transfers.lock().snapshot()[0].clone();
        let original = f.owner.registration().observe().unwrap().slots()[0]
            .original()
            .clone();
        held.owner.cancel(CloseReason::Shutdown);
        let mut closing = Box::pin(old.adoption.retire_native(deadline()));
        std::future::poll_fn(|cx| {
            assert!(closing.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert!(original.closed().is_none() && old.adoption.users_closed().is_none());
        let (mut loan, mut socket) = timeout(Duration::from_secs(1), f.open()).await.unwrap();
        exchange(&mut loan, &mut socket).await;
        full(&f).await;
        drop(closing);
        assert_eq!(f.role.transfers.lock().counts(), [0, 1, 1, 0]);
        assert_eq!(f.stream_sample().phases, Some([0, 1, 1, 0]));
        assert!(!f
            .owner
            .shutdown(Instant::now() + Duration::from_millis(10))
            .await
            .unwrap()
            .is_complete());
        assert!(f.owner.registration().closed().is_none());
        assert_eq!(f.owner.retained(), 2);
        drop(held.io);
        let mut controller = held.owner;
        assert!(controller.close(deadline()).await.unwrap().is_complete());
        assert!(controller.closed().unwrap().matches(&controller));
        assert!(original.matches_closed(&original.closed().unwrap()));
        assert!(old.adoption.users_closed().unwrap().matches(&old.adoption));
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        close(loan, socket).await;
        assert!(f.owner.shutdown(deadline()).await.unwrap().is_complete());
        assert!(f
            .owner
            .registration()
            .closed()
            .unwrap()
            .matches(&f.owner.registration()));
        assert_eq!(
            f.role.reserve_transfer(None).err().unwrap().reason,
            Reason::Revoked
        );
        let newer = Loopback::new(1, 8).await;
        let (mut live, mut native) = newer.open().await;
        old.refresh();
        assert!(!newer.owner.registration().matches_adoption(&old.adoption));
        full(&newer).await;
        exchange(&mut live, &mut native).await;
        close(live, native).await;
        newer.shutdown().await;
        f.shutdown().await;
    })
    .await
    .unwrap();
}
