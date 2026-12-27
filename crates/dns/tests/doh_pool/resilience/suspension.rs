//! Real TLS/H2 suspension windows: a held one-shot and a borrowed cache hit.
use super::*;

const TAG: &str = "selected-outbound";

async fn exchange(
    resolver: &DohDnsResolver,
    detour: &dyn crate::DnsOutboundConnector,
    name: &str,
    millis: u64,
) -> io::Result<Vec<u8>> {
    let bytes = crate::message::build_query(name, crate::message::TYPE_A).unwrap();
    crate::backends::ATTEMPT_DEADLINE
        .scope(
            Instant::now() + Duration::from_millis(millis),
            resolver.exchange(&bytes, Some(TAG), Some(detour)),
        )
        .await
}

async fn settled(server: &TlsDohServer, resolver: &DohDnsResolver, expected: usize) {
    resolver
        .owner
        .shutdown(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    assert!(resolver.owner.drained());
    let witness = resolver.owner.test_witness();
    assert_eq!(witness.active_leases, 0);
    assert_eq!(witness.registered_driver_tasks, 0);
    server.wait_active_connections(0).await;
    assert_eq!(*server.conn_requests.lock().unwrap(), vec![1; expected]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exclusive_slot_deadline_does_not_release_owner_or_strand_the_next_waiter() {
    enum Action {
        Cancel,
        ChangeNetwork,
        Close,
    }
    for action in [Action::Cancel, Action::ChangeNetwork, Action::Close] {
        let server = TlsDohServer::start(FaultInjection::StallFirstConn, [203, 0, 113, 53]).await;
        let control = EgressInterfaceControl::default();
        let resolver = server.tls_resolver(control.clone());
        let detour = RecordingUnboundDetour::default();
        let mut first = Box::pin(exchange(&resolver, &detour, "held.test", 3000));
        tokio::select! {
            result = &mut first => panic!("held exchange completed: {result:?}"),
            _ = async {
                while server.conn_request_count(0) == 0 {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            } => {}
        }
        let short = exchange(&resolver, &detour, "short.test", 100).await;
        assert_eq!(short.unwrap_err().kind(), io::ErrorKind::TimedOut);
        let mut next = Box::pin(exchange(&resolver, &detour, "next.test", 1900));
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(next.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        let witness = resolver.owner.test_witness();
        assert_eq!(
            (witness.active_leases, witness.registered_driver_tasks),
            (1, 1)
        );
        assert_eq!(server.accepted.load(Ordering::Acquire), 1);
        let expected = match action {
            Action::Cancel => {
                drop(first);
                next.await.unwrap();
                2
            }
            Action::ChangeNetwork => {
                control.invalidate_network();
                assert_eq!(next.await.unwrap_err().kind(), io::ErrorKind::Interrupted);
                assert!(first.await.is_err());
                exchange(&resolver, &detour, "fresh.test", 1900)
                    .await
                    .unwrap();
                2
            }
            Action::Close => {
                resolver.owner.retire();
                assert!(next.await.is_err());
                assert!(first.await.is_err());
                1
            }
        };
        assert_eq!(*detour.outbounds.lock().unwrap(), vec![TAG; expected]);
        settled(&server, &resolver, expected).await;
    }
}

#[derive(Debug, Default)]
struct Gate {
    checks: AtomicUsize,
    entered: Notify,
    resume: std::sync::Condvar,
    open: Mutex<bool>,
}

impl DnsCarrierBinding for Gate {
    fn check_current(&self) -> io::Result<()> {
        // Arm only after warmup. The scan checks reuse, then ready() checks
        // the very same binding with the request lease already held.
        if self
            .checks
            .try_update(Ordering::AcqRel, Ordering::Acquire, |left| {
                left.checked_sub(1)
            })
            == Ok(1)
        {
            self.entered.notify_one();
            let (open, _) = self
                .resume
                .wait_timeout_while(self.open.lock().unwrap(), Duration::from_secs(5), |open| {
                    !*open
                })
                .unwrap();
            assert!(*open, "driver did not exit while the cache hit was paused");
        }
        Ok(())
    }
    fn revoked(&self) -> crate::DnsBindingRevokedFuture<'_> {
        Box::pin(std::future::pending())
    }
}

#[derive(Debug, Default)]
struct GatedDetour {
    wire: RecordingUnboundDetour,
    gate: Arc<Gate>,
}

impl crate::DnsOutboundConnector for GatedDetour {
    fn connect(&self, tag: String, addr: SocketAddr) -> crate::DnsOutboundConnectFuture {
        self.wire.connect(tag, addr)
    }

    fn connect_carrier_with_context(
        &self,
        tag: String,
        addr: SocketAddr,
        _: crate::DnsConnectContext,
    ) -> crate::DnsOutboundCarrierFuture {
        let connection = self.connect(tag, addr);
        let binding = self.gate.clone();
        Box::pin(async move {
            Ok(crate::DnsOutboundCarrier {
                stream: connection.await?,
                binding: Some(binding),
            })
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn driver_exits_after_cache_hit_before_send_rebuilds_only_on_selected_detour() {
    for fault in [
        FaultInjection::CloseIdleAfterFirst,
        FaultInjection::GoAwayAfterFirst,
        FaultInjection::ResetAfterFirst,
    ] {
        let server = TlsDohServer::start(fault, [203, 0, 113, 53]).await;
        let resolver = server.tls_resolver(EgressInterfaceControl::default());
        let detour = Arc::new(GatedDetour::default());
        exchange(&resolver, &*detour, "warm.test", 3000)
            .await
            .unwrap();
        detour.gate.checks.store(2, Ordering::Release);
        let hit = tokio::spawn({
            let resolver = resolver.clone();
            let detour = detour.clone();
            async move { exchange(&resolver, &*detour, "hit.test", 4000).await }
        });
        tokio::time::timeout(Duration::from_secs(2), detour.gate.entered.notified())
            .await
            .unwrap();
        let before = resolver.owner.test_witness();
        assert_eq!(
            (before.active_leases, before.registered_driver_tasks),
            (1, 1)
        );
        server.trigger_fault.notify_one();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                resolver.owner.reap_exited_for_test();
                let witness = resolver.owner.test_witness();
                assert_eq!(witness.active_leases, 1);
                if witness.registered_driver_tasks == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();
        *detour.gate.open.lock().unwrap() = true;
        detour.gate.resume.notify_one();
        hit.await.unwrap().unwrap();
        assert_eq!(*detour.wire.outbounds.lock().unwrap(), vec![TAG; 2]);
        settled(&server, &resolver, 2).await;
    }
}
