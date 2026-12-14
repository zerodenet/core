use super::*;
#[tokio::test]
async fn system_answer_requires_the_actual_blocking_child_join_in_the_same_scope() {
    let mut scope = TaskScope::new(Handle::current(), NonZeroUsize::new(2).unwrap());
    let tasks = OwnedDnsQueryTasks::new_critical(&scope.registrar(), NonZeroUsize::new(1).unwrap());
    let actual = tasks.clone();
    let (completed, mut answer) = oneshot::channel();
    tasks
        .spawn(
            async move {
                let result = actual
                    .lookup_system(
                        "127.0.0.1".into(),
                        OwnedDnsQueryTasks::current_witness().unwrap(),
                        CancellationToken::new(),
                        Instant::now() + Duration::from_secs(2),
                    )
                    .await;
                let _ = completed.send(result);
            },
            CancellationToken::new(),
        )
        .unwrap();
    let mut joined = Vec::new();
    let lookup = loop {
        tokio::select! {biased;
            result = &mut answer => break result.unwrap().unwrap(),
            exit = scope.next_exit() => joined.push(exit.unwrap().id),
        }
    };
    assert!(lookup
        .result
        .unwrap()
        .contains(&zero_traits::IpAddress::V4([127, 0, 0, 1])));
    assert!(
        joined.contains(&lookup.joined.id()),
        "the actual blocking child, not just the result sender, was joined"
    );
    assert!(lookup.joined.result().is_ok());
    assert!(
        tasks
            .observe()
            .iter()
            .all(|record| record.original.is_none() && record.metadata.is_none()),
        "OS resolver task completion is not a fabricated native socket receipt"
    );
    let (closed, report) = tokio::join!(
        tasks.close(Instant::now() + Duration::from_secs(2)),
        scope.shutdown(Instant::now() + Duration::from_secs(2))
    );
    closed.unwrap();
    assert!(report.is_complete());
}

struct TestSystemFinalizer {
    tasks: OwnedDnsQueryTasks,
    cleanup_budget: Duration,
}

impl crate::native::NativeDnsProvider for TestSystemFinalizer {
    fn tasks(&self) -> OwnedDnsQueryTasks {
        self.tasks.clone()
    }
    fn query_native_retirement_complete(&self, _caller: &TaskJoinWitness) -> bool {
        true
    }
    fn finish_query(
        &self,
        caller: TaskJoinWitness,
    ) -> zero_platform_tokio::contract::BoxFuture<'_, io::Result<()>> {
        let tasks = self.tasks.clone();
        let budget = self.cleanup_budget;
        Box::pin(async move {
            tasks
                .close_descendants(&caller, Instant::now() + budget)
                .await
        })
    }
    fn stream(
        &self,
        _peer: std::net::SocketAddr,
        _caller: TaskJoinWitness,
        _cancel: CancellationToken,
        _end: Instant,
    ) -> zero_platform_tokio::contract::BoxFuture<
        '_,
        io::Result<zero_platform_tokio::controlled_carrier::loan::StreamLoan>,
    > {
        Box::pin(async { Err(io::Error::new(io::ErrorKind::Unsupported, "test stub")) })
    }
    fn datagram(
        &self,
        _peer: std::net::SocketAddr,
        _caller: TaskJoinWitness,
        _cancel: CancellationToken,
        _end: Instant,
    ) -> zero_platform_tokio::contract::BoxFuture<
        '_,
        io::Result<zero_platform_tokio::controlled_carrier::loan::DatagramLoan>,
    > {
        Box::pin(async { Err(io::Error::new(io::ErrorKind::Unsupported, "test stub")) })
    }
}

#[tokio::test]
async fn blocking_system_lookup_cleanup_deadline_preserves_owner_and_recovers_after_actual_child_ack(
) {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream, ToSocketAddrs};

    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut release = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut reader, _) = listener.accept().unwrap();

        let one = NonZeroUsize::new(1).unwrap();
        let mut scope = TaskScope::suspended_hosted(Handle::current(), NonZeroUsize::new(4));
        scope.enable_registration().unwrap();
        let budget = OwnedDnsQueryBudget::with_limits(NonZeroUsize::new(2).unwrap(), one, one);
        let tasks = OwnedDnsQueryTasks::new_critical_with_budget(&scope.registrar(), one, budget);
        let provider: Arc<dyn crate::native::NativeDnsProvider> = Arc::new(TestSystemFinalizer {
            tasks: tasks.clone(),
            cleanup_budget: Duration::from_millis(60),
        });
        tasks.bind_finalizer(Arc::downgrade(&provider)).unwrap();

        let (entered_tx, entered_rx) = oneshot::channel();
        let (lookup_tx, lookup_rx) = oneshot::channel();
        let (os_done_tx, os_done_rx) = oneshot::channel();
        let worker_tasks = tasks.clone();
        tasks
            .spawn(
                async move {
                    let result = worker_tasks
                        .lookup_system_with(
                            OwnedDnsQueryTasks::current_witness().unwrap(),
                            CancellationToken::new(),
                            Instant::now() + Duration::from_millis(40),
                            move || {
                                entered_tx.send(()).unwrap();
                                reader.read_exact(&mut [0])?;
                                let resolved = ("127.0.0.1", 0)
                                    .to_socket_addrs()?
                                    .map(|_| zero_traits::IpAddress::V4([127, 0, 0, 1]))
                                    .collect();
                                let _ = os_done_tx.send(());
                                Ok(resolved)
                            },
                        )
                        .await;
                    let _ = lookup_tx.send(result);
                },
                CancellationToken::new(),
            )
            .unwrap();

        entered_rx.await.unwrap();
        // 1. Request deadline expires while the blocking OS child is still suspended.
        let lookup_err = lookup_rx
            .await
            .unwrap()
            .err()
            .expect("request must time out");
        assert_eq!(lookup_err.kind(), io::ErrorKind::TimedOut);

        // 2. Cleanup deadline (60ms) also expires while OS child stays suspended;
        //    the Query worker must finish Ok(()) instead of poisoning first_failure.
        let query_receipt = scope.next_receipt().await.unwrap();
        assert!(
            query_receipt.result().is_ok(),
            "pending blocking descendant observation must not turn into a critical worker fault"
        );
        scope.acknowledge(&query_receipt).unwrap();
        tasks.reap();

        assert!(
            tasks.retained_faults().is_none(),
            "shared DNS owner must not record a permanent fault for a still-running OS child"
        );
        assert!(
            tasks.ensure_open().is_ok(),
            "DNS owner must remain open for subsequent requests"
        );

        // 3. The blocking child itself remains strongly owned, unjoined, and bounded.
        let live = tasks.observe();
        assert_eq!(live.len(), 1);
        let blocking_witness = live[0].task.clone();
        assert!(!blocking_witness.is_joined());

        // Bounded capacity prevents unbounded pending accumulation while OS child is stuck.
        let (cap_tx, cap_rx) = oneshot::channel();
        let cap_tasks = tasks.clone();
        tasks
            .spawn(
                async move {
                    let result = cap_tasks
                        .lookup_system(
                            "127.0.0.1".into(),
                            OwnedDnsQueryTasks::current_witness().unwrap(),
                            CancellationToken::new(),
                            Instant::now() + Duration::from_secs(1),
                        )
                        .await;
                    let _ = cap_tx.send(result);
                },
                CancellationToken::new(),
            )
            .unwrap();
        let cap_err = cap_rx
            .await
            .unwrap()
            .err()
            .expect("blocking capacity saturated");
        assert_eq!(cap_err.kind(), io::ErrorKind::WouldBlock);
        let cap_query_receipt = scope.next_receipt().await.unwrap();
        assert!(cap_query_receipt.result().is_ok());
        scope.acknowledge(&cap_query_receipt).unwrap();

        // 4. Explicitly release the blocking OS child and verify real join + ACK recovery.
        release.write_all(&[1]).unwrap();
        os_done_rx.await.unwrap();
        let blocking_receipt = scope.next_receipt().await.unwrap();
        assert!(blocking_witness.matches_joined(blocking_receipt.joined()));
        assert!(blocking_receipt.result().is_ok());
        scope.acknowledge(&blocking_receipt).unwrap();
        assert!(blocking_receipt.joined().registration_released());
        tasks.reap();
        assert!(tasks.observe().is_empty());

        // 5. Healthy subsequent system lookup now succeeds on the exact same owner without restart.
        let (fresh_tx, mut fresh_rx) = oneshot::channel();
        let fresh_tasks = tasks.clone();
        tasks
            .spawn(
                async move {
                    let result = fresh_tasks
                        .lookup_system(
                            "127.0.0.1".into(),
                            OwnedDnsQueryTasks::current_witness().unwrap(),
                            CancellationToken::new(),
                            Instant::now() + Duration::from_secs(2),
                        )
                        .await;
                    let _ = fresh_tx.send(result);
                },
                CancellationToken::new(),
            )
            .unwrap();
        let fresh = loop {
            tokio::select! { biased;
                res = &mut fresh_rx => break res.unwrap().unwrap(),
                receipt = scope.next_receipt() => {
                    let receipt = receipt.unwrap();
                    assert!(receipt.result().is_ok());
                    scope.acknowledge(&receipt).unwrap();
                }
            }
        };
        assert!(fresh
            .result
            .unwrap()
            .contains(&zero_traits::IpAddress::V4([127, 0, 0, 1])));

        // Drain the final query worker receipt and verify clean shutdown.
        let final_query = scope.next_receipt().await.unwrap();
        assert!(final_query.result().is_ok());
        scope.acknowledge(&final_query).unwrap();
        tasks
            .close(Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        scope.begin_shutdown();
        assert!(scope.next_receipt().await.is_none());
        assert!(tasks.retained_faults().is_none());
        drop(provider);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn blocking_system_lookup_finishing_before_cleanup_deadline_joins_cleanly() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream, ToSocketAddrs};

    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut release = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut reader, _) = listener.accept().unwrap();

        let one = NonZeroUsize::new(1).unwrap();
        let mut scope = TaskScope::suspended_hosted(Handle::current(), NonZeroUsize::new(4));
        scope.enable_registration().unwrap();
        let tasks = OwnedDnsQueryTasks::new_critical(&scope.registrar(), one);
        let provider: Arc<dyn crate::native::NativeDnsProvider> = Arc::new(TestSystemFinalizer {
            tasks: tasks.clone(),
            cleanup_budget: Duration::from_secs(2),
        });
        tasks.bind_finalizer(Arc::downgrade(&provider)).unwrap();

        let (entered_tx, entered_rx) = oneshot::channel();
        let (lookup_tx, lookup_rx) = oneshot::channel();
        let worker_tasks = tasks.clone();
        tasks
            .spawn(
                async move {
                    let result = worker_tasks
                        .lookup_system_with(
                            OwnedDnsQueryTasks::current_witness().unwrap(),
                            CancellationToken::new(),
                            Instant::now() + Duration::from_millis(40),
                            move || {
                                entered_tx.send(()).unwrap();
                                reader.read_exact(&mut [0])?;
                                Ok(("127.0.0.1", 0)
                                    .to_socket_addrs()?
                                    .map(|_| zero_traits::IpAddress::V4([127, 0, 0, 1]))
                                    .collect())
                            },
                        )
                        .await;
                    let _ = lookup_tx.send(result);
                },
                CancellationToken::new(),
            )
            .unwrap();

        entered_rx.await.unwrap();
        assert_eq!(
            lookup_rx.await.unwrap().err().unwrap().kind(),
            io::ErrorKind::TimedOut
        );
        // Release while cleanup deadline is still active: blocking child finishes first, then query exits Ok.
        release.write_all(&[1]).unwrap();
        let first = scope.next_receipt().await.unwrap();
        assert!(first.result().is_ok());
        scope.acknowledge(&first).unwrap();
        let second = scope.next_receipt().await.unwrap();
        assert!(second.result().is_ok());
        scope.acknowledge(&second).unwrap();
        tasks
            .close(Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        scope.begin_shutdown();
        assert!(scope.next_receipt().await.is_none());
        assert!(tasks.retained_faults().is_none());
        drop(provider);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn blocking_system_lookup_real_child_panic_after_pending_deadline_is_still_recorded() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut release = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut reader, _) = listener.accept().unwrap();

        let one = NonZeroUsize::new(1).unwrap();
        let mut scope = TaskScope::suspended_hosted(Handle::current(), NonZeroUsize::new(4));
        scope.enable_registration().unwrap();
        let tasks = OwnedDnsQueryTasks::new_critical(&scope.registrar(), one);
        let provider: Arc<dyn crate::native::NativeDnsProvider> = Arc::new(TestSystemFinalizer {
            tasks: tasks.clone(),
            cleanup_budget: Duration::from_millis(50),
        });
        tasks.bind_finalizer(Arc::downgrade(&provider)).unwrap();

        let (entered_tx, entered_rx) = oneshot::channel();
        let (lookup_tx, lookup_rx) = oneshot::channel();
        let worker_tasks = tasks.clone();
        tasks
            .spawn(
                async move {
                    let result = worker_tasks
                        .lookup_system_with(
                            OwnedDnsQueryTasks::current_witness().unwrap(),
                            CancellationToken::new(),
                            Instant::now() + Duration::from_millis(30),
                            move || {
                                entered_tx.send(()).unwrap();
                                reader.read_exact(&mut [0]).unwrap();
                                panic!("actual blocking DNS worker panic");
                            },
                        )
                        .await;
                    let _ = lookup_tx.send(result);
                },
                CancellationToken::new(),
            )
            .unwrap();

        entered_rx.await.unwrap();
        assert_eq!(
            lookup_rx.await.unwrap().err().unwrap().kind(),
            io::ErrorKind::TimedOut
        );
        let query_receipt = scope.next_receipt().await.unwrap();
        let query_witness = tasks
            .0
            .state
            .lock()
            .unwrap()
            .records
            .iter()
            .find(|r| r.kind == TaskKind::Blocking)
            .unwrap()
            .ancestors[0]
            .clone();
        assert!(query_receipt.result().is_ok());
        scope.acknowledge(&query_receipt).unwrap();

        // Now release the blocking child so it panics: the real failure MUST be recorded.
        release.write_all(&[1]).unwrap();
        let blocking_receipt = scope.next_receipt().await.unwrap();
        assert!(blocking_receipt.result().is_err());
        tasks.reap();
        assert!(tasks.retained_faults().is_some());
        assert!(tasks.descendant_failure(&query_witness).is_some());
        assert!(tasks.ensure_open().is_err());
        scope.acknowledge(&blocking_receipt).unwrap();
        drop(provider);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn shutdown_while_blocking_system_lookup_is_pending_waits_for_real_child_join() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream, ToSocketAddrs};

    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut release = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut reader, _) = listener.accept().unwrap();

        let one = NonZeroUsize::new(1).unwrap();
        let mut scope = TaskScope::suspended_hosted(Handle::current(), NonZeroUsize::new(4));
        scope.enable_registration().unwrap();
        let tasks = OwnedDnsQueryTasks::new_critical(&scope.registrar(), one);
        let provider: Arc<dyn crate::native::NativeDnsProvider> = Arc::new(TestSystemFinalizer {
            tasks: tasks.clone(),
            cleanup_budget: Duration::from_millis(50),
        });
        tasks.bind_finalizer(Arc::downgrade(&provider)).unwrap();

        let (entered_tx, entered_rx) = oneshot::channel();
        let (lookup_tx, lookup_rx) = oneshot::channel();
        let worker_tasks = tasks.clone();
        tasks
            .spawn(
                async move {
                    let result = worker_tasks
                        .lookup_system_with(
                            OwnedDnsQueryTasks::current_witness().unwrap(),
                            CancellationToken::new(),
                            Instant::now() + Duration::from_millis(30),
                            move || {
                                entered_tx.send(()).unwrap();
                                reader.read_exact(&mut [0])?;
                                Ok(("127.0.0.1", 0)
                                    .to_socket_addrs()?
                                    .map(|_| zero_traits::IpAddress::V4([127, 0, 0, 1]))
                                    .collect())
                            },
                        )
                        .await;
                    let _ = lookup_tx.send(result);
                },
                CancellationToken::new(),
            )
            .unwrap();

        entered_rx.await.unwrap();
        assert_eq!(
            lookup_rx.await.unwrap().err().unwrap().kind(),
            io::ErrorKind::TimedOut
        );
        let query_receipt = scope.next_receipt().await.unwrap();
        assert!(query_receipt.result().is_ok());
        scope.acknowledge(&query_receipt).unwrap();

        // While blocking child is still running, shutdown must honestly report DnsRetirementPending.
        let pending = tasks.close(Instant::now()).await.unwrap_err();
        assert!(pending
            .get_ref()
            .unwrap()
            .is::<crate::DnsRetirementPending>());
        assert_eq!(tasks.observe().len(), 1);

        // Once released and ACKed, shutdown completes cleanly with zero faults.
        release.write_all(&[1]).unwrap();
        let blocking_receipt = scope.next_receipt().await.unwrap();
        assert!(blocking_receipt.result().is_ok());
        scope.acknowledge(&blocking_receipt).unwrap();
        tasks
            .close(Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        scope.begin_shutdown();
        assert!(scope.next_receipt().await.is_none());
        assert!(tasks.retained_faults().is_none());
        drop(provider);
    })
    .await
    .unwrap();
}
