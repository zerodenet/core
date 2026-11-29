//! Isolation retains the actual cross-component reverse loan and original Source.
use super::*;

fn retains_original_source(
    mut error: &(dyn std::error::Error + 'static),
    original: &Arc<zero_platform_tokio::contract::ChannelError>,
) -> bool {
    for _ in 0..64 {
        // Scope SharedFailure exposes &ChannelError from the same live Arc, not &Arc.
        if error
            .downcast_ref::<zero_platform_tokio::contract::ChannelError>()
            .is_some_and(|source| std::ptr::eq(source, original.as_ref()))
        {
            return true;
        }
        if let Some(source) =
            error.downcast_ref::<Arc<zero_platform_tokio::contract::ChannelError>>()
        {
            if Arc::ptr_eq(source, original) {
                return true;
            }
            error = source.as_ref();
            continue;
        }
        error = if let Some(zero_engine::EngineError::Io(io)) =
            error.downcast_ref::<zero_engine::EngineError>()
        {
            io
        } else if let Some(io) = error.downcast_ref::<std::io::Error>() {
            let Some(source) = io.get_ref() else {
                return false;
            };
            source
        } else {
            let Some(source) = error.source() else {
                return false;
            };
            source
        };
    }
    false
}

#[tokio::test]
async fn isolated_source_fences_original_watch_without_cancelling_a_live_reverse_loan() {
    timeout(Duration::from_secs(30), async {
        let (portal, running, _socks, _bridge, bridge_running) =
            pair(serde_json::json!({}), None).await;
        let plan = portal.tcp_runtime_services().components.clone().unwrap();
        let slot = plan.configured("portal").unwrap();
        let provider = slot.accepted_carrier_provider().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let observed = Arc::new(Mutex::new(None));
        let context = OpenContext {
            identity: RequestIdentity::Service(
                Arc::new(ServiceRequestFacts {
                    origin: ServiceOrigin::Runtime,
                    purpose: ServicePurpose::BackgroundControl,
                })
                .into(),
            ),
            deadline: Some(end()),
            cancel: CancellationToken::new(),
            observer: None,
            upstream: UpstreamTransport::new(
                UpstreamBinding {
                    prefix: vec![],
                    dial: slot.dial.clone(),
                    network_generation: zero_core::component::NetworkGeneration(
                        portal.egress_interface.generation(),
                    ),
                },
                Arc::new(OriginalOnly {
                    provider: provider.clone(),
                    observed: observed.clone(),
                }),
            ),
        };
        let mut loan = slot
            .stream(end())
            .await
            .unwrap()
            .connect_carrier(
                ConnectRequest {
                    destination: Destination::new(
                        zero_core::Address::Ipv4([127, 0, 0, 1]),
                        address.port(),
                    ),
                },
                context,
            )
            .await
            .unwrap()
            .io;
        let (mut peer, _) = listener.accept().await.unwrap();
        loan.io.write_all(b"loan").await.unwrap();
        let mut bytes = [0; 4];
        peer.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"loan");
        let original = loan.owner.original().clone();
        assert!(observed
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .same_original(&original));
        let mut receive = Box::pin(loan.io.read_exact(&mut bytes));
        std::future::poll_fn(|cx| {
            use std::future::Future;
            assert!(
                receive.as_mut().poll(cx).is_pending(),
                "actual reverse IO suspension"
            );
            std::task::Poll::Ready(())
        })
        .await;
        drop(receive);
        let source_owner = portal.system_tun_source_registry().owner("entry").unwrap();
        let source = source_owner.identity();
        let stop = source_owner.original_stop_watch_for_test();
        assert!(!*stop.borrow());
        assert!(!source_owner.task_access().cancellation().is_cancelled());
        assert!(!provider.source_views_returned(source));
        let failure = Arc::new(ChannelError::new(
            zero_platform_tokio::contract::Stage::Receive,
            zero_platform_tokio::contract::Reason::Io,
            zero_platform_tokio::contract::Impact::Component,
        ));
        assert!(portal
            .system_tun_source_registry()
            .isolate_source_failure(source, failure.clone()));
        assert!(
            *stop.borrow(),
            "isolation must set this exact original Source shutdown watch"
        );
        assert!(
            !source_owner.task_access().cancellation().is_cancelled(),
            "the real cross-component reverse loan must drain before Source cancellation"
        );
        assert!(source_owner.terminal_for_test().is_none());
        assert!(!provider.contains(&original));
        assert!(provider.stop_source_originals(source, end()).await.is_err());
        assert!(
            original.closed().is_none(),
            "held original IO prevents worker retirement"
        );
        assert!(!loan
            .owner
            .close(Instant::now() + Duration::from_millis(10))
            .await
            .unwrap()
            .is_complete());
        assert!(original.closed().is_none());
        assert!(source_owner.terminal_for_test().is_none());
        assert!(!source_owner.task_access().cancellation().is_cancelled());
        drop(loan.io);
        assert!(loan.owner.close(end()).await.unwrap().is_complete());
        assert!(loan.owner.closed().unwrap().matches(&loan.owner));
        drop(peer);
        drop(listener);
        assert!(provider.source_views_returned(source));
        // Manual registry isolation retains the first fault for shutdown; the
        // real runtime must return that same original, not an arbitrary error.
        // Production shutdown still drives accepted drain and native receipts.
        let shutdown_error = running.shutdown().await.unwrap_err();
        assert!(retains_original_source(&shutdown_error, &failure));
        bridge_running.shutdown().await.unwrap();
        assert!(provider.returned().is_some());
        assert!(original.closed().unwrap().matches(&original));
        assert!(provider.source_originals_returned(source));
        let terminal = source_owner
            .terminal_for_test()
            .expect("original Source terminal receipt");
        assert_eq!(terminal.identity(), source);
        assert!(std::ptr::eq(
            terminal.failure().unwrap().as_ref(),
            failure.as_ref()
        ));
        assert!(terminal.joined_tasks() > 0);
        assert!(terminal.closed_io_receipts() >= 2);
    })
    .await
    .unwrap();
}
