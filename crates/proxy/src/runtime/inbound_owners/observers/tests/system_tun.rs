//! Planned System TUN observer completion is distinct from listener failure.
use super::*;

#[tokio::test]
async fn requested_system_source_stop_keeps_steady_supervision_waiting_after_original_join() {
    timeout(Duration::from_secs(5), async {
        let proxy = super::super::super::bind::tests::proxy();
        let mut observers = proxy.inbound_owners.take_listener_observers().unwrap();
        let (stop, _) = watch::channel(false);
        let installed = proxy
            .inbound_owners
            .install_listener("planned-system-source", &proxy.protocols, 1, stop)
            .unwrap();
        let owner = installed.owner();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut remote = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut io, _) = listener.accept().await.unwrap();
        let (entered, pending) = tokio::sync::oneshot::channel();
        owner
            .spawn_driver(async move {
                let mut entered = Some(entered);
                let mut byte = [0];
                let read = io.read(&mut byte);
                tokio::pin!(read);
                let size = std::future::poll_fn(|cx| {
                    let result = read.as_mut().poll(cx);
                    if result.is_pending() {
                        if let Some(entered) = entered.take() {
                            let _ = entered.send(());
                        }
                    }
                    result
                })
                .await?;
                assert_eq!(size, 0);
                Ok(())
            })
            .unwrap();
        owner.seal_listener_installation();
        pending.await.unwrap();
        let original = owner.task_access().source_main_witness().await.unwrap();
        proxy
            .inbound_owners
            .observers
            .enqueue_system_tun(owner.clone(), None)
            .unwrap();
        let mut waiting = Box::pin(observers.join_next_running());
        assert!(futures_util::poll!(&mut waiting).is_pending());
        owner.task_access().request_stop();
        remote.shutdown().await.unwrap();
        let joined = tokio::select! {
            result = &mut waiting => panic!("planned original became a listener failure: {result:?}"),
            joined = original.wait_registration_released() => joined,
        };
        assert!(original.matches_joined(&joined) && joined.registration_released());
        joined.result().unwrap();
        drop(waiting);
        loop {
            let mut waiting = Box::pin(observers.join_next_running());
            assert!(futures_util::poll!(&mut waiting).is_pending());
            drop(waiting);
            if observers.is_empty() { break; }
            tokio::task::yield_now().await;
        }
        proxy
            .inbound_owners
            .confirm_shutdown(
                "planned-system-source",
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap()
            .unwrap();
    })
    .await
    .unwrap();
}

async fn socket_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    (listener.accept().await.unwrap().0, remote)
}

async fn native_signal(mut io: tokio::net::TcpStream, entered: tokio::sync::oneshot::Sender<()>) {
    let mut entered = Some(entered);
    let read = io.read_u8();
    tokio::pin!(read);
    std::future::poll_fn(|cx| {
        let result = read.as_mut().poll(cx);
        if result.is_pending() {
            if let Some(entered) = entered.take() {
                entered.send(()).unwrap();
            }
        }
        result
    })
    .await
    .unwrap();
}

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
        error = if let Some(EngineError::Io(io)) = error.downcast_ref::<EngineError>() {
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

async fn transferred_original_failure(late_host: bool) {
    use crate::runtime::inbound_owners::{
        consume_reported_error, observed_failure_identity, observed_failure_released,
    };
    use crate::runtime::orchestration::handle_listener_result_for_test;
    use zero_platform_tokio::contract::{ChannelError, Impact, Reason, Stage};
    use zero_runtime::component::catalog::supervision::safe_component_source;

    timeout(Duration::from_secs(5), async {
        let proxy = super::super::super::bind::tests::proxy();
        let mut observers = proxy.inbound_owners.take_listener_observers().unwrap();
        let (stop, _) = watch::channel(false);
        let installed = proxy
            .inbound_owners
            .install_listener("faulted-system-source", &proxy.protocols, 2, stop)
            .unwrap();
        let owner = installed.owner();
        let (main_io, mut main_remote) = socket_pair().await;
        let (peer_io, mut peer_remote) = socket_pair().await;
        let (main_entered, main_pending) = tokio::sync::oneshot::channel();
        let (peer_entered, peer_pending) = tokio::sync::oneshot::channel();
        let main_source = Arc::new(ChannelError::new(
            Stage::Close,
            Reason::Io,
            Impact::Component,
        ));
        let sent_source = main_source.clone();
        owner.preparation_tasks().unwrap();
        let (peer_id, peer_original) = owner
            .task_access()
            .spawn_critical_tracked(async move {
                native_signal(peer_io, peer_entered).await;
                if late_host {
                    // The Component wrapper must never downgrade its Host cause.
                    Err(std::io::Error::other(ChannelError::new(
                        Stage::Close,
                        Reason::Io,
                        Impact::Host,
                    ))
                    .into())
                } else {
                    Ok(())
                }
            })
            .unwrap();
        owner
            .spawn_driver(async move {
                native_signal(main_io, main_entered).await;
                Err(std::io::Error::other(sent_source).into())
            })
            .unwrap();
        owner.seal_listener_installation();
        main_pending.await.unwrap();
        peer_pending.await.unwrap();
        let main_original = owner.task_access().source_main_witness().await.unwrap();
        proxy
            .inbound_owners
            .observers
            .enqueue_system_tun(owner.clone(), None)
            .unwrap();
        let mut waiting = Box::pin(observers.join_next_running());
        assert!(futures_util::poll!(&mut waiting).is_pending());
        main_remote.write_u8(1).await.unwrap();
        let notice = tokio::select! {
            notice = proxy.inbound_owners.observe_listener_failure() => notice,
            result = &mut waiting => panic!("original observer discarded pending peer: {result:?}"),
        };
        assert!(safe_component_source(&notice));
        assert!(retains_original_source(&notice, &main_source));
        assert_eq!(observed_failure_identity(&notice), Some(owner.identity()));
        assert!(
            consume_reported_error(&notice),
            "live supervisor received the original first"
        );
        assert!(!observed_failure_released(&notice));
        let main_joined = main_original.try_joined().unwrap();
        assert!(main_original.matches_joined(&main_joined));
        let first = main_joined.result().unwrap_err();
        // The driver cached this original before returning retained(first) to Scope.
        let driver_first = first.retained_source().unwrap().clone();
        assert!(retains_original_source(&notice, &driver_first));
        assert!(proxy
            .inbound_owners
            .isolate_source_failure(owner.identity(), driver_first.clone()));
        assert!(peer_original.try_joined().is_none());
        assert!(futures_util::poll!(&mut waiting).is_pending());
        // Complete the same pending native TCP operation, not a fabricated receipt.
        peer_remote.write_u8(1).await.unwrap();
        let result = waiting.await;
        let error = result.unwrap().unwrap().unwrap_err();
        assert_eq!(observed_failure_identity(&error), Some(owner.identity()));
        assert_eq!(safe_component_source(&error), !late_host);
        assert!(!observed_failure_released(&error));
        if !late_host {
            assert!(retains_original_source(&error, &driver_first));
            assert!(retains_original_source(&error, &main_source));
        }
        let peer_joined = peer_original.try_joined().unwrap();
        assert_eq!(peer_joined.id(), peer_id);
        assert!(peer_original.matches_joined(&peer_joined));
        assert_eq!(peer_joined.result().is_err(), late_host);
        assert_eq!(
            handle_listener_result_for_test(Some(Ok(Err(error)))).is_err(),
            late_host,
            "the production handler ignores only the already-observed safe original"
        );
        let receipt = proxy
            .inbound_owners
            .confirm_shutdown(
                "faulted-system-source",
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(receipt.terminal().identity(), owner.identity());
        assert_eq!(receipt.terminal().joined_tasks(), 2);
        let retained_main = receipt
            .terminal()
            .task_failures()
            .iter()
            .find(|failure| Some(failure.id) == main_original.task_id())
            .unwrap();
        // Scope forwards via Owned(SharedFailure(first)), not Retained(driver_first).
        // Verify the exact witness allocation, then its unchanged cached driver Arc.
        assert!(retains_original_source(
            retained_main.source.as_ref(),
            &first
        ));
        assert!(retains_original_source(
            retained_main.source.as_ref(),
            &driver_first,
        ));
        assert!(Arc::ptr_eq(
            &driver_first,
            receipt.terminal().failure().unwrap().library_arc().unwrap(),
        ));
        assert!(retains_original_source(
            retained_main.source.as_ref(),
            &main_source
        ));
        assert_eq!(
            receipt.terminal().closed_io_receipts(),
            0,
            "no native TUN was acquired"
        );
        assert_eq!(
            receipt.terminal().task_failures().len(),
            if late_host { 2 } else { 1 }
        );
        assert!(
            !observed_failure_released(&notice),
            "even confirmed closure is not published release"
        );
        proxy
            .inbound_owners
            .release_closed(receipt, |_| Ok(()))
            .unwrap();
        assert!(observed_failure_released(&notice));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn transferred_system_source_join_keeps_original_observation_after_safe_isolation() {
    transferred_original_failure(false).await;
}

#[tokio::test]
async fn transferred_system_source_later_critical_host_overrides_safe_driver_first_fault() {
    transferred_original_failure(true).await;
}

#[test]
fn bare_unknown_observer_failure_still_reaches_the_production_fatal_handler() {
    let error = std::io::Error::other("unknown original observer failure").into();
    assert!(
        crate::runtime::orchestration::handle_listener_result_for_test(Some(Ok(Err(error))))
            .is_err()
    );
}
