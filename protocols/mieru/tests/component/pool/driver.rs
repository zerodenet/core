use super::*;
use tokio::io::AsyncWriteExt;
#[tokio::test]
async fn registered_driver_reuses_same_pool_and_clear_cannot_recycle_even_an_actually_joined_slot()
{
    let pool = Arc::new(ClientPool::default());
    let opener = Arc::new(Loopback::default());
    let (mut scope, ctx) = context_with(1, opener.clone());
    let actual = ctx.instance();
    let mut owner = PoolFactory
        .build(
            Arc::new(pool.uncontrolled_component_options(NonZeroUsize::new(1).unwrap())),
            ctx,
        )
        .unwrap();
    owner.lifecycle.start(deadline()).await.unwrap();
    let state = pool.managed(actual).unwrap();
    let (address, server) = echo().await;
    let mut first = pool
        .open_managed_tcp(
            actual,
            key_at("one", address),
            &Default::default(),
            Some(deadline()),
        )
        .await
        .unwrap();
    let mut second = pool
        .open_managed_tcp(
            actual,
            key_at("one", address),
            &Default::default(),
            Some(deadline()),
        )
        .await
        .unwrap();
    first.write_all(b"authentic encrypted wire").await.unwrap();
    let mut received = [0; 24];
    first.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"authentic encrypted wire");
    assert_eq!(pool.snapshot().connections, 1);
    assert_eq!(opener.opens.load(Ordering::SeqCst), 1);
    pool.clear();
    drop(first);
    second.write_all(b"live").await.unwrap();
    let mut received = [0; 4];
    second.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"live");
    drop(second);
    let denied = pool
        .open_managed_tcp(
            actual,
            key_at("two", address),
            &Default::default(),
            Some(deadline()),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(denied.kind(), io::ErrorKind::WouldBlock);
    assert!(
        tokio::time::timeout(Duration::from_millis(25), state.drained())
            .await
            .is_err(),
        "a driver body ending must not manufacture its actual scope join"
    );
    let joined = tokio::time::timeout(Duration::from_secs(2), scope.next_exit())
        .await
        .unwrap()
        .unwrap();
    assert!(joined.result.is_ok());
    tokio::time::timeout(Duration::from_secs(2), state.drained())
        .await
        .unwrap();
    assert_eq!(
        joined.class,
        zero_platform_tokio::contract::lifecycle::TaskClass::Auxiliary
    );
    let denied = pool
        .open_managed_tcp(
            actual,
            key_at("three", address),
            &Default::default(),
            Some(deadline()),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(denied.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(opener.opens.load(Ordering::SeqCst), 1);
    server.await.unwrap();
    let end = deadline();
    let (protocol, tasks) = tokio::join!(owner.lifecycle.shutdown(end), scope.shutdown(end));
    assert!(matches!(
        protocol.unwrap().unfinished.as_slice(),
        [Unfinished::Io(_)]
    ));
    assert!(tasks.is_complete());
}

#[tokio::test]
async fn actual_registration_capacity_failure_never_starts_an_unowned_replacement_driver() {
    let pool = Arc::new(ClientPool::default());
    let opener = Arc::new(Loopback::default());
    let (mut scope, ctx) = context_with(0, opener.clone());
    let actual = ctx.instance();
    let mut owner = PoolFactory
        .build(
            Arc::new(pool.uncontrolled_component_options(NonZeroUsize::new(1).unwrap())),
            ctx,
        )
        .unwrap();
    owner.lifecycle.start(deadline()).await.unwrap();
    let (address, server) = echo().await;
    let error = pool
        .open_managed_tcp(
            actual,
            key_at("capacity", address),
            &Default::default(),
            Some(deadline()),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(
        error
            .get_ref()
            .unwrap()
            .downcast_ref::<zero_platform_tokio::contract::scope::SpawnError>(),
        Some(&zero_platform_tokio::contract::scope::SpawnError::Capacity)
    );
    let error = pool
        .open_managed_tcp(
            actual,
            key_at("another", address),
            &Default::default(),
            Some(deadline()),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(opener.opens.load(Ordering::SeqCst), 1);
    server.await.unwrap();
    let end = deadline();
    let (protocol, tasks) = tokio::join!(owner.lifecycle.shutdown(end), scope.shutdown(end));
    assert!(matches!(
        protocol.unwrap().unfinished.as_slice(),
        [Unfinished::Io(_)]
    ));
    assert!(tasks.is_complete() && tasks.exited_tasks.is_empty());
}
#[tokio::test]
async fn registered_driver_failure_retains_original_io_payload_and_actual_scope_join_result() {
    let pool = Arc::new(ClientPool::default());
    let control = Arc::new(FailureControl::default());
    let marker = Arc::new(());
    let opener = Arc::new(Loopback {
        failure: Some((control.clone(), marker.clone())),
        ..Default::default()
    });
    let (mut scope, ctx) = context_with(1, opener);
    let actual = ctx.instance();
    let mut owner = PoolFactory
        .build(
            Arc::new(pool.uncontrolled_component_options(NonZeroUsize::new(1).unwrap())),
            ctx,
        )
        .unwrap();
    owner.lifecycle.start(deadline()).await.unwrap();
    let (address, server) = echo().await;
    let mut stream = pool
        .open_managed_tcp(
            actual,
            key_at("source", address),
            &Default::default(),
            Some(deadline()),
        )
        .await
        .unwrap();
    stream.write_all(b"real").await.unwrap();
    let mut payload = [0; 4];
    stream.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"real");
    control.trigger();
    let exit = tokio::time::timeout(Duration::from_secs(2), scope.next_exit())
        .await
        .unwrap()
        .unwrap();
    let error = exit.result.unwrap_err();
    assert_eq!(error.stage, Stage::Receive);
    assert_eq!(error.reason, Reason::Io);
    assert_eq!(error.impact, Impact::Session);
    let original =
        original_failure(&error).expect("same rich I/O payload through tracked scope forwarding");
    assert!(Arc::ptr_eq(&original.0, &marker));
    let native_error = stream.read(&mut payload).await.unwrap_err();
    let propagated = crate::client::NativeTcpStream::driver_failure(&native_error, None).unwrap();
    assert_eq!(propagated.stage, error.stage);
    assert_eq!(propagated.reason, error.reason);
    assert_eq!(propagated.impact, error.impact);
    assert_eq!(propagated.component, error.component);
    assert_eq!(propagated.delivery, error.delivery);
    assert_eq!(propagated.retry, error.retry);
    let from_scope = component_source(&error);
    let from_native = component_source(&native_error);
    assert!(
        std::ptr::eq(from_scope, from_native),
        "both paths retain the exact original tracked driver failure Arc"
    );
    drop(stream);
    pool.clear();
    server.await.unwrap();
    let end = deadline();
    let (protocol, tasks) = tokio::join!(owner.lifecycle.shutdown(end), scope.shutdown(end));
    assert!(matches!(
        protocol.unwrap().unfinished.as_slice(),
        [Unfinished::Io(_)]
    ));
    assert!(tasks.is_complete());
}

#[tokio::test]
async fn remote_connection_reset_on_pooled_tcp_carrier_recovers_without_isolating_pool() {
    use zero_core::InboundRouteMultiplexer as _;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let echoed_first = Arc::new(tokio::sync::Notify::new());
    let server_echoed = echoed_first.clone();
    let server = tokio::spawn(async move {
        // Connection 1: echo one payload, then inject corrupt wire bytes and drop
        // the server socket so the client carrier fails on receive.
        let (socket, _) = listener.accept().await.unwrap();
        let raw = socket.into_std().unwrap();
        let mut saboteur = raw.try_clone().unwrap();
        let socket = tokio::net::TcpStream::from_std(raw).unwrap();
        let connection =
            crate::inbound::MieruInboundProfile::from_config(vec![("u".into(), "p".into())])
                .accept_multiplexer(zero_platform_tokio::TcpRelayStream::new(socket))
                .await
                .unwrap();
        let mut stream = connection.accept_next().await.unwrap().unwrap();
        let mut req = [0_u8; 4];
        stream.read_exact(&mut req).await.unwrap();
        stream.write_all(&req).await.unwrap();
        server_echoed.notified().await;
        let _ = std::io::Write::write_all(&mut saboteur, &[0xFF; 64]);
        drop(saboteur);
        drop(stream);
        drop(connection);

        // Connection 2: healthy replacement carrier echoes normally.
        let (socket2, _) = listener.accept().await.unwrap();
        let connection2 =
            crate::inbound::MieruInboundProfile::from_config(vec![("u".into(), "p".into())])
                .accept_multiplexer(zero_platform_tokio::TcpRelayStream::new(socket2))
                .await
                .unwrap();
        let mut streams = tokio::task::JoinSet::new();
        while let Ok(Some(mut stream)) = connection2.accept_next().await {
            streams.spawn(async move {
                let (mut read, mut write) = tokio::io::split(&mut stream);
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
        streams.shutdown().await;
    });

    let pool = Arc::new(ClientPool::default());
    let opener = Arc::new(Loopback::default());
    let (mut scope, ctx) = controlled_context(1, address, opener.clone());
    let actual = ctx.instance();
    let mut owner = PoolFactory
        .build(
            Arc::new(pool.component_options(NonZeroUsize::new(1).unwrap())),
            ctx,
        )
        .unwrap();
    owner.lifecycle.start(deadline()).await.unwrap();
    let options = Default::default();
    let mut first = pool
        .open_managed_tcp(
            actual,
            key_at("reset-recovery-1", address),
            &options,
            Some(deadline()),
        )
        .await
        .unwrap();
    first.write_all(b"ping").await.unwrap();
    let mut buf = [0_u8; 4];
    first.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");

    // Trigger abrupt remote TCP RST on the pooled carrier.
    let original = first.original_carrier().unwrap().clone();
    echoed_first.notify_one();
    let exit = tokio::time::timeout_at(deadline(), scope.next_exit())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        exit.class,
        zero_platform_tokio::contract::lifecycle::TaskClass::Auxiliary,
        "pooled carrier reset must be Auxiliary so it never isolates the pool component"
    );
    let err = exit.result.expect_err("peer RST must surface driver error");
    assert_eq!(err.impact, Impact::Session);
    drop(first);

    // A second request on the same 1-slot pool must acknowledge the Auxiliary+Session
    // failure, reclaim the exited carrier slot, and open a fresh carrier cleanly.
    let mut second = pool
        .open_managed_tcp(
            actual,
            key_at("reset-recovery-2", address),
            &options,
            Some(deadline()),
        )
        .await
        .unwrap();
    assert!(original.closed().is_some());
    assert_eq!(opener.opens.load(Ordering::SeqCst), 2);
    second.write_all(b"pong").await.unwrap();
    second.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong");
    drop(second);

    let end = deadline();
    let (protocol, tasks) = tokio::join!(owner.lifecycle.shutdown(end), scope.shutdown(end));
    let report = protocol.unwrap();
    assert!(report.is_complete(), "{report:?}");
    assert!(
        tasks.is_complete() && tasks.failed_tasks.is_empty(),
        "acknowledged Auxiliary+Session reset must not leave unacknowledged failed tasks"
    );
    tokio::time::timeout_at(deadline(), server)
        .await
        .unwrap()
        .unwrap();
}

fn component_source<'a>(error: &'a (dyn std::error::Error + 'static)) -> &'a ChannelError {
    let mut current = error.source();
    while let Some(source) = current {
        if let Some(error) = source.downcast_ref::<ChannelError>() {
            return error;
        }
        current = source.source();
    }
    panic!("original component failure is in the source chain")
}

fn original_failure<'a>(
    error: &'a (dyn std::error::Error + 'static),
) -> Option<&'a OriginalFailure> {
    let mut current = Some(error);
    while let Some(source) = current {
        if let Some(io) = source.downcast_ref::<io::Error>() {
            assert_eq!(io.kind(), io::ErrorKind::ConnectionReset);
            if let Some(original) = io
                .get_ref()
                .and_then(|source| source.downcast_ref::<OriginalFailure>())
            {
                return Some(original);
            }
        }
        current = source.source();
    }
    None
}
