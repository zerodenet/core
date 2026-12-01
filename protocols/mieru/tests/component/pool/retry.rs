use super::*;
use std::{future::Future, task::Poll};
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn pool_pressure_retires_only_idle_carriers_after_original_close() {
    let pool = Arc::new(ClientPool::default());
    let opener = Arc::new(Loopback::default());
    let (address, server) = echo_connections(2).await;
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
        .open_managed_tcp(actual, key_at("one", address), &options, Some(deadline()))
        .await
        .unwrap();
    let original = first.original_carrier().unwrap().clone();
    let driver = original.driver().unwrap();
    let outcome = pool
        .open_managed_tcp(actual, key_at("two", address), &options, Some(deadline()))
        .await;
    assert_eq!(outcome.err().unwrap().kind(), io::ErrorKind::WouldBlock);
    assert_eq!(opener.opens.load(Ordering::SeqCst), 1);
    assert!(!original.is_retired());
    first.write_all(b"first").await.unwrap();
    let mut bytes = [0; 5];
    first.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"first");
    drop(first);

    let mut opening =
        Box::pin(pool.open_managed_tcp(actual, key_at("two", address), &options, Some(deadline())));
    std::future::poll_fn(|cx| {
        assert!(opening.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert!(original.closed().is_none());
    assert_eq!(opener.opens.load(Ordering::SeqCst), 1);
    let exit = tokio::time::timeout_at(deadline(), scope.next_exit())
        .await
        .unwrap()
        .unwrap();
    assert!(exit.result.is_ok());
    assert_eq!(driver.task_id(), Some(exit.id));
    assert!(original.closed().is_none());
    let mut second = opening.await.unwrap();
    let receipt = original.closed().unwrap();
    assert!(receipt.matches(&original) && receipt.had_native_acquisition());
    assert!(driver.try_joined().unwrap().registration_released());
    assert_eq!(opener.opens.load(Ordering::SeqCst), 2);
    second.write_all(b"again").await.unwrap();
    second.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"again");
    drop(second);

    let end = deadline();
    let (protocol, tasks) = tokio::join!(owner.lifecycle.shutdown(end), scope.shutdown(end));
    let report = protocol.unwrap();
    assert!(report.is_complete(), "{report:?}");
    assert!(tasks.is_complete() && tasks.failed_tasks.is_empty());
    tokio::time::timeout_at(deadline(), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn no_caller_deadline_still_settles_a_real_retired_original_before_reusing_one_slot() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let pool = Arc::new(ClientPool::default());
        let (address, server) = echo_connections(2).await;
        let (mut scope, ctx) = controlled_context(1, address, Arc::new(Loopback::default()));
        let actual = ctx.instance();
        let mut owner = PoolFactory
            .build(
                Arc::new(pool.component_options(NonZeroUsize::new(1).unwrap())),
                ctx,
            )
            .unwrap();
        owner.lifecycle.start(deadline()).await.unwrap();
        let state = pool.managed(actual).unwrap();
        let mut first = pool
            .open_managed_tcp(actual, key_at("one", address), &Default::default(), None)
            .await
            .unwrap();
        first.write_all(b"first").await.unwrap();
        first.read_exact(&mut [0; 5]).await.unwrap();
        pool.clear();
        drop(first);
        let exit = scope.next_exit().await.unwrap();
        assert!(exit.result.is_ok());
        assert!(
            state.physical_unconfirmed(),
            "actual join alone is not native close"
        );
        assert_eq!(
            state.reserve().err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        let mut second = pool
            .open_managed_tcp(actual, key_at("two", address), &Default::default(), None)
            .await
            .unwrap();
        second.write_all(b"again").await.unwrap();
        let mut bytes = [0; 5];
        second.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"again");
        drop(second);
        pool.clear();
        let (protocol, tasks) = tokio::join!(
            owner.lifecycle.shutdown(deadline()),
            scope.shutdown(deadline())
        );
        let report = protocol.unwrap();
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(
            report.closed_io.len(),
            1,
            "already accepted retirements do not accumulate as shutdown history"
        );
        assert!(tasks.is_complete(), "{tasks:?}");
        server.await.unwrap();
    })
    .await
    .unwrap();
}
