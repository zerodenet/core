use super::*;
#[tokio::test]
async fn worker_panic_after_actual_connect_pending_drains_the_same_overlapped_before_std_and_scope_join(
) {
    use std::{num::NonZeroUsize, time::Duration};
    let mut scope = crate::contract::scope::TaskScope::new(
        tokio::runtime::Handle::current(),
        NonZeroUsize::new(1).unwrap(),
    );
    let path = PathBuf::from(format!(
        r"\\.\pipe\zero-original-panic-{}",
        std::process::id()
    ));
    let owner = ControlledPipeOwner::new(path, scope.registrar());
    let view = owner.open().await.unwrap();
    let end = Instant::now() + Duration::from_secs(3);
    tokio::time::timeout_at(end, async {
        while !owner.pending_io().0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    owner.0.panic_pending.store(true, Ordering::Release);
    owner.0.wake_worker();
    let exit = tokio::time::timeout_at(end, scope.next_exit())
        .await
        .unwrap()
        .unwrap();
    let error = exit.result.unwrap_err();
    assert_eq!(error.reason, Reason::Internal);
    assert_eq!(error.impact, Impact::Component);
    let witness = owner.worker().unwrap();
    assert!(witness.is_joined() && owner.std_worker_joined());
    assert!(witness.try_joined().unwrap().result().is_err());
    assert_eq!(owner.pending_io(), (false, false, false));
    assert!(owner.closed().is_none());
    assert!(owner.close(Instant::now()).await.is_err());
    drop(view);
    let closed = owner.close(end).await.unwrap();
    assert!(owner.matches_closed(&closed) && closed.had_native_acquisition());
}

#[tokio::test]
async fn poll_read_surfaces_peer_disconnect_fault_instead_of_interrupted_stop() {
    use std::{num::NonZeroUsize, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::windows::named_pipe::ClientOptions,
    };

    let mut scope = crate::contract::scope::TaskScope::new(
        tokio::runtime::Handle::current(),
        NonZeroUsize::new(1).unwrap(),
    );
    let path = PathBuf::from(format!(
        r"\\.\pipe\zero-original-fault-before-stop-{}",
        std::process::id()
    ));
    let owner = ControlledPipeOwner::new(path.clone(), scope.registrar());
    let mut view = owner.open().await.unwrap();
    let client = ClientOptions::new().open(&path).unwrap();
    view.connect().await.unwrap();

    let end = Instant::now() + Duration::from_secs(3);
    tokio::time::timeout_at(end, async {
        while !owner.pending_io().1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // Close the peer handle and wait for the kernel to deliver peer EOF on the
    // pending native read, then trigger a server write failure so Native::run
    // records state.fault (BrokenPipe) and sets shared.stop = true.
    drop(client);
    tokio::time::timeout_at(end, async {
        while !lock(&owner.0.state).eof {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let write_result = async {
        view.write_all(b"reply-after-disconnect\n").await?;
        view.flush().await
    }
    .await;
    let write_error = write_result.expect_err("write to closed peer must fail");
    assert_eq!(write_error.kind(), io::ErrorKind::BrokenPipe);

    let exit = tokio::time::timeout_at(end, scope.next_exit())
        .await
        .unwrap()
        .unwrap();
    let worker_error = exit.result.unwrap_err();
    assert_eq!(worker_error.reason, Reason::Io);
    assert_eq!(worker_error.impact, Impact::Session);
    assert!(owner.std_worker_joined());

    // poll_read must surface the underlying BrokenPipe fault rather than
    // masking it as Interrupted ("original pipe read stopped").
    let mut buf = [0u8; 16];
    let read_error = view
        .read(&mut buf)
        .await
        .expect_err("poll_read after native write fault must return error");
    assert_eq!(read_error.kind(), io::ErrorKind::BrokenPipe);

    drop(view);
    let closed = owner.close(end).await.unwrap();
    assert!(owner.matches_closed(&closed) && closed.had_native_acquisition());
}

#[tokio::test]
async fn poll_read_keeps_interrupted_on_external_stop_and_preserves_non_disconnect_faults() {
    use std::{num::NonZeroUsize, time::Duration};
    use tokio::{io::AsyncReadExt, net::windows::named_pipe::ClientOptions};

    let mut scope = crate::contract::scope::TaskScope::new(
        tokio::runtime::Handle::current(),
        NonZeroUsize::new(2).unwrap(),
    );
    let end = Instant::now() + Duration::from_secs(3);

    // 1. External stop with no prior IO fault still returns Interrupted.
    let path_stop = PathBuf::from(format!(
        r"\\.\pipe\zero-original-external-stop-{}",
        std::process::id()
    ));
    let owner_stop = ControlledPipeOwner::new(path_stop.clone(), scope.registrar());
    let mut view_stop = owner_stop.open().await.unwrap();
    let _client_stop = ClientOptions::new().open(&path_stop).unwrap();
    view_stop.connect().await.unwrap();
    owner_stop.request_stop();
    let mut buf = [0u8; 16];
    let stop_error = view_stop
        .read(&mut buf)
        .await
        .expect_err("external stop must fail poll_read with Interrupted");
    assert_eq!(stop_error.kind(), io::ErrorKind::Interrupted);
    drop(view_stop);
    let _ = tokio::time::timeout_at(end, scope.next_exit())
        .await
        .unwrap()
        .unwrap();
    let closed_stop = owner_stop.close(end).await.unwrap();
    assert!(owner_stop.matches_closed(&closed_stop) && closed_stop.had_native_acquisition());

    // 2. A non-disconnect OS/component fault recorded before stop is preserved verbatim.
    let path_fault = PathBuf::from(format!(
        r"\\.\pipe\zero-original-component-fault-{}",
        std::process::id()
    ));
    let owner_fault = ControlledPipeOwner::new(path_fault.clone(), scope.registrar());
    let mut view_fault = owner_fault.open().await.unwrap();
    let _client_fault = ClientOptions::new().open(&path_fault).unwrap();
    view_fault.connect().await.unwrap();
    lock(&owner_fault.0.state).fault = Some(Arc::new(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "simulated non-disconnect pipe fault",
    )));
    owner_fault.request_stop();
    let fault_error = view_fault
        .read(&mut buf)
        .await
        .expect_err("non-disconnect fault must not be masked by stop");
    assert_eq!(fault_error.kind(), io::ErrorKind::PermissionDenied);
    drop(view_fault);
    let _ = tokio::time::timeout_at(end, scope.next_exit())
        .await
        .unwrap()
        .unwrap();
    let closed_fault = owner_fault.close(end).await.unwrap();
    assert!(owner_fault.matches_closed(&closed_fault) && closed_fault.had_native_acquisition());
}
