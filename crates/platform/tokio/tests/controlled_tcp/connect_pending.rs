use super::*;
use crate::contract::lifecycle::ChannelControl;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket},
    time::timeout,
};
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(3)
}
fn prepare(
    peer: SocketAddr,
    parent: CancellationToken,
    observer: Option<Arc<dyn IoObserver>>,
) -> (PendingTcpConnect, ControlledTcpControl) {
    let policy = zero_traits::DialPolicy {
        source_ip: Some("127.0.0.1".parse().unwrap()),
        ..Default::default()
    };
    let selected = crate::EgressInterfaceControl::default()
        .select_for_peer_with_policy(peer, &policy)
        .unwrap();
    PendingTcpConnect::prepare(peer, &policy, &selected, parent, observer).unwrap()
}
#[derive(Debug, Default)]
struct Observer {
    sent: std::sync::atomic::AtomicUsize,
    received: std::sync::atomic::AtomicUsize,
}
impl IoObserver for Observer {
    fn stream_boundary(&self) {}
    fn sent(&self, n: usize) {
        self.sent.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
    }
    fn received(&self, n: usize) {
        self.received
            .fetch_add(n, std::sync::atomic::Ordering::Relaxed);
    }
    fn error(&self) {}
    fn dropped(&self) {}
}
#[tokio::test]
async fn pending_tcp_connect_transfers_same_native_io_and_preserves_reverse_half_close() {
    timeout(Duration::from_secs(3), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let observer = Arc::new(Observer::default());
        let (mut owner, mut control) =
            prepare(peer_addr, CancellationToken::new(), Some(observer.clone()));
        assert_eq!(
            owner.local_addr().unwrap().ip(),
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap()
        );
        let mut io = owner.connect(deadline()).await.unwrap();
        let (mut peer, actual_source) = listener.accept().await.unwrap();
        assert_eq!(actual_source, io.local_addr().unwrap());
        assert_eq!(io.peer_addr().unwrap(), peer_addr);
        // Dropping the pre-connect view after successful transfer must not
        // cancel the byte stream now owned by its consumer.
        drop(owner);
        io.write_all(b"request").await.unwrap();
        io.shutdown().await.unwrap();
        let mut request = Vec::new();
        peer.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"request");
        peer.write_all(b"reply").await.unwrap();
        peer.shutdown().await.unwrap();
        let mut reply = Vec::new();
        io.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"reply");
        assert_eq!(observer.sent.load(std::sync::atomic::Ordering::Relaxed), 7);
        assert_eq!(
            observer.received.load(std::sync::atomic::Ordering::Relaxed),
            5
        );
        assert_eq!(
            control
                .wait_closed(deadline())
                .await
                .unwrap()
                .closed_io
                .len(),
            1
        );
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn pending_tcp_connect_keeps_original_refused_os_error_and_bound_source_until_close() {
    timeout(Duration::from_secs(3), async {
        // Close the reserved endpoint to get a real refusal on every platform;
        // macOS drops SYN while a non-listening socket remains bound.
        let reserved = TcpSocket::new_v4().unwrap();
        reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let refused = reserved.local_addr().unwrap();
        drop(reserved);
        let (mut owner, mut control) = prepare(refused, CancellationToken::new(), None);
        let first = owner.connect(deadline()).await.err().unwrap();
        assert_eq!(first.stage(), "connect_socket");
        assert_eq!(first.error().raw_os_error(), Some(libc::ECONNREFUSED));
        assert_eq!(first.local_addr(), Some(owner.local_addr().unwrap()));
        let repeated = owner.connect(deadline()).await.err().unwrap();
        assert!(
            Arc::ptr_eq(&first, &repeated),
            "original error retained without consuming SO_ERROR again"
        );
        assert!(control.wait_closed(deadline()).await.unwrap().is_complete());
        assert!(owner.local_addr().is_err());
        assert_eq!(first.error().raw_os_error(), Some(libc::ECONNREFUSED));
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn pending_tcp_connect_expired_deadline_preserves_unstarted_owner() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let parent = CancellationToken::new();
    let (mut owner, mut control) = prepare(listener.local_addr().unwrap(), parent.clone(), None);
    let original_source = owner.local_addr().unwrap();
    let source = owner.connect(Instant::now()).await.err().unwrap();
    assert_eq!(source.error().kind(), io::ErrorKind::TimedOut);
    assert!(!owner.started);
    assert_eq!(owner.local_addr().unwrap(), original_source);
    assert!(!parent.is_cancelled());
    let report = control.wait_closed(Instant::now()).await.unwrap();
    assert!(!report.is_complete());
    assert_eq!(owner.local_addr().unwrap(), original_source);
    assert!(control.wait_closed(deadline()).await.unwrap().is_complete());
}
#[tokio::test]
async fn pending_tcp_connect_native_pending_read_is_woken_by_cancel_and_peer_gets_eof_after_close()
{
    timeout(Duration::from_secs(3), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let parent = CancellationToken::new();
        let (mut owner, mut control) =
            prepare(listener.local_addr().unwrap(), parent.clone(), None);
        let mut io = owner.connect(deadline()).await.unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let entered = Arc::new(tokio::sync::Notify::new());
        let entering = entered.clone();
        let reader = tokio::spawn(async move {
            let mut bytes = [0; 1];
            let result = poll_fn(|cx| {
                let mut buffer = tokio::io::ReadBuf::new(&mut bytes);
                let result =
                    tokio::io::AsyncRead::poll_read(std::pin::Pin::new(&mut io), cx, &mut buffer);
                if result.is_pending() {
                    entering.notify_one();
                }
                result
            })
            .await;
            (io, result)
        });
        entered.notified().await;
        assert!(!reader.is_finished());
        control.cancel(crate::contract::CloseReason::Shutdown);
        let (_io, result) = reader.await.unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
        assert!(!parent.is_cancelled());
        assert_eq!(
            peer.try_read(&mut [0; 1]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(control.wait_closed(deadline()).await.unwrap().is_complete());
        assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn pending_tcp_connect_ipv6_source_and_actual_peer_are_preserved() {
    timeout(Duration::from_secs(3), async {
        let listener = TcpListener::bind("[::1]:0")
            .await
            .expect("native TCP acceptance requires IPv6 loopback");
        let peer = listener.local_addr().unwrap();
        let policy = zero_traits::DialPolicy {
            source_ip: Some("::1".parse().unwrap()),
            ..Default::default()
        };
        let selection = crate::EgressInterfaceControl::default()
            .select_for_peer_with_policy(peer, &policy)
            .unwrap();
        let (mut owner, mut control) =
            PendingTcpConnect::prepare(peer, &policy, &selection, CancellationToken::new(), None)
                .unwrap();
        let mut io = owner.connect(deadline()).await.unwrap();
        let (mut server, actual_source) = listener.accept().await.unwrap();
        assert_eq!(io.local_addr().unwrap(), actual_source);
        assert_eq!(io.peer_addr().unwrap(), peer);
        assert_eq!(actual_source.ip(), policy.source_ip.unwrap());
        io.write_all(b"6").await.unwrap();
        let mut byte = [0; 1];
        server.read_exact(&mut byte).await.unwrap();
        assert_eq!(&byte, b"6");
        assert!(control.wait_closed(deadline()).await.unwrap().is_complete());
        assert_eq!(server.read(&mut byte).await.unwrap(), 0);
    })
    .await
    .unwrap();
}
#[cfg(unix)]
#[tokio::test]
async fn deferred_async_protection_borrows_the_same_original_without_holding_the_io_lease() {
    use std::os::fd::{AsRawFd, BorrowedFd, RawFd};
    use std::pin::Pin;
    use std::sync::atomic::{AtomicI32, Ordering};
    use tokio::sync::Notify;

    struct AsyncGateProtector {
        entered: Notify,
        release: Notify,
        seen_fd: AtomicI32,
    }

    impl crate::SocketProtector for AsyncGateProtector {
        fn protect_fd(&self, _fd: RawFd) -> io::Result<()> {
            Err(io::Error::other("unexpected sync protect_fd call"))
        }

        fn protect_fd_async<'a>(
            &'a self,
            fd: BorrowedFd<'a>,
            _deadline: Option<tokio::time::Instant>,
        ) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>> {
            Box::pin(async move {
                self.seen_fd.store(fd.as_raw_fd(), Ordering::Release);
                self.entered.notify_waiters();
                self.release.notified().await;
                Ok(())
            })
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer = listener.local_addr().unwrap();
    let policy = zero_traits::DialPolicy {
        source_ip: Some("127.0.0.1".parse().unwrap()),
        ..Default::default()
    };
    let egress = crate::EgressInterfaceControl::default();
    let gate = Arc::new(AsyncGateProtector {
        entered: Notify::new(),
        release: Notify::new(),
        seen_fd: AtomicI32::new(-1),
    });
    egress.set_socket_protector(Some(gate.clone())).unwrap();
    let selection = egress.select_for_peer_with_policy(peer, &policy).unwrap();
    let (mut owner, mut control) =
        PendingTcpConnect::prepare(peer, &policy, &selection, CancellationToken::new(), None)
            .unwrap();

    // Capture the original socket fd before deferred protection starts.
    let expected_fd = {
        let state = owner.shared.state();
        let Socket::Native(native) = state.socket.as_ref().expect("socket installed") else {
            panic!("expected native socket");
        };
        native
            .with_unregistered_socket(|original| Ok(original.as_raw_fd()))
            .unwrap()
    };

    let shared = owner.shared.clone();
    let entered = gate.entered.notified();
    tokio::pin!(entered);
    entered.as_mut().enable();

    let connect_task = tokio::spawn(async move { owner.connect(deadline()).await });
    timeout(Duration::from_secs(2), entered).await.unwrap();

    // While awaiting protect_fd_async, SocketLease MUST have been released:
    // polling == false, unknown == None, socket == Some(_), protecting == true.
    {
        let state = shared.state();
        assert!(
            !state.polling,
            "SocketLease must NOT be held across protect_fd_async await"
        );
        assert!(
            state.unknown.is_none(),
            "no fake synchronous Unknown sentinel may be installed during async protect"
        );
        assert!(
            state.socket.is_some(),
            "socket must remain restored in Shared while lease is released"
        );
        assert!(
            state.protecting,
            "descriptor liveness pin must stay active during async protect"
        );
    }
    let observed = control.close_observer().observe().unwrap();
    assert!(observed.disposition_unknown.is_none());
    assert!(observed.operation_pending);
    assert_eq!(gate.seen_fd.load(Ordering::Acquire), expected_fd);

    // Release async protection; the original then binds and connects.
    gate.release.notify_waiters();
    let mut io = timeout(Duration::from_secs(2), connect_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let (mut server, _) = listener.accept().await.unwrap();
    io.write_all(b"ok").await.unwrap();
    let mut buf = [0u8; 2];
    server.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ok");
    assert!(
        !shared.state().protecting,
        "protection pin must clear after protect_fd_async completes"
    );
    assert!(control.wait_closed(deadline()).await.unwrap().is_complete());
    assert_eq!(server.read(&mut buf).await.unwrap(), 0);
}

#[cfg(unix)]
#[tokio::test]
async fn close_initiated_during_async_protection_wakes_when_borrow_ends() {
    use std::os::fd::BorrowedFd;
    use std::pin::Pin;
    use tokio::sync::Notify;

    struct SlowGateProtector {
        entered: Notify,
    }

    impl crate::SocketProtector for SlowGateProtector {
        fn protect_fd(&self, _fd: std::os::fd::RawFd) -> io::Result<()> {
            Err(io::Error::other("unexpected sync protect_fd call"))
        }

        fn protect_fd_async<'a>(
            &'a self,
            _fd: BorrowedFd<'a>,
            _deadline: Option<tokio::time::Instant>,
        ) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>> {
            Box::pin(async move {
                self.entered.notify_waiters();
                std::future::pending().await
            })
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer = listener.local_addr().unwrap();
    let policy = zero_traits::DialPolicy {
        source_ip: Some("127.0.0.1".parse().unwrap()),
        ..Default::default()
    };
    let egress = crate::EgressInterfaceControl::default();
    let gate = Arc::new(SlowGateProtector {
        entered: Notify::new(),
    });
    egress.set_socket_protector(Some(gate.clone())).unwrap();
    let selection = egress.select_for_peer_with_policy(peer, &policy).unwrap();
    let (mut owner, mut control) =
        PendingTcpConnect::prepare(peer, &policy, &selection, CancellationToken::new(), None)
            .unwrap();

    let entered = gate.entered.notified();
    tokio::pin!(entered);
    entered.as_mut().enable();
    let mut connect_fut = Box::pin(async move { owner.connect(deadline()).await });
    // Drive connect_fut just until it suspends inside protect_socket_async with
    // ProtectionPin held, then stop polling it so ProtectionPin stays alive
    // until we explicitly drop connect_fut below.
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    assert!(std::future::Future::poll(connect_fut.as_mut(), &mut cx).is_pending());
    timeout(Duration::from_secs(2), entered).await.unwrap();

    // Non-waiting try_close_once must still return Unfinished while protecting.
    assert!(!control.try_close_once().unwrap().is_complete());

    // Start wait_closed while protection is pinned: it must stay pending (not
    // return premature Unfinished) until ProtectionPin drops, then wake immediately.
    #[derive(Default)]
    struct Wakes(std::sync::atomic::AtomicUsize);
    impl std::task::Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    let wakes = Arc::new(Wakes::default());
    let waker = std::task::Waker::from(wakes.clone());
    let mut close = Box::pin(control.wait_closed(deadline()));
    assert!(
        std::future::Future::poll(close.as_mut(), &mut Context::from_waker(&waker)).is_pending()
    );
    drop(connect_fut);
    assert!(wakes.0.load(std::sync::atomic::Ordering::Relaxed) > 0);
    let report = timeout(Duration::from_secs(2), close)
        .await
        .unwrap()
        .unwrap();
    assert!(report.is_complete());
    assert_eq!(report.closed_io.len(), 1);
    assert!(control.close_observer().observe().unwrap().closed);
    assert!(timeout(Duration::ZERO, listener.accept()).await.is_err());
}

#[cfg(target_os = "linux")]
#[path = "connect_pending/backlog.rs"]
mod backlog;
