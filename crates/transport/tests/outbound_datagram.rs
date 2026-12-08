use std::sync::Arc;

use zero_platform_tokio::{EgressInterface, EgressInterfaceControl};
use zero_transport::{
    OutboundDatagramSocketFactory, OutboundHostResolveFuture, OutboundHostResolver,
};

#[derive(Debug)]
struct TestResolver;

impl OutboundHostResolver for TestResolver {
    fn resolve(&self, _host: String, port: u16) -> OutboundHostResolveFuture {
        Box::pin(async move {
            Ok(vec![
                std::net::SocketAddr::new("192.0.2.1".parse().unwrap(), port),
                std::net::SocketAddr::new("192.0.2.1".parse().unwrap(), port),
            ])
        })
    }
}

#[test]
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn factory_reads_the_current_egress_for_each_new_socket() {
    let control = EgressInterfaceControl::default();
    let factory = OutboundDatagramSocketFactory::new(control.clone());
    let peer = "192.0.2.1:443".parse().unwrap();

    let selected = EgressInterface::new("not-a-real-interface", u32::MAX).unwrap();
    control.replace_for(false, Some(selected.clone()));
    assert_eq!(factory.egress_for(peer), Some(selected));

    control.replace_for(false, None);
    assert!(factory.egress_for(peer).is_none());
    let socket = factory
        .bind_std(peer)
        .expect("new socket must observe the reconciled automatic egress");
    assert!(socket.local_addr().unwrap().is_ipv4());
}

#[test]
fn factory_rejects_an_active_tun_without_a_physical_egress() {
    let control = EgressInterfaceControl::default();
    let factory = OutboundDatagramSocketFactory::new(control.clone());
    let peer = "192.0.2.1:443".parse().unwrap();
    control.replace_tunnel_addresses(["10.66.0.1".parse().unwrap()]);

    let error = factory.bind_std(peer).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::NotConnected);
}

#[tokio::test]
async fn factory_resolves_node_domains_through_the_runtime_bridge() {
    let factory = OutboundDatagramSocketFactory::new(EgressInterfaceControl::default())
        .with_host_resolver(Arc::new(TestResolver));

    assert_eq!(
        factory
            .resolve_server_addresses("node.example", 443)
            .await
            .unwrap(),
        vec!["192.0.2.1:443".parse().unwrap()]
    );
}

#[tokio::test]
async fn factory_never_implicitly_uses_the_system_resolver() {
    let factory = OutboundDatagramSocketFactory::new(EgressInterfaceControl::default());

    let error = factory
        .resolve_server_addresses("node.example", 443)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}

#[tokio::test]
async fn relay_socket_preserves_packets_and_cancels_its_only_reader_on_drop() {
    use std::io::{self, IoSliceMut};
    use zero_transport::datagram_relay::ConnectedDatagram;
    #[derive(Debug, Default)]
    struct Meter {
        rx: std::sync::atomic::AtomicU64,
        tx: std::sync::atomic::AtomicU64,
    }
    impl zero_traits::IoObserver for Meter {
        fn received(&self, n: usize) {
            self.rx
                .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        }
        fn sent(&self, n: usize) {
            self.tx
                .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        }
        fn error(&self) {}
        fn dropped(&self) {}
    }
    let meter = Arc::new(Meter::default());
    struct Carrier {
        sender: tokio::sync::mpsc::Sender<Vec<u8>>,
        receiver: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Vec<u8>>>,
    }
    #[async_trait::async_trait]
    impl ConnectedDatagram for Carrier {
        async fn send(&self, bytes: &[u8]) -> io::Result<()> {
            self.sender
                .send(bytes.to_vec())
                .await
                .map_err(io::Error::other)
        }
        async fn receive(&self, bytes: &mut [u8]) -> io::Result<usize> {
            let packet = self
                .receiver
                .lock()
                .await
                .recv()
                .await
                .ok_or(io::ErrorKind::BrokenPipe)?;
            bytes[..packet.len()].copy_from_slice(&packet);
            Ok(packet.len())
        }
    }
    let (sender, receiver) = tokio::sync::mpsc::channel(4);
    let carrier = Arc::new(Carrier {
        sender,
        receiver: tokio::sync::Mutex::new(receiver),
    });
    let weak = Arc::downgrade(&carrier);
    let peer = "192.0.2.1:443".parse().unwrap();
    let factory = OutboundDatagramSocketFactory::new(Default::default()).with_relay(Arc::new(
        move |actual| {
            assert_eq!(actual, peer);
            let carrier = carrier.clone();
            Box::pin(async move { Ok(carrier as Arc<dyn ConnectedDatagram>) })
        },
    ));
    assert_eq!(
        factory.bind_std(peer).unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    assert!(factory.bind_tokio(peer).await.is_err());
    let socket = factory
        .with_observer(Some(meter.clone()))
        .open_socket(peer)
        .await
        .unwrap();

    let mut completed_bytes = 0;
    for payload in [b"one".as_slice(), &[0x57; 1600], b"last"] {
        socket
            .try_send(&quinn::udp::Transmit {
                destination: peer,
                contents: payload,
                ecn: None,
                segment_size: None,
                src_ip: None,
            })
            .unwrap();
        // Current-thread worker cannot run before this await. Queue admission
        // alone must not change the actual carrier TX observation.
        assert_eq!(
            meter.tx.load(std::sync::atomic::Ordering::Relaxed),
            completed_bytes
        );
        let mut bytes = [0; 2048];
        let mut meta = [quinn::udp::RecvMeta::default()];
        let count = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            std::future::poll_fn(|cx| {
                socket.poll_recv(cx, &mut [IoSliceMut::new(&mut bytes)], &mut meta)
            }),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(count, 1);
        assert_eq!(meta[0].addr, peer);
        assert_eq!(&bytes[..meta[0].len], payload);
        completed_bytes += payload.len() as u64;
        assert_eq!(
            meter.tx.load(std::sync::atomic::Ordering::Relaxed),
            completed_bytes
        );
        assert_eq!(
            meter.rx.load(std::sync::atomic::Ordering::Relaxed),
            completed_bytes
        );
    }
    let bad = socket
        .try_send(&quinn::udp::Transmit {
            destination: "192.0.2.2:443".parse().unwrap(),
            contents: b"no bypass",
            ecn: None,
            segment_size: None,
            src_ip: None,
        })
        .unwrap_err();
    assert_eq!(bad.kind(), io::ErrorKind::InvalidInput);
    drop(socket);
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        while weak.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("socket drop releases the carrier and its pending receive future");
}

#[cfg(unix)]
#[tokio::test]
async fn open_socket_guards_quinn_try_send_against_protector_rotation() {
    use std::io;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use zero_platform_tokio::{RawSocketDescriptor, SocketProtector};

    #[derive(Default)]
    struct CountingProtector {
        calls: AtomicUsize,
    }
    impl SocketProtector for CountingProtector {
        fn protect_fd(&self, _fd: RawSocketDescriptor) -> io::Result<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    let control = EgressInterfaceControl::default();
    let p1 = Arc::new(CountingProtector::default());
    let p2 = Arc::new(CountingProtector::default());
    control.set_socket_protector(Some(p1.clone())).unwrap();

    let remote: SocketAddr = "1.1.1.1:443".parse().unwrap();
    let loopback_sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let loopback_peer = loopback_sink.local_addr().unwrap();

    let factory = OutboundDatagramSocketFactory::new(control.clone());
    let socket = factory
        .open_socket(remote)
        .await
        .expect("open protected native Quinn UDP socket");
    assert_eq!(p1.calls.load(Ordering::SeqCst), 1);

    let mut poller = socket.clone().create_io_poller();
    std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
        .await
        .expect("Quinn UDP socket becomes writable");

    socket
        .try_send(&quinn::udp::Transmit {
            destination: loopback_peer,
            contents: b"loop-ok",
            ecn: None,
            segment_size: None,
            src_ip: None,
        })
        .expect("loopback try_send succeeds before protector rotation");

    control.set_socket_protector(Some(p2)).unwrap();
    let err = socket
        .try_send(&quinn::udp::Transmit {
            destination: remote,
            contents: b"stale-quic",
            ecn: None,
            segment_size: None,
            src_ip: None,
        })
        .expect_err("rotated protector must reject non-loopback Quinn try_send");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
        .await
        .expect("Quinn UDP socket remains writable");
    socket
        .try_send(&quinn::udp::Transmit {
            destination: loopback_peer,
            contents: b"loop-after",
            ecn: None,
            segment_size: None,
            src_ip: None,
        })
        .expect("loopback try_send still succeeds after rotation");

    // Verify receive roundtrip over the per-syscall guarded metadata socket as well.
    let mut rx_buf = [0u8; 32];
    let (n, from) = loopback_sink.recv_from(&mut rx_buf).await.unwrap();
    assert_eq!(&rx_buf[..n], b"loop-ok");
    let (n2, _) = loopback_sink.recv_from(&mut rx_buf).await.unwrap();
    assert_eq!(&rx_buf[..n2], b"loop-after");
    loopback_sink.send_to(b"pong", from).await.unwrap();
    let mut recv_buf = [0u8; 32];
    let mut meta = [quinn::udp::RecvMeta::default()];
    let received = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        std::future::poll_fn(|cx| {
            socket.poll_recv(
                cx,
                &mut [std::io::IoSliceMut::new(&mut recv_buf)],
                &mut meta,
            )
        }),
    )
    .await
    .expect("Quinn guarded socket poll_recv completes")
    .expect("Quinn guarded socket poll_recv succeeds");
    assert_eq!(received, 1);
    assert_eq!(meta[0].addr, loopback_peer);
    assert_eq!(&recv_buf[..meta[0].len], b"pong");
}

#[cfg(unix)]
#[tokio::test]
async fn guarded_quinn_socket_drops_native_emsgsize_without_fabricating_tx_stats_and_keeps_protector_fail_closed(
) {
    use std::io;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use zero_platform_tokio::{RawSocketDescriptor, SocketProtector};

    struct NoopProtector;
    impl SocketProtector for NoopProtector {
        fn protect_fd(&self, _fd: RawSocketDescriptor) -> io::Result<()> {
            Ok(())
        }
    }

    #[derive(Debug, Default)]
    struct CountingObserver {
        boundaries: AtomicU64,
        tx_bytes: AtomicU64,
        tx_packets: AtomicU64,
        rx_bytes: AtomicU64,
        rx_packets: AtomicU64,
        errors: AtomicU64,
    }
    impl zero_traits::IoObserver for CountingObserver {
        fn datagram_boundary(&self) {
            self.boundaries.fetch_add(1, Ordering::SeqCst);
        }
        fn received(&self, bytes: usize) {
            self.rx_bytes.fetch_add(bytes as u64, Ordering::SeqCst);
        }
        fn sent(&self, bytes: usize) {
            self.tx_bytes.fetch_add(bytes as u64, Ordering::SeqCst);
        }
        fn received_datagram(&self, bytes: usize) {
            self.received(bytes);
            self.rx_packets.fetch_add(1, Ordering::SeqCst);
        }
        fn sent_datagram(&self, bytes: usize) {
            self.sent(bytes);
            self.tx_packets.fetch_add(1, Ordering::SeqCst);
        }
        fn error(&self) {
            self.errors.fetch_add(1, Ordering::SeqCst);
        }
        fn dropped(&self) {}
    }

    let control = EgressInterfaceControl::default();
    let p1: Arc<dyn SocketProtector> = Arc::new(NoopProtector);
    let p2: Arc<dyn SocketProtector> = Arc::new(NoopProtector);
    control.set_socket_protector(Some(p1)).unwrap();

    let remote: SocketAddr = "1.1.1.1:443".parse().unwrap();
    let loopback_sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let loopback_peer = loopback_sink.local_addr().unwrap();

    let observer = Arc::new(CountingObserver::default());
    let factory =
        OutboundDatagramSocketFactory::new(control.clone()).with_observer(Some(observer.clone()));
    let socket = factory
        .open_socket(remote)
        .await
        .expect("open protected native Quinn UDP socket with observer");
    assert_eq!(observer.boundaries.load(Ordering::SeqCst), 1);

    let mut poller = socket.clone().create_io_poller();
    std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
        .await
        .expect("Quinn UDP socket becomes writable");

    // 65536 bytes exceeds the IPv4 UDP datagram limit and triggers native EMSGSIZE.
    let oversized = vec![0xabu8; 65536];
    socket
        .try_send(&quinn::udp::Transmit {
            destination: loopback_peer,
            contents: &oversized,
            ecn: None,
            segment_size: None,
            src_ip: None,
        })
        .expect("native EMSGSIZE must be treated as a nonfatal drop rather than killing Quinn");
    assert_eq!(
        observer.tx_bytes.load(Ordering::SeqCst),
        0,
        "dropped native send must not fabricate sent_datagram bytes"
    );
    assert_eq!(
        observer.tx_packets.load(Ordering::SeqCst),
        0,
        "dropped native send must not fabricate sent_datagram packet count"
    );
    assert_eq!(
        observer.errors.load(Ordering::SeqCst),
        1,
        "dropped native send must record an observer error"
    );
    assert_eq!(
        loopback_sink.try_recv(&mut [0u8; 16]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock,
        "oversized datagram must actually have been rejected by the OS"
    );

    // Subsequent normal small datagram send and receive must still succeed.
    std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
        .await
        .expect("Quinn UDP socket remains writable after EMSGSIZE drop");
    socket
        .try_send(&quinn::udp::Transmit {
            destination: loopback_peer,
            contents: b"small-ok",
            ecn: None,
            segment_size: None,
            src_ip: None,
        })
        .expect("normal datagram send succeeds after EMSGSIZE drop");
    assert_eq!(observer.tx_bytes.load(Ordering::SeqCst), 8);
    assert_eq!(observer.tx_packets.load(Ordering::SeqCst), 1);
    assert_eq!(observer.errors.load(Ordering::SeqCst), 1);

    let mut rx_buf = [0u8; 32];
    let (n, from) = loopback_sink.recv_from(&mut rx_buf).await.unwrap();
    assert_eq!(&rx_buf[..n], b"small-ok");
    loopback_sink.send_to(b"small-rx", from).await.unwrap();

    let mut recv_buf = [0u8; 32];
    let mut meta = [quinn::udp::RecvMeta::default()];
    let received = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        std::future::poll_fn(|cx| {
            socket.poll_recv(
                cx,
                &mut [std::io::IoSliceMut::new(&mut recv_buf)],
                &mut meta,
            )
        }),
    )
    .await
    .expect("Quinn guarded socket poll_recv completes")
    .expect("Quinn guarded socket poll_recv succeeds");
    assert_eq!(received, 1);
    assert_eq!(&recv_buf[..meta[0].len], b"small-rx");
    assert_eq!(observer.rx_bytes.load(Ordering::SeqCst), 8);
    assert_eq!(observer.rx_packets.load(Ordering::SeqCst), 1);

    // Local metadata validation errors must still fail closed.
    let invalid = socket
        .try_send(&quinn::udp::Transmit {
            destination: loopback_peer,
            contents: b"bad",
            ecn: None,
            segment_size: Some(0),
            src_ip: None,
        })
        .expect_err("invalid local segment_size must fail closed");
    assert_eq!(invalid.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(observer.tx_bytes.load(Ordering::SeqCst), 8);
    assert_eq!(observer.tx_packets.load(Ordering::SeqCst), 1);
    assert_eq!(observer.errors.load(Ordering::SeqCst), 2);

    // Rotating the SocketProtector must still immediately return Local PermissionDenied.
    control.set_socket_protector(Some(p2)).unwrap();
    let denied = socket
        .try_send(&quinn::udp::Transmit {
            destination: remote,
            contents: b"rotated-protector",
            ecn: None,
            segment_size: None,
            src_ip: None,
        })
        .expect_err("rotated protector must still fail closed with PermissionDenied");
    assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(observer.tx_bytes.load(Ordering::SeqCst), 8);
    assert_eq!(observer.tx_packets.load(Ordering::SeqCst), 1);
    assert_eq!(observer.errors.load(Ordering::SeqCst), 3);
}
