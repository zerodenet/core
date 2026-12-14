use std::io;
#[cfg(unix)]
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroUsize,
    sync::atomic::{AtomicUsize, Ordering},
    sync::Arc,
};

use tokio::net::TcpListener;
use zero_traits::IpAddress;

use crate::TokioSocket;
#[cfg(unix)]
use crate::{
    controlled_datagram::ControlledDatagramOwner,
    controlled_icmp::{ControlledIcmpOwner, ControlledIcmpSocket},
    socket_protector::SocketProtectorHandle,
    EgressInterfaceControl, RawSocketDescriptor, SocketProtector,
};

#[cfg(unix)]
#[derive(Default)]
struct CountingProtector {
    calls: AtomicUsize,
}

#[cfg(unix)]
impl CountingProtector {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
        })
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[cfg(unix)]
impl SocketProtector for CountingProtector {
    fn protect_fd(&self, _fd: RawSocketDescriptor) -> io::Result<()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test]
async fn android_guarded_socket_connect_and_resolver_forbid_os_dns_and_unprotected_remote() {
    // General hostnames must be refused statically without invoking OS DNS.
    let err = TokioSocket::connect_literal_or_localhost_guarded("example.com:80", true)
        .await
        .expect_err("non-literal hostname must fail closed without OS DNS");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    let err = crate::resolve_literal_or_localhost_ips("example.com")
        .expect_err("TokioResolver Android path must reject non-literal hostnames");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    // Non-loopback IP literals must fail closed when no protector is supplied.
    let err = TokioSocket::connect_literal_or_localhost_guarded("1.1.1.1:443", true)
        .await
        .expect_err("non-loopback IP literal without protector must fail closed");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    // Loopback literals and `localhost` resolve statically and connect cleanly.
    assert_eq!(
        crate::resolve_literal_or_localhost_ips("127.0.0.1").unwrap(),
        vec![IpAddress::V4([127, 0, 0, 1])]
    );
    assert_eq!(
        crate::resolve_literal_or_localhost_ips("localhost").unwrap(),
        vec![
            IpAddress::V4([127, 0, 0, 1]),
            IpAddress::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        ]
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accept_task = tokio::spawn(async move {
        let _ = listener.accept().await.unwrap();
    });
    let stream = TokioSocket::connect_literal_or_localhost_guarded(&addr.to_string(), true)
        .await
        .expect("loopback literal connect succeeds under Android policy");
    drop(stream);
    accept_task.await.unwrap();

    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port2 = listener2.local_addr().unwrap().port();
    let accept_task2 = tokio::spawn(async move {
        let _ = listener2.accept().await.unwrap();
    });
    let stream2 =
        TokioSocket::connect_literal_or_localhost_guarded(&format!("localhost:{port2}"), true)
            .await
            .expect("localhost connect succeeds statically under Android policy");
    drop(stream2);
    accept_task2.await.unwrap();
}

#[cfg(unix)]
#[test]
fn icmp_guard_allows_protected_at_bind_and_blocks_unprotected_or_rotated_non_loopback() {
    let remote = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // No EgressInterfaceControl: protected_at_bind = true MUST pass under Android policy (NEW-B1).
    assert!(
        ControlledIcmpSocket::guard_peer_send_with_policy(None, None, true, remote, true).is_ok(),
        "protected_at_bind ICMP FD must not be falsely rejected on Android"
    );
    // No EgressInterfaceControl: unprotected non-loopback MUST fail closed under Android policy.
    let err = ControlledIcmpSocket::guard_peer_send_with_policy(None, None, false, remote, true)
        .err()
        .expect("unprotected non-loopback ICMP FD must fail closed on Android");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    // Loopback is always allowed.
    assert!(
        ControlledIcmpSocket::guard_peer_send_with_policy(None, None, false, loopback, true)
            .is_ok()
    );

    // With EgressInterfaceControl: matching protector passes, rotated protector fails closed.
    let egress = EgressInterfaceControl::default();
    let p1 = CountingProtector::new();
    let p2 = CountingProtector::new();
    egress.set_socket_protector(Some(p1.clone())).unwrap();
    let h1 = SocketProtectorHandle::new(p1);
    assert!(ControlledIcmpSocket::guard_peer_send_with_policy(
        Some(&egress),
        Some(&h1),
        true,
        remote,
        true
    )
    .is_ok());

    egress.set_socket_protector(Some(p2)).unwrap();
    let err = ControlledIcmpSocket::guard_peer_send_with_policy(
        Some(&egress),
        Some(&h1),
        true,
        remote,
        true,
    )
    .err()
    .expect("rotated protector must reject sends on old ICMP FD");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
}

#[cfg(unix)]
#[tokio::test]
async fn datagram_listener_with_explicit_protector_records_protected_at_bind() {
    let mut owner = ControlledDatagramOwner::new(NonZeroUsize::new(4).unwrap());
    let protector = CountingProtector::new();
    let (rx, tx, mut ctrl) = owner
        .bind_listener_with_protector(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            NonZeroUsize::new(4).unwrap(),
            Some(protector.as_ref()),
        )
        .expect("bind protected listener");
    assert_eq!(protector.calls(), 1);
    assert!(
        tx.is_protected_at_bind(),
        "explicit protector bind must record protected_at_bind"
    );
    drop(rx);
    drop(tx);
    ctrl.close().unwrap();

    let (rx_u, tx_u, mut ctrl_u) = owner
        .bind_listener_with_protector(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            NonZeroUsize::new(4).unwrap(),
            None,
        )
        .expect("bind unprotected listener");
    assert!(
        !tx_u.is_protected_at_bind(),
        "unprotected listener bind must not claim protected_at_bind"
    );
    drop(rx_u);
    drop(tx_u);
    ctrl_u.close().unwrap();

    // Also verify TokioDatagramSocket explicit-protector bind records protected_at_bind.
    let p_udp = CountingProtector::new();
    let sock_p = crate::TokioDatagramSocket::bind_for_peer_on_with_protector(
        SocketAddr::from(([127, 0, 0, 1], 9)),
        None,
        Some(p_udp.as_ref()),
    )
    .await
    .expect("bind protected TokioDatagramSocket");
    assert_eq!(p_udp.calls(), 1);
    assert!(sock_p.is_protected_at_bind());
    drop(sock_p);

    let sock_u = crate::TokioDatagramSocket::bind_for_peer_on_with_protector(
        SocketAddr::from(([127, 0, 0, 1], 9)),
        None,
        None,
    )
    .await
    .expect("bind unprotected TokioDatagramSocket");
    assert!(!sock_u.is_protected_at_bind());
    drop(sock_u);

    // Also exercise ControlledIcmpOwner::bind_with_protector when OS permits ICMP sockets.
    let mut icmp_owner = ControlledIcmpOwner::new(
        NonZeroUsize::new(2).unwrap(),
        crate::contract::CancellationToken::new(),
    );
    let icmp_protector = CountingProtector::new();
    if let Ok(mut sock) = icmp_owner.bind_with_protector(
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        None,
        Some(icmp_protector.as_ref()),
    ) {
        assert_eq!(icmp_protector.calls(), 1);
        let _ = sock.connect(IpAddr::V4(Ipv4Addr::LOCALHOST)).await;
        let _ = icmp_owner.close(&sock);
    }
}

#[tokio::test]
async fn android_guarded_listener_and_datagram_bind_forbid_os_dns_and_allow_literals_and_localhost()
{
    // B6: general hostnames must be rejected statically without OS DNS.
    let err = crate::TokioListener::bind_literal_or_localhost_guarded("example.com:8080")
        .await
        .expect_err("TokioListener::bind Android path must reject non-literal hostnames");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    let err = crate::TokioDatagramSocket::bind_literal_or_localhost_guarded("example.com:8080")
        .await
        .expect_err("TokioDatagramSocket::bind Android path must reject non-literal hostnames");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    // Invalid addresses fail with InvalidInput without touching OS DNS.
    assert_eq!(
        crate::TokioListener::bind_literal_or_localhost_guarded("invalid-no-port")
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        crate::TokioDatagramSocket::bind_literal_or_localhost_guarded("invalid-no-port")
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );

    // IP literals and `localhost` bind cleanly via static resolution.
    let listener_lit = crate::TokioListener::bind_literal_or_localhost_guarded("127.0.0.1:0")
        .await
        .expect("IP literal TCP bind succeeds");
    assert!(listener_lit.local_addr().unwrap().ip().is_loopback());

    let listener_local = crate::TokioListener::bind_literal_or_localhost_guarded("localhost:0")
        .await
        .expect("localhost TCP bind succeeds statically");
    assert!(listener_local.local_addr().unwrap().ip().is_loopback());

    let udp_lit = crate::TokioDatagramSocket::bind_literal_or_localhost_guarded("127.0.0.1:0")
        .await
        .expect("IP literal UDP bind succeeds");
    assert!(udp_lit.local_addr().unwrap().ip().is_loopback());

    let udp_local = crate::TokioDatagramSocket::bind_literal_or_localhost_guarded("localhost:0")
        .await
        .expect("localhost UDP bind succeeds statically");
    assert!(udp_local.local_addr().unwrap().ip().is_loopback());
}

#[cfg(unix)]
#[tokio::test]
async fn b5_controlled_datagram_metadata_policy_udp_and_send_packet_reject_rotated_protector() {
    use crate::controlled_datagram::metadata::{
        MetadataLimits, MetadataOwner, MetadataSendErrorOrigin, MetadataTransmit,
    };
    use zero_traits::DialPolicy;

    let remote = SocketAddr::from(([1, 1, 1, 1], 443));
    let loopback_sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let loopback_peer = loopback_sink.local_addr().unwrap();

    // 1. ControlledDatagramOwner::acquire_with_egress (Hosted DNS UDP / Carrier / BoundDatagram)
    let egress = EgressInterfaceControl::default();
    let p1 = CountingProtector::new();
    let p2 = CountingProtector::new();
    egress.set_socket_protector(Some(p1.clone())).unwrap();
    let selection = egress
        .select_for_peer_with_policy(remote, &DialPolicy::default())
        .unwrap();
    let mut owner = ControlledDatagramOwner::new(NonZeroUsize::new(2).unwrap());
    let sock = owner
        .acquire_with_egress(
            remote,
            None,
            &DialPolicy::default(),
            &selection,
            Some(&egress),
        )
        .expect("acquire controlled datagram with egress");
    assert_eq!(p1.calls(), 1);
    sock.send_to_addr(b"ok", loopback_peer)
        .await
        .expect("loopback send succeeds before rotation");

    egress.set_socket_protector(Some(p2.clone())).unwrap();
    let err = sock
        .send_to_addr(b"blocked", remote)
        .await
        .expect_err("rotated protector must reject non-loopback send on ControlledDatagramSocket");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    sock.send_to_addr(b"ok-loopback", loopback_peer)
        .await
        .expect("loopback send still succeeds after rotation");
    sock.close().unwrap();

    // 2. MetadataOwner::acquire_with_egress (QuicPool / Hysteria2)
    let egress_meta = EgressInterfaceControl::default();
    let mp1 = CountingProtector::new();
    let mp2 = CountingProtector::new();
    egress_meta.set_socket_protector(Some(mp1.clone())).unwrap();
    let meta_sel = egress_meta
        .select_for_peer_with_policy(remote, &DialPolicy::default())
        .unwrap();
    let mut meta_owner = MetadataOwner::new(MetadataLimits {
        main_sockets: NonZeroUsize::new(1).unwrap(),
        probe_sockets: NonZeroUsize::new(1).unwrap(),
        probe_attempts_per_initialization: NonZeroUsize::new(4).unwrap(),
        write_pollers: NonZeroUsize::new(2).unwrap(),
        concurrent_send_calls: NonZeroUsize::new(2).unwrap(),
    })
    .unwrap();
    let granted = meta_owner
        .acquire_with_egress(
            remote,
            &DialPolicy::default(),
            &meta_sel,
            Some(&egress_meta),
        )
        .expect("acquire metadata datagram with egress");
    assert_eq!(mp1.calls(), 1);
    egress_meta.set_socket_protector(Some(mp2)).unwrap();
    let failure = granted
        .tx
        .try_send_detailed(&MetadataTransmit {
            destination: remote,
            ecn: None,
            contents: b"quic",
            segment_size: None,
            source_ip: None,
        })
        .expect_err("rotated protector must reject MetadataDatagramTx send");
    assert_eq!(failure.error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(
        failure.origin,
        MetadataSendErrorOrigin::Local,
        "protector mismatch must be classified as local rejection, not native OS fault"
    );
    drop(granted.rx);
    drop(granted.tx);
    let mut ctrl = granted.control;
    ctrl.close().unwrap();

    // 3. TokioDatagramSocket::bind_for_peer_with_policy_preserving_port_with_egress
    let egress_policy = EgressInterfaceControl::default();
    let pp1 = CountingProtector::new();
    let pp2 = CountingProtector::new();
    egress_policy
        .set_socket_protector(Some(pp1.clone()))
        .unwrap();
    let policy_sel = egress_policy
        .select_for_peer_with_policy(remote, &DialPolicy::default())
        .unwrap();
    let policy_sock =
        crate::TokioDatagramSocket::bind_for_peer_with_policy_preserving_port_with_egress(
            remote,
            None,
            &DialPolicy::default(),
            &policy_sel,
            Some(&egress_policy),
        )
        .await
        .expect("bind policy UDP socket with egress");
    assert_eq!(pp1.calls(), 1);
    egress_policy.set_socket_protector(Some(pp2)).unwrap();
    let err = policy_sock
        .send_to_addr(b"blocked", remote)
        .await
        .expect_err(
            "rotated protector must reject non-loopback send on policy TokioDatagramSocket",
        );
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    drop(policy_sock);

    // 4. ControlledDatagramListenerTx::send_packet (WireGuard / raw-IP outer send)
    let egress_pkt = EgressInterfaceControl::default();
    let lp1 = CountingProtector::new();
    let lp2 = CountingProtector::new();
    egress_pkt.set_socket_protector(Some(lp1.clone())).unwrap();
    let mut listener_owner = ControlledDatagramOwner::new(NonZeroUsize::new(2).unwrap());
    let (rx, tx, mut lctrl) = listener_owner
        .bind_listener_with_egress(
            SocketAddr::from(([0, 0, 0, 0], 0)),
            NonZeroUsize::new(4).unwrap(),
            Some(&egress_pkt),
        )
        .expect("bind listener with egress");
    assert_eq!(lp1.calls(), 1);
    tx.send_packet(b"loop", loopback_peer, &egress_pkt)
        .await
        .expect("loopback send_packet succeeds");
    egress_pkt.set_socket_protector(Some(lp2)).unwrap();
    let err = tx
        .send_packet(b"wg-blocked", remote, &egress_pkt)
        .await
        .expect_err("rotated protector must reject non-loopback send_packet");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    drop(rx);
    drop(tx);
    lctrl.close().unwrap();

    // 5. Bare IcmpSocket guard policy (unmanaged Android fail-closed + managed rotation)
    let remote_ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let loopback_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let err = crate::IcmpSocket::guard_peer_send_with_policy(None, None, true, remote_ip, true)
        .err()
        .expect("bare unmanaged IcmpSocket must fail closed for non-loopback under Android policy");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(
        crate::IcmpSocket::guard_peer_send_with_policy(None, None, false, loopback_ip, true)
            .is_ok()
    );
    let egress_icmp = EgressInterfaceControl::default();
    let ip1 = CountingProtector::new();
    let ip2 = CountingProtector::new();
    egress_icmp.set_socket_protector(Some(ip1.clone())).unwrap();
    let ih1 = SocketProtectorHandle::new(ip1);
    assert!(crate::IcmpSocket::guard_peer_send_with_policy(
        Some(&egress_icmp),
        Some(&ih1),
        true,
        remote_ip,
        true
    )
    .is_ok());
    egress_icmp.set_socket_protector(Some(ip2)).unwrap();
    let err = crate::IcmpSocket::guard_peer_send_with_policy(
        Some(&egress_icmp),
        Some(&ih1),
        true,
        remote_ip,
        true,
    )
    .err()
    .expect("rotated protector must reject managed bare IcmpSocket send");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b5_send_guards_never_deadlock_under_concurrent_protector_writer() {
    use std::sync::atomic::AtomicBool;
    use zero_traits::DialPolicy;

    let egress = EgressInterfaceControl::default();
    let p1 = CountingProtector::new();
    let p2 = CountingProtector::new();
    egress.set_socket_protector(Some(p1.clone())).unwrap();

    let loopback_sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let loopback_peer = loopback_sink.local_addr().unwrap();
    let selection = egress
        .select_for_peer_with_policy(loopback_peer, &DialPolicy::default())
        .unwrap();

    let mut owner = ControlledDatagramOwner::new(NonZeroUsize::new(2).unwrap());
    let sock = owner
        .acquire_with_egress(
            loopback_peer,
            None,
            &DialPolicy::default(),
            &selection,
            Some(&egress),
        )
        .unwrap();
    let (rx, tx, mut lctrl) = owner
        .bind_listener_with_egress(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            NonZeroUsize::new(4).unwrap(),
            Some(&egress),
        )
        .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_writer = stop.clone();
    let egress_writer = egress.clone();
    let writer = std::thread::spawn(move || {
        let mut toggle = false;
        while !stop_writer.load(Ordering::Relaxed) {
            let next: Arc<dyn SocketProtector> = if toggle { p1.clone() } else { p2.clone() };
            egress_writer.set_socket_protector(Some(next)).unwrap();
            toggle = !toggle;
        }
    });

    // Hammer both ControlledDatagramSocket::send_to_addr and
    // ControlledDatagramListenerTx::{send_to_addr, send_packet} while a writer
    // thread continuously acquires `send.write()`. Any nested same-thread
    // `send.read()` would deadlock immediately under Linux glibc writer-preferring RwLock.
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        for _ in 0..100 {
            sock.send_to_addr(b"cd", loopback_peer).await.unwrap();
            tx.send_to_addr(b"lt", loopback_peer).await.unwrap();
            tx.send_packet(b"lp", loopback_peer, &egress).await.unwrap();
        }
    })
    .await
    .expect("single-lock send guards must never deadlock against concurrent protector writer");

    stop.store(true, Ordering::Relaxed);
    writer.join().unwrap();
    drop(rx);
    drop(tx);
    lctrl.close().unwrap();
    sock.close().unwrap();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b5_round4_guarded_metadata_udp_socket_per_syscall_send_and_rotation() {
    use crate::controlled_datagram::metadata::{
        GuardedMetadataUdpSocket, MetadataReceive, MetadataSendErrorOrigin, MetadataTransmit,
        BATCH_SIZE,
    };
    use std::io::IoSliceMut;
    use std::sync::atomic::AtomicBool;

    let egress = EgressInterfaceControl::default();
    let p1 = CountingProtector::new();
    let p2 = CountingProtector::new();
    egress.set_socket_protector(Some(p1.clone())).unwrap();

    let remote: SocketAddr = "1.1.1.1:443".parse().unwrap();
    let selection = egress.select_for_peer(remote);
    let protection = selection.bound_fd_protection();

    let std_sock = crate::bind_std_datagram_socket_for_peer_with_protector(
        remote,
        selection.interface(),
        Some(p1.as_ref()),
    )
    .expect("bind protected std UDP socket");
    assert_eq!(p1.calls(), 1);
    let guarded = Arc::new(
        GuardedMetadataUdpSocket::from_std(std_sock, Some(egress.clone()), protection)
            .expect("wrap GuardedMetadataUdpSocket"),
    );

    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink.local_addr().unwrap();

    let mut poller = guarded.create_write_poller();
    std::future::poll_fn(|cx| poller.poll_writable(cx))
        .await
        .expect("GuardedMetadataUdpSocket becomes writable");

    let outcome = guarded
        .try_send(&MetadataTransmit {
            destination: sink_addr,
            contents: b"meta-round4",
            source_ip: None,
            ecn: None,
            segment_size: None,
        })
        .expect("loopback send via GuardedMetadataUdpSocket succeeds");
    assert_eq!(outcome.bytes, 11);

    let mut rx_buf = [0u8; 32];
    let (n, src) = sink.recv_from(&mut rx_buf).await.unwrap();
    assert_eq!(&rx_buf[..n], b"meta-round4");

    // Verify receive path on GuardedMetadataUdpSocket as well.
    sink.send_to(b"reply-round4", src).await.unwrap();
    let mut recv_storage = [0u8; 64];
    let mut recv_meta = [MetadataReceive::default(); BATCH_SIZE];
    let count = std::future::poll_fn(|cx| {
        guarded.poll_recv(
            cx,
            &mut [IoSliceMut::new(&mut recv_storage)],
            &mut recv_meta,
        )
    })
    .await
    .expect("GuardedMetadataUdpSocket poll_recv succeeds");
    assert_eq!(count, 1);
    assert_eq!(recv_meta[0].source, sink_addr);
    assert_eq!(&recv_storage[..recv_meta[0].len], b"reply-round4");

    // Stress concurrent protector rotation against loopback sends: zero deadlock.
    let stop = Arc::new(AtomicBool::new(false));
    let stop_writer = stop.clone();
    let egress_writer = egress.clone();
    let p1_w = p1.clone();
    let p2_w = p2.clone();
    let writer = std::thread::spawn(move || {
        let mut toggle = false;
        while !stop_writer.load(Ordering::Relaxed) {
            let next: Arc<dyn SocketProtector> = if toggle { p1_w.clone() } else { p2_w.clone() };
            egress_writer.set_socket_protector(Some(next)).unwrap();
            toggle = !toggle;
        }
    });

    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        for _ in 0..64 {
            std::future::poll_fn(|cx| poller.poll_writable(cx))
                .await
                .unwrap();
            let _ = guarded.try_send(&MetadataTransmit {
                destination: sink_addr,
                contents: b"hammer",
                source_ip: None,
                ecn: None,
                segment_size: None,
            });
        }
    })
    .await
    .expect("GuardedMetadataUdpSocket must never deadlock under concurrent protector writer");

    stop.store(true, Ordering::Relaxed);
    writer.join().unwrap();

    // After rotating to p2, non-loopback send must fail closed locally.
    egress.set_socket_protector(Some(p2)).unwrap();
    let failure = guarded
        .try_send_detailed(&MetadataTransmit {
            destination: remote,
            contents: b"stale",
            source_ip: None,
            ecn: None,
            segment_size: None,
        })
        .expect_err("rotated protector must reject non-loopback GuardedMetadataUdpSocket send");
    assert_eq!(failure.error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(failure.origin, MetadataSendErrorOrigin::Local);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b5_round4_icmp_connect_and_send_are_mutually_exclusive_across_peer_switch() {
    use std::{net::Ipv6Addr, num::NonZeroU16, sync::atomic::AtomicBool, time::Duration};
    use tokio::time::timeout;

    fn dual_stack_udp() -> tokio::net::UdpSocket {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        socket.set_only_v6(false).unwrap();
        socket
            .bind(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0).into())
            .unwrap();
        socket.set_nonblocking(true).unwrap();
        tokio::net::UdpSocket::from_std(socket.into()).unwrap()
    }

    let egress = EgressInterfaceControl::default();
    let p1 = CountingProtector::new();
    let p2 = CountingProtector::new();
    egress.set_socket_protector(Some(p1.clone())).unwrap();
    let h1 = SocketProtectorHandle::new(p1.clone());

    let loopback = IpAddr::V6(Ipv6Addr::LOCALHOST);
    // Exercise the non-loopback policy branch without transmitting off-host.
    // The dual-stack receiver owns one nonzero port on both real paths.
    let remote = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
    assert!(!remote.is_loopback());
    let sink = dual_stack_udp();
    let port = NonZeroU16::new(sink.local_addr().unwrap().port()).unwrap();
    let icmp = Arc::new(crate::IcmpSocket::from_test_udp(
        dual_stack_udp(),
        port,
        egress.clone(),
        h1,
    ));

    // 1. Connect to loopback while p1 is active.
    icmp.connect(loopback).await.expect("connect loopback");
    assert_eq!(icmp.recorded_connected_peer(), Some(loopback));

    // 2. Rotate protector to p2: switching connect to non-loopback must fail
    //    closed and keep the previously connected loopback peer intact.
    egress.set_socket_protector(Some(p2.clone())).unwrap();
    let (entered, release, send_blocked) = icmp.test_connect_and_send_gate();
    let connecting = icmp.clone();
    let connector = tokio::spawn(async move { connecting.connect(remote).await });
    timeout(Duration::from_secs(3), entered)
        .await
        .unwrap()
        .unwrap();
    let sending = icmp.clone();
    let sender = tokio::spawn(async move { sending.send(b"original peer").await });
    timeout(Duration::from_secs(3), send_blocked)
        .await
        .unwrap()
        .unwrap();
    assert!(
        !sender.is_finished(),
        "send cannot inspect the peer while connect holds write access"
    );
    release.send(()).unwrap();
    let err = timeout(Duration::from_secs(3), connector)
        .await
        .unwrap()
        .unwrap()
        .expect_err("connect to non-loopback must fail after protector rotation");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(
        icmp.recorded_connected_peer(),
        Some(loopback),
        "failed connect must not overwrite recorded connected_peer"
    );
    assert_eq!(
        timeout(Duration::from_secs(3), sender)
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        b"original peer".len()
    );
    let mut bytes = [0; 32];
    let (len, _) = timeout(Duration::from_secs(3), sink.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&bytes[..len], b"original peer");

    // 3. On a fresh wildcard-bound socket, connect to remote under p1, then
    //    rotate to p2: send(&self) MUST observe the new remote peer and reject
    //    with PermissionDenied (never pass as an earlier loopback peer).
    egress.set_socket_protector(Some(p1.clone())).unwrap();
    let h1_remote = SocketProtectorHandle::new(p1.clone());
    let icmp_remote =
        crate::IcmpSocket::from_test_udp(dual_stack_udp(), port, egress.clone(), h1_remote);
    icmp_remote
        .connect(remote)
        .await
        .expect("connect fresh wildcard socket to mapped peer under matching protector");
    assert_eq!(icmp_remote.recorded_connected_peer(), Some(remote));
    assert_eq!(
        icmp_remote.send(b"mapped peer").await.unwrap(),
        b"mapped peer".len()
    );
    let (len, _) = timeout(Duration::from_secs(3), sink.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&bytes[..len], b"mapped peer");
    egress.set_socket_protector(Some(p2.clone())).unwrap();
    let err = icmp_remote
        .send(b"must-be-blocked")
        .await
        .expect_err("send on remote-connected IcmpSocket must fail after rotation");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    icmp_remote
        .close_test_udp()
        .expect("actual UDP original close");

    // 4. Hammer concurrent connect(loopback <-> remote), send(&self), and
    //    set_socket_protector: zero deadlocks and no stale peer bypass.
    egress.set_socket_protector(Some(p1.clone())).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_rotator = stop.clone();
    let egress_rotator = egress.clone();
    let p1_r = p1.clone();
    let p2_r = p2.clone();
    let rotator = std::thread::spawn(move || {
        let mut toggle = false;
        while !stop_rotator.load(Ordering::Relaxed) {
            let next: Arc<dyn SocketProtector> = if toggle { p1_r.clone() } else { p2_r.clone() };
            egress_rotator.set_socket_protector(Some(next)).unwrap();
            toggle = !toggle;
        }
    });

    let icmp_conn = icmp.clone();
    let stop_conn = stop.clone();
    let connector = tokio::spawn(async move {
        let mut use_remote = false;
        while !stop_conn.load(Ordering::Relaxed) {
            let peer = if use_remote { remote } else { loopback };
            let _ = icmp_conn.connect(peer).await;
            use_remote = !use_remote;
            tokio::task::yield_now().await;
        }
    });

    let result = timeout(Duration::from_secs(5), async {
        for _ in 0..80 {
            let _ = icmp.send(b"ping").await;
            let _ = icmp.send_to(b"ping", loopback).await;
            tokio::task::yield_now().await;
        }
    })
    .await;

    stop.store(true, Ordering::Relaxed);
    connector.await.unwrap();
    rotator.join().unwrap();
    result.expect("concurrent IcmpSocket connect/send/protector rotation must not deadlock");
    Arc::try_unwrap(icmp)
        .ok()
        .expect("all worker views returned")
        .close_test_udp()
        .expect("actual original close after worker joins");
    crate::datagram::native_close(sink.into_std().unwrap())
        .expect("actual receiving original close");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b5_round4_topology_writes_serialize_against_bound_fd_send_guard_and_single_layer_raw_send()
{
    use crate::EgressInterface;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;
    use tokio::io::Interest;

    // 1. Holding BoundFdSendGuard MUST block every topology/generation writer
    //    (`replace`, `replace_for`, `mark_unavailable_for`, `replace_tunnel_addresses`,
    //    `invalidate_network`, `clear`) until the guard is dropped.
    let egress = EgressInterfaceControl::default();
    let iface = EgressInterface::new("eth0", 7).unwrap();
    let loopback_peer = SocketAddr::from(([127, 0, 0, 1], 9));

    let (selection, send_guard) = egress
        .guard_bound_fd_send_with_selection(loopback_peer, None)
        .expect("acquire bound-fd send guard");
    let captured_gen = selection.generation();

    let writer_finished = Arc::new(AtomicBool::new(false));
    let writer_finished_bg = writer_finished.clone();
    let egress_bg = egress.clone();
    let iface_bg = iface.clone();
    let writer = std::thread::spawn(move || {
        egress_bg.replace_for(false, Some(iface_bg));
        egress_bg.mark_unavailable_for(false, "link_down");
        egress_bg.replace_tunnel_addresses([IpAddr::V4(Ipv4Addr::new(10, 66, 0, 1))]);
        egress_bg.invalidate_network();
        egress_bg.clear();
        writer_finished_bg.store(true, Ordering::SeqCst);
    });

    // Give the writer thread time to hit `send.write()`. While `send_guard` is
    // held, the generation MUST remain unchanged and the writer MUST stay blocked.
    std::thread::sleep(Duration::from_millis(40));
    assert!(
        !writer_finished.load(Ordering::SeqCst),
        "topology writer must block while BoundFdSendGuard is held"
    );
    assert_eq!(
        egress.generation(),
        captured_gen,
        "egress generation must not advance while BoundFdSendGuard is held"
    );

    drop(send_guard);
    writer.join().unwrap();
    assert!(writer_finished.load(Ordering::SeqCst));
    assert!(egress.generation() > captured_gen);

    // 2. Concurrent `send_packet` + topology mutations must never deadlock.
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink.local_addr().unwrap();
    let mut owner = ControlledDatagramOwner::new(NonZeroUsize::new(2).unwrap());
    let (rx, tx, mut ctrl) = owner
        .bind_listener_with_egress(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            NonZeroUsize::new(4).unwrap(),
            Some(&egress),
        )
        .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_topo = stop.clone();
    let egress_topo = egress.clone();
    let topo_thread = std::thread::spawn(move || {
        let mut toggle = false;
        while !stop_topo.load(Ordering::Relaxed) {
            if toggle {
                egress_topo.replace_for(false, Some(iface.clone()));
            } else {
                egress_topo.mark_unavailable_for(false, "flap");
            }
            egress_topo.clear();
            toggle = !toggle;
        }
    });

    tokio::time::timeout(Duration::from_secs(5), async {
        for _ in 0..80 {
            tx.send_packet(b"topo-ok", sink_addr, &egress)
                .await
                .unwrap();
        }
    })
    .await
    .expect("send_packet must never deadlock under concurrent topology writes");

    stop.store(true, Ordering::Relaxed);
    topo_thread.join().unwrap();
    drop(rx);
    drop(tx);
    ctrl.close().unwrap();

    // 3. Single-layer Tokio readiness check: raw_single_send_to inside one
    //    `try_io(Interest::WRITABLE, ...)` handles both non-empty and empty UDP
    //    datagrams without nesting Tokio readiness.
    let single_sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let single_sink_addr = single_sink.local_addr().unwrap();
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for payload in [b"single-layer".as_slice(), b"".as_slice()] {
        sender.writable().await.unwrap();
        let sent = sender
            .try_io(Interest::WRITABLE, || {
                crate::datagram::raw_single_send_to(&sender, payload, single_sink_addr)
            })
            .expect("single-layer try_io + raw_single_send_to succeeds");
        assert_eq!(sent, payload.len());
        let mut buf = [0u8; 32];
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), single_sink.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], payload);
    }
}
