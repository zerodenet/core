use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use tokio::net::TcpListener;
use zero_traits::IpAddress;

use crate::{
    controlled_datagram::ControlledDatagramOwner,
    controlled_icmp::{ControlledIcmpOwner, ControlledIcmpSocket},
    socket_protector::SocketProtectorHandle,
    EgressInterfaceControl, RawSocketDescriptor, SocketProtector, TokioSocket,
};

#[derive(Default)]
struct CountingProtector {
    calls: AtomicUsize,
}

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
