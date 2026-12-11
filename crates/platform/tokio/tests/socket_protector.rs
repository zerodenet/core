#![cfg(unix)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use zero_core::component::NetworkGeneration;
use zero_platform_tokio::contract::lifecycle::ChannelControl;
use zero_platform_tokio::contract::network::CarrierContext;
use zero_platform_tokio::contract::service::{NetworkService, TcpNetworkRequest};
use zero_platform_tokio::contract::CancellationToken;
use zero_platform_tokio::controlled_datagram::{AcquisitionOutcome, ControlledDatagramOwner};
use zero_platform_tokio::{
    bind_std_datagram_socket_for_peer_with_protector, EgressBindingReason, EgressInterfaceControl,
    PendingTcpConnect, RawSocketDescriptor, SocketProtector, TokioDatagramSocket, TokioSocket,
};
use zero_traits::DialPolicy;

#[derive(Default)]
struct RecordingProtector {
    fail: AtomicBool,
    calls: AtomicUsize,
    fds: Mutex<Vec<RawSocketDescriptor>>,
    saw_unbound_before_io: AtomicBool,
}

impl RecordingProtector {
    fn new(fail: bool) -> Arc<Self> {
        Arc::new(Self {
            fail: AtomicBool::new(fail),
            calls: AtomicUsize::new(0),
            fds: Mutex::new(Vec::new()),
            saw_unbound_before_io: AtomicBool::new(true),
        })
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl SocketProtector for RecordingProtector {
    fn protect_fd(&self, fd: RawSocketDescriptor) -> io::Result<()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.fds.lock().unwrap().push(fd);

        #[cfg(unix)]
        {
            // Verify fd is a valid open socket descriptor.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            // Verify protect_fd is called strictly BEFORE bind/connect (local port == 0).
            let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockname(
                    fd,
                    (&mut storage as *mut libc::sockaddr_storage).cast(),
                    &mut len,
                )
            };
            if rc == 0 {
                let port = match storage.ss_family as libc::c_int {
                    libc::AF_INET => {
                        let sin: &libc::sockaddr_in =
                            unsafe { &*(&storage as *const libc::sockaddr_storage).cast() };
                        u16::from_be(sin.sin_port)
                    }
                    libc::AF_INET6 => {
                        let sin6: &libc::sockaddr_in6 =
                            unsafe { &*(&storage as *const libc::sockaddr_storage).cast() };
                        u16::from_be(sin6.sin6_port)
                    }
                    _ => 0,
                };
                if port != 0 {
                    self.saw_unbound_before_io.store(false, Ordering::SeqCst);
                }
            }
        }

        if self.fail.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "mock VpnService.protect rejected fd",
            ));
        }
        Ok(())
    }
}

#[tokio::test]
async fn tcp_outbound_paths_protect_before_connect_and_fail_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_bg = accepted.clone();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            accepted_bg.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0_u8; 4];
            if stream.read_exact(&mut buf).await.is_ok() {
                let _ = stream.write_all(&buf).await;
            }
        }
    });

    let egress = EgressInterfaceControl::default();
    let ok_protector = RecordingProtector::new(false);
    egress
        .set_socket_protector(Some(ok_protector.clone()))
        .unwrap();

    // 1. TokioSocket::connect_addr_on_with_protector
    let mut s1 =
        TokioSocket::connect_addr_on_with_protector(peer, None, Some(ok_protector.clone()))
            .await
            .expect("protected connect_addr_on");
    s1.write_all(b"ping").await.unwrap();
    let mut resp = [0_u8; 4];
    s1.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp, b"ping");
    assert!(s1.socket_protector().is_some());

    // 2. TokioSocket::connect_addr_with_policy
    let selection = egress
        .select_for_peer_with_policy(peer, &DialPolicy::default())
        .unwrap();
    let mut s2 = TokioSocket::connect_addr_with_policy(peer, &DialPolicy::default(), &selection)
        .await
        .expect("protected connect_addr_with_policy");
    s2.write_all(b"pong").await.unwrap();
    s2.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp, b"pong");

    // 3. PendingTcpConnect::prepare
    let (mut pending, _control) = PendingTcpConnect::prepare(
        peer,
        &DialPolicy::default(),
        &selection,
        CancellationToken::new(),
        None,
    )
    .expect("protected PendingTcpConnect::prepare");
    let mut s3 = pending
        .connect(tokio::time::Instant::now() + std::time::Duration::from_secs(5))
        .await
        .expect("pending connect");
    s3.write_all(b"ctrl").await.unwrap();
    s3.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp, b"ctrl");

    // 4. EgressInterfaceControl::open_tcp (NetworkService)
    let conn = egress
        .open_tcp(
            TcpNetworkRequest {
                peer,
                dial: DialPolicy::default(),
                generation: NetworkGeneration(egress.generation()),
            },
            CarrierContext {
                session: None,
                deadline: Some(tokio::time::Instant::now() + std::time::Duration::from_secs(5)),
                cancel: CancellationToken::new(),
            },
        )
        .await
        .expect("protected NetworkService::open_tcp");
    let mut s4 = conn.io;
    s4.write_all(b"nets").await.unwrap();
    s4.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp, b"nets");

    assert_eq!(ok_protector.calls(), 4);
    assert!(
        ok_protector.saw_unbound_before_io.load(Ordering::SeqCst),
        "protect_fd must be invoked strictly before bind/connect"
    );

    // Fail-closed: switch protector to return error; 0 new connections may reach listener.
    let accepted_before_fail = accepted.load(Ordering::SeqCst);
    let fail_protector = RecordingProtector::new(true);
    egress
        .set_socket_protector(Some(fail_protector.clone()))
        .unwrap();
    let fail_selection = egress
        .select_for_peer_with_policy(peer, &DialPolicy::default())
        .unwrap();

    let err1 =
        TokioSocket::connect_addr_on_with_protector(peer, None, Some(fail_protector.clone()))
            .await
            .unwrap_err();
    assert_eq!(err1.kind(), io::ErrorKind::PermissionDenied);

    let err2 = TokioSocket::connect_addr_with_policy(peer, &DialPolicy::default(), &fail_selection)
        .await
        .unwrap_err();
    assert_eq!(err2.kind(), io::ErrorKind::PermissionDenied);

    let (mut pending, mut control) = PendingTcpConnect::prepare(
        peer,
        &DialPolicy::default(),
        &fail_selection,
        CancellationToken::new(),
        None,
    )
    .unwrap();
    let end = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let err3 = pending
        .connect(end)
        .await
        .err()
        .expect("controlled connect must fail closed");
    assert_eq!(err3.stage(), "protect_socket");
    assert_eq!(err3.error().kind(), io::ErrorKind::PermissionDenied);
    let report = control.wait_closed(end).await.unwrap();
    assert!(report.is_complete());
    assert_eq!(report.closed_io.len(), 1);
    assert!(pending.local_addr().is_err());

    let err4 = egress
        .open_tcp(
            TcpNetworkRequest {
                peer,
                dial: DialPolicy::default(),
                generation: NetworkGeneration(egress.generation()),
            },
            CarrierContext {
                session: None,
                deadline: Some(tokio::time::Instant::now() + std::time::Duration::from_secs(5)),
                cancel: CancellationToken::new(),
            },
        )
        .await
        .err()
        .expect("NetworkService::open_tcp must fail closed");
    assert_eq!(err4.operation, "protect_socket");
    assert_eq!(err4.source.kind(), io::ErrorKind::PermissionDenied);

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(fail_protector.calls(), 4);
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        accepted_before_fail,
        "fail-closed protector must never send SYN / connect to peer"
    );
    server.abort();
}

#[tokio::test]
async fn udp_outbound_paths_protect_before_bind_and_fail_closed() {
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = echo.local_addr().unwrap();

    let egress = EgressInterfaceControl::default();
    let ok_protector = RecordingProtector::new(false);
    egress
        .set_socket_protector(Some(ok_protector.clone()))
        .unwrap();
    let selection = egress
        .select_for_peer_with_policy(peer, &DialPolicy::default())
        .unwrap();

    // 1. bind_std_datagram_socket_for_peer_with_protector
    let std_sock =
        bind_std_datagram_socket_for_peer_with_protector(peer, None, Some(ok_protector.as_ref()))
            .expect("protected std udp");
    drop(std_sock);

    // 2. TokioDatagramSocket::bind_for_peer_on_with_protector
    let u1 = TokioDatagramSocket::bind_for_peer_on_with_protector(
        peer,
        None,
        Some(ok_protector.as_ref()),
    )
    .await
    .expect("protected tokio udp");
    u1.send_to_addr(b"hi", peer).await.unwrap();
    let mut buf = [0_u8; 16];
    let (n, _) = echo.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"hi");

    // 3. TokioDatagramSocket::bind_for_peer_with_policy
    let _u2 =
        TokioDatagramSocket::bind_for_peer_with_policy(peer, &DialPolicy::default(), &selection)
            .await
            .expect("protected policy udp");

    // 4. ControlledDatagramOwner::acquire
    let mut owner = ControlledDatagramOwner::new(std::num::NonZeroUsize::new(2).unwrap());
    let sock = owner
        .acquire(peer, None, &DialPolicy::default(), &selection)
        .expect("protected controlled datagram");
    let _closed = sock.close().expect("close controlled datagram");

    assert_eq!(ok_protector.calls(), 4);
    assert!(
        ok_protector.saw_unbound_before_io.load(Ordering::SeqCst),
        "protect_fd must be invoked strictly before bind()"
    );

    // Fail-closed checks across all 4 UDP factories.
    let fail_protector = RecordingProtector::new(true);
    egress
        .set_socket_protector(Some(fail_protector.clone()))
        .unwrap();
    let fail_selection = egress
        .select_for_peer_with_policy(peer, &DialPolicy::default())
        .unwrap();

    assert_eq!(
        bind_std_datagram_socket_for_peer_with_protector(peer, None, Some(fail_protector.as_ref()))
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        TokioDatagramSocket::bind_for_peer_on_with_protector(
            peer,
            None,
            Some(fail_protector.as_ref()),
        )
        .await
        .unwrap_err()
        .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        TokioDatagramSocket::bind_for_peer_with_policy(
            peer,
            &DialPolicy::default(),
            &fail_selection,
        )
        .await
        .unwrap_err()
        .kind(),
        io::ErrorKind::PermissionDenied
    );
    let Err(err) = owner.acquire(peer, None, &DialPolicy::default(), &fail_selection) else {
        panic!("ControlledDatagramOwner must fail closed");
    };
    assert!(
        matches!(err.outcome, AcquisitionOutcome::Closed(_)),
        "failed protect_fd must immediately close the raw UDP socket with a receipt"
    );
    assert_eq!(fail_protector.calls(), 4);
}

#[test]
fn tun_active_without_physical_interface_is_connectable_when_socket_protector_is_set() {
    let egress = EgressInterfaceControl::default();
    egress.replace_tunnel_addresses([IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]);
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53);

    // Fail-closed behavior preserved when no physical interface and no protector:
    // Android enforces SocketProtectorRequired; desktop reports TunEgressUnavailable.
    let without = egress.select_for_peer(peer);
    assert_eq!(
        without.binding_reason(),
        if cfg!(target_os = "android") {
            EgressBindingReason::SocketProtectorRequired
        } else {
            EgressBindingReason::TunEgressUnavailable
        }
    );
    assert!(without.ensure_connectable().is_err());

    // Mobile VpnService mode: protector registered -> connectable with SocketProtector reason.
    let mut watcher = egress.subscribe_generation();
    let gen0 = egress.generation();
    let protector = RecordingProtector::new(false);
    egress.set_socket_protector(Some(protector)).unwrap();
    let gen1 = egress.generation();
    assert!(gen1 > gen0, "installing protector must advance generation");
    assert_eq!(*watcher.borrow_and_update(), gen1);

    let with = egress.select_for_peer(peer);
    assert_eq!(with.binding_reason(), EgressBindingReason::SocketProtector);
    assert_eq!(
        with.route_lookup_status(),
        zero_platform_tokio::EgressRouteLookupStatus::Skipped
    );
    assert!(with.route_source().is_none());
    assert!(with.socket_protector().is_some());
    assert!(with.ensure_connectable().is_ok());

    // Even when a physical interface is configured alongside TUN, protected mode
    // must still skip the unprotected raw UDP route probe.
    let physical = zero_platform_tokio::EgressInterface::new("eth0", 7).unwrap();
    egress.replace_for(false, Some(physical));
    let with_iface = egress.select_for_peer(peer);
    assert_eq!(
        with_iface.binding_reason(),
        EgressBindingReason::SocketProtector
    );
    assert_eq!(
        with_iface.route_lookup_status(),
        zero_platform_tokio::EgressRouteLookupStatus::Skipped
    );
    assert!(with_iface.route_source().is_none());
    assert!(with_iface.interface().is_some());
    assert!(with_iface.socket_protector().is_some());

    egress.invalidate_network();
    assert!(egress.generation() > gen1);
    assert_eq!(*watcher.borrow_and_update(), egress.generation());
}

#[test]
fn socket_protector_pin_requires_installed_protector_and_blocks_clearing_until_drop() {
    let egress = EgressInterfaceControl::default();
    assert_eq!(
        egress.pin_socket_protector().unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );

    let first = RecordingProtector::new(false);
    let second = RecordingProtector::new(false);
    egress.set_socket_protector(Some(first)).unwrap();
    let pin = egress.pin_socket_protector().expect("pin active protector");

    // Clearing to None must be refused while pinned.
    assert_eq!(
        egress.set_socket_protector(None).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(egress.socket_protector().is_some());

    // Replacing with another non-None protector remains allowed.
    egress
        .set_socket_protector(Some(second))
        .expect("replacing active protector succeeds while pinned");

    // Dropping the pin restores the ability to clear.
    drop(pin);
    egress
        .set_socket_protector(None)
        .expect("clearing protector succeeds after pin drop");
    assert!(egress.socket_protector().is_none());
}

#[tokio::test]
async fn controlled_datagram_listener_protects_shared_outer_fd_before_bind() {
    let ok = RecordingProtector::new(false);
    let mut owner = ControlledDatagramOwner::new(std::num::NonZeroUsize::new(2).unwrap());
    let (_rx, _tx, mut control) = owner
        .bind_listener_with_protector(
            "127.0.0.1:0".parse().unwrap(),
            std::num::NonZeroUsize::new(4).unwrap(),
            Some(ok.as_ref()),
        )
        .expect("protected shared UDP listener binds");
    assert_eq!(ok.calls(), 1);
    assert!(
        ok.saw_unbound_before_io.load(Ordering::SeqCst),
        "shared outer UDP listener must invoke protect_fd strictly before bind()"
    );
    control.close().expect("close protected listener");

    let fail = RecordingProtector::new(true);
    let err = owner
        .bind_listener_with_protector(
            "127.0.0.1:0".parse().unwrap(),
            std::num::NonZeroUsize::new(4).unwrap(),
            Some(fail.as_ref()),
        )
        .err()
        .expect("fail-closed protector rejects shared UDP listener bind");
    assert_eq!(fail.calls(), 1);
    assert!(
        matches!(err.outcome, AcquisitionOutcome::Closed(_)),
        "failed protect_fd on shared listener must close raw socket with receipt"
    );
}

#[tokio::test]
async fn controlled_datagram_listener_tracks_bound_fd_protection_and_rejects_unprotected_or_stale_non_loopback_sends(
) {
    let egress = EgressInterfaceControl::default();
    let mut owner = ControlledDatagramOwner::new(std::num::NonZeroUsize::new(4).unwrap());

    // 1. Bind a non-loopback UDP listener BEFORE any SocketProtector is installed.
    let (_rx_unprot, tx_unprot, mut ctrl_unprot) = owner
        .bind_listener_with_egress(
            "0.0.0.0:0".parse().unwrap(),
            std::num::NonZeroUsize::new(4).unwrap(),
            Some(&egress),
        )
        .expect("bind unprotected listener before protector install");

    // 2. Install SocketProtector and publish TUN address; sending on the old
    //    unprotected FD to a non-loopback peer MUST fail closed (never trust
    //    that a global protector is now installed).
    let p1 = RecordingProtector::new(false);
    egress.set_socket_protector(Some(p1.clone())).unwrap();
    egress.replace_tunnel_addresses([IpAddr::V4(Ipv4Addr::new(10, 88, 0, 1))]);

    let remote_peer: SocketAddr = "8.8.8.8:53".parse().unwrap();
    let err = tx_unprot
        .send_to_addr(b"blocked", remote_peer)
        .await
        .expect_err("unprotected FD must refuse non-loopback send after protector install");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    // Loopback peers remain allowed on the same listener.
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let loopback_peer = echo.local_addr().unwrap();
    tx_unprot
        .send_to_addr(b"local", loopback_peer)
        .await
        .expect("loopback send remains allowed");
    let mut buf = [0_u8; 16];
    let (n, _) = echo.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"local");
    ctrl_unprot.close().expect("close unprotected listener");

    // 3. Bind a new non-loopback listener WITH p1 active: protect_fd runs before bind.
    let (_rx_p1, tx_p1, mut ctrl_p1) = owner
        .bind_listener_with_egress(
            "0.0.0.0:0".parse().unwrap(),
            std::num::NonZeroUsize::new(4).unwrap(),
            Some(&egress),
        )
        .expect("bind protected listener with p1");
    assert_eq!(p1.calls(), 1);
    assert!(p1.saw_unbound_before_io.load(Ordering::SeqCst));

    // 4. Rotate protector to p2: the p1-bound FD is now stale and must refuse
    //    non-loopback sends fail-closed.
    let p2 = RecordingProtector::new(false);
    egress.set_socket_protector(Some(p2.clone())).unwrap();
    let err = tx_p1
        .send_to_addr(b"stale", remote_peer)
        .await
        .expect_err("FD protected by old protector must refuse non-loopback send after rotation");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    ctrl_p1.close().expect("close p1 listener");

    // 5. Pure loopback listener bind is exempt from protect_fd even if protector fails.
    let failing = RecordingProtector::new(true);
    egress.set_socket_protector(Some(failing.clone())).unwrap();
    let (_rx_lo, tx_lo, mut ctrl_lo) = owner
        .bind_listener_with_egress(
            "127.0.0.1:0".parse().unwrap(),
            std::num::NonZeroUsize::new(4).unwrap(),
            Some(&egress),
        )
        .expect("pure loopback listener exempt from protect_fd");
    assert_eq!(failing.calls(), 0);
    tx_lo
        .send_to_addr(b"lo", loopback_peer)
        .await
        .expect("loopback send succeeds");
    assert_eq!(
        tx_lo
            .send_to_addr(b"remote", remote_peer)
            .await
            .expect_err("loopback listener refuses non-loopback send")
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    ctrl_lo.close().expect("close loopback listener");
}

#[tokio::test]
async fn metadata_datagram_listener_tracks_bound_fd_protection_and_rejects_unprotected_or_stale_non_loopback_sends(
) {
    use zero_platform_tokio::controlled_datagram::metadata::{
        MetadataLimits, MetadataOwner, MetadataTransmit,
    };

    let limits = MetadataLimits {
        main_sockets: std::num::NonZeroUsize::new(4).unwrap(),
        probe_sockets: std::num::NonZeroUsize::new(2).unwrap(),
        probe_attempts_per_initialization: std::num::NonZeroUsize::new(2).unwrap(),
        concurrent_send_calls: std::num::NonZeroUsize::new(4).unwrap(),
        write_pollers: std::num::NonZeroUsize::new(2).unwrap(),
    };
    let egress = EgressInterfaceControl::default();
    let mut owner = MetadataOwner::new(limits).expect("metadata owner");

    // 1. Bind before protector install -> unprotected FD must reject non-loopback send once protector is set.
    let grant_unprot = owner
        .bind_with_egress("0.0.0.0:0".parse().unwrap(), Some(&egress))
        .expect("bind metadata listener before protector");
    let p1 = RecordingProtector::new(false);
    egress.set_socket_protector(Some(p1.clone())).unwrap();
    let remote_peer: SocketAddr = "8.8.8.8:53".parse().unwrap();
    let err = grant_unprot
        .tx
        .try_send(&MetadataTransmit {
            destination: remote_peer,
            ecn: None,
            contents: b"blocked",
            segment_size: None,
            source_ip: None,
        })
        .expect_err("unprotected metadata FD must refuse non-loopback send");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    drop(grant_unprot.rx);
    drop(grant_unprot.tx);
    let mut ctrl_unprot = grant_unprot.control;
    ctrl_unprot.close().expect("close unprotected metadata");

    // 2. Bind with p1 active -> protect_fd runs before bind; rotating to p2 blocks non-loopback sends.
    let grant_p1 = owner
        .bind_with_egress("0.0.0.0:0".parse().unwrap(), Some(&egress))
        .expect("bind metadata listener with p1");
    assert_eq!(p1.calls(), 1);
    assert!(p1.saw_unbound_before_io.load(Ordering::SeqCst));
    let p2 = RecordingProtector::new(false);
    egress.set_socket_protector(Some(p2)).unwrap();
    let err = grant_p1
        .tx
        .try_send(&MetadataTransmit {
            destination: remote_peer,
            ecn: None,
            contents: b"stale",
            segment_size: None,
            source_ip: None,
        })
        .expect_err("metadata FD bound to old protector must refuse non-loopback send");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    drop(grant_p1.rx);
    drop(grant_p1.tx);
    let mut ctrl_p1 = grant_p1.control;
    ctrl_p1.close().expect("close p1 metadata");
}

#[test]
fn os_dns_guard_and_local_literal_resolution_work_as_expected() {
    let egress = EgressInterfaceControl::default();
    if cfg!(target_os = "android") {
        assert!(egress.os_dns_disabled());
        assert_eq!(
            egress.ensure_os_dns_allowed().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    } else {
        assert!(!egress.os_dns_disabled());
        assert!(egress.ensure_os_dns_allowed().is_ok());
    }

    let protector = RecordingProtector::new(false);
    egress.set_socket_protector(Some(protector)).unwrap();
    assert!(egress.os_dns_disabled());
    assert_eq!(
        egress.ensure_os_dns_allowed().unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );

    assert_eq!(
        zero_platform_tokio::resolve_local_literal_or_localhost("127.0.0.1", 8080),
        Some(vec!["127.0.0.1:8080".parse().unwrap()])
    );
    assert_eq!(
        zero_platform_tokio::resolve_local_literal_or_localhost("localhost", 53),
        Some(vec![
            "127.0.0.1:53".parse().unwrap(),
            "[::1]:53".parse().unwrap(),
        ])
    );
    assert_eq!(
        zero_platform_tokio::resolve_local_literal_or_localhost("example.com", 443),
        None
    );
}

#[cfg(unix)]
#[tokio::test]
async fn tokio_datagram_socket_rechecks_bound_protector_on_every_send() {
    let egress = EgressInterfaceControl::default();
    let remote_peer: SocketAddr = "192.0.2.1:53".parse().unwrap();

    // 1. Socket bound BEFORE installing a protector (desktop mode) must refuse
    //    retries to non-loopback peers once a SocketProtector is installed.
    if !cfg!(target_os = "android") {
        let pre_selection = egress.select_for_peer(remote_peer);
        let pre_socket = TokioDatagramSocket::bind_for_peer_on_selection(
            remote_peer,
            &pre_selection,
            Some(&egress),
            None,
        )
        .await
        .expect("bind pre-protector UDP socket on non-Android host");

        let p1 = RecordingProtector::new(false);
        egress.set_socket_protector(Some(p1)).unwrap();

        let err = pre_socket
            .send_to_addr(b"stale-retry", remote_peer)
            .await
            .expect_err(
            "unprotected pre-existing TokioDatagramSocket must reject send after protector install",
        );
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    // 2. Socket bound WITH p1 active must refuse sends after rotating to p2.
    let p1 = RecordingProtector::new(false);
    let p2 = RecordingProtector::new(false);
    egress.set_socket_protector(Some(p1.clone())).unwrap();
    let sel_p1 = egress.select_for_peer(remote_peer);
    let sock_p1 =
        TokioDatagramSocket::bind_for_peer_on_selection(remote_peer, &sel_p1, Some(&egress), None)
            .await
            .expect("bind UDP socket with p1");
    assert_eq!(p1.calls(), 1);

    egress.set_socket_protector(Some(p2)).unwrap();
    let err = sock_p1
        .send_to_addr(b"rotated-stale", remote_peer)
        .await
        .expect_err("TokioDatagramSocket bound to old protector must refuse send after rotation");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
}

#[cfg(all(unix, not(target_os = "android")))]
#[test]
fn os_dns_guard_drains_inflight_lookup_before_set_socket_protector_returns() {
    use std::sync::mpsc;
    use std::time::Duration;

    let egress = EgressInterfaceControl::default();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();

    let egress_lookup = egress.clone();
    let lookup_thread = std::thread::spawn(move || {
        let _guard = egress_lookup
            .try_acquire_os_dns_guard()
            .expect("OS DNS allowed before protector install");
        entered_tx.send(()).unwrap();
        // Simulate blocking getaddrinfo in flight.
        release_rx.recv().unwrap();
    });

    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("lookup acquired OS DNS guard");

    let (installed_tx, installed_rx) = mpsc::channel();
    let egress_switch = egress.clone();
    let protector = RecordingProtector::new(false);
    let switch_thread = std::thread::spawn(move || {
        egress_switch.set_socket_protector(Some(protector)).unwrap();
        installed_tx.send(()).unwrap();
    });

    // Wait briefly until set_socket_protector has published the protector and
    // is draining the in-flight lookup on os_dns_gate.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !egress.os_dns_disabled() {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }

    // While the in-flight lookup is still holding its guard:
    // 1) new OS DNS admission is already rejected fail-closed;
    assert_eq!(
        egress.try_acquire_os_dns_guard().err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
    // 2) set_socket_protector has NOT returned yet because the in-flight lookup hasn't finished.
    assert!(
        installed_rx
            .recv_timeout(Duration::from_millis(60))
            .is_err(),
        "set_socket_protector must wait for in-flight OS DNS guard to drain"
    );

    // Release the in-flight lookup -> set_socket_protector completes immediately.
    release_tx.send(()).unwrap();
    lookup_thread.join().unwrap();
    installed_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("set_socket_protector completes once in-flight OS DNS drains");
    switch_thread.join().unwrap();
}

#[cfg(target_os = "android")]
#[tokio::test]
async fn android_public_socket_connect_and_resolver_fail_closed() {
    use zero_traits::DnsResolver;

    let err = TokioSocket::connect("example.com:80")
        .await
        .expect_err("Android TokioSocket::connect must reject arbitrary hostnames");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    let err = TokioSocket::connect("1.1.1.1:443")
        .await
        .expect_err("Android TokioSocket::connect must reject unprotected non-loopback IP");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    let resolver = zero_platform_tokio::TokioResolver;
    let err = resolver
        .resolve("example.com")
        .await
        .expect_err("Android TokioResolver must reject non-literal hostnames");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(!resolver.resolve("localhost").await.unwrap().is_empty());
}

#[tokio::test]
async fn default_network_binder_exempts_only_single_peer_loopback_tcp() {
    struct UnavailableNetwork(AtomicUsize);
    impl SocketProtector for UnavailableNetwork {
        fn protect_fd(&self, _fd: RawSocketDescriptor) -> io::Result<()> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(io::ErrorKind::PermissionDenied.into())
        }

        fn requires_loopback_tcp_protection(&self) -> bool {
            false
        }
    }

    let binder = Arc::new(UnavailableNetwork(AtomicUsize::new(0)));
    let egress = EgressInterfaceControl::default();
    egress.set_socket_protector(Some(binder.clone())).unwrap();
    let policy = DialPolicy::default();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer = listener.local_addr().unwrap();
    let selection = egress.select_for_peer_with_policy(peer, &policy).unwrap();
    let client = TokioSocket::connect_addr_with_policy(peer, &policy, &selection)
        .await
        .unwrap();
    assert!(client.socket_protector().is_none());
    let (mut pending, mut control) =
        PendingTcpConnect::prepare(peer, &policy, &selection, CancellationToken::new(), None)
            .unwrap();
    let end = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    let view = pending.connect(end).await.unwrap();
    for _ in 0..2 {
        tokio::time::timeout_at(end, listener.accept())
            .await
            .unwrap()
            .unwrap();
    }
    assert!(control.wait_closed(end).await.unwrap().is_complete());
    drop(view);
    drop(client);
    drop(control);
    assert_eq!(binder.0.load(Ordering::SeqCst), 0);

    // A public IP, an unspecified marker, and explicitly bound loopback all
    // fail at protection, without attempting any connect syscall.
    for (peer, policy) in [
        ("192.0.2.1:443".parse().unwrap(), policy.clone()),
        ("0.0.0.0:443".parse().unwrap(), policy.clone()),
        (
            peer,
            DialPolicy {
                source_ip: Some(peer.ip()),
                ..policy
            },
        ),
    ] {
        let selection = egress.select_for_peer_with_policy(peer, &policy).unwrap();
        let (mut pending, mut control) =
            PendingTcpConnect::prepare(peer, &policy, &selection, CancellationToken::new(), None)
                .unwrap();
        let failure = pending
            .connect(end)
            .await
            .err()
            .expect("binder rejection must fail before connect");
        assert_eq!(failure.stage(), "protect_socket");
        assert_eq!(failure.error().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(control.wait_closed(end).await.unwrap().closed_io.len(), 1);
    }
    let failed_udp =
        bind_std_datagram_socket_for_peer_with_protector(peer, None, Some(binder.as_ref()));
    assert_eq!(
        failed_udp.unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(binder.0.load(Ordering::SeqCst), 4);
}

#[cfg(unix)]
#[tokio::test]
async fn metadata_datagram_acquire_async_uses_async_protector_and_fail_closes() {
    use std::num::NonZeroUsize;
    use std::os::fd::{AsRawFd, BorrowedFd, RawFd};
    use std::pin::Pin;
    use std::sync::atomic::AtomicUsize;
    use zero_platform_tokio::controlled_datagram::metadata::{MetadataLimits, MetadataOwner};

    struct AsyncOnlyProtector {
        async_calls: AtomicUsize,
        fail: bool,
    }
    impl SocketProtector for AsyncOnlyProtector {
        fn protect_fd(&self, _fd: RawFd) -> io::Result<()> {
            Err(io::Error::other(
                "unexpected synchronous protect_fd on async metadata datagram",
            ))
        }
        fn protect_fd_async<'a>(
            &'a self,
            fd: BorrowedFd<'a>,
            _deadline: Option<tokio::time::Instant>,
        ) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>> {
            Box::pin(async move {
                assert!(fd.as_raw_fd() >= 0);
                self.async_calls.fetch_add(1, Ordering::SeqCst);
                tokio::task::yield_now().await;
                if self.fail {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "async metadata protect rejected",
                    ))
                } else {
                    Ok(())
                }
            })
        }
    }

    let peer: SocketAddr = "127.0.0.1:5353".parse().unwrap();
    let limits = MetadataLimits {
        main_sockets: NonZeroUsize::new(2).unwrap(),
        probe_sockets: NonZeroUsize::new(1).unwrap(),
        probe_attempts_per_initialization: NonZeroUsize::new(2).unwrap(),
        concurrent_send_calls: NonZeroUsize::new(1).unwrap(),
        write_pollers: NonZeroUsize::new(1).unwrap(),
    };

    // 1. Success path must invoke protect_fd_async, never sync protect_fd.
    let egress = EgressInterfaceControl::default();
    let ok_protector = Arc::new(AsyncOnlyProtector {
        async_calls: AtomicUsize::new(0),
        fail: false,
    });
    egress
        .set_socket_protector(Some(ok_protector.clone()))
        .unwrap();
    let selection = egress
        .select_for_peer_with_policy(peer, &DialPolicy::default())
        .unwrap();
    let mut owner = MetadataOwner::new(limits).unwrap();
    let granted = owner
        .acquire_with_egress_async(
            peer,
            &DialPolicy::default(),
            &selection,
            Some(&egress),
            Some(tokio::time::Instant::now() + std::time::Duration::from_secs(2)),
        )
        .await
        .expect("async metadata datagram acquire must succeed");
    assert_eq!(ok_protector.async_calls.load(Ordering::SeqCst), 1);
    let report = owner.close_all();
    assert!(report.is_complete());
    assert_eq!(report.main.confirmed_closed, 1);
    assert!(granted.tx.local_addr().is_err());
    drop(granted);
    drop(owner);

    // 2. Rejection must fail closed via protect_fd_async.
    let fail_protector = Arc::new(AsyncOnlyProtector {
        async_calls: AtomicUsize::new(0),
        fail: true,
    });
    egress
        .set_socket_protector(Some(fail_protector.clone()))
        .unwrap();
    let fail_selection = egress
        .select_for_peer_with_policy(peer, &DialPolicy::default())
        .unwrap();
    let mut owner = MetadataOwner::new(limits).unwrap();
    let err = owner
        .acquire_with_egress_async(
            peer,
            &DialPolicy::default(),
            &fail_selection,
            Some(&egress),
            Some(tokio::time::Instant::now() + std::time::Duration::from_secs(2)),
        )
        .await
        .err()
        .expect("rejected async metadata datagram must fail closed");
    assert_eq!(fail_protector.async_calls.load(Ordering::SeqCst), 1);
    let AcquisitionOutcome::Closed(receipt) = err.outcome else {
        panic!("protection rejection must return the actual native close receipt");
    };
    assert_eq!(err.reservation, Some(receipt.reservation()));
    assert!(
        err.source.to_string().contains("protect_socket"),
        "unexpected error: {}",
        err.source
    );
    let report = owner.close_all();
    assert!(report.is_complete());
    assert_eq!(report.main.confirmed_closed, 1);
}

#[tokio::test]
async fn udp_protection_timeout_retires_the_same_unbound_native_original() {
    use std::future::Future;
    use std::num::NonZeroUsize;
    use std::os::fd::{AsRawFd, BorrowedFd};
    use std::pin::{pin, Pin};
    use std::task::Context;
    use tokio::time::{Duration, Instant};

    struct PendingProtector(Instant, AtomicBool);
    impl SocketProtector for PendingProtector {
        fn protect_fd(&self, _fd: RawSocketDescriptor) -> io::Result<()> {
            panic!("controlled async acquire invoked the synchronous protector");
        }
        fn protect_fd_async<'a>(
            &'a self,
            fd: BorrowedFd<'a>,
            end: Option<Instant>,
        ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
            Box::pin(async move {
                assert_eq!(end, Some(self.0));
                assert!(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) } >= 0);
                assert_eq!(
                    socket2::SockRef::from(&fd)
                        .local_addr()?
                        .as_socket()
                        .unwrap()
                        .port(),
                    0
                );
                self.1.store(true, Ordering::Release);
                std::future::pending().await
            })
        }
    }

    let peer: SocketAddr = "127.0.0.1:6789".parse().unwrap();
    let end = Instant::now() + Duration::from_millis(250);
    let protector = Arc::new(PendingProtector(end, AtomicBool::new(false)));
    let egress = EgressInterfaceControl::default();
    egress
        .set_socket_protector(Some(protector.clone()))
        .unwrap();
    let policy = DialPolicy::default();
    let selection = egress.select_for_peer_with_policy(peer, &policy).unwrap();
    let mut owner = ControlledDatagramOwner::new(NonZeroUsize::new(1).unwrap());
    let err = {
        let mut attempt = pin!(owner.acquire_with_egress_async(
            peer,
            None,
            &policy,
            &selection,
            Some(&egress),
            Some(end)
        ));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(attempt.as_mut().poll(&mut cx).is_pending());
        assert!(
            protector.1.load(Ordering::Acquire),
            "protection must actually be suspended"
        );
        attempt.await.unwrap_err()
    };
    assert_eq!(err.source.kind(), io::ErrorKind::TimedOut);
    let AcquisitionOutcome::Closed(receipt) = err.outcome else {
        panic!("timeout must explicitly close the original");
    };
    assert_eq!(err.reservation, Some(receipt.reservation()));
    let report = owner.take_report();
    assert!(report.is_complete());
    assert_eq!(report.confirmed_closed, 1);
    assert_eq!(owner.occupied(), 0);
}
