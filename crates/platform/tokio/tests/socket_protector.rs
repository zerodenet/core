use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use zero_core::component::NetworkGeneration;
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

    let err3 = PendingTcpConnect::prepare(
        peer,
        &DialPolicy::default(),
        &fail_selection,
        CancellationToken::new(),
        None,
    )
    .err()
    .expect("PendingTcpConnect::prepare must fail closed");
    assert_eq!(err3.stage(), "protect_socket");
    assert_eq!(err3.error().kind(), io::ErrorKind::PermissionDenied);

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
    let err = owner
        .acquire(peer, None, &DialPolicy::default(), &fail_selection)
        .err()
        .expect("ControlledDatagramOwner must fail closed");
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

    // Desktop fail-closed behavior preserved when no physical interface and no protector.
    let without = egress.select_for_peer(peer);
    assert_eq!(
        without.binding_reason(),
        EgressBindingReason::TunEgressUnavailable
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
