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
