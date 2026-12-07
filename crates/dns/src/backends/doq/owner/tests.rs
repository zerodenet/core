use super::*;
use quinn::Runtime;

#[tokio::test]
async fn runtime_registration_failure_is_retained_and_wakes_the_operation() {
    let owner = EndpointOwner::new();
    owner
        .shutdown(Instant::now() + std::time::Duration::from_secs(1))
        .await
        .unwrap();
    let runtime = runtime::OwnedRuntime {
        owner: Arc::downgrade(&owner),
        status: owner.status.clone(),
        egress: None,
        protection: zero_platform_tokio::BoundFdProtection::unprotected(),
    };
    struct Dropped(Option<tokio::sync::oneshot::Sender<()>>);
    impl Drop for Dropped {
        fn drop(&mut self) {
            let _ = self.0.take().unwrap().send(());
        }
    }
    let (sent, dropped) = tokio::sync::oneshot::channel();
    let guard = Dropped(Some(sent));
    runtime.spawn(Box::pin(async move {
        let _guard = guard;
        std::future::pending::<()>().await;
    }));
    dropped
        .await
        .expect("rejected opaque driver future was dropped");
    assert!(owner.status.cancel.is_cancelled());
    assert_eq!(
        owner.status.check().unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    assert_eq!(owner.task_count(), 0);
    assert_eq!(
        owner
            .shutdown(Instant::now() + std::time::Duration::from_secs(1))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotConnected
    );
}

#[test]
fn socket_error_retains_original_native_source() {
    let held = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let source = std::net::UdpSocket::bind(held.local_addr().unwrap()).unwrap_err();
    let native_code = source.raw_os_error().expect("native bind error");
    let status = Status::default();
    let _ = status.io_error(source);
    let retained = status.check().unwrap_err();
    let mut error: &(dyn std::error::Error + 'static) = &retained;
    loop {
        if error
            .downcast_ref::<io::Error>()
            .and_then(io::Error::raw_os_error)
            == Some(native_code)
        {
            break;
        }
        error = error
            .source()
            .expect("original native socket source must be reachable");
    }
    assert!(status.cancel.is_cancelled());
}

#[test]
fn cold_owner_does_not_require_a_runtime() {
    let owner = EndpointOwner::new();
    assert_eq!(owner.task_count(), 0);
    assert!(owner.drained());
}

#[cfg(unix)]
#[tokio::test]
async fn doq_recorded_socket_try_send_rejects_rotated_protector_and_records_status() {
    use std::net::SocketAddr;
    use zero_platform_tokio::{EgressInterfaceControl, RawSocketDescriptor, SocketProtector};

    struct NoopProtector;
    impl SocketProtector for NoopProtector {
        fn protect_fd(&self, _fd: RawSocketDescriptor) -> io::Result<()> {
            Ok(())
        }
    }

    let egress = EgressInterfaceControl::default();
    let p1: Arc<dyn SocketProtector> = Arc::new(NoopProtector);
    let p2: Arc<dyn SocketProtector> = Arc::new(NoopProtector);
    egress.set_socket_protector(Some(p1)).unwrap();

    let remote: SocketAddr = "1.1.1.1:853".parse().unwrap();
    let selection = egress.select_for_peer(remote);
    let protection = selection.bound_fd_protection();

    let owner = EndpointOwner::new();
    let runtime = runtime::OwnedRuntime {
        owner: Arc::downgrade(&owner),
        status: owner.status.clone(),
        egress: Some(egress.clone()),
        protection,
    };
    let std_sock = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    std_sock.set_nonblocking(true).unwrap();
    let quinn_sock = runtime.wrap_udp_socket(std_sock).unwrap();

    egress.set_socket_protector(Some(p2)).unwrap();
    let err = quinn_sock
        .try_send(&quinn::udp::Transmit {
            destination: remote,
            contents: b"doq-stale",
            ecn: None,
            segment_size: None,
            src_ip: None,
        })
        .expect_err("rotated protector must reject DoQ RecordedSocket::try_send");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(
        owner.status.cancel.is_cancelled(),
        "DoQ protector rejection must cancel owner status"
    );
    assert_eq!(
        owner.status.check().unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
}
