use std::io;
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};

use tokio::net::TcpListener;

use super::{protect_raw_fd, SocketProtector, SocketProtectorGuard};
use crate::{EgressSelection, TokioDatagramSocket, TokioSocket};

static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Debug, Default)]
struct RecordingProtector {
    fds: Mutex<Vec<i32>>,
    fail: AtomicBool,
}

impl SocketProtector for RecordingProtector {
    fn protect_fd(&self, fd: i32) -> io::Result<()> {
        self.fds.lock().unwrap().push(fd);
        if self.fail.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "mock VpnService.protect failed",
            ));
        }
        Ok(())
    }
}

#[test]
fn protect_raw_fd_noop_without_protector_and_invokes_when_installed() {
    let _serial = TEST_LOCK.blocking_lock();
    assert!(protect_raw_fd(42).is_ok());

    let recorder = Arc::new(RecordingProtector::default());
    {
        let _guard = SocketProtectorGuard::install(recorder.clone());
        protect_raw_fd(17).expect("protect succeeds");
        recorder.fail.store(true, Ordering::Release);
        let err = protect_raw_fd(19).expect_err("protect propagates failure");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }
    assert!(protect_raw_fd(23).is_ok());
    assert_eq!(*recorder.fds.lock().unwrap(), vec![17, 19]);
}

#[tokio::test]
async fn tcp_and_udp_dial_invoke_installed_socket_protector() {
    let _serial = TEST_LOCK.lock().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();

    let recorder = Arc::new(RecordingProtector::default());
    let _guard = SocketProtectorGuard::install(recorder.clone());

    let _stream = TokioSocket::connect_addr_on(addr, None)
        .await
        .expect("TCP dial succeeds when protector returns Ok");
    let selection = EgressSelection::local_service(addr);
    let _udp = TokioDatagramSocket::bind_for_peer_with_policy(
        addr,
        &zero_traits::DialPolicy::default(),
        &selection,
    )
    .await
    .expect("UDP bind succeeds when protector returns Ok");

    assert!(
        recorder.fds.lock().unwrap().len() >= 2,
        "both TCP and UDP outbound sockets must invoke SocketProtector"
    );

    recorder.fail.store(true, Ordering::Release);
    let err = TokioSocket::connect_addr_on(addr, None)
        .await
        .expect_err("TCP dial must abort before connect if protector rejects fd");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
}
