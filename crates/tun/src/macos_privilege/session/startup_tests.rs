use super::*;
use std::{
    os::{fd::IntoRawFd, unix::net::UnixListener},
    time::{Duration, Instant},
};

#[test]
fn an_idle_authorization_listener_times_out_without_starting_a_device() {
    let directory = tempfile::tempdir().unwrap();
    let listener = UnixListener::bind(directory.path().join("helper.sock")).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut native = native::Native::new();
    native.listener = Some(Original::new(listener.into_raw_fd(), 1));
    let wait = StartupWait {
        deadline: Instant::now() + Duration::from_millis(20),
        ..StartupWait::authorization()
    };
    let stopped = AtomicBool::new(false);
    let error = native.accept(1, Some(wait), Some(&stopped)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(error.to_string().contains("authorization"));
    assert!(native.control.is_none());
    assert!(native.child.is_none());
    native.close_listener().unwrap();
}

#[test]
fn an_authorized_device_wait_has_its_own_deadline_and_error() {
    let authorization = StartupWait {
        deadline: Instant::now(),
        ..StartupWait::authorization()
    };
    assert!(authorization.poll_timeout(100).is_err());
    let totals = std::sync::Arc::new(crate::packet_memory::PacketReturnTotals::default());
    let read = totals.native_grant(64).unwrap();
    let owner =
        MacosHelperOwner::prepare(&read.memory_view().unwrap(), 65536, false, rpc::CAPACITY)
            .unwrap();
    let (control, _held_peer) = UnixStream::pair().unwrap();
    let mut epoch = owner.0.epochs[0].lock().unwrap();
    epoch.native.control = Some(Original::new(control.into_raw_fd(), epoch.id));
    epoch.startup_wait = Some(StartupWait {
        deadline: Instant::now() + Duration::from_millis(20),
        ..StartupWait::device()
    });
    let error = epoch.wait_io(libc::POLLIN).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(error.to_string().contains("device acquisition"));
    epoch.native.close_control().unwrap();
}
