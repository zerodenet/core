use super::*;
use std::io;

#[test]
fn ignorable_accepted_nodelay_errors_cover_peer_reset_and_einval_but_not_unexpected_io() {
    for kind in [
        io::ErrorKind::InvalidInput,
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::ConnectionAborted,
        io::ErrorKind::NotConnected,
        io::ErrorKind::BrokenPipe,
        io::ErrorKind::Unsupported,
    ] {
        let error = io::Error::from(kind);
        assert!(
            is_ignorable_accepted_nodelay_error(&error),
            "expected {kind:?} to be ignorable on best-effort accepted TCP_NODELAY"
        );
    }

    #[cfg(unix)]
    assert!(is_ignorable_accepted_nodelay_error(
        &io::Error::from_raw_os_error(libc::EINVAL)
    ));
    #[cfg(windows)]
    assert!(is_ignorable_accepted_nodelay_error(
        &io::Error::from_raw_os_error(windows_sys::Win32::Networking::WinSock::WSAEINVAL)
    ));

    assert!(!is_ignorable_accepted_nodelay_error(&io::Error::from(
        io::ErrorKind::PermissionDenied
    )));
    assert!(!is_ignorable_accepted_nodelay_error(&io::Error::other(
        "unexpected socket option failure"
    )));
}
