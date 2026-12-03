use std::io;
use std::sync::atomic::AtomicBool;

use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_HANDLE_EOF};
use windows_sys::Win32::Networking::WinSock::{
    IpDadStateDeprecated, IpDadStateDuplicate, IpDadStateInvalid, IpDadStatePreferred,
    IpDadStateTentative,
};

use super::{
    dad_state_is_ready, validate_elevation, wintun, write_wintun_packet_with_retry,
    WintunWriteOutcome, WINDOWS_TUN_ELEVATION_MESSAGE, WINTUN_WRITE_BUFFER_FULL_RETRIES,
};

#[test]
fn non_elevated_process_has_stable_permission_error() {
    let error = validate_elevation(false).expect_err("non-elevated TUN must fail");

    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(error.to_string(), WINDOWS_TUN_ELEVATION_MESSAGE);
}

#[test]
fn elevated_process_passes_the_privilege_preflight() {
    validate_elevation(true).expect("elevated TUN preflight should pass");
}

#[test]
fn tentative_address_waits_until_windows_marks_it_preferred() {
    let address = "10.67.0.1".parse().unwrap();

    assert!(!dad_state_is_ready(address, IpDadStateTentative).unwrap());
    assert!(dad_state_is_ready(address, IpDadStatePreferred).unwrap());
}

#[test]
fn unusable_address_states_fail_with_stable_io_kinds() {
    let address = "10.67.0.1".parse().unwrap();

    assert_eq!(
        dad_state_is_ready(address, IpDadStateDuplicate)
            .unwrap_err()
            .kind(),
        io::ErrorKind::AddrInUse
    );
    for state in [IpDadStateInvalid, IpDadStateDeprecated] {
        assert_eq!(
            dad_state_is_ready(address, state).unwrap_err().kind(),
            io::ErrorKind::AddrNotAvailable
        );
    }
}

#[test]
fn wintun_write_retries_transient_buffer_overflow_and_drops_sustained_without_fatal_exit() {
    let closing = AtomicBool::new(false);
    let mut attempts = 0usize;
    let mut sent = false;
    let outcome = write_wintun_packet_with_retry(
        &closing,
        || {
            attempts += 1;
            if attempts <= 3 {
                Err(wintun::Error::Io(io::Error::from_raw_os_error(
                    ERROR_BUFFER_OVERFLOW as i32,
                )))
            } else {
                Ok(())
            }
        },
        |()| sent = true,
        |_| {},
    )
    .expect("transient ring overflow should recover");
    assert_eq!(outcome, WintunWriteOutcome::Sent);
    assert!(sent);
    assert_eq!(attempts, 4);

    // Sustained overflow drops only the single packet instead of returning a fatal error.
    let mut sleeps = 0usize;
    let outcome = write_wintun_packet_with_retry(
        &closing,
        || -> Result<(), _> {
            Err(wintun::Error::Io(io::Error::from_raw_os_error(
                ERROR_BUFFER_OVERFLOW as i32,
            )))
        },
        |()| unreachable!(),
        |_| sleeps += 1,
    )
    .expect("sustained ring overflow should drop single packet instead of fatal break");
    assert_eq!(outcome, WintunWriteOutcome::DroppedFull);
    assert_eq!(sleeps, WINTUN_WRITE_BUFFER_FULL_RETRIES);

    // Fatal driver errors (e.g. ERROR_HANDLE_EOF) still return Err immediately.
    let err = write_wintun_packet_with_retry(
        &closing,
        || -> Result<(), _> {
            Err(wintun::Error::Io(io::Error::from_raw_os_error(
                ERROR_HANDLE_EOF as i32,
            )))
        },
        |()| unreachable!(),
        |_| panic!("fatal error must not retry"),
    )
    .expect_err("fatal Wintun write error must propagate");
    assert!(matches!(err, wintun::Error::Io(_)));
}
