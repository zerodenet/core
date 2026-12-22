use super::*;
use zero_core::channel::Impact;
use zero_error::channel::CleanupFailureReceipt;

#[test]
fn handshake_result_stays_with_probe_without_failing_retirement() {
    for reason in [Reason::Protocol, Reason::Cancelled, Reason::Timeout] {
        let failure = SetupFailure::terminal(error(Stage::Handshake, reason));
        failure.task_result().unwrap();
        assert_eq!(failure.source.reason, reason);
        assert_eq!(failure.source.stage, Stage::Handshake);
    }
}

#[test]
fn setup_preserves_host_component_and_original_cleanup_failures() {
    for impact in [Impact::Component, Impact::Host] {
        let failure = SetupFailure::terminal(ChannelError::new(
            Stage::Handshake,
            Reason::Protocol,
            impact,
        ));
        assert_eq!(failure.task_result().unwrap_err().impact, impact);
    }
    let receipt = CleanupFailureReceipt::new();
    let failure = SetupFailure::terminal(
        error(Stage::Handshake, Reason::Cancelled).with_cleanup_failure_receipt(receipt.clone()),
    );
    assert!(failure
        .task_result()
        .unwrap_err()
        .cleanup_failure_receipt()
        .unwrap()
        .same_receipt(&receipt));
    assert!(SetupFailure::terminal(error(Stage::Close, Reason::Timeout))
        .task_result()
        .is_err());
}
