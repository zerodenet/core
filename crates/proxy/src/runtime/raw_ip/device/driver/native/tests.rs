use super::{owned_control, ControlFailure};
use crate::runtime::raw_ip::{OwnedWireFailure, OwnedWireResult};
use zero_engine::EngineError;
use zero_traits::PacketDeriveError;

#[test]
fn owned_control_treats_busy_and_capacity_as_non_fatal_backpressure() {
    for storage in [PacketDeriveError::Busy, PacketDeriveError::Capacity] {
        let output: OwnedWireResult<()> = OwnedWireResult {
            result: Err(OwnedWireFailure {
                source: EngineError::Io(std::io::Error::other("transient tx saturation")),
                storage: Some(storage),
            }),
            unused_control: None,
        };
        assert!(
            matches!(owned_control(output), Err(ControlFailure::Capacity(_))),
            "{storage:?} must be classified as non-fatal Capacity backpressure"
        );
    }

    for storage in [
        None,
        Some(PacketDeriveError::Revoked),
        Some(PacketDeriveError::Unreserved),
        Some(PacketDeriveError::LayoutMismatch),
    ] {
        let output: OwnedWireResult<()> = OwnedWireResult {
            result: Err(OwnedWireFailure {
                source: EngineError::Io(std::io::Error::other("fatal error")),
                storage,
            }),
            unused_control: None,
        };
        assert!(
            matches!(owned_control(output), Err(ControlFailure::Fatal(_))),
            "{storage:?} must remain a fatal driver failure"
        );
    }
}
