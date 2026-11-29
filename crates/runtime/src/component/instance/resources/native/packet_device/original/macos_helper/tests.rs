//! Darwin helper acquisition and cleanup remain one original two-cause graph.
use super::*;
use std::error::Error;
use zero_platform_tokio::contract::{Impact, Stage};

#[test]
fn helper_acquisition_permission_cannot_hide_original_host_cleanup_failure() {
    let acquisition = Arc::new(
        ChannelError::new(Stage::Prepare, Reason::Io, Impact::Component).with_source(
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "original helper acquisition denied",
            ),
        ),
    );
    let cleanup = Arc::new(ChannelError::new(Stage::Close, Reason::Io, Impact::Host));
    let faults = HelperFaults {
        acquisition: acquisition.clone(),
        cleanup: cleanup.clone(),
    };
    // Conventional single-source compatibility is unchanged. The conservative
    // walker must obtain the additional original branch from the graph view.
    assert!(std::ptr::eq(
        faults
            .source()
            .unwrap()
            .downcast_ref::<ChannelError>()
            .unwrap(),
        acquisition.as_ref(),
    ));
    let (identity, branches) =
        crate::component::instance::original_failure_branches(&faults).unwrap();
    assert_eq!(identity, std::ptr::from_ref(&faults).cast());
    assert_eq!(branches.len(), 2);
    assert!(std::ptr::eq(branches[0].as_ref(), acquisition.as_ref()));
    assert!(std::ptr::eq(branches[1].as_ref(), cleanup.as_ref()));
    assert!(!crate::component::catalog::supervision::safe_component_source(&faults));

    // The real helper operation stores this payload under an I/O custody
    // wrapper; Box/Arc must not jump over the hidden cleanup branch either.
    let custody = std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        Box::new(Arc::new(faults)),
    );
    assert!(!crate::component::catalog::supervision::safe_component_source(&custody));
}
