//! Opt-in native Quinn ownership libraries. Existing QUIC constructors keep
//! their legacy paths. No host resource grant or production activation is
//! inferred from these library types.
mod callbacks;
mod drivers;
mod endpoint;
pub mod packet;
#[cfg(any(feature = "split_http", feature = "hysteria", feature = "quic_h3"))]
pub use endpoint::h3;
pub use endpoint::{
    MetadataUsersCompletion, OwnedBiStream, OwnedConnection, OwnedEndpointHandle,
    OwnedEndpointLimits, OwnedEndpointOwner, OwnedEndpointReport, OwnedEndpointUsersReport,
    OwnedIncoming, OwnedNativeFailure, OwnedRecvStream, OwnedSendStream, OwnedZeroRttAccepted,
    RejectedBorrowedEndpoint, RejectedClaimedEndpoint,
};
mod socket;
pub use drivers::{
    DriverBody, DriverDelivery, DriverExitReceiver, DriverRegistrationFailure,
    DriverRegistrationReason, DriverTaskStatus, OwnedDriverOrigin, QuinnDriverOwner,
};
pub use socket::{
    HostedMetadataSocket, MetadataSocketOwner, NativeSendDrops, RejectedHostedMetadataSocket,
    RejectedMetadataSocket,
};

#[cfg(test)]
#[path = "../../tests/quic/owned/mod.rs"]
mod tests;
