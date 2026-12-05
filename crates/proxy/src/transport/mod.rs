//! Proxy transport facade.
//!
//! This module re-exports neutral stream and QUIC contracts from
//! `zero-transport` and owns proxy-specific direct connect, TCP outbound
//! normalization, relay-chain handoff, metering, and rate-limited relay glue.
//! Concrete carrier implementations remain in the `zero-transport` crate.

#[cfg(test)]
mod dial_policy_tests;
mod direct;
mod direct_dial;
pub(crate) use direct_dial::candidate::{
    CandidateOpenFailure, CandidateOpened, CandidateOpener, CandidateRefresh, RefreshFuture,
    RefreshResult,
};
#[cfg(test)]
pub(crate) use direct_dial::open_service_candidates;
pub(crate) use direct_dial::{open_service_candidates_using, DirectCandidate};
pub(crate) mod establishment;
mod failure;
mod tcp_outbound;
mod tcp_relay;
#[cfg(test)]
mod tests;

pub(crate) use direct::{
    DirectConnector, DirectTargetResolution, DirectTcpConnectFailure, DirectTcpConnection,
};
pub(crate) use failure::{
    attributed_error, channel_failure, failure_origin, TransportFailureOrigin,
};
pub(crate) use tcp_outbound::{
    extract_tcp_stream, is_block_error, EstablishedTcpOutbound, TcpOutboundFailure, TcpRouteResult,
};
#[cfg(test)]
pub(crate) use tcp_relay::relay_bidirectional_metered;
pub(crate) use tcp_relay::relay_bidirectional_metered_throttled;
#[cfg(target_os = "linux")]
pub(crate) use tcp_relay::{
    extract_box_stream_splice_handle, relay_bidirectional_metered_throttled_zero_copy,
};
pub(crate) use zero_transport::rate_limit::SharedRateLimiter;
#[cfg(feature = "mixed")]
pub(crate) use zero_transport::PrefixedSocket;
#[cfg(feature = "raw-ip-runtime")]
pub(crate) use zero_transport::RecordingStream;
pub(crate) use zero_transport::ReplayStream;
#[cfg(feature = "udp-runtime")]
pub(crate) use zero_transport::StreamTraffic;
#[cfg(test)]
pub(crate) use zero_transport::TcpRelayStream;

// Re-export transport implementations from zero-transport.
// Only items used directly by proxy code are listed.
