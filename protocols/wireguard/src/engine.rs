//! First-party WireGuard Noise_IKpsk2 protocol engine.
//!
//! Pure synchronous WireGuard protocol state machine (handshake, transport
//! AEAD sessions, RFC 6479 sliding replay window, cookie rate limiter, timers,
//! and native prepaid `PacketBuffer` custody) with zero third-party tunnel SDK
//! or runtime dependencies.
pub(crate) mod crypto;
pub(crate) mod errors;
pub(crate) mod handshake;
pub(crate) mod index_table;
pub(crate) mod packet;
pub(crate) mod rate_limiter;
pub(crate) mod replay;
pub(crate) mod session;
pub(crate) mod timers;
pub(crate) mod tunn;

pub(crate) use errors::WireGuardError;
pub(crate) use handshake::parse_handshake_anon;
pub(crate) use index_table::IndexTable;
pub(crate) use packet::{Packet, WgData, WgKind};
pub(crate) use rate_limiter::RateLimiter;
pub use timers::{PeerTimerObservation, PeerTimerPhase};
pub(crate) use tunn::{PreparedDataCommit, Tunn, TunnResult};

#[cfg(test)]
#[path = "../tests/runtime/engine_contracts.rs"]
mod tests;
