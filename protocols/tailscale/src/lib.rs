//! First-party Tailscale node implementation.
//!
//! Tracks Tailscale v1.106.4 (commit `495fc46e0376ace00c2c941cafd9d43a7be01e73`).
//! The `validation` surface is dependency-light and consumed by `zero-config`;
//! everything under `runtime` implements the wire protocols (ts2021 control,
//! DERP, disco, STUN, magicsock) and the node orchestration that the
//! `zero-proxy` adapter drives through host-granted resources.
#![cfg_attr(not(feature = "runtime"), no_std)]

extern crate alloc;

#[cfg(feature = "validation")]
pub mod validation;

/// Capability version advertised to control and peers.
///
/// Upstream v1.106.4 is at 152, which enables hybrid post-quantum WireGuard
/// handshakes. The node stays at 151 so peers negotiate classic WireGuard.
pub const CAPABILITY_VERSION: u16 = 151;

#[cfg(feature = "runtime")]
pub mod key;

#[cfg(feature = "runtime")]
pub mod tailcfg;

#[cfg(feature = "runtime")]
pub mod netmap;

#[cfg(feature = "runtime")]
pub mod noise;

#[cfg(feature = "runtime")]
pub mod http1;

#[cfg(feature = "runtime")]
pub mod control;

#[cfg(feature = "runtime")]
pub mod derp;

#[cfg(feature = "runtime")]
pub mod disco;

#[cfg(feature = "runtime")]
pub mod stun;

#[cfg(feature = "runtime")]
pub mod portmap;

#[cfg(feature = "runtime")]
pub mod filter;

#[cfg(feature = "runtime")]
pub mod dns;

#[cfg(feature = "runtime")]
pub mod routes;

#[cfg(feature = "runtime")]
pub mod magicsock;

#[cfg(feature = "runtime")]
pub mod state;

#[cfg(feature = "runtime")]
pub mod runtime;
