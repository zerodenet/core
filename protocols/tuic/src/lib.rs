//! TUIC v5 protocol (`EAimTY/tuic` 1.0.0).

#![allow(async_fn_in_trait)]

pub mod fragment;
pub mod metadata;
pub mod validation;
pub mod wire;

#[cfg(feature = "runtime")]
pub mod component;
#[cfg(feature = "runtime")]
pub mod inbound;
#[cfg(feature = "runtime")]
pub mod outbound;
#[cfg(feature = "runtime")]
pub mod quic_config;

pub use metadata::{protocol_type, TuicProtocol, PROTOCOL_NAME};
