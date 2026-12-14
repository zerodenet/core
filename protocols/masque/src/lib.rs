//! MASQUE protocol (RFC 9298 `CONNECT-UDP` & RFC 9484 `CONNECT-IP` over HTTP/3).

#![allow(async_fn_in_trait)]

pub mod h3;
pub mod metadata;
pub mod validation;
pub mod wire;

#[cfg(feature = "runtime")]
pub mod component;
#[cfg(feature = "runtime")]
pub mod inbound;
#[cfg(feature = "runtime")]
mod ip_pool;
#[cfg(feature = "runtime")]
pub mod outbound;
#[cfg(feature = "runtime")]
pub mod quic_config;
#[cfg(feature = "runtime")]
mod stack_owner;

pub use metadata::{protocol_type, MasqueProtocol, PROTOCOL_NAME};
