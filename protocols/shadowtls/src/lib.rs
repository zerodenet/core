//! ShadowTLS v3 protocol (`ihciah/shadow-tls` v0.2.25).

pub mod metadata;
#[cfg(feature = "validation")]
pub mod validation;

#[cfg(feature = "runtime")]
pub mod client;
#[cfg(feature = "runtime")]
pub mod component;
#[cfg(feature = "runtime")]
pub mod crypto;
#[cfg(feature = "runtime")]
pub mod server;
#[cfg(feature = "runtime")]
pub mod stream;
#[cfg(feature = "runtime")]
pub mod tls_parser;

pub use metadata::{protocol_type, ShadowTlsProtocol, PROTOCOL_NAME};
