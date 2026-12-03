#![cfg_attr(not(feature = "runtime"), no_std)]

extern crate alloc;

#[cfg(feature = "validation")]
pub mod validation;

#[cfg(feature = "routing")]
pub mod routing;

#[cfg(feature = "runtime")]
mod engine;

#[cfg(feature = "runtime")]
pub mod runtime;

#[cfg(feature = "runtime")]
pub mod x25519 {
    pub use x25519_dalek::{PublicKey, StaticSecret};
}
