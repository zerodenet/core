//! Tailscale endpoint integration suite.
#![recursion_limit = "256"]
#![cfg(feature = "tailscale")]

#[path = "../support/mod.rs"]
mod support;

#[path = "../proxy_tailscale.rs"]
mod proxy_tailscale;
