//! Explicit integration test suite for `masque`; guarded by `scripts/check-test-layout.py`.

#[cfg(feature = "runtime")]
#[path = "../loopback.rs"]
mod loopback;
#[path = "../validation.rs"]
mod validation;
#[path = "../wire_h3.rs"]
mod wire_h3;
