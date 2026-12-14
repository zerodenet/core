//! Explicit integration test suite for `tuic`; guarded by `scripts/check-test-layout.py`.

#[path = "../fragment.rs"]
mod fragment;
#[cfg(feature = "runtime")]
#[path = "../loopback.rs"]
mod loopback;
#[path = "../validation.rs"]
mod validation;
#[path = "../wire.rs"]
mod wire;
