//! Owned and prepaid diagnostics are separate reads of the same stable state.
use serde_json::Value;

pub(crate) fn assert_parity(mut prepared: Value, mut owned: Value) {
    for body in [&mut prepared, &mut owned] {
        // Each read samples its own clock. Require a real timestamp on both,
        // then compare every other field, including all resource rows.
        let sampled = body["resource_usage"]["sampled_at_unix_ms"].take();
        assert!(sampled.as_u64().is_some_and(|ms| ms > 0));
    }
    assert_eq!(prepared, owned);
}
