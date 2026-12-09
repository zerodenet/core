//! Client-side token-bucket send rate limiter configured by DERP `ServerInfo`.

use tokio::time::Instant;

/// Token-bucket byte rate limiter matching Go's `rate.Limiter` semantics.
///
/// Used by DERP clients to drop outbound packets when the server advertises
/// `TokenBucketBytesPerSecond > 0` in `ServerInfo`.
#[derive(Debug, Clone)]
pub(crate) struct TokenBucket {
    bytes_per_second: f64,
    burst: f64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    /// Builds a limiter if `bytes_per_second > 0`; returns `None` otherwise.
    pub(crate) fn from_server_info(bytes_per_second: u64, burst: u64) -> Option<Self> {
        if bytes_per_second == 0 {
            return None;
        }
        let burst_f = burst as f64;
        Some(Self {
            bytes_per_second: bytes_per_second as f64,
            burst: burst_f,
            tokens: burst_f,
            last_refill: Instant::now(),
        })
    }

    /// Consumes `bytes` tokens at `Instant::now()` if available.
    ///
    /// Returns `true` when the packet is permitted and `false` when it should be
    /// silently dropped.
    pub(crate) fn allow(&mut self, bytes: usize) -> bool {
        let now = Instant::now();
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.bytes_per_second).min(self.burst);
            self.last_refill = now;
        }
        let cost = bytes as f64;
        if cost <= self.tokens {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }
}
