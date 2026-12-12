//! RFC 9438 CUBIC congestion control for `zero-stack` TCP senders.
//!
//! Parameters follow RFC 9438 §4.1–§4.8:
//! - `C = 0.4` (cubic scaling factor)
//! - `beta = 0.7` (multiplicative decrease factor on loss)
//! - Fast convergence (`w_max = cwnd * (1 + beta) / 2` when `cwnd < w_last_max`)
//! - TCP-friendly Reno region (`alpha_cubic = 3 * (1 - beta) / (1 + beta)`)

use std::time::{Duration, Instant};

/// RFC 9438 §4.1 cubic scaling constant.
const CUBIC_C: f64 = 0.4;
/// RFC 9438 §4.1 multiplicative decrease factor (retain 70% of window on loss).
const CUBIC_BETA: f64 = 0.7;
/// RFC 9438 §4.3 Reno-friendly additive increase factor `3 * (1 - beta) / (1 + beta)`.
const ALPHA_CUBIC: f64 = 3.0 * (1.0 - CUBIC_BETA) / (1.0 + CUBIC_BETA);
/// Safety upper bound on `cwnd` (16 MiB) to prevent `u32` wraparound on high-speed links.
const MAX_CONGESTION_WINDOW: u32 = 16 * 1024 * 1024;
/// Fallback RTT estimate used before the first RTT sample arrives.
const DEFAULT_RTT_SECS: f64 = 0.020;

#[derive(Debug, Clone)]
pub(super) struct CubicState {
    epoch_start: Option<Instant>,
    paused_at: Option<Instant>,
    window_sample: Option<(Instant, u64, bool, bool)>,
    /// Target window (in MSS segments) recorded at the last congestion event.
    w_max: f64,
    /// Previous `w_max` (in MSS segments) for RFC 9438 §4.7 fast convergence.
    w_last_max: f64,
    /// Time in seconds for `W_cubic(t)` to reach `w_max` from the epoch start.
    k: f64,
    /// TCP-friendly Reno-equivalent window estimate (in MSS segments).
    w_est: f64,
}

impl CubicState {
    pub(super) const fn new() -> Self {
        Self {
            epoch_start: None,
            paused_at: None,
            window_sample: None,
            w_max: 0.0,
            w_last_max: 0.0,
            k: 0.0,
            w_est: 0.0,
        }
    }

    /// RFC 9438 §4.2 excludes idle and application-limited time from the epoch.
    pub(super) fn observe_flight(
        &mut self,
        telemetry: &zero_traits::tun_telemetry::TunPipelineTelemetry,
        flight: u32,
        cwnd: u32,
        peer_window: u32,
        now: Instant,
    ) {
        if let Some(epoch) = telemetry.enabled_epoch() {
            let app_limited = flight < cwnd.min(peer_window);
            let rwnd_limited = peer_window < cwnd && flight >= peer_window;
            if let Some((previous, _, app, rwnd)) = self
                .window_sample
                .replace((now, epoch, app_limited, rwnd_limited))
                .filter(|sample| sample.1 == epoch)
            {
                telemetry.record_tcp_window_interval(
                    now.saturating_duration_since(previous),
                    app,
                    rwnd,
                );
            }
        } else {
            self.window_sample = None;
        }
        if flight >= cwnd && peer_window >= cwnd {
            if let (Some(start), Some(paused)) = (self.epoch_start, self.paused_at.take()) {
                self.epoch_start = Some(start + now.saturating_duration_since(paused));
            }
        } else {
            self.paused_at.get_or_insert(now);
        }
    }

    /// Update `cwnd` upon receiving a cumulative ACK advancing `snd_una` by `acked_bytes`.
    pub(super) fn on_ack(
        &mut self,
        cwnd: u32,
        ssthresh: u32,
        acked_bytes: u32,
        mss: u32,
        srtt: Option<Duration>,
        now: Instant,
    ) -> u32 {
        let mss_u32 = mss.max(1);
        if acked_bytes == 0 {
            return cwnd;
        }

        // Slow start (RFC 5681 §3.1): grow by at most 1 MSS per ACK.
        if cwnd < ssthresh {
            let increase = acked_bytes.min(mss_u32);
            return cwnd.saturating_add(increase).min(MAX_CONGESTION_WINDOW);
        }
        if self.paused_at.is_some() {
            return cwnd;
        }

        let mss_f = f64::from(mss_u32);
        let cwnd_segs = f64::from(cwnd.max(mss_u32)) / mss_f;

        // Start a fresh CUBIC epoch on the first ACK in congestion avoidance.
        let epoch_start = match self.epoch_start {
            Some(start) => start,
            None => {
                self.epoch_start = Some(now);
                if cwnd_segs < self.w_max {
                    self.k = ((self.w_max - cwnd_segs) / CUBIC_C).cbrt();
                } else {
                    self.k = 0.0;
                    self.w_max = cwnd_segs;
                }
                self.w_est = cwnd_segs;
                now
            }
        };

        let t = now.saturating_duration_since(epoch_start).as_secs_f64();
        let rtt_secs = srtt
            .map(|d| d.as_secs_f64().max(0.001))
            .unwrap_or(DEFAULT_RTT_SECS);

        // RFC 9438 §4.3: advance TCP-friendly estimate `W_est`.
        self.w_est += ALPHA_CUBIC * (f64::from(acked_bytes) / f64::from(cwnd.max(mss_u32)));

        let w_cubic_now = self.w_cubic(t);
        let next_cwnd = if w_cubic_now < self.w_est {
            // TCP-friendly region: match Reno-equivalent window.
            let target_bytes = (self.w_est * mss_f).round() as u32;
            cwnd.max(target_bytes)
        } else {
            // Concave / convex CUBIC region (RFC 9438 §4.4–§4.5).
            let target_next = self.w_cubic(t + rtt_secs);
            let increase = if target_next > cwnd_segs {
                let per_byte_gain = ((target_next - cwnd_segs) / cwnd_segs).min(0.5);
                (f64::from(acked_bytes) * per_byte_gain).round().max(1.0) as u32
            } else {
                1
            };
            cwnd.saturating_add(increase)
        };

        next_cwnd.min(MAX_CONGESTION_WINDOW)
    }

    /// Enter fast recovery on duplicate-ACK / SACK loss detection (RFC 9438 §4.6–§4.7).
    /// Returns the new `(ssthresh, cwnd)`.
    pub(super) fn on_congestion_event(&mut self, flight_or_cwnd: u32, mss: u32) -> (u32, u32) {
        let mss_u32 = mss.max(1);
        let mss_f = f64::from(mss_u32);
        let cwnd_segs = f64::from(flight_or_cwnd.max(mss_u32)) / mss_f;

        // RFC 9438 §4.7 fast convergence: yield bandwidth faster if cwnd dropped below prior peak.
        self.w_max = if cwnd_segs < self.w_last_max {
            cwnd_segs * (1.0 + CUBIC_BETA) * 0.5
        } else {
            cwnd_segs
        };
        self.w_last_max = cwnd_segs;
        self.epoch_start = None;

        let ssthresh = ((f64::from(flight_or_cwnd) * CUBIC_BETA).round() as u32)
            .max(mss_u32.saturating_mul(2));
        let recovery_cwnd = ssthresh
            .saturating_add(mss_u32.saturating_mul(3))
            .min(MAX_CONGESTION_WINDOW);
        (ssthresh, recovery_cwnd)
    }

    /// After RTO, slow start resumes at 1 MSS with a threshold based on the
    /// full flight size. The next avoidance epoch starts with K = 0.
    pub(super) fn on_timeout(&mut self, flight_size: u32, mss: u32) -> (u32, u32) {
        let mss_u32 = mss.max(1);
        self.w_last_max = f64::from(flight_size) / f64::from(mss_u32);
        self.w_max = 0.0;
        self.epoch_start = None;
        self.k = 0.0;
        self.w_est = 0.0;

        let ssthresh =
            ((f64::from(flight_size) * CUBIC_BETA).round() as u32).max(mss_u32.saturating_mul(2));
        (ssthresh, mss_u32)
    }

    #[inline]
    fn w_cubic(&self, t: f64) -> f64 {
        let delta = t - self.k;
        CUBIC_C * delta * delta * delta + self.w_max
    }
}

#[cfg(test)]
#[path = "cubic/tests.rs"]
mod tests;
