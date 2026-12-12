//! Lock-free, toggleable 5-stage TUN pipeline and timer wake telemetry.
//!
//! Process-wide counters are cumulative across toggles. The low bit of the
//! epoch admits samples. Long-running observations must not span toggles.

use core::sync::atomic::{AtomicU64, Ordering};

/// Point-in-time snapshot of all 5 TUN pipeline stages and idle timer wakes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TunPipelineSnapshot {
    // Stage 1: TUN read packets & bytes
    pub tun_rx_packets: u64,
    pub tun_rx_bytes: u64,
    // Stage 2: RX credit-starvation pauses (count, accumulated duration, active flag)
    pub rx_credit_pause_count: u64,
    pub rx_credit_pause_nanos: u64,
    pub rx_credit_paused_now: u64,
    // Stage 3: TX submissions & tun0 write EAGAIN count
    pub tun_tx_submitted_packets: u64,
    pub tun_tx_submitted_bytes: u64,
    pub tun_tx_eagain_count: u64,
    // Stage 4: Packet memory credit occupancy, limits, returns, waiters
    pub credit_tx_occupied_frames: u64,
    pub credit_tx_occupied_bytes: u64,
    pub credit_tx_limit_frames: u64,
    pub credit_tx_limit_bytes: u64,
    pub credit_meta_occupied_allocs: u64,
    pub credit_meta_limit_allocs: u64,
    pub credit_return_count: u64,
    pub credit_waiter_count: u64,
    // Stage 5: UserTcpStack ACK, retransmit, RTO, peer rwnd, cwnd
    pub tcp_ack_processed: u64,
    pub tcp_retransmit_count: u64,
    pub tcp_last_rto_ms: u64,
    pub tcp_last_peer_rwnd: u64,
    pub tcp_last_cwnd: u64,
    pub tcp_last_srtt_us: u64,
    pub tcp_last_in_flight_bytes: u64,
    pub tcp_application_limited_samples: u64,
    pub tcp_application_limited_nanos: u64,
    pub tcp_rwnd_limited_nanos: u64,
    pub tcp_window_observed_nanos: u64,
    pub tcp_rto_retransmit_count: u64,
    pub tcp_output_backpressure_count: u64,
    pub dns_family_wait_cancelled: u64,
    pub tls_handshakes: u64,
    pub tls_resumed_handshakes: u64,
    // Idle/background timer wake counts (R4-T1-4)
    pub quota_driver_timer_wakes: u64,
    pub statistics_sampler_timer_wakes: u64,
}

pub struct TunPipelineTelemetry {
    epoch: AtomicU64,
    // Stage 1
    tun_rx_packets: AtomicU64,
    tun_rx_bytes: AtomicU64,
    // Stage 2
    rx_credit_pause_count: AtomicU64,
    rx_credit_pause_nanos: AtomicU64,
    rx_credit_paused_now: AtomicU64,
    // Stage 3
    tun_tx_submitted_packets: AtomicU64,
    tun_tx_submitted_bytes: AtomicU64,
    tun_tx_eagain_count: AtomicU64,
    // Stage 4
    credit_tx_occupied_frames: AtomicU64,
    credit_tx_occupied_bytes: AtomicU64,
    credit_tx_limit_frames: AtomicU64,
    credit_tx_limit_bytes: AtomicU64,
    credit_meta_occupied_allocs: AtomicU64,
    credit_meta_limit_allocs: AtomicU64,
    credit_return_count: AtomicU64,
    credit_waiter_count: AtomicU64,
    // Stage 5
    tcp_ack_processed: AtomicU64,
    tcp_retransmit_count: AtomicU64,
    tcp_last_rto_ms: AtomicU64,
    tcp_last_peer_rwnd: AtomicU64,
    tcp_last_cwnd: AtomicU64,
    tcp_last_srtt_us: AtomicU64,
    tcp_last_in_flight_bytes: AtomicU64,
    tcp_application_limited_samples: AtomicU64,
    tcp_application_limited_nanos: AtomicU64,
    tcp_rwnd_limited_nanos: AtomicU64,
    tcp_window_observed_nanos: AtomicU64,
    tcp_rto_retransmit_count: AtomicU64,
    tcp_output_backpressure_count: AtomicU64,
    dns_family_wait_cancelled: AtomicU64,
    tls_handshakes: AtomicU64,
    tls_resumed_handshakes: AtomicU64,
    // Timer wakes
    quota_driver_timer_wakes: AtomicU64,
    statistics_sampler_timer_wakes: AtomicU64,
}

static GLOBAL: TunPipelineTelemetry = TunPipelineTelemetry::new();

pub fn global() -> &'static TunPipelineTelemetry {
    &GLOBAL
}

impl TunPipelineTelemetry {
    pub const fn new() -> Self {
        Self {
            epoch: AtomicU64::new(0),
            tun_rx_packets: AtomicU64::new(0),
            tun_rx_bytes: AtomicU64::new(0),
            rx_credit_pause_count: AtomicU64::new(0),
            rx_credit_pause_nanos: AtomicU64::new(0),
            rx_credit_paused_now: AtomicU64::new(0),
            tun_tx_submitted_packets: AtomicU64::new(0),
            tun_tx_submitted_bytes: AtomicU64::new(0),
            tun_tx_eagain_count: AtomicU64::new(0),
            credit_tx_occupied_frames: AtomicU64::new(0),
            credit_tx_occupied_bytes: AtomicU64::new(0),
            credit_tx_limit_frames: AtomicU64::new(0),
            credit_tx_limit_bytes: AtomicU64::new(0),
            credit_meta_occupied_allocs: AtomicU64::new(0),
            credit_meta_limit_allocs: AtomicU64::new(0),
            credit_return_count: AtomicU64::new(0),
            credit_waiter_count: AtomicU64::new(0),
            tcp_ack_processed: AtomicU64::new(0),
            tcp_retransmit_count: AtomicU64::new(0),
            tcp_last_rto_ms: AtomicU64::new(0),
            tcp_last_peer_rwnd: AtomicU64::new(0),
            tcp_last_cwnd: AtomicU64::new(0),
            tcp_last_srtt_us: AtomicU64::new(0),
            tcp_last_in_flight_bytes: AtomicU64::new(0),
            tcp_application_limited_samples: AtomicU64::new(0),
            tcp_application_limited_nanos: AtomicU64::new(0),
            tcp_rwnd_limited_nanos: AtomicU64::new(0),
            tcp_window_observed_nanos: AtomicU64::new(0),
            tcp_rto_retransmit_count: AtomicU64::new(0),
            tcp_output_backpressure_count: AtomicU64::new(0),
            dns_family_wait_cancelled: AtomicU64::new(0),
            tls_handshakes: AtomicU64::new(0),
            tls_resumed_handshakes: AtomicU64::new(0),
            quota_driver_timer_wakes: AtomicU64::new(0),
            statistics_sampler_timer_wakes: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled_epoch().is_some()
    }

    pub fn enabled_epoch(&self) -> Option<u64> {
        let epoch = self.epoch.load(Ordering::Relaxed);
        (epoch & 1 != 0).then_some(epoch)
    }

    pub fn set_enabled(&self, enabled: bool) {
        let _ = self
            .epoch
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |epoch| {
                (epoch & 1 != u64::from(enabled)).then(|| epoch.wrapping_add(1))
            });
    }

    pub fn reset(&self) {
        self.tun_rx_packets.store(0, Ordering::Relaxed);
        self.tun_rx_bytes.store(0, Ordering::Relaxed);
        self.rx_credit_pause_count.store(0, Ordering::Relaxed);
        self.rx_credit_pause_nanos.store(0, Ordering::Relaxed);
        self.rx_credit_paused_now.store(0, Ordering::Relaxed);
        self.tun_tx_submitted_packets.store(0, Ordering::Relaxed);
        self.tun_tx_submitted_bytes.store(0, Ordering::Relaxed);
        self.tun_tx_eagain_count.store(0, Ordering::Relaxed);
        self.credit_tx_occupied_frames.store(0, Ordering::Relaxed);
        self.credit_tx_occupied_bytes.store(0, Ordering::Relaxed);
        self.credit_tx_limit_frames.store(0, Ordering::Relaxed);
        self.credit_tx_limit_bytes.store(0, Ordering::Relaxed);
        self.credit_meta_occupied_allocs.store(0, Ordering::Relaxed);
        self.credit_meta_limit_allocs.store(0, Ordering::Relaxed);
        self.credit_return_count.store(0, Ordering::Relaxed);
        self.credit_waiter_count.store(0, Ordering::Relaxed);
        self.tcp_ack_processed.store(0, Ordering::Relaxed);
        self.tcp_retransmit_count.store(0, Ordering::Relaxed);
        self.tcp_last_rto_ms.store(0, Ordering::Relaxed);
        self.tcp_last_peer_rwnd.store(0, Ordering::Relaxed);
        self.tcp_last_cwnd.store(0, Ordering::Relaxed);
        self.tcp_last_srtt_us.store(0, Ordering::Relaxed);
        self.tcp_last_in_flight_bytes.store(0, Ordering::Relaxed);
        self.tcp_application_limited_samples
            .store(0, Ordering::Relaxed);
        self.tcp_application_limited_nanos
            .store(0, Ordering::Relaxed);
        self.tcp_rwnd_limited_nanos.store(0, Ordering::Relaxed);
        self.tcp_window_observed_nanos.store(0, Ordering::Relaxed);
        self.tcp_rto_retransmit_count.store(0, Ordering::Relaxed);
        self.tcp_output_backpressure_count
            .store(0, Ordering::Relaxed);
        self.dns_family_wait_cancelled.store(0, Ordering::Relaxed);
        self.tls_handshakes.store(0, Ordering::Relaxed);
        self.tls_resumed_handshakes.store(0, Ordering::Relaxed);
        self.quota_driver_timer_wakes.store(0, Ordering::Relaxed);
        self.statistics_sampler_timer_wakes
            .store(0, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> TunPipelineSnapshot {
        TunPipelineSnapshot {
            tun_rx_packets: self.tun_rx_packets.load(Ordering::Relaxed),
            tun_rx_bytes: self.tun_rx_bytes.load(Ordering::Relaxed),
            rx_credit_pause_count: self.rx_credit_pause_count.load(Ordering::Relaxed),
            rx_credit_pause_nanos: self.rx_credit_pause_nanos.load(Ordering::Relaxed),
            rx_credit_paused_now: self.rx_credit_paused_now.load(Ordering::Relaxed),
            tun_tx_submitted_packets: self.tun_tx_submitted_packets.load(Ordering::Relaxed),
            tun_tx_submitted_bytes: self.tun_tx_submitted_bytes.load(Ordering::Relaxed),
            tun_tx_eagain_count: self.tun_tx_eagain_count.load(Ordering::Relaxed),
            credit_tx_occupied_frames: self.credit_tx_occupied_frames.load(Ordering::Relaxed),
            credit_tx_occupied_bytes: self.credit_tx_occupied_bytes.load(Ordering::Relaxed),
            credit_tx_limit_frames: self.credit_tx_limit_frames.load(Ordering::Relaxed),
            credit_tx_limit_bytes: self.credit_tx_limit_bytes.load(Ordering::Relaxed),
            credit_meta_occupied_allocs: self.credit_meta_occupied_allocs.load(Ordering::Relaxed),
            credit_meta_limit_allocs: self.credit_meta_limit_allocs.load(Ordering::Relaxed),
            credit_return_count: self.credit_return_count.load(Ordering::Relaxed),
            credit_waiter_count: self.credit_waiter_count.load(Ordering::Relaxed),
            tcp_ack_processed: self.tcp_ack_processed.load(Ordering::Relaxed),
            tcp_retransmit_count: self.tcp_retransmit_count.load(Ordering::Relaxed),
            tcp_last_rto_ms: self.tcp_last_rto_ms.load(Ordering::Relaxed),
            tcp_last_peer_rwnd: self.tcp_last_peer_rwnd.load(Ordering::Relaxed),
            tcp_last_cwnd: self.tcp_last_cwnd.load(Ordering::Relaxed),
            tcp_last_srtt_us: self.tcp_last_srtt_us.load(Ordering::Relaxed),
            tcp_last_in_flight_bytes: self.tcp_last_in_flight_bytes.load(Ordering::Relaxed),
            tcp_application_limited_samples: self
                .tcp_application_limited_samples
                .load(Ordering::Relaxed),
            tcp_application_limited_nanos: self
                .tcp_application_limited_nanos
                .load(Ordering::Relaxed),
            tcp_rwnd_limited_nanos: self.tcp_rwnd_limited_nanos.load(Ordering::Relaxed),
            tcp_window_observed_nanos: self.tcp_window_observed_nanos.load(Ordering::Relaxed),
            tcp_rto_retransmit_count: self.tcp_rto_retransmit_count.load(Ordering::Relaxed),
            tcp_output_backpressure_count: self
                .tcp_output_backpressure_count
                .load(Ordering::Relaxed),
            dns_family_wait_cancelled: self.dns_family_wait_cancelled.load(Ordering::Relaxed),
            tls_handshakes: self.tls_handshakes.load(Ordering::Relaxed),
            tls_resumed_handshakes: self.tls_resumed_handshakes.load(Ordering::Relaxed),
            quota_driver_timer_wakes: self.quota_driver_timer_wakes.load(Ordering::Relaxed),
            statistics_sampler_timer_wakes: self
                .statistics_sampler_timer_wakes
                .load(Ordering::Relaxed),
        }
    }

    // Stage 1
    #[inline]
    pub fn record_tun_rx(&self, bytes: u64) {
        if !self.is_enabled() {
            return;
        }
        self.tun_rx_packets.fetch_add(1, Ordering::Relaxed);
        self.tun_rx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    // Stage 2
    #[inline]
    pub fn record_rx_credit_pause_begin(&self) -> Option<u64> {
        let epoch = self.enabled_epoch()?;
        self.rx_credit_pause_count.fetch_add(1, Ordering::Relaxed);
        self.rx_credit_paused_now.fetch_add(1, Ordering::Relaxed);
        Some(epoch)
    }

    #[inline]
    pub fn record_rx_credit_pause_end(&self, epoch: u64, elapsed_nanos: u64) {
        if self.enabled_epoch() == Some(epoch) {
            self.rx_credit_pause_nanos
                .fetch_add(elapsed_nanos, Ordering::Relaxed);
        }
        let _ = self
            .rx_credit_paused_now
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(1))
            });
    }

    // Stage 3
    #[inline]
    pub fn record_tun_tx_submit(&self, bytes: u64) {
        if !self.is_enabled() {
            return;
        }
        self.tun_tx_submitted_packets
            .fetch_add(1, Ordering::Relaxed);
        self.tun_tx_submitted_bytes
            .fetch_add(bytes, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_tun_tx_eagain(&self) {
        if !self.is_enabled() {
            return;
        }
        self.tun_tx_eagain_count.fetch_add(1, Ordering::Relaxed);
    }

    // Stage 4
    #[inline]
    pub fn record_transmit_credit_state(
        &self,
        occupied_frames: usize,
        occupied_bytes: usize,
        limit_frames: usize,
        limit_bytes: usize,
    ) {
        if !self.is_enabled() {
            return;
        }
        self.credit_tx_occupied_frames
            .store(occupied_frames as u64, Ordering::Relaxed);
        self.credit_tx_occupied_bytes
            .store(occupied_bytes as u64, Ordering::Relaxed);
        self.credit_tx_limit_frames
            .store(limit_frames as u64, Ordering::Relaxed);
        self.credit_tx_limit_bytes
            .store(limit_bytes as u64, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_metadata_credit_state(&self, occupied_allocs: usize, limit_allocs: usize) {
        if !self.is_enabled() {
            return;
        }
        self.credit_meta_occupied_allocs
            .store(occupied_allocs as u64, Ordering::Relaxed);
        self.credit_meta_limit_allocs
            .store(limit_allocs as u64, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_credit_return(&self) {
        if !self.is_enabled() {
            return;
        }
        self.credit_return_count.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn enter_credit_wait(&self) -> CreditWaitGuard<'_> {
        let active = self.is_enabled();
        if active {
            self.credit_waiter_count.fetch_add(1, Ordering::Relaxed);
        }
        CreditWaitGuard {
            telemetry: self,
            active,
        }
    }

    // Stage 5
    #[inline]
    pub fn record_tcp_ack(
        &self,
        rto_ms: u64,
        peer_rwnd: u32,
        cwnd: u32,
        srtt: Option<core::time::Duration>,
        flight: u32,
    ) {
        if !self.is_enabled() {
            return;
        }
        self.tcp_ack_processed.fetch_add(1, Ordering::Relaxed);
        self.tcp_last_rto_ms.store(rto_ms, Ordering::Relaxed);
        self.tcp_last_peer_rwnd
            .store(u64::from(peer_rwnd), Ordering::Relaxed);
        self.tcp_last_cwnd.store(u64::from(cwnd), Ordering::Relaxed);
        self.tcp_last_srtt_us.store(
            srtt.map_or(0, |rtt| rtt.as_micros() as u64),
            Ordering::Relaxed,
        );
        self.tcp_last_in_flight_bytes
            .store(u64::from(flight), Ordering::Relaxed);
        if flight < cwnd && flight < peer_rwnd {
            self.tcp_application_limited_samples
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn record_tcp_retransmit(&self, rto_ms: u64, peer_rwnd: u32, cwnd: u32, timed_out: bool) {
        if !self.is_enabled() {
            return;
        }
        self.tcp_retransmit_count.fetch_add(1, Ordering::Relaxed);
        if timed_out {
            self.tcp_rto_retransmit_count
                .fetch_add(1, Ordering::Relaxed);
        }
        self.tcp_last_rto_ms.store(rto_ms, Ordering::Relaxed);
        self.tcp_last_peer_rwnd
            .store(u64::from(peer_rwnd), Ordering::Relaxed);
        self.tcp_last_cwnd.store(u64::from(cwnd), Ordering::Relaxed);
    }

    #[inline]
    pub fn record_tcp_output_backpressure(&self) {
        if self.is_enabled() {
            self.tcp_output_backpressure_count
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Called only for intervals admitted by the TCP window sampler.
    pub fn record_tcp_window_interval(
        &self,
        elapsed: core::time::Duration,
        app_limited: bool,
        rwnd_limited: bool,
    ) {
        let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        self.tcp_window_observed_nanos
            .fetch_add(nanos, Ordering::Relaxed);
        if app_limited {
            self.tcp_application_limited_nanos
                .fetch_add(nanos, Ordering::Relaxed);
        }
        if rwnd_limited {
            self.tcp_rwnd_limited_nanos
                .fetch_add(nanos, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn record_rustls_handshake(&self, resumed: bool) {
        if self.is_enabled() {
            self.tls_handshakes.fetch_add(1, Ordering::Relaxed);
            if resumed {
                self.tls_resumed_handshakes.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    // Timer wakes (R4-T1-4)
    #[inline]
    pub fn record_quota_driver_timer_wake(&self) {
        if !self.is_enabled() {
            return;
        }
        self.quota_driver_timer_wakes
            .fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_statistics_sampler_timer_wake(&self) {
        if !self.is_enabled() {
            return;
        }
        self.statistics_sampler_timer_wakes
            .fetch_add(1, Ordering::Relaxed);
    }
}

pub struct CreditWaitGuard<'a> {
    telemetry: &'a TunPipelineTelemetry,
    active: bool,
}

/// Receipt for cancelling the caller's outstanding family wait. The DNS
/// coordinator retains the actual query worker until its close obligation ends.
pub struct DnsFamilyWait(Option<u64>);

impl DnsFamilyWait {
    pub fn new() -> Self {
        Self(global().enabled_epoch())
    }

    pub fn complete(mut self) {
        self.0 = None;
    }
}

impl Drop for DnsFamilyWait {
    fn drop(&mut self) {
        if self.0.is_some() && self.0 == global().enabled_epoch() {
            global()
                .dns_family_wait_cancelled
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Drop for CreditWaitGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = self.telemetry.credit_waiter_count.fetch_update(
                Ordering::Relaxed,
                Ordering::Relaxed,
                |v| Some(v.saturating_sub(1)),
            );
        }
    }
}
