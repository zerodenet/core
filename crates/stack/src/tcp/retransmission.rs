use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};
use std::task::Waker;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, Notify};

use super::{cubic::CubicState, output::CachedPacket, sequence_after, sequence_before};
use zero_traits::PacketDeriveError;

static TCP_TIMESTAMP_EPOCH: OnceLock<Instant> = OnceLock::new();

pub(super) fn tcp_timestamp_now() -> u32 {
    let epoch = TCP_TIMESTAMP_EPOCH.get_or_init(Instant::now);
    // Avoid 0 so a peer echoing our TSval is always distinguishable from TSecr=0.
    (epoch.elapsed().as_millis() as u32).max(1)
}

fn ts_before(candidate: u32, reference: u32) -> bool {
    (candidate.wrapping_sub(reference) as i32) < 0
}

// This TCP leg only crosses the local TUN device, so its retransmission
// timers can be substantially tighter than an Internet-facing TCP socket.
const INITIAL_RETRANSMISSION_TIMEOUT: Duration = Duration::from_millis(250);
const MIN_RETRANSMISSION_TIMEOUT: Duration = Duration::from_millis(100);
const MAX_RETRANSMISSION_TIMEOUT: Duration = Duration::from_secs(2);
const NETWORK_INITIAL_RETRANSMISSION_TIMEOUT: Duration = Duration::from_secs(1);
const NETWORK_MAX_RETRANSMISSION_TIMEOUT: Duration = Duration::from_secs(10);
const OUTBOUND_QUEUE_RETRY_DELAY: Duration = Duration::from_millis(10);
const ZERO_WINDOW_PROBE_INTERVAL: Duration = Duration::from_secs(1);
const LOCAL_MAX_RETRANSMISSIONS: u8 = 5;
const NETWORK_MAX_RETRANSMISSIONS: u8 = 8;

const SEND_FAILURE_NONE: u8 = 0;
const SEND_FAILURE_TIMED_OUT: u8 = 1;
const SEND_FAILURE_TRANSPORT_CLOSED: u8 = 2;
const SEND_FAILURE_UNREACHABLE: u8 = 3;

pub(super) struct TcpSendControl {
    telemetry: Option<std::sync::Arc<zero_traits::tun_telemetry::TunPipelineTelemetry>>,
    snd_una: AtomicU32,
    peer_window: AtomicU32,
    peer_window_scale: AtomicU8,
    sack_enabled: AtomicBool,
    timestamps_enabled: AtomicBool,
    ts_recent: AtomicU32,
    last_ack_sent: AtomicU32,
    congestion_window: AtomicU32,
    slow_start_threshold: AtomicU32,
    segment_size: u32,
    path_mss: AtomicU32,
    max_retransmission_timeout: Duration,
    max_retransmissions: u8,
    peer_reset: AtomicBool,
    send_failure: AtomicU8,
    storage_failure: Mutex<Option<PacketDeriveError>>,
    writer_waker: Mutex<Option<Waker>>,
    reader_waker: Mutex<Option<Waker>>,
    retransmission: Mutex<RetransmissionState>,
    pub(super) retransmission_notify: Notify,
}

struct RetransmissionState {
    segments: VecDeque<RetransmissionSegment>,
    estimator: RtoEstimator,
    cubic: CubicState,
    duplicate_acks: u8,
    fast_retransmit_pending: bool,
    recovery_point: Option<u32>,
    persist_packet: Option<CachedPacket>,
    persist_retry_at: Instant,
    stopped: bool,
}

struct RetransmissionSegment {
    sequence_start: u32,
    sequence_end: u32,
    packet: CachedPacket,
    first_sent_at: Instant,
    retry_at: Instant,
    timeout: Duration,
    retransmissions: u8,
    was_retransmitted: bool,
    sacked: bool,
    fast_retransmitted: bool,
}

struct RtoEstimator {
    smoothed_rtt_micros: Option<u64>,
    rtt_variance_micros: u64,
    timeout: Duration,
    maximum: Duration,
}

impl RtoEstimator {
    fn new(initial: Duration, maximum: Duration) -> Self {
        Self {
            smoothed_rtt_micros: None,
            rtt_variance_micros: 0,
            timeout: initial,
            maximum,
        }
    }

    fn observe(&mut self, sample: Duration) {
        let sample = duration_micros(sample);
        let smoothed = match self.smoothed_rtt_micros {
            None => {
                self.rtt_variance_micros = sample / 2;
                sample
            }
            Some(smoothed) => {
                let deviation = smoothed.abs_diff(sample);
                self.rtt_variance_micros = self
                    .rtt_variance_micros
                    .saturating_mul(3)
                    .saturating_add(deviation)
                    / 4;
                smoothed.saturating_mul(7).saturating_add(sample) / 8
            }
        };
        self.smoothed_rtt_micros = Some(smoothed);
        let timeout_micros =
            smoothed.saturating_add(self.rtt_variance_micros.saturating_mul(4).max(1_000));
        self.timeout =
            clamp_retransmission_timeout(Duration::from_micros(timeout_micros), self.maximum);
    }

    fn srtt(&self) -> Option<Duration> {
        self.smoothed_rtt_micros.map(Duration::from_micros)
    }
}

fn duration_micros(duration: Duration) -> u64 {
    duration.as_micros().min(u128::from(u64::MAX)) as u64
}

fn clamp_retransmission_timeout(timeout: Duration, maximum: Duration) -> Duration {
    timeout.clamp(MIN_RETRANSMISSION_TIMEOUT, maximum)
}

pub(super) enum RetransmissionWait {
    Stopped,
    Idle,
    Delay(Duration),
}

pub(super) enum RetransmissionResult {
    Continue,
    Failed,
}

impl TcpSendControl {
    pub(super) fn with_telemetry(
        mut self,
        telemetry: Option<std::sync::Arc<zero_traits::tun_telemetry::TunPipelineTelemetry>>,
    ) -> Self {
        self.telemetry = telemetry;
        self
    }

    fn telemetry(&self) -> &zero_traits::tun_telemetry::TunPipelineTelemetry {
        static DISABLED: zero_traits::tun_telemetry::TunPipelineTelemetry =
            zero_traits::tun_telemetry::TunPipelineTelemetry::new();
        self.telemetry.as_deref().unwrap_or(&DISABLED)
    }

    pub(super) fn new(snd_una: u32, peer_window: u16, segment_size: u16) -> Self {
        Self::with_timing(
            snd_una,
            peer_window,
            segment_size,
            INITIAL_RETRANSMISSION_TIMEOUT,
            MAX_RETRANSMISSION_TIMEOUT,
            LOCAL_MAX_RETRANSMISSIONS,
        )
    }

    pub(super) fn new_network(snd_una: u32, peer_window: u16, segment_size: u16) -> Self {
        Self::with_timing(
            snd_una,
            peer_window,
            segment_size,
            NETWORK_INITIAL_RETRANSMISSION_TIMEOUT,
            NETWORK_MAX_RETRANSMISSION_TIMEOUT,
            NETWORK_MAX_RETRANSMISSIONS,
        )
    }

    fn with_timing(
        snd_una: u32,
        peer_window: u16,
        segment_size: u16,
        initial_timeout: Duration,
        max_retransmission_timeout: Duration,
        max_retransmissions: u8,
    ) -> Self {
        let segment_size = u32::from(segment_size.max(1));
        let initial_congestion_window = segment_size
            .saturating_mul(10)
            .min(segment_size.saturating_mul(2).max(14_600));
        Self {
            telemetry: None,
            snd_una: AtomicU32::new(snd_una),
            peer_window: AtomicU32::new(u32::from(peer_window)),
            peer_window_scale: AtomicU8::new(0),
            sack_enabled: AtomicBool::new(false),
            timestamps_enabled: AtomicBool::new(false),
            ts_recent: AtomicU32::new(0),
            last_ack_sent: AtomicU32::new(0),
            congestion_window: AtomicU32::new(initial_congestion_window),
            slow_start_threshold: AtomicU32::new(u32::MAX),
            segment_size,
            path_mss: AtomicU32::new(segment_size),
            max_retransmission_timeout,
            max_retransmissions,
            peer_reset: AtomicBool::new(false),
            send_failure: AtomicU8::new(SEND_FAILURE_NONE),
            storage_failure: Mutex::new(None),
            writer_waker: Mutex::new(None),
            reader_waker: Mutex::new(None),
            retransmission: Mutex::new(RetransmissionState {
                segments: VecDeque::new(),
                estimator: RtoEstimator::new(initial_timeout, max_retransmission_timeout),
                cubic: CubicState::new(),
                duplicate_acks: 0,
                fast_retransmit_pending: false,
                recovery_point: None,
                persist_packet: None,
                persist_retry_at: Instant::now() + ZERO_WINDOW_PROBE_INTERVAL,
                stopped: false,
            }),
            retransmission_notify: Notify::new(),
        }
    }

    pub(super) fn set_peer_window_scale(&self, shift: u8) {
        self.peer_window_scale
            .store(shift.min(14), Ordering::Release);
    }

    pub(super) fn enable_sack(&self) {
        self.sack_enabled.store(true, Ordering::Release);
    }

    pub(super) fn sack_enabled(&self) -> bool {
        self.sack_enabled.load(Ordering::Acquire)
    }

    pub(super) fn enable_timestamps(&self, initial_peer_tsval: u32, initial_rcv_nxt: u32) {
        self.ts_recent.store(initial_peer_tsval, Ordering::Release);
        self.last_ack_sent.store(initial_rcv_nxt, Ordering::Release);
        self.timestamps_enabled.store(true, Ordering::Release);
    }

    pub(super) fn timestamps_enabled(&self) -> bool {
        self.timestamps_enabled.load(Ordering::Acquire)
    }

    /// Bytes reserved by per-segment TCP options (12 bytes for aligned RFC 7323 TSopt).
    pub(super) fn option_overhead(&self) -> u16 {
        if self.timestamps_enabled() {
            12
        } else {
            0
        }
    }

    /// Maximum SACK blocks that fit in the 40-byte TCP option budget alongside TSopt.
    pub(super) fn max_sack_blocks(&self) -> usize {
        if !self.sack_enabled() {
            0
        } else if self.timestamps_enabled() {
            3
        } else {
            4
        }
    }

    pub(super) fn outgoing_timestamps(&self) -> Option<(u32, u32)> {
        self.timestamps_enabled()
            .then(|| (tcp_timestamp_now(), self.ts_recent.load(Ordering::Acquire)))
    }

    pub(super) fn record_ack_sent(&self, ack: u32) {
        self.last_ack_sent.store(ack, Ordering::Release);
    }

    /// RFC 7323 §5.3 PAWS check and §4.3 `TS.Recent` update.
    /// Returns `false` if the segment fails PAWS and must be dropped with a challenge ACK.
    pub(super) fn validate_and_update_timestamp(
        &self,
        seq: u32,
        timestamps: Option<(u32, u32)>,
    ) -> bool {
        if !self.timestamps_enabled() {
            return true;
        }
        let Some((tsval, _tsecr)) = timestamps else {
            return true;
        };
        let recent = self.ts_recent.load(Ordering::Acquire);
        if ts_before(tsval, recent) {
            return false;
        }
        // RFC 7323 §4.3: update TS.Recent when SEG.SEQ <= Last.ACK.sent.
        if !sequence_after(seq, self.last_ack_sent.load(Ordering::Acquire)) {
            self.ts_recent.store(tsval, Ordering::Release);
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn observe_syn_ack(
        &self,
        acknowledgement: u32,
        raw_window: u16,
        peer_wscale: Option<u8>,
        peer_sack: bool,
        peer_timestamps: Option<(u32, u32)>,
        initial_rcv_nxt: u32,
        snd_nxt: u32,
    ) {
        if let Some(shift) = peer_wscale {
            self.set_peer_window_scale(shift);
        }
        if peer_sack {
            self.enable_sack();
        }
        if let Some((tsval, _)) = peer_timestamps {
            self.enable_timestamps(tsval, initial_rcv_nxt);
        }
        // RFC 7323 §2.2: the window field in SYN and SYN-ACK segments is never scaled.
        self.observe_ack_with_window(
            acknowledgement,
            u32::from(raw_window),
            snd_nxt,
            &[],
            peer_timestamps,
        );
    }

    pub(super) fn observe_ack(
        &self,
        acknowledgement: u32,
        window: u16,
        snd_nxt: u32,
        sack_blocks: &[(u32, u32)],
        timestamps: Option<(u32, u32)>,
    ) {
        let shift = u32::from(self.peer_window_scale.load(Ordering::Acquire).min(14));
        let scaled_window = u32::from(window) << shift;
        self.observe_ack_with_window(
            acknowledgement,
            scaled_window,
            snd_nxt,
            sack_blocks,
            timestamps,
        );
    }

    fn observe_ack_with_window(
        &self,
        acknowledgement: u32,
        scaled_window: u32,
        snd_nxt: u32,
        sack_blocks: &[(u32, u32)],
        timestamps: Option<(u32, u32)>,
    ) {
        let snd_una = self.snd_una.load(Ordering::Acquire);
        let prev_window = self.peer_window.load(Ordering::Acquire);
        if !sequence_before(acknowledgement, snd_una) && !sequence_after(acknowledgement, snd_nxt) {
            self.snd_una.store(acknowledgement, Ordering::Release);
            self.peer_window.store(scaled_window, Ordering::Release);
        } else {
            return;
        }

        let sack_active = self.sack_enabled() && !sack_blocks.is_empty();

        if sequence_after(acknowledgement, snd_una) {
            let acknowledged = acknowledgement.wrapping_sub(snd_una);
            let now = Instant::now();
            let mut retired = Vec::new();
            let mut retransmission = self
                .retransmission
                .lock()
                .expect("TCP retransmission lock poisoned");
            let mut rtt_sample = None;
            while retransmission
                .segments
                .front()
                .is_some_and(|segment| !sequence_before(acknowledgement, segment.sequence_end))
            {
                let segment = retransmission
                    .segments
                    .pop_front()
                    .expect("front retransmission segment present");
                if rtt_sample.is_none() && !segment.was_retransmitted {
                    rtt_sample = Some(now.saturating_duration_since(segment.first_sent_at));
                }
                retired.push(segment);
            }
            if sack_active {
                apply_sack_blocks(&mut retransmission.segments, sack_blocks);
            }
            // RFC 7323 §4.1 RTTM: prefer TSecr sample when Timestamps are negotiated,
            // which remains valid even across retransmissions (unlike Karn's algorithm).
            let ts_rtt = self
                .timestamps_enabled()
                .then_some(timestamps)
                .flatten()
                .and_then(|(_, tsecr)| {
                    if tsecr == 0 {
                        return None;
                    }
                    let elapsed_ms = tcp_timestamp_now().wrapping_sub(tsecr);
                    (elapsed_ms <= 60_000).then(|| Duration::from_millis(u64::from(elapsed_ms)))
                });
            if let Some(sample) = ts_rtt.or(rtt_sample) {
                retransmission.estimator.observe(sample);
            }
            let current_cwnd = self.congestion_window.load(Ordering::Acquire);
            let current_ssthresh = self.slow_start_threshold.load(Ordering::Acquire);
            let srtt = retransmission.estimator.srtt();
            retransmission.cubic.observe_flight(
                self.telemetry(),
                snd_nxt.wrapping_sub(snd_una),
                current_cwnd,
                prev_window,
                now,
            );
            let next_cwnd = retransmission.cubic.on_ack(
                current_cwnd,
                current_ssthresh,
                acknowledged,
                self.segment_size,
                srtt,
                now,
            );
            self.congestion_window.store(next_cwnd, Ordering::Release);
            retransmission.cubic.observe_flight(
                self.telemetry(),
                snd_nxt.wrapping_sub(acknowledgement),
                next_cwnd,
                scaled_window,
                now,
            );
            // Forward progress refreshes the next unacknowledged segment's deadline.
            let next_timeout = retransmission.estimator.timeout;
            self.telemetry().record_tcp_ack(
                next_timeout.as_millis() as u64,
                scaled_window,
                next_cwnd,
                srtt,
                snd_nxt.wrapping_sub(acknowledgement),
            );
            if let Some(front) = retransmission.segments.front_mut() {
                front.timeout = next_timeout;
                front.retry_at = now + next_timeout;
                front.retransmissions = 0;
            }
            // Check whether this ACK exited fast recovery or is a partial ACK during SACK recovery.
            let still_in_recovery = retransmission
                .recovery_point
                .is_some_and(|rp| sequence_before(acknowledgement, rp));
            if still_in_recovery && self.sack_enabled() {
                if let Some(target_idx) = next_sack_retransmit_index(
                    &retransmission.segments,
                    retransmission.duplicate_acks,
                    true,
                ) {
                    retransmission.fast_retransmit_pending = true;
                    retransmission.segments[target_idx].retry_at = now;
                } else {
                    retransmission.fast_retransmit_pending = false;
                }
            } else {
                retransmission.recovery_point = None;
                retransmission.duplicate_acks = 0;
                retransmission.fast_retransmit_pending = false;
                for seg in &mut retransmission.segments {
                    seg.fast_retransmitted = false;
                }
            }
        } else {
            // RFC 5681 §2 + RFC 6675: count identical-window ACKs (and SACK-carrying dupACKs)
            // as duplicate ACKs, update the SACK scoreboard, and fast-retransmit lost holes.
            let mut retransmission = self
                .retransmission
                .lock()
                .expect("TCP retransmission lock poisoned");
            let now = Instant::now();
            let outstanding = snd_nxt.wrapping_sub(snd_una);
            if (scaled_window == prev_window || sack_active) && !retransmission.segments.is_empty()
            {
                let newly_sacked = if sack_active {
                    apply_sack_blocks(&mut retransmission.segments, sack_blocks)
                } else {
                    false
                };
                if scaled_window == prev_window || newly_sacked {
                    retransmission.duplicate_acks = retransmission.duplicate_acks.saturating_add(1);
                }
                let in_recovery = retransmission.recovery_point.is_some();
                if let Some(target_idx) = next_sack_retransmit_index(
                    &retransmission.segments,
                    retransmission.duplicate_acks,
                    in_recovery,
                ) {
                    if !in_recovery {
                        let (threshold, recovery_cwnd) = retransmission
                            .cubic
                            .on_congestion_event(outstanding, self.segment_size);
                        self.slow_start_threshold
                            .store(threshold, Ordering::Release);
                        self.congestion_window
                            .store(recovery_cwnd, Ordering::Release);
                        retransmission.recovery_point = Some(snd_nxt);
                    }
                    retransmission.fast_retransmit_pending = true;
                    retransmission.segments[target_idx].retry_at = now;
                }
            }
            retransmission.cubic.observe_flight(
                self.telemetry(),
                outstanding,
                self.congestion_window.load(Ordering::Acquire),
                scaled_window,
                now,
            );
            self.telemetry().record_tcp_ack(
                retransmission.estimator.timeout.as_millis() as u64,
                scaled_window,
                self.congestion_window.load(Ordering::Acquire),
                retransmission.estimator.srtt(),
                outstanding,
            );
        }
        self.retransmission_notify.notify_one();
        self.wake_writer();
    }

    pub(super) fn available_window(&self, snd_nxt: u32) -> u32 {
        let outstanding = snd_nxt.wrapping_sub(self.snd_una.load(Ordering::Acquire));
        self.peer_window
            .load(Ordering::Acquire)
            .min(self.congestion_window.load(Ordering::Acquire))
            .saturating_sub(outstanding)
    }

    pub(super) fn reduce_path_mss(&self, mss: u16) {
        self.path_mss
            .fetch_min(u32::from(mss.max(1)), Ordering::AcqRel);
    }

    pub(super) fn path_mss(&self) -> u16 {
        self.path_mss.load(Ordering::Acquire) as u16
    }

    pub(super) fn register_writer(&self, waker: &Waker) {
        *self
            .writer_waker
            .lock()
            .expect("TCP send-control lock poisoned") = Some(waker.clone());
    }

    pub(super) fn register_reader(&self, waker: &Waker) {
        *self
            .reader_waker
            .lock()
            .expect("TCP send-control lock poisoned") = Some(waker.clone());
    }

    fn wake_writer(&self) {
        let waker = self
            .writer_waker
            .lock()
            .expect("TCP send-control lock poisoned")
            .take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(super) fn wake_io(&self) {
        self.wake_writer();
        let waker = self
            .reader_waker
            .lock()
            .expect("TCP send-control lock poisoned")
            .take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(super) fn io_error(&self) -> Option<io::Error> {
        if let Some(source) = *self.storage_failure.lock().expect("TCP storage fault lock") {
            return Some(io::Error::other(source));
        }
        if self.peer_reset.load(Ordering::Acquire) {
            return Some(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "TCP connection reset by peer",
            ));
        }
        match self.send_failure.load(Ordering::Acquire) {
            SEND_FAILURE_TIMED_OUT => Some(io::Error::new(
                io::ErrorKind::TimedOut,
                "TCP acknowledgement timed out",
            )),
            SEND_FAILURE_TRANSPORT_CLOSED => Some(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TCP packet transport closed",
            )),
            SEND_FAILURE_UNREACHABLE => Some(io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                "TCP destination unreachable",
            )),
            _ => None,
        }
    }

    pub(super) fn track_segment(
        &self,
        sequence_start: u32,
        sequence_end: u32,
        packet: impl Into<CachedPacket>,
    ) {
        let now = Instant::now();
        let mut retransmission = self
            .retransmission
            .lock()
            .expect("TCP retransmission lock poisoned");
        if retransmission.stopped {
            return;
        }
        let timeout = retransmission.estimator.timeout;
        retransmission.segments.push_back(RetransmissionSegment {
            sequence_start,
            sequence_end,
            packet: packet.into(),
            first_sent_at: now,
            retry_at: now + timeout,
            timeout,
            retransmissions: 0,
            was_retransmitted: false,
            sacked: false,
            fast_retransmitted: false,
        });
        let flight_size = sequence_end.wrapping_sub(self.snd_una.load(Ordering::Acquire));
        retransmission.cubic.observe_flight(
            self.telemetry(),
            flight_size,
            self.congestion_window.load(Ordering::Acquire),
            self.peer_window.load(Ordering::Acquire),
            now,
        );
        drop(retransmission);
        self.retransmission_notify.notify_one();
    }

    pub(super) fn set_persist_spec(
        &self,
        spec: crate::packet::TcpPacketSpec<'_>,
        output: &crate::packet_output::PacketSender,
    ) -> Result<(), PacketDeriveError> {
        {
            let mut state = self
                .retransmission
                .lock()
                .expect("TCP retransmission lock poisoned");
            if state.stopped {
                return Ok(());
            }
            if let Some(packet) = &mut state.persist_packet {
                if packet.update(spec)? {
                    state.persist_retry_at = Instant::now() + ZERO_WINDOW_PROBE_INTERVAL;
                    drop(state);
                    self.retransmission_notify.notify_one();
                    return Ok(());
                }
            }
        }
        // The prior view stays alive if it still has actual output custody.
        // Build the replacement outside the owner's lock; failure keeps it.
        let packet = CachedPacket::build(spec, output)?;
        let mut state = self
            .retransmission
            .lock()
            .expect("TCP retransmission lock poisoned");
        if state.stopped {
            drop(state);
            drop(packet);
            return Ok(());
        }
        let previous = state.persist_packet.replace(packet);
        state.persist_retry_at = Instant::now() + ZERO_WINDOW_PROBE_INTERVAL;
        drop(state);
        drop(previous);
        self.retransmission_notify.notify_one();
        Ok(())
    }

    pub(super) fn retry_now(&self) {
        let mut retransmission = self
            .retransmission
            .lock()
            .expect("TCP retransmission lock poisoned");
        if let Some(segment) = retransmission.segments.front_mut() {
            segment.retry_at = Instant::now();
        }
        drop(retransmission);
        self.retransmission_notify.notify_one();
    }

    pub(super) fn retransmission_wait(&self, now: Instant) -> RetransmissionWait {
        let retransmission = self
            .retransmission
            .lock()
            .expect("TCP retransmission lock poisoned");
        if retransmission.stopped {
            return RetransmissionWait::Stopped;
        }
        if retransmission.fast_retransmit_pending && !retransmission.segments.is_empty() {
            let idx = next_sack_retransmit_index(
                &retransmission.segments,
                retransmission.duplicate_acks,
                retransmission.recovery_point.is_some(),
            )
            .unwrap_or(0);
            return RetransmissionWait::Delay(
                retransmission.segments[idx]
                    .retry_at
                    .saturating_duration_since(now),
            );
        }
        match retransmission.segments.front() {
            Some(segment) => {
                RetransmissionWait::Delay(segment.retry_at.saturating_duration_since(now))
            }
            None if self.peer_window.load(Ordering::Acquire) == 0
                && retransmission.persist_packet.is_some() =>
            {
                RetransmissionWait::Delay(
                    retransmission
                        .persist_retry_at
                        .saturating_duration_since(now),
                )
            }
            None => RetransmissionWait::Idle,
        }
    }

    pub(super) fn retransmit_due(
        &self,
        outbound: &crate::packet_output::PacketSender,
        now: Instant,
    ) -> RetransmissionResult {
        // Actual payload drops/wakes follow the retransmission guard on every
        // return path; no external memory waiter runs under this owner lock.
        let mut returned_outputs = Vec::new();
        let mut retired_segments = Vec::new();
        let mut retransmission = self
            .retransmission
            .lock()
            .expect("TCP retransmission lock poisoned");
        if retransmission.segments.is_empty() {
            if self.peer_window.load(Ordering::Acquire) != 0
                || retransmission.persist_retry_at > now
            {
                return RetransmissionResult::Continue;
            }
            let Some(packet) = retransmission.persist_packet.clone() else {
                return RetransmissionResult::Continue;
            };
            let packet = match packet.outgoing_with_timestamps(self.outgoing_timestamps()) {
                Ok(packet) => packet,
                Err(PacketDeriveError::Busy) => {
                    retransmission.persist_retry_at = now + OUTBOUND_QUEUE_RETRY_DELAY;
                    return RetransmissionResult::Continue;
                }
                Err(source) => {
                    *self.storage_failure.lock().expect("TCP storage fault lock") = Some(source);
                    retransmission.stopped = true;
                    return RetransmissionResult::Failed;
                }
            };
            return match outbound.try_send_buffer(packet) {
                Ok(()) => {
                    retransmission.persist_retry_at = now + ZERO_WINDOW_PROBE_INTERVAL;
                    RetransmissionResult::Continue
                }
                Err(mpsc::error::TrySendError::Full(packet)) => {
                    self.telemetry().record_tcp_output_backpressure();
                    returned_outputs.push(packet);
                    retransmission.persist_retry_at = now + OUTBOUND_QUEUE_RETRY_DELAY;
                    RetransmissionResult::Continue
                }
                Err(mpsc::error::TrySendError::Closed(packet)) => {
                    returned_outputs.push(packet);
                    retransmission.stopped = true;
                    self.send_failure
                        .store(SEND_FAILURE_TRANSPORT_CLOSED, Ordering::Release);
                    RetransmissionResult::Failed
                }
            };
        }
        let is_fast_retransmit = retransmission.fast_retransmit_pending;
        let target_idx = if is_fast_retransmit {
            match next_sack_retransmit_index(
                &retransmission.segments,
                retransmission.duplicate_acks,
                retransmission.recovery_point.is_some(),
            ) {
                Some(idx) => idx,
                None => {
                    retransmission.fast_retransmit_pending = false;
                    return RetransmissionResult::Continue;
                }
            }
        } else {
            0
        };
        {
            let segment = &retransmission.segments[target_idx];
            if segment.retry_at > now {
                return RetransmissionResult::Continue;
            }
            if !is_fast_retransmit && segment.retransmissions >= self.max_retransmissions {
                retransmission.stopped = true;
                retired_segments.extend(retransmission.segments.drain(..));
                self.send_failure
                    .store(SEND_FAILURE_TIMED_OUT, Ordering::Release);
                return RetransmissionResult::Failed;
            }
        }
        let packet = match retransmission.segments[target_idx]
            .packet
            .outgoing_with_timestamps(self.outgoing_timestamps())
        {
            Ok(packet) => packet,
            Err(PacketDeriveError::Busy) => {
                retransmission.segments[target_idx].retry_at = now + OUTBOUND_QUEUE_RETRY_DELAY;
                return RetransmissionResult::Continue;
            }
            Err(source) => {
                *self.storage_failure.lock().expect("TCP storage fault lock") = Some(source);
                retransmission.stopped = true;
                return RetransmissionResult::Failed;
            }
        };
        match outbound.try_send_buffer(packet) {
            Ok(()) => {
                if is_fast_retransmit {
                    let segment = &mut retransmission.segments[target_idx];
                    segment.was_retransmitted = true;
                    segment.fast_retransmitted = true;
                    segment.retry_at = now + segment.timeout;
                    let next = next_sack_retransmit_index(
                        &retransmission.segments,
                        retransmission.duplicate_acks,
                        retransmission.recovery_point.is_some(),
                    );
                    if let Some(next_idx) = next {
                        retransmission.segments[next_idx].retry_at = now;
                        retransmission.fast_retransmit_pending = true;
                    } else {
                        retransmission.fast_retransmit_pending = false;
                    }
                } else {
                    // Local queue/storage pressure is not evidence of network
                    // loss. Reduce cwnd only after an RTO packet is submitted.
                    if retransmission.segments[target_idx].retransmissions == 0 {
                        let end = retransmission
                            .segments
                            .back()
                            .expect("nonempty flight")
                            .sequence_end;
                        let outstanding = end.wrapping_sub(self.snd_una.load(Ordering::Acquire));
                        let (threshold, next_cwnd) = retransmission
                            .cubic
                            .on_timeout(outstanding, self.segment_size);
                        self.slow_start_threshold
                            .store(threshold, Ordering::Release);
                        self.congestion_window.store(next_cwnd, Ordering::Release);
                    }
                    // RFC 2018 §5 / RFC 6675 §5.1: RTO clears SACK scoreboard in case
                    // the peer reneged on SACKed data.
                    retransmission.recovery_point = None;
                    for seg in &mut retransmission.segments {
                        seg.sacked = false;
                        seg.fast_retransmitted = false;
                    }
                    let segment = &mut retransmission.segments[0];
                    segment.was_retransmitted = true;
                    segment.retransmissions += 1;
                    segment.timeout = clamp_retransmission_timeout(
                        segment.timeout.saturating_mul(2),
                        self.max_retransmission_timeout,
                    );
                    segment.retry_at = now + segment.timeout;
                }
                self.telemetry().record_tcp_retransmit(
                    retransmission.segments[target_idx].timeout.as_millis() as u64,
                    self.peer_window.load(Ordering::Relaxed),
                    self.congestion_window.load(Ordering::Relaxed),
                    !is_fast_retransmit,
                );
                RetransmissionResult::Continue
            }
            Err(mpsc::error::TrySendError::Full(packet)) => {
                self.telemetry().record_tcp_output_backpressure();
                returned_outputs.push(packet);
                retransmission.segments[target_idx].retry_at = now + OUTBOUND_QUEUE_RETRY_DELAY;
                RetransmissionResult::Continue
            }
            Err(mpsc::error::TrySendError::Closed(packet)) => {
                returned_outputs.push(packet);
                retransmission.stopped = true;
                retired_segments.extend(retransmission.segments.drain(..));
                self.send_failure
                    .store(SEND_FAILURE_TRANSPORT_CLOSED, Ordering::Release);
                RetransmissionResult::Failed
            }
        }
    }

    pub(super) fn stop(&self) {
        let mut retransmission = self
            .retransmission
            .lock()
            .expect("TCP retransmission lock poisoned");
        retransmission.stopped = true;
        let segments = std::mem::take(&mut retransmission.segments);
        let persist = retransmission.persist_packet.take();
        drop(retransmission);
        drop(segments);
        drop(persist);
        self.retransmission_notify.notify_one();
        self.wake_io();
    }

    pub(super) fn observe_transport_closed(&self) {
        self.send_failure
            .store(SEND_FAILURE_TRANSPORT_CLOSED, Ordering::Release);
        self.stop();
    }

    pub(super) fn expire(&self) {
        self.send_failure
            .store(SEND_FAILURE_TIMED_OUT, Ordering::Release);
        self.stop();
    }

    pub(super) fn observe_reset(&self) {
        self.peer_reset.store(true, Ordering::Release);
        self.stop();
    }

    pub(super) fn observe_unreachable(&self) {
        self.send_failure
            .store(SEND_FAILURE_UNREACHABLE, Ordering::Release);
        self.stop();
    }
}

fn apply_sack_blocks(
    segments: &mut VecDeque<RetransmissionSegment>,
    sack_blocks: &[(u32, u32)],
) -> bool {
    let mut newly_sacked = false;
    for seg in segments.iter_mut() {
        if seg.sacked {
            continue;
        }
        let covered = sack_blocks.iter().any(|&(left, right)| {
            sequence_after(right, left)
                && !sequence_before(seg.sequence_start, left)
                && !sequence_after(seg.sequence_end, right)
        });
        if covered {
            seg.sacked = true;
            newly_sacked = true;
        }
    }
    newly_sacked
}

/// RFC 6675 loss detection: return the earliest unsacked, not-yet-fast-retransmitted
/// segment that qualifies for immediate selective retransmission.
fn next_sack_retransmit_index(
    segments: &VecDeque<RetransmissionSegment>,
    dup_acks: u8,
    in_recovery: bool,
) -> Option<usize> {
    let mut sacked_after = segments.iter().filter(|seg| seg.sacked).count();
    for (idx, seg) in segments.iter().enumerate() {
        if seg.sacked {
            sacked_after = sacked_after.saturating_sub(1);
            continue;
        }
        if seg.fast_retransmitted {
            continue;
        }
        if sacked_after >= 3 || (idx == 0 && dup_acks >= 3) || (in_recovery && sacked_after >= 1) {
            return Some(idx);
        }
    }
    None
}

#[cfg(test)]
#[path = "retransmission/tests.rs"]
mod tests;
