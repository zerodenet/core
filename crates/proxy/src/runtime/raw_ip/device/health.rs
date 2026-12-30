use super::super::timer::PeerTimerSnapshot;
use std::time::{Duration, Instant};
use zero_api::{
    OutboundDeviceDiagnosticsSnapshot, OutboundDeviceHealthSnapshot, OutboundDeviceHealthState,
    OutboundDeviceTimerPhase,
};

#[derive(Default)]
pub(super) struct DeviceHealth {
    pub(super) last_handshake: Option<Instant>,
    pub(super) last_authenticated_packet: Option<Instant>,
    pub(super) last_authenticated_rx: Option<Instant>,
    pub(super) authenticated_rx_packets: u64,
    pub(super) last_outer_tx: Option<Instant>,
    pub(super) outer_tx_packets: u64,
    pub(super) last_outer_tx_error: Option<Instant>,
    pub(super) outer_tx_errors: u64,
    pub(super) timer_phase: Option<OutboundDeviceTimerPhase>,
    pub(super) timer_degraded: bool,
    pub(super) consecutive_failed_rounds: u32,
    pub(super) backoff_active: bool,
    pub(super) next_probe_at: Option<Instant>,
}

impl DeviceHealth {
    pub(super) fn observe_outer_tx(&mut self, now: Instant) {
        self.last_outer_tx = Some(now);
        self.outer_tx_packets = self.outer_tx_packets.saturating_add(1);
    }

    pub(super) fn observe_outer_tx_error(&mut self, now: Instant) {
        self.last_outer_tx_error = Some(now);
        self.outer_tx_errors = self.outer_tx_errors.saturating_add(1);
    }

    pub(super) fn observe_authenticated_rx(&mut self, now: Instant) {
        self.last_authenticated_rx = Some(now);
        self.authenticated_rx_packets = self.authenticated_rx_packets.saturating_add(1);
    }

    pub(super) fn observe_timer(
        &mut self,
        snapshot: PeerTimerSnapshot,
        degraded: bool,
        now: Instant,
    ) {
        self.timer_phase = Some(snapshot.phase);
        self.timer_degraded = degraded;
        self.consecutive_failed_rounds = snapshot.consecutive_failed_rounds;
        self.backoff_active = snapshot.backoff_active;
        self.next_probe_at = snapshot.next_probe_in.map(|delay| now + delay);
    }

    pub(super) fn wire_activity_ages(&self) -> (Option<u64>, Option<u64>) {
        (
            self.last_outer_tx.map(|at| at.elapsed().as_millis() as u64),
            self.last_authenticated_rx
                .map(|at| at.elapsed().as_millis() as u64),
        )
    }

    pub(super) fn apply_diagnostics(&self, diagnostics: &mut OutboundDeviceDiagnosticsSnapshot) {
        let now = Instant::now();
        diagnostics.timer_phase = self.timer_phase;
        if self.timer_phase.is_some() {
            diagnostics.consecutive_failed_rounds = Some(self.consecutive_failed_rounds);
            diagnostics.backoff_active = Some(self.backoff_active);
            diagnostics.outer_tx_packets = Some(self.outer_tx_packets);
            diagnostics.outer_tx_errors = Some(self.outer_tx_errors);
            diagnostics.authenticated_rx_packets = Some(self.authenticated_rx_packets);
        } else {
            diagnostics.outer_tx_packets =
                (self.outer_tx_packets > 0).then_some(self.outer_tx_packets);
            diagnostics.outer_tx_errors =
                (self.outer_tx_errors > 0).then_some(self.outer_tx_errors);
            diagnostics.authenticated_rx_packets =
                (self.authenticated_rx_packets > 0).then_some(self.authenticated_rx_packets);
        }
        diagnostics.next_probe_in_ms = self
            .next_probe_at
            .map(|at| at.saturating_duration_since(now).as_millis() as u64);
        diagnostics.last_outer_tx_age_ms =
            self.last_outer_tx.map(|at| at.elapsed().as_millis() as u64);
        diagnostics.last_outer_tx_error_age_ms = self
            .last_outer_tx_error
            .map(|at| at.elapsed().as_millis() as u64);
        diagnostics.last_authenticated_rx_age_ms = self
            .last_authenticated_rx
            .map(|at| at.elapsed().as_millis() as u64);
    }

    pub(super) fn snapshot(
        &self,
        tag: String,
        peer_index: usize,
        closed: bool,
    ) -> OutboundDeviceHealthSnapshot {
        const FRESH: Duration = Duration::from_secs(180);
        let handshake_age = self.last_handshake.map(|time| time.elapsed());
        let packet_age = self.last_authenticated_packet.map(|time| time.elapsed());
        let state = if closed {
            OutboundDeviceHealthState::Stopped
        } else if self.timer_degraded {
            OutboundDeviceHealthState::Degraded
        } else if handshake_age.is_none() {
            OutboundDeviceHealthState::AwaitingHandshake
        } else if self.last_authenticated_packet.is_some_and(|packet| {
            self.last_handshake
                .is_some_and(|handshake| packet >= handshake)
                && packet_age.is_some_and(|age| age <= FRESH)
        }) {
            OutboundDeviceHealthState::Reachable
        } else if handshake_age.is_some_and(|age| age > FRESH) {
            OutboundDeviceHealthState::Degraded
        } else {
            OutboundDeviceHealthState::RecentlyHandshaken
        };
        OutboundDeviceHealthSnapshot {
            tag,
            peer_index,
            state,
            last_handshake_age_ms: handshake_age.map(|age| age.as_millis() as u64),
            last_authenticated_packet_age_ms: packet_age.map(|age| age.as_millis() as u64),
            endpoint_resolution_failed: false,
            diagnostics: None,
        }
    }
}
