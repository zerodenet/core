use super::{PeerTunnel, TunnelAction, TunnelError};
use crate::engine::{TunnResult, WgKind, WireGuardError};

impl PeerTunnel {
    /// Protocol-owned deadline, including sampled jitter and key destruction.
    pub fn next_timer_delay(&self) -> Option<std::time::Duration> {
        self.engine.next_timer_delay()
    }

    /// Returns true while the protocol timer has scheduled work (active timers
    /// or bounded persistent-keepalive recovery probes after expiration).
    pub fn timer_enabled(&self) -> bool {
        self.engine.next_timer_delay().is_some()
    }

    /// Consecutive failed rounds and remaining silence for this peer.
    pub fn recovery_schedule(&self) -> Option<(u32, std::time::Duration)> {
        self.engine.recovery_schedule()
    }

    /// Secret-free snapshot of timer phase, failure rounds, and backoff schedule.
    pub fn timer_observation(&self) -> crate::engine::PeerTimerObservation {
        self.engine.timer_observation()
    }

    pub fn tick(&mut self) -> Result<Vec<TunnelAction>, TunnelError> {
        let result = self.engine.update_timers();
        self.collect_timer_result(result)
    }

    fn collect_timer_result(
        &mut self,
        result: Result<Option<WgKind>, WireGuardError>,
    ) -> Result<Vec<TunnelAction>, TunnelError> {
        match result {
            Ok(Some(packet)) => self.collect_result(TunnResult::WriteToNetwork(packet)),
            // Expiration persists until a new handshake. It is not a failed
            // carrier operation, and must not become four errors per second.
            // Keep this exception local to timers, as in GoTATun's device loop.
            Ok(None) | Err(WireGuardError::ConnectionExpired) => Ok(Vec::new()),
            Err(_) => Err(TunnelError::Engine),
        }
    }
}

#[cfg(test)]
#[path = "../../tests/runtime/timer.rs"]
mod tests;
