//! Protocol-neutral scheduling. Exactly one deadline per live peer, with no
//! historical heap entries retained when traffic repeatedly rearms a timer.
use std::time::Duration;
use tokio::time::Instant;

/// Polling is a compatibility fallback, not a guessed protocol deadline.
#[derive(Clone, Copy)]
pub(crate) enum TimerSchedule {
    Polling,
    After(Duration),
    Parked,
}
impl TimerSchedule {
    pub(crate) fn deadline(self, previous: Option<Instant>) -> Option<Instant> {
        match self {
            Self::Polling => {
                let next = Instant::now() + Duration::from_millis(250);
                Some(previous.map_or(next, |old| old.min(next)))
            }
            Self::After(delay) => Some(Instant::now() + delay),
            Self::Parked => None,
        }
    }
}
impl From<Option<Duration>> for TimerSchedule {
    fn from(delay: Option<Duration>) -> Self {
        delay.map_or(Self::Parked, Self::After)
    }
}

#[derive(Default)]
pub(crate) struct PeerTimers {
    // Index-addressed min heap: rearming hot peers allocates no tree nodes.
    peers: Vec<Option<usize>>,
    ordered: Vec<(Instant, usize)>,
}

impl PeerTimers {
    pub(crate) fn rebuild(&mut self, count: usize, delay: impl Fn(usize) -> TimerSchedule) {
        self.peers.clear();
        self.peers.resize(count, None);
        self.ordered.clear();
        self.ordered.reserve(count);
        // Configuration contraction should release peak inventory storage.
        let retained = count.saturating_mul(4).max(16);
        if self.peers.capacity() > retained {
            self.peers.shrink_to(count);
        }
        if self.ordered.capacity() > retained {
            self.ordered.shrink_to(count);
        }
        for peer in 0..count {
            self.update(peer, delay(peer));
        }
    }

    pub(crate) fn update(&mut self, peer: usize, delay: TimerSchedule) {
        let Some(&position) = self.peers.get(peer) else {
            return;
        };
        let previous = position.map(|position| self.ordered[position].0);
        match (position, delay.deadline(previous)) {
            (Some(position), Some(deadline)) => {
                self.ordered[position].0 = deadline;
                self.reorder(position);
            }
            (None, Some(deadline)) => {
                let position = self.ordered.len();
                self.ordered.push((deadline, peer));
                self.peers[peer] = Some(position);
                self.reorder(position);
            }
            (Some(position), None) => self.remove(position),
            (None, None) => {}
        }
    }

    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.ordered.first().map(|(deadline, _)| *deadline)
    }

    pub(crate) fn pop_due(&mut self) -> Option<usize> {
        let &(deadline, peer) = self.ordered.first()?;
        if deadline > Instant::now() {
            return None;
        }
        self.remove(0);
        Some(peer)
    }

    fn remove(&mut self, position: usize) {
        let (_, peer) = self.ordered.swap_remove(position);
        self.peers[peer] = None;
        if let Some(&(_, peer)) = self.ordered.get(position) {
            self.peers[peer] = Some(position);
            self.reorder(position);
        }
    }

    fn swap(&mut self, a: usize, b: usize) {
        self.ordered.swap(a, b);
        self.peers[self.ordered[a].1] = Some(a);
        self.peers[self.ordered[b].1] = Some(b);
    }

    fn reorder(&mut self, mut position: usize) {
        if position > 0 && self.ordered[position] < self.ordered[(position - 1) / 2] {
            while position > 0 {
                let parent = (position - 1) / 2;
                if self.ordered[parent] <= self.ordered[position] {
                    break;
                }
                self.swap(parent, position);
                position = parent;
            }
        } else {
            loop {
                let left = position * 2 + 1;
                if left >= self.ordered.len() {
                    break;
                }
                let right = left + 1;
                let child =
                    if right < self.ordered.len() && self.ordered[right] < self.ordered[left] {
                        right
                    } else {
                        left
                    };
                if self.ordered[position] <= self.ordered[child] {
                    break;
                }
                self.swap(position, child);
                position = child;
            }
        }
    }
}

pub(crate) async fn wait(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests;

/// Outcome of observing one protocol timer snapshot against a peer's recovery state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PeerRecoveryOutcome {
    /// True on the exact edge where this peer transitions from non-degraded to degraded
    /// (including same-phase `Retrying -> Retrying` when `consecutive_failed_rounds > 0`
    /// after outbound demand exhausts and immediately revives the handshake without an
    /// intermediate timer tick).
    pub(crate) newly_degraded: bool,
    /// True on the exact edge where a degraded peer completes authenticated handshake recovery.
    pub(crate) recovered: bool,
}

/// A retry is demand, not evidence that the peer answered.
#[derive(Clone, Copy, Default)]
pub(crate) struct PeerRecovery {
    pub(crate) phase: Option<&'static str>,
    degraded: bool,
}
impl PeerRecovery {
    pub(crate) fn is_degraded(&self) -> bool {
        self.degraded
    }

    #[cfg(test)]
    pub(crate) fn observe(&mut self, next: &'static str, reason: &str) -> bool {
        self.observe_with_failures(next, reason, 0).recovered
    }

    pub(crate) fn observe_with_failures(
        &mut self,
        next: &'static str,
        reason: &str,
        consecutive_failed_rounds: u32,
    ) -> PeerRecoveryOutcome {
        let was_degraded = self.degraded;
        self.phase = Some(next);
        let authenticated_active = next == "active"
            && matches!(
                reason,
                "authenticated_handshake_init"
                    | "authenticated_handshake_init_revived"
                    | "authenticated_handshake_response"
                    | "authenticated_handshake_response_revived"
            );
        if matches!(next, "parked_expired" | "keepalive_probing")
            || (consecutive_failed_rounds > 0 && !authenticated_active)
        {
            self.degraded = true;
        }
        if self.degraded && authenticated_active {
            self.degraded = false;
            return PeerRecoveryOutcome {
                newly_degraded: false,
                recovered: true,
            };
        }
        PeerRecoveryOutcome {
            newly_degraded: !was_degraded && self.degraded,
            recovered: false,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PeerTimerSnapshot {
    pub(crate) phase: zero_api::OutboundDeviceTimerPhase,
    pub(crate) reason: &'static str,
    pub(crate) consecutive_failed_rounds: u32,
    pub(crate) backoff_active: bool,
    pub(crate) next_probe_in: Option<Duration>,
}

impl PeerTimerSnapshot {
    pub(crate) const fn phase_str(self) -> &'static str {
        match self.phase {
            zero_api::OutboundDeviceTimerPhase::Active => "active",
            zero_api::OutboundDeviceTimerPhase::Retrying => "retrying",
            zero_api::OutboundDeviceTimerPhase::ParkedExpired => "parked_expired",
            zero_api::OutboundDeviceTimerPhase::KeepaliveProbing => "keepalive_probing",
            zero_api::OutboundDeviceTimerPhase::Unknown => "unknown",
        }
    }
}

#[cfg(feature = "peer-raw-ip-runtime")]
pub(crate) struct PeerTimerSync {
    pub(crate) snapshot: PeerTimerSnapshot,
    pub(crate) degraded: bool,
    pub(crate) transition: Option<PeerTransition>,
}

pub(crate) struct PeerTransition {
    pub prev: Option<&'static str>,
    pub next_phase: &'static str,
    pub reason: &'static str,
    pub newly_degraded: bool,
    pub recovery_health: Option<zero_api::EndpointHealthState>,
    pub handshake_age_ms: Option<u64>,
    pub peer_id: Option<String>,
}

#[cfg(feature = "peer-raw-ip-runtime")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SharedPeerObservation {
    pub(crate) prev: Option<&'static str>,
    pub(crate) newly_degraded: bool,
    pub(crate) recovery_health: Option<zero_api::EndpointHealthState>,
}

#[cfg(feature = "peer-raw-ip-runtime")]
pub(crate) fn observe_shared(
    slots: &mut [(u64, PeerRecovery)],
    peer: usize,
    instance: impl Fn(usize) -> Option<u64>,
    next: &'static str,
    reason: &'static str,
    consecutive_failed_rounds: u32,
    seed: bool,
) -> Option<SharedPeerObservation> {
    use zero_api::EndpointHealthState;
    let current = instance(peer)?;
    let (id, state) = slots.get_mut(peer)?;
    if *id != current {
        *id = current;
        *state = PeerRecovery::default();
    }
    let prev = state.phase;
    if seed && prev.is_some() {
        return None;
    }
    let outcome = state.observe_with_failures(next, reason, consecutive_failed_rounds);
    if seed
        || (prev == Some(next) && !outcome.newly_degraded && !outcome.recovered)
        || (prev.is_none() && next == "active" && !outcome.newly_degraded)
    {
        return None;
    }
    // A peer recovery is local. Only live, retained siblings can keep the
    // endpoint degraded, even before the next timer rebuild after a reload.
    let recovery_health = outcome.recovered.then(|| {
        if slots
            .iter()
            .enumerate()
            .any(|(i, (id, state))| state.degraded && instance(i) == Some(*id))
        {
            EndpointHealthState::Degraded
        } else {
            EndpointHealthState::Healthy
        }
    });
    Some(SharedPeerObservation {
        prev,
        newly_degraded: outcome.newly_degraded,
        recovery_health,
    })
}

#[cfg(test)]
#[path = "tests/recovery.rs"]
mod recovery_tests;
