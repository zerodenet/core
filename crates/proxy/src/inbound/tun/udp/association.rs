use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use zero_traits::SocketAddress;

use super::TunDatagram;

pub(super) const MAX_ACTIVE_ASSOCIATIONS: usize = 1_024;
const MAX_NEW_ASSOCIATIONS_PER_SECOND: usize = 256;
const MAX_FAILURE_SOURCES: usize = 2_048;
const FAILURE_BACKOFF_INITIAL: Duration = Duration::from_millis(250);
const FAILURE_BACKOFF_MAX: Duration = Duration::from_secs(10);
const PRESSURE_LOG_INTERVAL: Duration = Duration::from_secs(1);

struct FailureBackoff {
    failures: u32,
    retry_at: Instant,
    updated_at: Instant,
}

struct GlobalExhaustion {
    window_id: u64,
    backoff: FailureBackoff,
}

#[derive(Default, Clone, Copy)]
pub(super) struct ExhaustionTracking {
    pub(super) last_seq: u64,
    pub(super) last_window_id: Option<u64>,
}

pub(super) struct Association {
    pub(super) id: u64,
    sender: mpsc::Sender<TunDatagram>,
    exhaustion: ExhaustionTracking,
}

struct ClosingAssociation {
    id: u64,
    exhaustion: ExhaustionTracking,
}

pub(super) struct ExitedAssociation {
    pub(super) was_active: bool,
    pub(super) exhaustion: ExhaustionTracking,
}

pub(super) struct AssociationRegistry {
    max_active: usize,
    active: HashMap<SocketAddress, Association>,
    closing: HashMap<SocketAddress, ClosingAssociation>,
    recent_starts: VecDeque<Instant>,
    failures: HashMap<SocketAddress, FailureBackoff>,
    global_exhaustion: Option<GlobalExhaustion>,
    next_exhaustion_window: u64,
    last_pressure_log: Option<Instant>,
}

pub(super) enum Delivery {
    Delivered,
    Missing(TunDatagram),
    Full(TunDatagram),
    Closed(TunDatagram),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AdmissionRejection {
    ActiveLimit,
    #[cfg(feature = "raw-ip-runtime")]
    ScopeLimit,
    RateLimited,
    Backoff(Duration),
    ResourceExhausted(Duration),
}

pub(super) fn is_resource_exhausted_error(error: &zero_engine::EngineError) -> bool {
    zero_platform_tokio::is_buffer_exhausted_error(error)
}

impl AssociationRegistry {
    #[cfg(test)]
    pub(super) fn new() -> Self {
        Self::with_limit(MAX_ACTIVE_ASSOCIATIONS)
    }
    pub(super) fn with_limit(max_active: usize) -> Self {
        Self {
            max_active,
            active: HashMap::new(),
            closing: HashMap::new(),
            recent_starts: VecDeque::new(),
            failures: HashMap::new(),
            global_exhaustion: None,
            next_exhaustion_window: 0,
            last_pressure_log: None,
        }
    }

    pub(super) fn deliver(&self, source: SocketAddress, datagram: TunDatagram) -> Delivery {
        let Some(association) = self.active.get(&source) else {
            return Delivery::Missing(datagram);
        };
        match association.sender.try_send(datagram) {
            Ok(()) => Delivery::Delivered,
            Err(mpsc::error::TrySendError::Full(datagram)) => Delivery::Full(datagram),
            Err(mpsc::error::TrySendError::Closed(datagram)) => Delivery::Closed(datagram),
        }
    }

    pub(super) fn admit(
        &mut self,
        source: SocketAddress,
        now: Instant,
    ) -> Result<(), AdmissionRejection> {
        if let Some(exhaustion) = self
            .global_exhaustion
            .as_ref()
            .filter(|exhaustion| exhaustion.backoff.retry_at > now)
        {
            return Err(AdmissionRejection::ResourceExhausted(
                exhaustion.backoff.retry_at - now,
            ));
        }
        if let Some(failure) = self.failures.get(&source) {
            if failure.retry_at > now {
                return Err(AdmissionRejection::Backoff(failure.retry_at - now));
            }
        }
        if self.active.len() >= self.max_active {
            return Err(AdmissionRejection::ActiveLimit);
        }
        while self.recent_starts.front().is_some_and(|started| {
            now.saturating_duration_since(*started) >= Duration::from_secs(1)
        }) {
            self.recent_starts.pop_front();
        }
        if self.recent_starts.len() >= MAX_NEW_ASSOCIATIONS_PER_SECOND {
            return Err(AdmissionRejection::RateLimited);
        }
        self.recent_starts.push_back(now);
        Ok(())
    }

    pub(super) fn insert(
        &mut self,
        source: SocketAddress,
        id: u64,
        sender: mpsc::Sender<TunDatagram>,
    ) {
        self.closing.remove(&source);
        self.active.insert(
            source,
            Association {
                id,
                sender,
                exhaustion: ExhaustionTracking::default(),
            },
        );
    }

    pub(super) fn mark_closed(&mut self, source: SocketAddress) -> bool {
        if let Some(association) = self.active.remove(&source) {
            self.closing.insert(
                source,
                ClosingAssociation {
                    id: association.id,
                    exhaustion: association.exhaustion,
                },
            );
            true
        } else {
            false
        }
    }

    pub(super) fn remove_matching(&mut self, source: SocketAddress, id: u64) -> bool {
        if self
            .active
            .get(&source)
            .is_some_and(|association| association.id == id)
        {
            self.active.remove(&source);
            true
        } else {
            false
        }
    }

    pub(super) fn take_exiting(
        &mut self,
        source: SocketAddress,
        id: u64,
    ) -> Option<ExitedAssociation> {
        if self
            .active
            .get(&source)
            .is_some_and(|association| association.id == id)
        {
            let association = self.active.remove(&source)?;
            return Some(ExitedAssociation {
                was_active: true,
                exhaustion: association.exhaustion,
            });
        }
        if self
            .closing
            .get(&source)
            .is_some_and(|closing| closing.id == id)
        {
            let closing = self.closing.remove(&source)?;
            return Some(ExitedAssociation {
                was_active: false,
                exhaustion: closing.exhaustion,
            });
        }
        None
    }

    pub(super) fn clear_failure(&mut self, source: SocketAddress) {
        self.failures.remove(&source);
    }

    pub(super) fn is_exhaustion_window_active(&self, window_id: Option<u64>, now: Instant) -> bool {
        window_id.is_some()
            && self.global_exhaustion.as_ref().is_some_and(|exhaustion| {
                exhaustion.backoff.retry_at > now && Some(exhaustion.window_id) == window_id
            })
    }

    pub(super) fn record_live_resource_exhaustion(
        &mut self,
        source: SocketAddress,
        id: u64,
        seq: u64,
        now: Instant,
    ) -> Option<Duration> {
        if seq == 0 {
            return None;
        }
        let active_window_id = self
            .global_exhaustion
            .as_ref()
            .filter(|exhaustion| exhaustion.backoff.retry_at > now)
            .map(|exhaustion| exhaustion.window_id);
        let (is_active, prev_window_id) = if let Some(association) = self
            .active
            .get_mut(&source)
            .filter(|association| association.id == id)
        {
            if seq <= association.exhaustion.last_seq {
                return None;
            }
            association.exhaustion.last_seq = seq;
            (true, association.exhaustion.last_window_id)
        } else {
            let closing = self
                .closing
                .get_mut(&source)
                .filter(|closing| closing.id == id)?;
            if seq <= closing.exhaustion.last_seq {
                return None;
            }
            closing.exhaustion.last_seq = seq;
            (false, closing.exhaustion.last_window_id)
        };
        if active_window_id.is_some() && active_window_id == prev_window_id {
            return None;
        }
        let delay = self.record_resource_exhaustion(now);
        let window_id = self
            .global_exhaustion
            .as_ref()
            .map(|exhaustion| exhaustion.window_id);
        if is_active {
            if let Some(association) = self
                .active
                .get_mut(&source)
                .filter(|association| association.id == id)
            {
                association.exhaustion.last_window_id = window_id;
            }
        } else if let Some(closing) = self
            .closing
            .get_mut(&source)
            .filter(|closing| closing.id == id)
        {
            closing.exhaustion.last_window_id = window_id;
        }
        Some(delay)
    }

    pub(super) fn record_resource_exhaustion(&mut self, now: Instant) -> Duration {
        let starting_new_window = self
            .global_exhaustion
            .as_ref()
            .is_none_or(|exhaustion| exhaustion.backoff.retry_at <= now);
        let window_id = if starting_new_window {
            self.next_exhaustion_window = self.next_exhaustion_window.wrapping_add(1).max(1);
            self.next_exhaustion_window
        } else {
            self.global_exhaustion
                .as_ref()
                .expect("checked active exhaustion window above")
                .window_id
        };
        let exhaustion = self.global_exhaustion.get_or_insert(GlobalExhaustion {
            window_id,
            backoff: FailureBackoff {
                failures: 0,
                retry_at: now,
                updated_at: now,
            },
        });
        exhaustion.window_id = window_id;
        exhaustion.backoff.failures = exhaustion.backoff.failures.saturating_add(1);
        let multiplier = 1_u32 << exhaustion.backoff.failures.saturating_sub(1).min(6);
        let delay = FAILURE_BACKOFF_INITIAL
            .saturating_mul(multiplier)
            .min(FAILURE_BACKOFF_MAX);
        exhaustion.backoff.retry_at = now + delay;
        exhaustion.backoff.updated_at = now;
        delay
    }

    pub(super) fn clear_resource_exhaustion(&mut self, now: Instant) {
        if self
            .global_exhaustion
            .as_ref()
            .is_some_and(|exhaustion| exhaustion.backoff.retry_at <= now)
        {
            self.global_exhaustion = None;
        }
    }

    pub(super) fn record_failure(&mut self, source: SocketAddress, now: Instant) {
        if self.failures.len() >= MAX_FAILURE_SOURCES && !self.failures.contains_key(&source) {
            self.failures.retain(|_, failure| failure.retry_at > now);
            if self.failures.len() >= MAX_FAILURE_SOURCES {
                let oldest = self
                    .failures
                    .iter()
                    .min_by_key(|(_, failure)| failure.updated_at)
                    .map(|(source, _)| *source);
                if let Some(oldest) = oldest {
                    self.failures.remove(&oldest);
                }
            }
        }
        let failure = self.failures.entry(source).or_insert(FailureBackoff {
            failures: 0,
            retry_at: now,
            updated_at: now,
        });
        failure.failures = failure.failures.saturating_add(1);
        let multiplier = 1_u32 << failure.failures.saturating_sub(1).min(6);
        let delay = FAILURE_BACKOFF_INITIAL
            .saturating_mul(multiplier)
            .min(FAILURE_BACKOFF_MAX);
        failure.retry_at = now + delay;
        failure.updated_at = now;
    }

    pub(super) fn association_id(&self, source: SocketAddress) -> Option<u64> {
        self.active.get(&source).map(|association| association.id)
    }

    pub(super) fn active_count(&self) -> usize {
        self.active.len()
    }

    pub(super) fn should_log_pressure(&mut self, now: Instant) -> bool {
        if self
            .last_pressure_log
            .is_some_and(|last| now.saturating_duration_since(last) < PRESSURE_LOG_INTERVAL)
        {
            return false;
        }
        self.last_pressure_log = Some(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zero_traits::IpAddress;

    fn source(port: u16) -> SocketAddress {
        SocketAddress::new(IpAddress::V4([10, 0, 0, 2]), port)
    }

    fn datagram() -> TunDatagram {
        TunDatagram {
            peer_identity: None,
            destination: SocketAddress::new(IpAddress::V4([203, 0, 113, 53]), 53),
            payload: vec![1].into(),
        }
    }

    #[test]
    fn repeated_source_uses_existing_association_without_waiting() {
        let mut registry = AssociationRegistry::new();
        let (sender, mut receiver) = mpsc::channel(2);
        registry.insert(source(50_000), 7, sender);

        assert!(matches!(
            registry.deliver(source(50_000), datagram()),
            Delivery::Delivered
        ));
        assert_eq!(registry.association_id(source(50_000)), Some(7));
        assert!(receiver.try_recv().is_ok());
    }

    #[test]
    fn saturated_association_drops_without_blocking_other_sources() {
        let mut registry = AssociationRegistry::new();
        let (sender, _receiver) = mpsc::channel(1);
        sender.try_send(datagram()).unwrap();
        registry.insert(source(50_000), 7, sender);

        assert!(matches!(
            registry.deliver(source(50_000), datagram()),
            Delivery::Full(_)
        ));
        assert!(matches!(
            registry.deliver(source(50_001), datagram()),
            Delivery::Missing(_)
        ));
    }

    #[test]
    fn new_source_churn_is_rate_limited() {
        let mut registry = AssociationRegistry::new();
        let now = Instant::now();
        for port in 0..MAX_NEW_ASSOCIATIONS_PER_SECOND {
            registry.admit(source(port as u16), now).unwrap();
        }
        assert_eq!(
            registry.admit(source(u16::MAX), now),
            Err(AdmissionRejection::RateLimited)
        );
        assert!(registry
            .admit(source(u16::MAX), now + Duration::from_secs(1))
            .is_ok());
    }

    #[test]
    fn active_association_count_has_a_hard_ceiling() {
        let mut registry = AssociationRegistry::new();
        let mut receivers = Vec::with_capacity(MAX_ACTIVE_ASSOCIATIONS);
        for port in 0..MAX_ACTIVE_ASSOCIATIONS {
            let (sender, receiver) = mpsc::channel(1);
            receivers.push(receiver);
            registry.insert(source(port as u16), port as u64, sender);
        }

        assert_eq!(registry.active_count(), MAX_ACTIVE_ASSOCIATIONS);
        assert_eq!(
            registry.admit(source(u16::MAX), Instant::now()),
            Err(AdmissionRejection::ActiveLimit)
        );
    }

    #[test]
    fn failed_source_cannot_recreate_immediately() {
        let mut registry = AssociationRegistry::new();
        let now = Instant::now();
        let source = source(50_000);
        registry.record_failure(source, now);

        assert!(matches!(
            registry.admit(source, now),
            Err(AdmissionRejection::Backoff(_))
        ));
        assert!(registry
            .admit(source, now + FAILURE_BACKOFF_INITIAL)
            .is_ok());
    }

    #[test]
    fn resource_exhaustion_blocks_source_port_churn_without_blocking_active_associations() {
        let mut registry = AssociationRegistry::new();
        let now = Instant::now();
        let (sender, mut receiver) = mpsc::channel(2);
        registry.insert(source(40_000), 1, sender);

        let first_backoff = registry.record_resource_exhaustion(now);
        assert_eq!(first_backoff, FAILURE_BACKOFF_INITIAL);

        // Fresh source ports are rejected throughout the global exhaustion window.
        for port in 50_000..50_032 {
            assert!(matches!(
                registry.admit(source(port), now),
                Err(AdmissionRejection::ResourceExhausted(_))
            ));
        }

        // Existing healthy associations continue forwarding packets uninterrupted.
        assert!(matches!(
            registry.deliver(source(40_000), datagram()),
            Delivery::Delivered
        ));
        assert!(receiver.try_recv().is_ok());

        // Repeated exhaustion backs off exponentially up to FAILURE_BACKOFF_MAX.
        let mut current = now;
        let mut last_delay = first_backoff;
        for _ in 0..8 {
            current += Duration::from_millis(1);
            last_delay = registry.record_resource_exhaustion(current);
        }
        assert_eq!(last_delay, FAILURE_BACKOFF_MAX);
        assert!(matches!(
            registry.admit(source(55_000), current + Duration::from_secs(5)),
            Err(AdmissionRejection::ResourceExhausted(_))
        ));

        // Once the backoff window elapses, new sources are admitted again and
        // a successful completion resets the backoff schedule.
        let recovered = current + FAILURE_BACKOFF_MAX;
        assert!(registry.admit(source(55_000), recovered).is_ok());
        registry.clear_resource_exhaustion(recovered);
        assert_eq!(
            registry.record_resource_exhaustion(recovered + Duration::from_secs(1)),
            FAILURE_BACKOFF_INITIAL
        );
    }

    #[test]
    fn buffer_exhausted_os_error_is_detected_through_nested_engine_errors() {
        let leaf = zero_platform_tokio::buffer_exhausted_io_error();
        let wrapped = std::io::Error::other(leaf);
        let engine_err = zero_engine::EngineError::Io(wrapped);
        assert!(is_resource_exhausted_error(&engine_err));

        let unrelated = zero_engine::EngineError::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "peer reset",
        ));
        assert!(!is_resource_exhausted_error(&unrelated));
    }
}
