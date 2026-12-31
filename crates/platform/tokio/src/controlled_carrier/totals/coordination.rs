//! Coordinated Host carrier admission: explicit hard caps, burst borrowing,
//! critical-work reserve, and bounded return-round fair handover under
//! contention. Accounting stays coupled to actual retained originals; no slot
//! is ever revoked or synthetically refunded.
use super::*;

mod fair;
pub(super) use fair::FairCoordinator;

/// Admission priority class within the shared Host carrier custody root.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CarrierAdmissionClass {
    /// Listeners, DNS, control, health probes, Direct, and legacy owners.
    /// May consume up to the full Host hard cap, including the critical reserve.
    #[default]
    Critical,
    /// Ordinary taskless stream outbounds participating in shared borrowing,
    /// critical-reserve protection, and fair return-round reallocation.
    Standard,
}

/// Per-owner admission policy attached to one `CarrierOwner`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CarrierOwnerPolicy {
    pub class: CarrierAdmissionClass,
    pub soft_limit: NonZeroUsize,
    pub borrowable: bool,
}

impl CarrierOwnerPolicy {
    pub fn critical(limit: NonZeroUsize) -> Self {
        Self {
            class: CarrierAdmissionClass::Critical,
            soft_limit: limit,
            borrowable: false,
        }
    }

    pub fn standard(soft_limit: NonZeroUsize, borrowable: bool) -> Self {
        Self {
            class: CarrierAdmissionClass::Standard,
            soft_limit,
            borrowable,
        }
    }
}

/// Shared Host carrier coordination policy installed atomically after
/// retirement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CarrierTotalsPolicy {
    pub limit: NonZeroUsize,
    pub reserved_critical: usize,
    pub fair_rebalance_rounds: NonZeroUsize,
}

impl CarrierTotalsPolicy {
    pub fn unreserved(limit: NonZeroUsize) -> Self {
        Self {
            limit,
            reserved_critical: 0,
            fair_rebalance_rounds: NonZeroUsize::MIN,
        }
    }

    pub fn new(
        limit: NonZeroUsize,
        reserved_critical: usize,
        fair_rebalance_rounds: NonZeroUsize,
    ) -> std::io::Result<Self> {
        if limit.get() > 65536
            || reserved_critical >= limit.get()
            || fair_rebalance_rounds.get() > 64
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid coordinated carrier totals policy",
            ));
        }
        Ok(Self {
            limit,
            reserved_critical,
            fair_rebalance_rounds,
        })
    }

    /// Maximum total Host occupancy a `Standard` outbound may reach while
    /// preserving `reserved_critical` slots for critical work.
    pub fn standard_ceiling(&self) -> usize {
        self.limit.get().saturating_sub(self.reserved_critical)
    }
}

impl Default for CarrierTotalsPolicy {
    fn default() -> Self {
        let limit = NonZeroUsize::new(1024).expect("nonzero kernel policy");
        Self {
            limit,
            reserved_critical: 64,
            fair_rebalance_rounds: NonZeroUsize::MIN,
        }
    }
}

/// Structured local-capacity denial reason carried inside `ChannelError`
/// (`Reason::Capacity`), distinguishing local admission pressure from remote
/// node faults.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapacityDenialScope {
    LocalHardLimit,
    OpeningBurst,
    HostHardLimit,
    CriticalReserve,
    FairRebalance,
}

impl CapacityDenialScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LocalHardLimit => "local_hard_limit",
            Self::OpeningBurst => "opening_burst",
            Self::HostHardLimit => "host_hard_limit",
            Self::CriticalReserve => "critical_reserve",
            Self::FairRebalance => "fair_rebalance",
        }
    }
}

/// Optional per-phase stream transfer breakdown carried with local book denials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamCapacityBreakdown {
    pub active_published: usize,
    pub opening: usize,
    pub closing_native: usize,
    pub awaiting_caller_ack: usize,
}

/// Typed source payload for local capacity rejections. Preserved behind
/// `ChannelError` with `Reason::Capacity` so policy health checks treat local
/// congestion as `environment_unavailable` rather than remote failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalCapacityDenial {
    pub scope: CapacityDenialScope,
    pub limit: usize,
    pub in_use: usize,
    pub fair_share: Option<usize>,
    pub rebalance_rounds: Option<usize>,
    pub breakdown: Option<StreamCapacityBreakdown>,
}

impl std::fmt::Display for LocalCapacityDenial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(b) = self.breakdown {
            return match self.scope {
                CapacityDenialScope::LocalHardLimit => write!(
                    f,
                    "actual taskless original or caller ACK still occupies capacity (limit={}, in_use={}, active_published={}, opening={}, closing_native={}, awaiting_caller_ack={}, scope={})",
                    self.limit,
                    self.in_use,
                    b.active_published,
                    b.opening,
                    b.closing_native,
                    b.awaiting_caller_ack,
                    self.scope.as_str(),
                ),
                CapacityDenialScope::OpeningBurst => write!(
                    f,
                    "opening burst capacity exhausted (scope={}, max_opening={}, opening={}, active_published={}, closing_native={}, awaiting_caller_ack={})",
                    self.scope.as_str(),
                    self.limit,
                    b.opening,
                    b.active_published,
                    b.closing_native,
                    b.awaiting_caller_ack,
                ),
                _ => write!(
                    f,
                    "local capacity exhausted (scope={}, limit={}, in_use={}, active_published={}, opening={}, closing_native={}, awaiting_caller_ack={})",
                    self.scope.as_str(),
                    self.limit,
                    self.in_use,
                    b.active_published,
                    b.opening,
                    b.closing_native,
                    b.awaiting_caller_ack,
                ),
            };
        }
        write!(
            f,
            "local capacity exhausted (scope={}, limit={}, in_use={}",
            self.scope.as_str(),
            self.limit,
            self.in_use
        )?;
        if let Some(fair_share) = self.fair_share {
            write!(f, ", fair_share={fair_share}")?;
        }
        if let Some(rounds) = self.rebalance_rounds {
            write!(f, ", rebalance_rounds={rounds}")?;
        }
        f.write_str(")")
    }
}

impl std::error::Error for LocalCapacityDenial {}

/// Extract the structured local capacity denial cause from a `ChannelError`
/// chain, if present.
pub fn local_capacity_denial(
    error: &(dyn std::error::Error + 'static),
) -> Option<LocalCapacityDenial> {
    let mut current = Some(error);
    for _ in 0..64 {
        let err = current?;
        if let Some(denial) = err.downcast_ref::<LocalCapacityDenial>() {
            return Some(*denial);
        }
        current = err.source();
    }
    None
}

/// Point-in-time conservation snapshot of the shared Host carrier root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CarrierBudgetSnapshot {
    pub policy: CarrierTotalsPolicy,
    pub charged: usize,
    pub originals_charged: usize,
    pub per_owner_originals_sum: usize,
    pub other_charged: usize,
    pub standard_charged: usize,
    pub active_standard_owners: usize,
    pub contending_owners: usize,
    pub handover_credits: usize,
    pub total_handovers: u64,
    pub total_borrowed_admissions: u64,
}
