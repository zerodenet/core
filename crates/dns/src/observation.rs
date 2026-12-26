//! Runtime-neutral DNS query completion observations.
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use zero_traits::IpAddress;

/// Categorized attribution for DNS failures and SERVFAIL responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsFailureCategory {
    /// Upstream server explicitly returned DNS RCODE=SERVFAIL (2).
    UpstreamServfail,
    /// Underlying transport / TLS / HTTP/2 / driver / timeout failure.
    TransportFailure,
    /// Query task, DoH driver, or native socket budget rejected admission.
    BudgetRejected,
    /// Locally synthesized SERVFAIL response (closing, busy, fake-IP, or wire fallback).
    LocalSyntheticServfail,
}

impl DnsFailureCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UpstreamServfail => "upstream_servfail",
            Self::TransportFailure => "transport_failure",
            Self::BudgetRejected => "budget_rejected",
            Self::LocalSyntheticServfail => "local_synthetic_servfail",
        }
    }
}

/// Snapshot of categorized DNS failures and unique-query outcomes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DnsFailureStats {
    pub upstream_servfail: u64,
    pub transport_failures: u64,
    pub budget_rejections: u64,
    pub local_synthetic_servfail: u64,
    pub affected_unique_queries: u64,
    pub recovered_unique_queries: u64,
    pub failed_unique_queries: u64,
}

#[derive(Default)]
pub(crate) struct FailureCounters {
    upstream_servfail: AtomicU64,
    transport_failures: AtomicU64,
    budget_rejections: AtomicU64,
    local_synthetic_servfail: AtomicU64,
    affected_unique_queries: AtomicU64,
    recovered_unique_queries: AtomicU64,
    failed_unique_queries: AtomicU64,
}

impl FailureCounters {
    pub(crate) fn snapshot(&self) -> DnsFailureStats {
        DnsFailureStats {
            upstream_servfail: self.upstream_servfail.load(Ordering::Relaxed),
            transport_failures: self.transport_failures.load(Ordering::Relaxed),
            budget_rejections: self.budget_rejections.load(Ordering::Relaxed),
            local_synthetic_servfail: self.local_synthetic_servfail.load(Ordering::Relaxed),
            affected_unique_queries: self.affected_unique_queries.load(Ordering::Relaxed),
            recovered_unique_queries: self.recovered_unique_queries.load(Ordering::Relaxed),
            failed_unique_queries: self.failed_unique_queries.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn record_attempt_failure(&self, category: DnsFailureCategory) {
        match category {
            DnsFailureCategory::UpstreamServfail => {
                self.upstream_servfail.fetch_add(1, Ordering::Relaxed);
            }
            DnsFailureCategory::TransportFailure => {
                self.transport_failures.fetch_add(1, Ordering::Relaxed);
            }
            DnsFailureCategory::BudgetRejected => {
                self.budget_rejections.fetch_add(1, Ordering::Relaxed);
            }
            DnsFailureCategory::LocalSyntheticServfail => {
                self.local_synthetic_servfail
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub(crate) fn record_local_synthetic_servfail(&self) {
        self.local_synthetic_servfail
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_unique_query_recovered(&self) {
        self.affected_unique_queries.fetch_add(1, Ordering::Relaxed);
        self.recovered_unique_queries
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_unique_query_failed(&self) {
        self.affected_unique_queries.fetch_add(1, Ordering::Relaxed);
        self.failed_unique_queries.fetch_add(1, Ordering::Relaxed);
    }
}

/// Typed marker attached when an upstream DNS server genuinely returned RCODE=SERVFAIL.
#[derive(Debug)]
pub(crate) struct UpstreamServfailError {
    message: String,
}

impl UpstreamServfailError {
    pub(crate) fn new(message: String) -> Self {
        Self { message }
    }
}

impl std::fmt::Display for UpstreamServfailError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for UpstreamServfailError {}

pub(crate) fn classify_failure_category(error: &io::Error) -> DnsFailureCategory {
    fn has_upstream_servfail(err: &(dyn std::error::Error + 'static)) -> bool {
        if err.is::<UpstreamServfailError>() {
            return true;
        }
        if let Some(io_err) = err.downcast_ref::<io::Error>() {
            if let Some(inner) = io_err.get_ref() {
                if has_upstream_servfail(inner) {
                    return true;
                }
            }
        }
        err.source().is_some_and(has_upstream_servfail)
    }
    if error
        .get_ref()
        .is_some_and(|err| has_upstream_servfail(err))
    {
        return DnsFailureCategory::UpstreamServfail;
    }
    if error.kind() == io::ErrorKind::WouldBlock {
        return DnsFailureCategory::BudgetRejected;
    }
    let msg = error.to_string();
    if msg.contains("returned retryable response code 2")
        || msg.contains("returned response code 2")
    {
        return DnsFailureCategory::UpstreamServfail;
    }
    if msg.contains("capacity exhausted") || msg.contains("budget exhausted") {
        return DnsFailureCategory::BudgetRejected;
    }
    DnsFailureCategory::TransportFailure
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsObservedOrigin {
    Wire,
    Internal,
    NodeBootstrap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsObservedOutcome {
    CacheHit,
    FakeIp,
    UpstreamAnswer,
    NxDomain,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQueryObservation {
    pub occurred_at_unix_ms: u64,
    pub origin: DnsObservedOrigin,
    pub qname: String,
    pub qtype: String,
    pub server_tag: Option<String>,
    pub outcome: DnsObservedOutcome,
    pub rcode: Option<String>,
    pub answers: Vec<String>,
    pub ttl_secs: Option<u32>,
    pub latency_ms: u64,
    pub error: Option<String>,
}

pub type DnsQueryObserver = Arc<dyn Fn(DnsQueryObservation) + Send + Sync>;

pub(crate) fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

pub(crate) fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis().min(u64::MAX as u128) as u64
}

pub(crate) fn qtype_name(qtype: u16) -> String {
    match qtype {
        1 => "A".to_owned(),
        2 => "NS".to_owned(),
        5 => "CNAME".to_owned(),
        6 => "SOA".to_owned(),
        12 => "PTR".to_owned(),
        15 => "MX".to_owned(),
        16 => "TXT".to_owned(),
        28 => "AAAA".to_owned(),
        33 => "SRV".to_owned(),
        64 => "SVCB".to_owned(),
        65 => "HTTPS".to_owned(),
        255 => "ANY".to_owned(),
        other => format!("TYPE{other}"),
    }
}

pub(crate) fn rcode_name(rcode: u8) -> String {
    match rcode {
        0 => "NOERROR".to_owned(),
        1 => "FORMERR".to_owned(),
        2 => "SERVFAIL".to_owned(),
        3 => "NXDOMAIN".to_owned(),
        4 => "NOTIMP".to_owned(),
        5 => "REFUSED".to_owned(),
        other => format!("RCODE{other}"),
    }
}

pub(crate) fn format_answers(addresses: &[IpAddress]) -> Vec<String> {
    addresses
        .iter()
        .take(8)
        .map(|ip| match ip {
            IpAddress::V4(octets) => std::net::Ipv4Addr::from(*octets).to_string(),
            IpAddress::V6(octets) => std::net::Ipv6Addr::from(*octets).to_string(),
        })
        .collect()
}

pub(crate) fn from_address_result(
    origin: DnsObservedOrigin,
    qname: String,
    qtype: String,
    server_tag: Option<String>,
    started: Instant,
    result: &std::io::Result<Vec<IpAddress>>,
) -> DnsQueryObservation {
    let (outcome, rcode, answers, error) = match result {
        Ok(ips) => (
            DnsObservedOutcome::UpstreamAnswer,
            Some("NOERROR".to_owned()),
            format_answers(ips),
            None,
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (
            DnsObservedOutcome::NxDomain,
            Some("NXDOMAIN".to_owned()),
            Vec::new(),
            Some(err.to_string()),
        ),
        Err(err) => (
            DnsObservedOutcome::Error,
            Some("SERVFAIL".to_owned()),
            Vec::new(),
            Some(err.to_string()),
        ),
    };
    DnsQueryObservation {
        occurred_at_unix_ms: unix_ms(),
        origin,
        qname,
        qtype,
        server_tag,
        outcome,
        rcode,
        answers,
        ttl_secs: None,
        latency_ms: elapsed_ms(started),
        error,
    }
}
