//! Per-query DNS lookup attribution and typed resolution diagnostics.

use std::fmt;
use std::io;
use std::sync::Arc;

use zero_config::DnsAddressFamilyPolicy;
use zero_traits::IpAddress;

use crate::cache::CacheOrigin;
use crate::coordinator::QueryKey;
use crate::observation::{self, DnsObservedOrigin, DnsObservedOutcome, DnsQueryObservation};
use crate::router::DnsDispatchAction;
use crate::{
    allocate_fake_addresses, family, localhost, message, rcode_to_address_result,
    resolve_snapshot_type_uncached, DnsQueryAttempt, DnsQueryRole, DnsSystem, ResolveSnapshot,
};

mod staged;
pub use staged::DirectDnsCandidates;
use staged::FirstFamily;

/// Record type filter for traced DNS lookups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsLookupRecordType {
    A,
    Aaaa,
    Both,
}

impl DnsLookupRecordType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Both => "BOTH",
        }
    }
}

/// Primary decision source selected for one DNS lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsSelectionSource {
    Localhost,
    Hosts,
    Dispatch,
    Default,
    SyntheticRcode,
    FakeIp,
    System,
}

impl DnsSelectionSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Localhost => "localhost",
            Self::Hosts => "hosts",
            Self::Dispatch => "dispatch",
            Self::Default => "default",
            Self::SyntheticRcode => "synthetic_rcode",
            Self::FakeIp => "fake_ip",
            Self::System => "system",
        }
    }
}

/// Complete single-query attribution and attempt trace for one DNS lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsLookupTrace {
    pub hostname: String,
    pub query_role: DnsQueryRole,
    pub record_type: Option<DnsLookupRecordType>,
    pub resolved_addresses: Vec<IpAddress>,
    pub cache_hit: bool,
    pub selection_source: DnsSelectionSource,
    pub matched_dispatch_index: Option<usize>,
    pub selected_server: Option<String>,
    pub effective_outbound: Option<String>,
    pub fallback_used: bool,
    pub attempts: Vec<DnsQueryAttempt>,
    pub error_code: Option<&'static str>,
    pub error: Option<String>,
}

/// Coordinator payload carrying both resolved addresses and per-flight origin/attempts.
#[derive(Debug, Clone)]
pub(crate) struct ResolvedRecordSet {
    pub(crate) addresses: Vec<IpAddress>,
    pub(crate) origin: CacheOrigin,
    pub(crate) attempts: Arc<[DnsQueryAttempt]>,
}

impl ResolvedRecordSet {
    pub(crate) fn addresses_only(addresses: Vec<IpAddress>) -> Self {
        Self {
            addresses,
            origin: CacheOrigin::default(),
            attempts: Arc::from([]),
        }
    }
}

/// Transparent `io::Error` wrapper carrying per-flight attempt evidence across
/// `QueryCoordinator` single-flight sharing and negative failure cooldowns.
#[derive(Debug)]
pub(crate) struct DnsExchangeFailure {
    source: io::Error,
    pub(crate) origin: CacheOrigin,
    pub(crate) attempts: Arc<[DnsQueryAttempt]>,
}

impl DnsExchangeFailure {
    pub(crate) fn wrap(
        source: io::Error,
        origin: CacheOrigin,
        attempts: Arc<[DnsQueryAttempt]>,
    ) -> io::Error {
        let kind = source.kind();
        io::Error::new(
            kind,
            Self {
                source,
                origin,
                attempts,
            },
        )
    }
}

impl fmt::Display for DnsExchangeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.source, f)
    }
}

impl std::error::Error for DnsExchangeFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

pub(crate) fn extract_exchange_failure(error: &io::Error) -> Option<&DnsExchangeFailure> {
    fn walk<'a>(err: &'a (dyn std::error::Error + 'static)) -> Option<&'a DnsExchangeFailure> {
        if let Some(failure) = err.downcast_ref::<DnsExchangeFailure>() {
            return Some(failure);
        }
        if let Some(io_err) = err.downcast_ref::<io::Error>() {
            if let Some(inner) = io_err.get_ref() {
                if let Some(found) = walk(inner) {
                    return Some(found);
                }
            }
        }
        err.source().and_then(walk)
    }
    walk(error)
}

pub(crate) const fn query_type_label(query_type: u16) -> Option<&'static str> {
    match query_type {
        message::TYPE_A => Some("A"),
        message::TYPE_AAAA => Some("AAAA"),
        _ => None,
    }
}

struct SingleTypeTrace {
    result: io::Result<Vec<IpAddress>>,
    cache_hit: bool,
    origin: CacheOrigin,
    attempts: Vec<DnsQueryAttempt>,
}

impl DnsSystem {
    /// Resolve `domain` with complete per-call attribution, cache-hit status,
    /// record-type control, and scoped upstream attempt evidence.
    ///
    /// Invalid domain syntax and lifecycle/cancellation aborts return `Err`;
    /// normal resolution failures (NXDOMAIN, NODATA, timeouts, unavailable
    /// detours, synthetic RCODEs) return `Ok(trace)` with `trace.error` set.
    pub async fn resolve_traced(
        &self,
        domain: &str,
        role: DnsQueryRole,
        record_type: Option<DnsLookupRecordType>,
    ) -> io::Result<DnsLookupTrace> {
        self.resolve_traced_inner(domain, role, record_type, None)
            .await
    }

    async fn resolve_traced_inner(
        &self,
        domain: &str,
        role: DnsQueryRole,
        record_type: Option<DnsLookupRecordType>,
        mut first_family: Option<FirstFamily>,
    ) -> io::Result<DnsLookupTrace> {
        let started = std::time::Instant::now();
        self.query_coordinator.ensure_local_open()?;
        let normalized = message::normalize_domain(domain)?;
        let requested_hostname = domain.to_owned();
        let qtype_label = record_type
            .map(DnsLookupRecordType::as_str)
            .unwrap_or("A/AAAA")
            .to_owned();
        let (snapshot, hosts, config_generation) = self.snapshot_with_hosts_and_generation();
        if let Some(first) = &first_family {
            first.check_current(self)?;
        }
        let Some(mut snapshot) = snapshot else {
            return self
                .resolve_traced_system(
                    requested_hostname,
                    normalized,
                    role,
                    record_type,
                    hosts,
                    config_generation,
                    qtype_label,
                    started,
                )
                .await;
        };

        if role != DnsQueryRole::Default {
            snapshot.ensure_query_role(role)?;
            if matches!(role, DnsQueryRole::Node | DnsQueryRole::Bootstrap) {
                self.use_node_source(&mut snapshot);
            }
        }

        if localhost::is_localhost(&normalized) {
            let result = resolve_localhost_records(&normalized, &snapshot, record_type);
            self.emit_observation(observation::from_address_result(
                DnsObservedOrigin::Internal,
                normalized,
                qtype_label,
                Some("localhost".to_owned()),
                started,
                &result,
            ));
            return Ok(trace_from_local(
                requested_hostname,
                role,
                record_type,
                DnsSelectionSource::Localhost,
                None,
                result,
            ));
        }

        if let Some(result) = resolve_host_records(&normalized, &snapshot, record_type) {
            self.emit_observation(observation::from_address_result(
                DnsObservedOrigin::Internal,
                normalized,
                qtype_label,
                Some("hosts".to_owned()),
                started,
                &result,
            ));
            return Ok(trace_from_local(
                requested_hostname,
                role,
                record_type,
                DnsSelectionSource::Hosts,
                None,
                result,
            ));
        }

        let (selection_source, matched_dispatch_index, primary_tag, rcode) =
            classify_dispatch_selection(&snapshot, &normalized, role);
        if let Some(rcode) = rcode {
            let result = rcode_to_address_result(&normalized, rcode);
            self.emit_observation(observation::from_address_result(
                DnsObservedOrigin::Internal,
                normalized,
                qtype_label,
                Some("rcode".to_owned()),
                started,
                &result,
            ));
            return Ok(trace_from_local(
                requested_hostname,
                role,
                record_type,
                DnsSelectionSource::SyntheticRcode,
                matched_dispatch_index,
                result,
            ));
        }

        if role == DnsQueryRole::Default {
            if let Some(alloc) = &snapshot.fake_ip {
                if !alloc.is_excluded(&normalized) {
                    let fake_policy = fake_ip_policy(snapshot.policy.address_family, record_type);
                    let result = allocate_fake_addresses(alloc, &normalized, fake_policy).await;
                    let (outcome, rcode, answers, error) = match &result {
                        Ok(ips) => (
                            DnsObservedOutcome::FakeIp,
                            Some("NOERROR".to_owned()),
                            observation::format_answers(ips),
                            None,
                        ),
                        Err(err) => (
                            DnsObservedOutcome::Error,
                            Some("SERVFAIL".to_owned()),
                            Vec::new(),
                            Some(err.to_string()),
                        ),
                    };
                    self.emit_observation(DnsQueryObservation {
                        occurred_at_unix_ms: observation::unix_ms(),
                        origin: DnsObservedOrigin::Internal,
                        qname: normalized,
                        qtype: qtype_label,
                        server_tag: Some("fake_ip".to_owned()),
                        outcome,
                        rcode,
                        answers,
                        ttl_secs: Some(alloc.ttl_seconds()),
                        latency_ms: observation::elapsed_ms(started),
                        error,
                    });
                    return Ok(trace_from_local(
                        requested_hostname,
                        role,
                        record_type,
                        DnsSelectionSource::FakeIp,
                        None,
                        result,
                    ));
                }
            }
        }

        let primary_origin = snapshot.origin_for_tag(&primary_tag, false);
        let query_types = query_types_for_lookup(snapshot.policy.address_family, record_type);
        let traces = match query_types.as_slice() {
            [only] => vec![
                resolve_snapshot_type_traced(&normalized, *only, role, snapshot.clone()).await?,
            ],
            [first, second] => {
                let left =
                    resolve_snapshot_type_traced(&normalized, *first, role, snapshot.clone());
                let right = resolve_snapshot_type_traced(&normalized, *second, role, snapshot);
                if let Some(first_family) = &mut first_family {
                    first_family.resolve_pair(self, *first, left, right).await?
                } else {
                    let (left, right) = tokio::join!(left, right);
                    vec![left?, right?]
                }
            }
            _ => Vec::new(),
        };
        if let Some(first) = &first_family {
            first.check_current(self)?;
        }

        let trace = combine_traced_types(
            requested_hostname,
            role,
            record_type,
            selection_source,
            matched_dispatch_index,
            primary_origin,
            traces,
        );
        let observed_result: io::Result<Vec<IpAddress>> = match &trace.error {
            None => Ok(trace.resolved_addresses.clone()),
            Some(message) => Err(io::Error::other(message.clone())),
        };
        let observed_server = trace
            .selected_server
            .clone()
            .or_else(|| Some(primary_tag.clone()));
        self.emit_observation(observation::from_address_result(
            DnsObservedOrigin::Internal,
            normalized,
            qtype_label,
            observed_server,
            started,
            &observed_result,
        ));
        Ok(trace)
    }

    #[allow(clippy::too_many_arguments)]
    async fn resolve_traced_system(
        &self,
        requested_hostname: String,
        normalized: String,
        role: DnsQueryRole,
        record_type: Option<DnsLookupRecordType>,
        hosts: Arc<crate::hosts::StaticHosts>,
        config_generation: u64,
        qtype_label: String,
        started: std::time::Instant,
    ) -> io::Result<DnsLookupTrace> {
        if !localhost::is_localhost(&normalized) {
            if let Some(result) = resolve_host_records_from_table(
                &normalized,
                &hosts,
                DnsAddressFamilyPolicy::default(),
                zero_traits::AddressFamily::Auto,
                record_type,
            ) {
                self.emit_observation(observation::from_address_result(
                    DnsObservedOrigin::Internal,
                    normalized,
                    qtype_label,
                    Some("hosts".to_owned()),
                    started,
                    &result,
                ));
                return Ok(trace_from_local(
                    requested_hostname,
                    role,
                    record_type,
                    DnsSelectionSource::Hosts,
                    None,
                    result,
                ));
            }
        }
        let selection_source = if localhost::is_localhost(&normalized) {
            DnsSelectionSource::Localhost
        } else {
            DnsSelectionSource::System
        };
        let result = match record_type {
            Some(DnsLookupRecordType::A) => {
                self.resolve_system_type_coordinated(
                    &normalized,
                    message::TYPE_A,
                    role,
                    config_generation,
                )
                .await
            }
            Some(DnsLookupRecordType::Aaaa) => {
                self.resolve_system_type_coordinated(
                    &normalized,
                    message::TYPE_AAAA,
                    role,
                    config_generation,
                )
                .await
            }
            Some(DnsLookupRecordType::Both) => {
                let (ipv4, ipv6) = tokio::join!(
                    self.resolve_system_type_coordinated(
                        &normalized,
                        message::TYPE_A,
                        role,
                        config_generation,
                    ),
                    self.resolve_system_type_coordinated(
                        &normalized,
                        message::TYPE_AAAA,
                        role,
                        config_generation,
                    ),
                );
                crate::combine_address_families(ipv4, ipv6)
            }
            None => {
                self.resolve_system_coordinated(&normalized, role, config_generation)
                    .await
            }
        };
        if let Err(error) = &result {
            if is_lifecycle_abort_error(error) {
                return Err(clone_io_error(error));
            }
        }
        self.emit_observation(observation::from_address_result(
            DnsObservedOrigin::Internal,
            normalized,
            qtype_label,
            (selection_source == DnsSelectionSource::Localhost).then(|| "localhost".to_owned()),
            started,
            &result,
        ));
        Ok(trace_from_local(
            requested_hostname,
            role,
            record_type,
            selection_source,
            None,
            result,
        ))
    }
}

async fn resolve_snapshot_type_traced(
    domain: &str,
    query_type: u16,
    role: DnsQueryRole,
    snapshot: ResolveSnapshot,
) -> io::Result<SingleTypeTrace> {
    snapshot.query_coordinator.ensure_local_open()?;
    if let Some(ref cache) = snapshot.cache {
        if let Some((ips, origin)) = cache
            .get_with_origin(snapshot.query_scope(role), domain, query_type)
            .await
        {
            return Ok(SingleTypeTrace {
                result: Ok(ips),
                cache_hit: true,
                origin,
                attempts: Vec::new(),
            });
        }
    }

    let coordinator = snapshot.query_coordinator.clone();
    let key = QueryKey::new(domain, query_type, snapshot.query_scope(role));
    let owned_domain = domain.to_owned();
    match coordinator
        .resolve(key, async move {
            resolve_snapshot_type_uncached(&owned_domain, query_type, role, snapshot).await
        })
        .await
    {
        Ok(resolved) => Ok(SingleTypeTrace {
            result: Ok(resolved.addresses),
            cache_hit: false,
            origin: resolved.origin,
            attempts: resolved.attempts.to_vec(),
        }),
        Err(error) => {
            if let Some(failure) = extract_exchange_failure(&error) {
                return Ok(SingleTypeTrace {
                    origin: failure.origin.clone(),
                    attempts: failure.attempts.to_vec(),
                    result: Err(error),
                    cache_hit: false,
                });
            }
            if is_lifecycle_abort_error(&error) {
                return Err(error);
            }
            Ok(SingleTypeTrace {
                result: Err(error),
                cache_hit: false,
                origin: CacheOrigin::default(),
                attempts: Vec::new(),
            })
        }
    }
}

fn classify_dispatch_selection(
    snapshot: &ResolveSnapshot,
    domain: &str,
    role: DnsQueryRole,
) -> (
    DnsSelectionSource,
    Option<usize>,
    String,
    Option<zero_config::DnsRcodeConfig>,
) {
    match role {
        DnsQueryRole::Direct => {
            if let Some(server) = snapshot.policy.direct_server.as_deref() {
                return (DnsSelectionSource::Default, None, server.to_owned(), None);
            }
        }
        DnsQueryRole::Node | DnsQueryRole::Bootstrap => {
            if let Some(server) = snapshot.policy.node_server.as_deref() {
                return (DnsSelectionSource::Default, None, server.to_owned(), None);
            }
        }
        DnsQueryRole::Default => {}
    }
    let decision = snapshot.dispatcher.select_action_trace(domain);
    match decision.action {
        DnsDispatchAction::Rcode(rcode) => (
            DnsSelectionSource::SyntheticRcode,
            decision.matched_dispatch_index,
            "rcode".to_owned(),
            Some(rcode),
        ),
        DnsDispatchAction::Server(server) => {
            let source = if decision.matched_dispatch_index.is_some() {
                DnsSelectionSource::Dispatch
            } else {
                DnsSelectionSource::Default
            };
            (
                source,
                decision.matched_dispatch_index,
                server.to_owned(),
                None,
            )
        }
    }
}

fn query_types_for_lookup(
    policy: DnsAddressFamilyPolicy,
    record_type: Option<DnsLookupRecordType>,
) -> Vec<u16> {
    match record_type {
        Some(DnsLookupRecordType::A) => vec![message::TYPE_A],
        Some(DnsLookupRecordType::Aaaa) => vec![message::TYPE_AAAA],
        Some(DnsLookupRecordType::Both) => match policy {
            DnsAddressFamilyPolicy::PreferIpv6 => vec![message::TYPE_AAAA, message::TYPE_A],
            _ => vec![message::TYPE_A, message::TYPE_AAAA],
        },
        None => match policy {
            DnsAddressFamilyPolicy::Ipv4Only => vec![message::TYPE_A],
            DnsAddressFamilyPolicy::Ipv6Only => vec![message::TYPE_AAAA],
            DnsAddressFamilyPolicy::PreferIpv4 => vec![message::TYPE_A, message::TYPE_AAAA],
            DnsAddressFamilyPolicy::PreferIpv6 => vec![message::TYPE_AAAA, message::TYPE_A],
        },
    }
}

fn fake_ip_policy(
    policy: DnsAddressFamilyPolicy,
    record_type: Option<DnsLookupRecordType>,
) -> DnsAddressFamilyPolicy {
    match record_type {
        Some(DnsLookupRecordType::A) => DnsAddressFamilyPolicy::Ipv4Only,
        Some(DnsLookupRecordType::Aaaa) => DnsAddressFamilyPolicy::Ipv6Only,
        Some(DnsLookupRecordType::Both) => match policy {
            DnsAddressFamilyPolicy::PreferIpv6 => DnsAddressFamilyPolicy::PreferIpv6,
            _ => DnsAddressFamilyPolicy::PreferIpv4,
        },
        None => policy,
    }
}

fn resolve_localhost_records(
    domain: &str,
    snapshot: &ResolveSnapshot,
    record_type: Option<DnsLookupRecordType>,
) -> io::Result<Vec<IpAddress>> {
    let query_types = query_types_for_lookup(snapshot.policy.address_family, record_type);
    let mut addresses = Vec::new();
    let mut first_error = None;
    for qtype in query_types {
        match family::filter_addresses(domain, localhost::address_records(qtype), snapshot.family) {
            Ok(mut ips) => addresses.append(&mut ips),
            Err(error) if first_error.is_none() => first_error = Some(error),
            Err(_) => {}
        }
    }
    if addresses.is_empty() {
        if let Some(error) = first_error {
            return Err(error);
        }
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("DNS localhost `{domain}` has no matching address records"),
        ));
    }
    Ok(addresses)
}

fn resolve_host_records(
    domain: &str,
    snapshot: &ResolveSnapshot,
    record_type: Option<DnsLookupRecordType>,
) -> Option<io::Result<Vec<IpAddress>>> {
    resolve_host_records_from_table(
        domain,
        &snapshot.hosts,
        snapshot.policy.address_family,
        snapshot.family,
        record_type,
    )
}

fn resolve_host_records_from_table(
    domain: &str,
    hosts: &crate::hosts::StaticHosts,
    policy: DnsAddressFamilyPolicy,
    family: zero_traits::AddressFamily,
    record_type: Option<DnsLookupRecordType>,
) -> Option<io::Result<Vec<IpAddress>>> {
    match record_type {
        Some(DnsLookupRecordType::A) => {
            hosts.resolve_addresses(domain, Some(message::TYPE_A), policy, family)
        }
        Some(DnsLookupRecordType::Aaaa) => {
            hosts.resolve_addresses(domain, Some(message::TYPE_AAAA), policy, family)
        }
        Some(DnsLookupRecordType::Both) => {
            let order = query_types_for_lookup(policy, record_type);
            let first = hosts.resolve_addresses(domain, Some(order[0]), policy, family)?;
            let second = hosts.resolve_addresses(domain, Some(order[1]), policy, family)?;
            Some(crate::combine_address_families(first, second))
        }
        None => hosts.resolve_addresses(domain, None, policy, family),
    }
}

fn combine_traced_types(
    hostname: String,
    query_role: DnsQueryRole,
    record_type: Option<DnsLookupRecordType>,
    selection_source: DnsSelectionSource,
    matched_dispatch_index: Option<usize>,
    primary_origin: CacheOrigin,
    traces: Vec<SingleTypeTrace>,
) -> DnsLookupTrace {
    let mut resolved_addresses = Vec::new();
    let mut attempts = Vec::new();
    let mut all_cache_hit = !traces.is_empty();
    let mut fallback_used = false;
    let mut success_origin: Option<CacheOrigin> = None;
    let mut failure_origin: Option<CacheOrigin> = None;
    let mut first_error: Option<io::Error> = None;

    for trace in traces {
        all_cache_hit &= trace.cache_hit;
        fallback_used |= trace.origin.fallback_used;
        attempts.extend(trace.attempts);
        match trace.result {
            Ok(mut ips) => {
                if !ips.is_empty() && success_origin.is_none() && trace.origin.server_tag.is_some()
                {
                    success_origin = Some(trace.origin);
                }
                resolved_addresses.append(&mut ips);
            }
            Err(error) => {
                if failure_origin.is_none() && trace.origin.server_tag.is_some() {
                    failure_origin = Some(trace.origin);
                }
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }

    let succeeded = !resolved_addresses.is_empty();
    let chosen_origin = if succeeded {
        success_origin.unwrap_or(primary_origin)
    } else {
        failure_origin.unwrap_or(primary_origin)
    };
    let (error_code, error) = if succeeded {
        (None, None)
    } else if let Some(err) = first_error {
        (Some(classify_dns_error_code(&err)), Some(err.to_string()))
    } else {
        (
            Some("no_records"),
            Some(format!("DNS name `{hostname}` returned no address records")),
        )
    };

    DnsLookupTrace {
        hostname,
        query_role,
        record_type,
        resolved_addresses,
        cache_hit: succeeded && all_cache_hit,
        selection_source,
        matched_dispatch_index,
        selected_server: chosen_origin.server_tag,
        effective_outbound: chosen_origin.outbound,
        fallback_used,
        attempts,
        error_code,
        error,
    }
}

fn trace_from_local(
    hostname: String,
    query_role: DnsQueryRole,
    record_type: Option<DnsLookupRecordType>,
    selection_source: DnsSelectionSource,
    matched_dispatch_index: Option<usize>,
    result: io::Result<Vec<IpAddress>>,
) -> DnsLookupTrace {
    match result {
        Ok(resolved_addresses) => DnsLookupTrace {
            hostname,
            query_role,
            record_type,
            resolved_addresses,
            cache_hit: false,
            selection_source,
            matched_dispatch_index,
            selected_server: None,
            effective_outbound: None,
            fallback_used: false,
            attempts: Vec::new(),
            error_code: None,
            error: None,
        },
        Err(err) => DnsLookupTrace {
            hostname,
            query_role,
            record_type,
            resolved_addresses: Vec::new(),
            cache_hit: false,
            selection_source,
            matched_dispatch_index,
            selected_server: None,
            effective_outbound: None,
            fallback_used: false,
            attempts: Vec::new(),
            error_code: Some(classify_dns_error_code(&err)),
            error: Some(err.to_string()),
        },
    }
}

fn is_lifecycle_abort_error(error: &io::Error) -> bool {
    let message = error.to_string();
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::NotConnected
    ) && (message.contains("DNS coordinator is closing")
        || message.contains("native DNS owner retired")
        || message.contains("DNS resolution caller cancelled")
        || message.contains("obsolete TUN egress generation")
        || message.contains("DNS configuration changed before system lookup"))
}

fn clone_io_error(error: &io::Error) -> io::Error {
    io::Error::new(error.kind(), error.to_string())
}

pub(crate) fn classify_dns_error_code(error: &io::Error) -> &'static str {
    let message = error.to_string();
    if error.kind() == io::ErrorKind::TimedOut || message.contains("timed out") {
        return "timed_out";
    }
    if error.kind() == io::ErrorKind::PermissionDenied || message.contains("REFUSED") {
        return "refused";
    }
    if error.kind() == io::ErrorKind::InvalidData && message.contains("rejected address") {
        return "rejected_address";
    }
    if error.kind() == io::ErrorKind::AddrNotAvailable && message.contains("Fake-IP") {
        return "fake_ip_exhausted";
    }
    if error.kind() == io::ErrorKind::NotFound {
        if message.contains("does not exist") || message.contains("NXDOMAIN") {
            return "nxdomain";
        }
        return "no_records";
    }
    if message.contains("detour")
        || message.contains("outbound")
        || matches!(
            error.kind(),
            io::ErrorKind::NotConnected
                | io::ErrorKind::ConnectionRefused
                | io::ErrorKind::HostUnreachable
                | io::ErrorKind::NetworkUnreachable
        )
    {
        return "outbound_unavailable";
    }
    "upstream_error"
}
