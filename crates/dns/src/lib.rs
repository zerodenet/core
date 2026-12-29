//! DNS subsystem — configurable resolver, caching, and routing.
//!
//! When no DNS configuration is provided, `DnsSystem` degrades to the
//! system resolver via `TokioResolver`, preserving existing behavior
//! with zero additional allocation.

use zero_runtime::configuration::DnsConfigPreparation;
mod wire_memory;
pub use wire_memory::{DnsWireInput, DnsWireMemory, DnsWireResponse};
mod backends;
mod cache;
mod coordinator;
mod ech;
mod fake_ip;
mod fake_ip_journal;
mod family;
mod hosts;
mod localhost;
mod lookup_trace;
mod sweep;
pub use lookup_trace::{DnsLookupRecordType, DnsLookupTrace, DnsSelectionSource};
mod message;
pub mod native;
mod observation;
#[cfg(feature = "doh")]
pub use backends::DohPoolStats;
pub use observation::{
    DnsFailureCategory, DnsFailureStats, DnsObservedOrigin, DnsObservedOutcome,
    DnsQueryObservation, DnsQueryObserver,
};
mod outbound;
mod owned_root;
use owned_root::OwnedDnsRoot;
mod wire_call;
pub use wire_call::{
    DnsQueryCall, DnsQueryCallClosed, DnsResolutionCall, DnsResolutionClosed,
    DnsResolutionUnsettled,
};
mod query_tasks;
pub use query_tasks::NativeSystemLookup;
pub use query_tasks::{
    OwnedDnsQueryBudget, OwnedDnsQueryFault, OwnedDnsQueryFaults, OwnedDnsQueryObservation,
    OwnedDnsQueryTasks,
};
mod native_node;
mod retirement_observation;
pub use retirement_observation::DnsRetirementPending;
mod reverse;
mod router;
mod service;
mod system;
mod system_service;
#[cfg(feature = "test-support")]
pub mod test_support;
mod transport_owners;
pub mod udp; // DNS wire helpers (build_dns_response, etc.) always available

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use zero_config::{DnsAddressFamilyPolicy, DnsConfig, DnsPolicyConfig};
use zero_traits::{AddressFamily, DnsResolver, IpAddress};

use backends::ResolverBackend;
use cache::{CacheOrigin, DnsCache, DnsWireCacheValue};
use coordinator::{QueryCoordinator, QueryKey, QueryScope};
pub use ech::{EchDnsEndpoint, EchDnsRecord, EchRefresh};
use fake_ip::FakeIpAllocator;
pub use fake_ip::{
    default_fake_ip_state_path, FakeIpClearResult, FakeIpClearTarget, FakeIpStateOpenFailure,
    FakeIpStats, JournalGenerationExhausted,
};
use lookup_trace::{DnsExchangeFailure, ResolvedRecordSet};
use reverse::RealIpReverseIndex;
pub use reverse::RealIpReverseLookup;
use router::{DnsDispatchAction, DnsDispatcher};
use system::TokioSystemResolver;

pub use zero_platform_tokio::contract::dns::DnsQueryRole;

/// One backend attempt retained for DNS diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQueryAttempt {
    pub domain: String,
    pub role: DnsQueryRole,
    pub query_type: Option<&'static str>,
    pub server_tag: String,
    pub transport: &'static str,
    pub server_endpoints: Vec<String>,
    pub outbound: String,
    pub success: bool,
    pub failure_reason: Option<String>,
}

pub use outbound::{
    DnsBindingRevokedFuture, DnsCarrierBinding, DnsConnectContext, DnsOutboundCarrier,
    DnsOutboundCarrierFuture, DnsOutboundConnectFuture, DnsOutboundConnector,
    DnsOutboundDatagramFuture, DnsQuicBidiConnector, DnsQuicBidiRequest,
};

#[cfg(feature = "doq")]
pub use backends::DnsQuicCleanupFailure;

mod donor_pause;
pub use donor_pause::DnsDonorPause;

/// The configured DNS subsystem.
///
/// Implements [`DnsResolver`] so it can be passed directly to
/// `DirectConnector` and all upstream handlers.
///
/// Inner state is under a read-write lock so DNS config can be
/// hot-reloaded without restarting the proxy.
pub struct DnsSystem {
    node_queries: Option<native_node::NodeQueries>,
    owned_root: Option<Arc<OwnedDnsRoot>>,
    native_source: Option<Arc<native::NativeDnsSource>>,
    inner: std::sync::RwLock<DnsSystemInner>,
    prepared_reload: std::sync::Mutex<Option<Arc<reload::PreparedDnsReload>>>,
    config_generation: Arc<AtomicU64>,
    egress_interface: zero_platform_tokio::EgressInterfaceControl,
    fake_ip_state_path: std::sync::OnceLock<PathBuf>,
    hosted_fake_ip_journal: bool,
    fake_ip_state_lease: std::sync::Mutex<Option<Arc<fake_ip::StateLease>>>,
    query_attempts: Arc<std::sync::Mutex<VecDeque<DnsQueryAttempt>>>,
    failure_stats: Arc<observation::FailureCounters>,
    query_coordinator: QueryCoordinator<ResolvedRecordSet>,
    wire_query_coordinator: QueryCoordinator<DnsWireResponse>,
    outbound_connector: std::sync::RwLock<Option<Arc<dyn DnsOutboundConnector>>>,
    query_observer: std::sync::RwLock<Option<DnsQueryObserver>>,
    transport_owners: Arc<transport_owners::TransportOwners>,
}

impl fmt::Debug for DnsSystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &*self.inner.read().expect("dns system lock poisoned") {
            DnsSystemInner::System { .. } => f.debug_tuple("System").finish(),
            DnsSystemInner::Configured { servers, .. } => f
                .debug_struct("Configured")
                .field("servers", &servers.len())
                .finish(),
        }
    }
}

enum DnsSystemInner {
    /// No DNS config supplied — passthrough to the system resolver,
    /// optionally overlaid with top-level static `hosts`.
    System {
        backend: Arc<ResolverBackend>,
        hosts: Arc<hosts::StaticHosts>,
    },
    /// Fully configured with servers, routing, cache, and optional fake IP.
    Configured {
        source_config: Box<DnsConfig>,
        servers: BTreeMap<String, ResolverServer>,
        dispatcher: DnsDispatcher,
        hosts: Arc<hosts::StaticHosts>,
        cache: Option<DnsCache>,
        fake_ip: Option<Arc<FakeIpAllocator>>,
        reverse_mapping: Option<RealIpReverseIndex>,
        policy: Box<DnsPolicyConfig>,
    },
}

mod reload;
pub use reload::DnsReloadResources;

#[derive(Clone)]
struct ResolverServer {
    config: zero_config::DnsServerConfig,
    backend: Arc<ResolverBackend>,
    detour: Option<String>,
}

/// Snapshot of the fields needed for an async `resolve()` call.
/// Extracted from the lock so we don't hold it across await points.
#[derive(Clone)]
struct ResolveSnapshot {
    native_source: Option<Arc<native::NativeDnsSource>>,
    servers: BTreeMap<String, ResolverServer>,
    dispatcher: DnsDispatcher,
    hosts: Arc<hosts::StaticHosts>,
    cache: Option<DnsCache>,
    fake_ip: Option<Arc<FakeIpAllocator>>,
    reverse_mapping: Option<RealIpReverseIndex>,
    policy: DnsPolicyConfig,
    query_attempts: Arc<std::sync::Mutex<VecDeque<DnsQueryAttempt>>>,
    failure_stats: Arc<observation::FailureCounters>,
    outbound_connector: Option<Arc<dyn DnsOutboundConnector>>,
    query_coordinator: QueryCoordinator<ResolvedRecordSet>,
    wire_query_coordinator: QueryCoordinator<DnsWireResponse>,
    egress_interface: zero_platform_tokio::EgressInterfaceControl,
    egress_generation: u64,
    config_generation: u64,
    current_config_generation: Arc<AtomicU64>,
    family: AddressFamily,
}

impl DnsSystem {
    /// Build a `DnsSystem` from optional config.
    pub fn build(config: Option<&DnsConfig>) -> io::Result<Self> {
        Self::build_with_egress(
            config,
            zero_platform_tokio::EgressInterfaceControl::default(),
        )
    }

    /// Build a `DnsSystem` from optional DNS config and an explicit effective
    /// static `hosts` map (works even when `config` is `None`).
    pub fn build_with_hosts(
        config: Option<&DnsConfig>,
        hosts: &BTreeMap<String, Vec<std::net::IpAddr>>,
    ) -> io::Result<Self> {
        let dispatch = compile_standalone_dispatch(config)?;
        Self::build_internal_mode(
            config,
            Some(hosts),
            dispatch,
            zero_platform_tokio::EgressInterfaceControl::default(),
            None,
            None,
            false,
        )
    }

    /// Build a DNS system whose owned sockets follow the shared physical
    /// egress selected by the TUN route transaction.
    pub fn build_with_egress(
        config: Option<&DnsConfig>,
        egress_interface: zero_platform_tokio::EgressInterfaceControl,
    ) -> io::Result<Self> {
        let dispatch = compile_standalone_dispatch(config)?;
        Self::build_with_egress_and_dispatch(config, dispatch, egress_interface)
    }

    pub fn build_with_egress_and_dispatch(
        config: Option<&DnsConfig>,
        dispatch: Option<zero_router::DomainDispatcher<String>>,
        egress_interface: zero_platform_tokio::EgressInterfaceControl,
    ) -> io::Result<Self> {
        Self::build_with_egress_dispatch_and_state(config, dispatch, egress_interface, None)
    }

    /// Build DNS with the runtime-owned Fake-IP persistence path.
    ///
    /// Library-only callers remain in-memory by default. The proxy runtime
    /// supplies a path derived from the source configuration so mappings can
    /// survive process restarts without changing the public JSON contract.
    pub fn build_with_egress_dispatch_and_state(
        config: Option<&DnsConfig>,
        dispatch: Option<zero_router::DomainDispatcher<String>>,
        egress_interface: zero_platform_tokio::EgressInterfaceControl,
        fake_ip_state_path: Option<PathBuf>,
    ) -> io::Result<Self> {
        Self::build_internal(config, dispatch, egress_interface, fake_ip_state_path, None)
    }

    /// Persistent Fake-IP state in this hosted mode requires the actual Default
    /// owner's declared JournalGrant. Cold construction performs no file IO;
    /// callers must install that grant before publishing DNS admission.
    pub fn build_with_native_queries(
        config: Option<&DnsConfig>,
        dispatch: Option<zero_router::DomainDispatcher<String>>,
        egress: zero_platform_tokio::EgressInterfaceControl,
        state: Option<PathBuf>,
        source: Arc<native::NativeDnsSource>,
    ) -> io::Result<Self> {
        Self::build_with_native_queries_and_hosts_opt(config, None, dispatch, egress, state, source)
    }

    /// Hosted native-query build with an explicit effective static `hosts` map
    /// (such as top-level `RuntimeConfig::effective_hosts`).
    pub fn build_with_native_queries_and_hosts(
        config: Option<&DnsConfig>,
        hosts: &BTreeMap<String, Vec<std::net::IpAddr>>,
        dispatch: Option<zero_router::DomainDispatcher<String>>,
        egress: zero_platform_tokio::EgressInterfaceControl,
        state: Option<PathBuf>,
        source: Arc<native::NativeDnsSource>,
    ) -> io::Result<Self> {
        Self::build_with_native_queries_and_hosts_opt(
            config,
            Some(hosts),
            dispatch,
            egress,
            state,
            source,
        )
    }

    fn build_with_native_queries_and_hosts_opt(
        config: Option<&DnsConfig>,
        hosts: Option<&BTreeMap<String, Vec<std::net::IpAddr>>>,
        dispatch: Option<zero_router::DomainDispatcher<String>>,
        egress: zero_platform_tokio::EgressInterfaceControl,
        state: Option<PathBuf>,
        source: Arc<native::NativeDnsSource>,
    ) -> io::Result<Self> {
        let mut dns =
            Self::build_internal_mode(config, hosts, dispatch, egress, state, None, true)?;
        dns.query_coordinator.set_native_source(source.clone());
        dns.wire_query_coordinator.set_native_source(source.clone());
        dns.native_source = Some(source);
        Ok(dns)
    }
    pub fn retire_native_queries(&self) {
        if let Some(node) = &self.node_queries {
            node.coordinator.cancel_pending();
            node.wire.cancel_pending();
        }
        self.query_coordinator.cancel_pending();
        self.wire_query_coordinator.cancel_pending();
    }
    /// Current actual query registrations only; these facts grant no I/O or close authority.
    pub fn native_query_observations(&self) -> Vec<query_tasks::OwnedDnsQueryObservation> {
        let mut observations = Vec::new();
        for source in self
            .native_source
            .as_ref()
            .into_iter()
            .chain(self.query_coordinator.native_source())
            .chain(self.node_queries.as_ref().map(|node| &node.source))
        {
            if let Ok(tasks) = source.tasks() {
                for actual in tasks.observe() {
                    if !observations.iter().any(|prior: &OwnedDnsQueryObservation| {
                        prior.task.same_registration(&actual.task)
                    }) {
                        observations.push(actual);
                    }
                }
            }
        }
        observations
    }

    fn build_internal(
        config: Option<&DnsConfig>,
        dispatch: Option<zero_router::DomainDispatcher<String>>,
        egress_interface: zero_platform_tokio::EgressInterfaceControl,
        fake_ip_state_path: Option<PathBuf>,
        owned_root: Option<Arc<OwnedDnsRoot>>,
    ) -> io::Result<Self> {
        Self::build_internal_mode(
            config,
            None,
            dispatch,
            egress_interface,
            fake_ip_state_path,
            owned_root,
            false,
        )
    }
    fn build_internal_mode(
        config: Option<&DnsConfig>,
        hosts: Option<&BTreeMap<String, Vec<std::net::IpAddr>>>,
        dispatch: Option<zero_router::DomainDispatcher<String>>,
        egress_interface: zero_platform_tokio::EgressInterfaceControl,
        fake_ip_state_path: Option<PathBuf>,
        owned_root: Option<Arc<OwnedDnsRoot>>,
        hosted_fake_ip_journal: bool,
    ) -> io::Result<Self> {
        let fake_ip_state_lease = if config.and_then(DnsConfig::fake_ip).is_some() {
            fake_ip_state_path
                .as_ref()
                .map(|path| {
                    if hosted_fake_ip_journal {
                        Ok(fake_ip::StateLease::hosted(path.clone()))
                    } else {
                        fake_ip::StateLease::acquire(path.clone())
                    }
                })
                .transpose()?
        } else {
            None
        };
        let retain_failure = |work| match &fake_ip_state_lease {
            Some(lease) => lease.retain_open_failure(work),
            None => work,
        };
        let transport_owners = Arc::new(transport_owners::TransportOwners::default());
        let servers = config
            .map(|config| {
                reload::build_servers(
                    config,
                    &BTreeMap::new(),
                    &Default::default(),
                    &egress_interface,
                    &transport_owners,
                    owned_root.as_deref(),
                )
            })
            .transpose()
            .map_err(retain_failure)?
            .unwrap_or_default();
        let static_hosts = Arc::new(
            hosts
                .or_else(|| config.map(|cfg| &cfg.hosts))
                .map(hosts::StaticHosts::from_map)
                .transpose()
                .map_err(retain_failure)?
                .unwrap_or_default(),
        );
        let inner = Self::build_inner(
            config,
            static_hosts,
            dispatch,
            None,
            None,
            fake_ip_state_lease.clone(),
            servers,
            None,
        )
        .map_err(retain_failure)?;
        if let DnsSystemInner::System { backend, .. } = &inner {
            backend
                .register_owners(&transport_owners)
                .map_err(retain_failure)?;
        }
        let tasks = owned_root.as_ref().map(|root| root.tasks.clone());
        let query_coordinator = QueryCoordinator::with_graph_and_tasks(
            Arc::new(wire_memory::MetadataMutex::new(Default::default())),
            tasks.clone(),
        );
        let wire_query_coordinator =
            QueryCoordinator::with_graph_and_tasks(query_coordinator.shared_graph(), tasks);
        let fake_ip_state_path_lock = std::sync::OnceLock::new();
        if let Some(path) = fake_ip_state_path {
            let _ = fake_ip_state_path_lock.set(path);
        }
        Ok(Self {
            node_queries: None,
            owned_root,
            native_source: None,
            inner: std::sync::RwLock::new(inner),
            transport_owners,
            prepared_reload: std::sync::Mutex::new(None),
            config_generation: Arc::new(AtomicU64::new(0)),
            egress_interface,
            fake_ip_state_path: fake_ip_state_path_lock,
            hosted_fake_ip_journal,
            fake_ip_state_lease: std::sync::Mutex::new(fake_ip_state_lease),
            query_attempts: Arc::new(std::sync::Mutex::new(VecDeque::new())),
            failure_stats: Arc::default(),
            query_coordinator,
            wire_query_coordinator,
            outbound_connector: std::sync::RwLock::new(None),
            query_observer: std::sync::RwLock::new(None),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn build_inner(
        config: Option<&DnsConfig>,
        hosts: Arc<hosts::StaticHosts>,
        dispatch: Option<zero_router::DomainDispatcher<String>>,
        previous_fake_ip: Option<Arc<FakeIpAllocator>>,
        previous_reverse_mapping: Option<RealIpReverseIndex>,
        fake_ip_state_lease: Option<Arc<fake_ip::StateLease>>,
        servers: BTreeMap<String, ResolverServer>,
        reused_system: Option<Arc<ResolverBackend>>,
    ) -> io::Result<DnsSystemInner> {
        let Some(cfg) = config else {
            let backend = reused_system.unwrap_or_else(|| {
                Arc::new(ResolverBackend::System(TokioSystemResolver::default()))
            });
            return Ok(DnsSystemInner::System { backend, hosts });
        };

        let dispatcher = DnsDispatcher::new(dispatch.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "missing compiled DNS dispatch")
        })?);
        let cache = cfg.cache.as_ref().map(DnsCache::new);
        let reverse_mapping = match &cfg.reverse_mapping {
            Some(config)
                if previous_reverse_mapping
                    .as_ref()
                    .is_some_and(|index| index.compatible_with(config)) =>
            {
                previous_reverse_mapping
            }
            Some(config) => Some(RealIpReverseIndex::new(config)),
            None => None,
        };
        let fake_ip = match cfg.fake_ip() {
            Some(config)
                if previous_fake_ip
                    .as_ref()
                    .is_some_and(|allocator| allocator.compatible_with(config)) =>
            {
                if fake_ip_state_lease.is_some() {
                    previous_fake_ip.as_ref().unwrap().activate_persistence()?;
                }
                previous_fake_ip
            }
            Some(config) => Some(Arc::new(FakeIpAllocator::new_with_state(
                config,
                fake_ip_state_lease,
            )?)),
            None => None,
        };

        Ok(DnsSystemInner::Configured {
            source_config: Box::new(cfg.clone()),
            servers,
            dispatcher,
            hosts,
            cache,
            fake_ip,
            reverse_mapping,
            policy: Box::new(cfg.policy.clone()),
        })
    }

    /// Install the runtime bridge used by DNS servers that specify a detour.
    /// Configure explicit standalone detours. A resolver bound to an actual
    /// native query source keeps all attempts with that source, including
    /// admission failures; this is not a production fallback executor.
    pub fn set_outbound_connector(&self, connector: Arc<dyn DnsOutboundConnector>) {
        *self
            .outbound_connector
            .write()
            .expect("DNS outbound connector lock poisoned") = Some(connector);
    }

    /// Reverse lookup: fake IP → real domain.
    /// Used before route_decision to restore the original target domain.
    pub async fn lookup_fake_ip(&self, ip: &IpAddress) -> Option<String> {
        let fake_ip = {
            let guard = self.inner.read().expect("dns system lock poisoned");
            match &*guard {
                DnsSystemInner::Configured {
                    fake_ip: Some(alloc),
                    ..
                } => Some(Arc::clone(alloc)),
                _ => None,
            }
        };
        match fake_ip {
            Some(alloc) => alloc.lookup(ip).await,
            None => None,
        }
    }

    /// Reverse lookup a real DNS answer for transparent traffic recovery.
    /// Shared addresses with multiple live domain candidates are never guessed.
    pub async fn lookup_real_ip(&self, ip: &IpAddress) -> RealIpReverseLookup {
        let Some(index) = self.snapshot_reverse_mapping() else {
            return RealIpReverseLookup::Missing;
        };
        index.lookup(*ip).await
    }

    /// Whether a DNS cache is configured.
    pub fn cache_enabled(&self) -> bool {
        let guard = self.inner.read().expect("dns system lock poisoned");
        matches!(&*guard, DnsSystemInner::Configured { cache: Some(_), .. })
    }

    /// Whether fake-IP allocation is configured.
    pub fn fake_ip_enabled(&self) -> bool {
        let guard = self.inner.read().expect("dns system lock poisoned");
        matches!(
            &*guard,
            DnsSystemInner::Configured {
                fake_ip: Some(_),
                ..
            }
        )
    }

    /// Return the first TUN-owned address that falls inside the active
    /// synthetic pool. Used by both managed and command-driven TUN startup.
    pub fn fake_ip_conflict(&self, addresses: &[std::net::IpAddr]) -> Option<std::net::IpAddr> {
        let allocator = self.snapshot_fake_ip()?;
        let conflict = addresses
            .iter()
            .copied()
            .find(|address| allocator.contains(*address));
        if conflict.is_some() {
            allocator.record_collision();
        }
        conflict
    }

    pub fn fake_ip_contains(&self, address: std::net::IpAddr) -> bool {
        self.snapshot_fake_ip()
            .is_some_and(|allocator| allocator.contains(address))
    }

    pub async fn fake_ip_stats(&self) -> Option<FakeIpStats> {
        Some(self.snapshot_fake_ip()?.stats().await)
    }

    /// Clear all Fake-IP mappings, or one mapping selected by domain/address.
    /// The allocator updates its persistent journal before reporting success.
    pub async fn clear_fake_ip(
        &self,
        target: FakeIpClearTarget,
    ) -> io::Result<Option<FakeIpClearResult>> {
        let Some(allocator) = self.snapshot_fake_ip() else {
            return Ok(None);
        };
        allocator.clear(target).await.map(Some)
    }

    /// Inspect a cached domain (diagnostic). Returns (addresses, seconds to
    /// expiry). `None` if cache disabled, miss, or expired.
    pub async fn inspect_cache(&self, domain: &str) -> Option<(Vec<String>, u64)> {
        let cache = self.snapshot_cache()?;
        let (ips, ttl) = cache.inspect(domain).await?;
        Some((ips.iter().map(format_ip_address).collect(), ttl))
    }

    /// Snapshot live cache entries (diagnostic), capped to `limit`.
    pub async fn list_cache(&self, limit: usize) -> Vec<(String, Vec<String>, u64)> {
        let Some(cache) = self.snapshot_cache() else {
            return Vec::new();
        };
        cache
            .entries(limit)
            .await
            .into_iter()
            .map(|(domain, ips, ttl)| (domain, ips.iter().map(format_ip_address).collect(), ttl))
            .collect()
    }

    /// Forward fake-IP lookup (diagnostic): domain → assigned fake IP, without
    /// allocating. Returns the formatted IP, or `None` if fake IP is disabled
    /// or the domain has no mapping.
    pub async fn lookup_fake_ip_domain(&self, domain: &str) -> Option<String> {
        let alloc = self.snapshot_fake_ip()?;
        let ip = alloc.lookup_domain(domain).await?;
        Some(format_ip_address(&ip))
    }

    fn snapshot_cache(&self) -> Option<DnsCache> {
        let guard = self.inner.read().expect("dns system lock poisoned");
        match &*guard {
            DnsSystemInner::Configured { cache: Some(c), .. } => Some(c.clone()),
            _ => None,
        }
    }

    fn snapshot_fake_ip(&self) -> Option<Arc<FakeIpAllocator>> {
        let guard = self.inner.read().expect("dns system lock poisoned");
        match &*guard {
            DnsSystemInner::Configured {
                fake_ip: Some(a), ..
            } => Some(Arc::clone(a)),
            _ => None,
        }
    }

    fn snapshot_reverse_mapping(&self) -> Option<RealIpReverseIndex> {
        let guard = self.inner.read().expect("dns system lock poisoned");
        match &*guard {
            DnsSystemInner::Configured {
                reverse_mapping: Some(index),
                ..
            } => Some(index.clone()),
            _ => None,
        }
    }

    /// Take a snapshot of the current inner state for an async resolve.
    fn snapshot(&self) -> Option<ResolveSnapshot> {
        self.snapshot_with_generation().0
    }

    fn snapshot_with_generation(&self) -> (Option<ResolveSnapshot>, u64) {
        let (snapshot, _, config_generation) = self.snapshot_with_hosts_and_generation();
        (snapshot, config_generation)
    }

    pub(crate) fn snapshot_with_hosts_and_generation(
        &self,
    ) -> (Option<ResolveSnapshot>, Arc<hosts::StaticHosts>, u64) {
        let guard = self.inner.read().expect("dns system lock poisoned");
        let config_generation = self.config_generation.load(Ordering::Acquire);
        let (snapshot, hosts) = match &*guard {
            DnsSystemInner::System { hosts, .. } => (None, Arc::clone(hosts)),
            DnsSystemInner::Configured {
                servers,
                dispatcher,
                hosts,
                cache,
                fake_ip,
                reverse_mapping,
                policy,
                ..
            } => (
                Some(ResolveSnapshot {
                    native_source: self.native_source.clone(),
                    servers: servers.clone(),
                    dispatcher: dispatcher.clone(),
                    hosts: Arc::clone(hosts),
                    cache: cache.clone(),
                    fake_ip: fake_ip.clone(),
                    reverse_mapping: reverse_mapping.clone(),
                    policy: policy.as_ref().clone(),
                    query_attempts: self.query_attempts.clone(),
                    failure_stats: self.failure_stats.clone(),
                    query_coordinator: self.query_coordinator.clone(),
                    wire_query_coordinator: self.wire_query_coordinator.clone(),
                    egress_interface: self.egress_interface.clone(),
                    egress_generation: self.egress_interface.generation(),
                    config_generation,
                    current_config_generation: self.config_generation.clone(),
                    family: AddressFamily::Auto,
                    outbound_connector: self
                        .outbound_connector
                        .read()
                        .expect("DNS outbound connector lock poisoned")
                        .clone(),
                }),
                Arc::clone(hosts),
            ),
        };
        (snapshot, hosts, config_generation)
    }

    /// Return categorized DNS failure counters and affected unique-query outcomes.
    pub fn failure_stats(&self) -> DnsFailureStats {
        self.failure_stats.snapshot()
    }

    /// Return aggregated DoH connection pool and stale-recovery counters across
    /// all configured DoH backends.
    #[cfg(feature = "doh")]
    pub fn doh_pool_stats(&self) -> DohPoolStats {
        let guard = self.inner.read().expect("dns system lock poisoned");
        let DnsSystemInner::Configured { servers, .. } = &*guard else {
            return DohPoolStats::default();
        };
        let mut total = DohPoolStats::default();
        for server in servers.values() {
            if let ResolverBackend::Doh(resolver) = server.backend.as_ref() {
                let s = resolver.stats_snapshot();
                total.connections_opened += s.connections_opened;
                total.connections_reused += s.connections_reused;
                total.connections_retired += s.connections_retired;
                total.stale_retries += s.stale_retries;
                total.stale_retry_recoveries += s.stale_retry_recoveries;
                total.transport_failures += s.transport_failures;
                total.budget_rejections += s.budget_rejections;
                total.native_close_timeouts += s.native_close_timeouts;
            }
        }
        total
    }

    /// Return the newest backend attempts for one normalized query role.
    pub fn recent_query_attempts(
        &self,
        domain: &str,
        role: DnsQueryRole,
        limit: usize,
    ) -> Vec<DnsQueryAttempt> {
        let Ok(domain) = message::normalize_domain(domain) else {
            return Vec::new();
        };
        self.query_attempts
            .lock()
            .expect("DNS query attempt lock poisoned")
            .iter()
            .rev()
            .filter(|attempt| attempt.domain == domain && attempt.role == role)
            .take(limit)
            .cloned()
            .collect()
    }

    /// Resolve a domain through the configured real DNS backends.
    ///
    /// Unlike [`DnsResolver::resolve`], this never allocates or returns a
    /// synthetic fake IP. Internal routing and upstream dialing use this path
    /// after a fake-IP target has been restored to its original domain.
    pub async fn resolve_real(&self, domain: &str) -> io::Result<Vec<IpAddress>> {
        self.resolve_real_for_role(domain, DnsQueryRole::Default)
            .await
    }

    /// Resolve a target selected for the direct outbound through its isolated
    /// DNS role. This never allocates a synthetic Fake-IP.
    pub async fn resolve_direct(&self, domain: &str) -> io::Result<Vec<IpAddress>> {
        self.resolve_real_for_role(domain, DnsQueryRole::Direct)
            .await
    }

    /// Resolve only A records for a direct target. Address-family fallback
    /// uses this bounded path so an unavailable IPv6 family cannot trigger a
    /// second AAAA attempt before the IPv4 retry.
    pub async fn resolve_direct_ipv4(&self, domain: &str) -> io::Result<Vec<IpAddress>> {
        let started = std::time::Instant::now();
        let domain = message::normalize_domain(domain)?;
        let (snapshot, hosts, config_generation) = self.snapshot_with_hosts_and_generation();
        let (server_tag, result) = match snapshot {
            Some(snapshot) => {
                let tag = if !localhost::is_localhost(&domain)
                    && snapshot.lookup_host(&domain).is_some()
                {
                    Some("hosts".to_owned())
                } else {
                    Some(snapshot.selected_server_tag(&domain, DnsQueryRole::Direct))
                };
                (
                    tag,
                    resolve_snapshot_type(&domain, message::TYPE_A, DnsQueryRole::Direct, snapshot)
                        .await,
                )
            }
            None => {
                if !localhost::is_localhost(&domain) {
                    if let Some(result) = hosts.resolve_addresses(
                        &domain,
                        Some(message::TYPE_A),
                        DnsAddressFamilyPolicy::Ipv4Only,
                        AddressFamily::OnlyIpv4,
                    ) {
                        self.emit_observation(observation::from_address_result(
                            DnsObservedOrigin::Internal,
                            domain,
                            "A".to_owned(),
                            Some("hosts".to_owned()),
                            started,
                            &result,
                        ));
                        return result;
                    }
                }
                (
                    None,
                    self.resolve_system_type_coordinated(
                        &domain,
                        message::TYPE_A,
                        DnsQueryRole::Direct,
                        config_generation,
                    )
                    .await,
                )
            }
        };
        self.emit_observation(observation::from_address_result(
            DnsObservedOrigin::Internal,
            domain,
            "A".to_owned(),
            server_tag,
            started,
            &result,
        ));
        result
    }

    /// Return the address-family policy applied to real direct-target
    /// resolution. The system-resolver fallback preserves Zero's historical
    /// IPv4-first dual-stack behavior.
    pub fn address_family_policy(&self) -> DnsAddressFamilyPolicy {
        self.address_family_and_fake_ip().0
    }

    /// Pure current policy flags under one original read lock. This creates no
    /// resolution snapshot, query worker, native grant or cloned server config.
    pub fn address_family_and_fake_ip(&self) -> (DnsAddressFamilyPolicy, bool) {
        match &*self.inner.read().expect("dns system lock poisoned") {
            DnsSystemInner::Configured {
                policy, fake_ip, ..
            } => (policy.address_family, fake_ip.is_some()),
            DnsSystemInner::System { .. } => (Default::default(), false),
        }
    }

    /// Resolve a proxy node or carrier endpoint through the bootstrap/node
    /// DNS role. This never allocates a synthetic Fake-IP.
    pub async fn resolve_node(&self, domain: &str) -> io::Result<Vec<IpAddress>> {
        self.resolve_real_for_role(domain, DnsQueryRole::Node).await
    }

    async fn resolve_real_for_role(
        &self,
        domain: &str,
        role: DnsQueryRole,
    ) -> io::Result<Vec<IpAddress>> {
        let started = std::time::Instant::now();
        let domain = message::normalize_domain(domain)?;
        let (snapshot, hosts, config_generation) = self.snapshot_with_hosts_and_generation();
        let origin = if matches!(role, DnsQueryRole::Node | DnsQueryRole::Bootstrap) {
            DnsObservedOrigin::NodeBootstrap
        } else {
            DnsObservedOrigin::Internal
        };
        let (server_tag, result) = match snapshot {
            Some(mut snapshot) => {
                snapshot.ensure_query_role(role)?;
                if matches!(role, DnsQueryRole::Node | DnsQueryRole::Bootstrap) {
                    self.use_node_source(&mut snapshot);
                }
                let tag = if !localhost::is_localhost(&domain)
                    && snapshot.lookup_host(&domain).is_some()
                {
                    Some("hosts".to_owned())
                } else {
                    Some(snapshot.selected_server_tag(&domain, role))
                };
                let work = resolve_snapshot(&domain, role, snapshot);
                let result = if matches!(role, DnsQueryRole::Node | DnsQueryRole::Bootstrap)
                    && !localhost::is_localhost(&domain)
                {
                    if let Some(node) = &self.node_queries {
                        node.source.tasks()?.bootstrap(work).await?
                    } else {
                        work.await
                    }
                } else {
                    work.await
                };
                (tag, result)
            }
            None => {
                if !localhost::is_localhost(&domain) {
                    if let Some(result) = hosts.resolve_addresses(
                        &domain,
                        None,
                        DnsAddressFamilyPolicy::default(),
                        AddressFamily::Auto,
                    ) {
                        self.emit_observation(observation::from_address_result(
                            origin,
                            domain,
                            "A/AAAA".to_owned(),
                            Some("hosts".to_owned()),
                            started,
                            &result,
                        ));
                        return result;
                    }
                }
                let (ipv4, ipv6) = tokio::join!(
                    self.resolve_system_type_coordinated(
                        &domain,
                        message::TYPE_A,
                        role,
                        config_generation
                    ),
                    self.resolve_system_type_coordinated(
                        &domain,
                        message::TYPE_AAAA,
                        role,
                        config_generation
                    ),
                );
                (None, combine_address_families(ipv4, ipv6))
            }
        };
        self.emit_observation(observation::from_address_result(
            origin,
            domain,
            "A/AAAA".to_owned(),
            server_tag,
            started,
            &result,
        ));
        result
    }

    pub fn set_query_observer(&self, observer: DnsQueryObserver) {
        *self
            .query_observer
            .write()
            .expect("dns query observer lock poisoned") = Some(observer);
    }

    fn emit_observation(&self, observation: DnsQueryObservation) {
        let observer = self
            .query_observer
            .read()
            .expect("dns query observer lock poisoned")
            .clone();
        if let Some(observer) = observer {
            observer(observation);
        }
    }

    /// Resolve one address family through real DNS without allocating Fake-IP.
    pub async fn resolve_real_type(
        &self,
        domain: &str,
        query_type: u16,
    ) -> io::Result<Vec<IpAddress>> {
        let started = std::time::Instant::now();
        if !matches!(query_type, message::TYPE_A | message::TYPE_AAAA) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "address resolution only supports A or AAAA",
            ));
        }
        let domain = message::normalize_domain(domain)?;
        let (snapshot, hosts, config_generation) = self.snapshot_with_hosts_and_generation();
        let (server_tag, result) = match snapshot {
            Some(snapshot) => {
                let tag = if !localhost::is_localhost(&domain)
                    && snapshot.lookup_host(&domain).is_some()
                {
                    Some("hosts".to_owned())
                } else {
                    Some(snapshot.selected_server_tag(&domain, DnsQueryRole::Default))
                };
                (
                    tag,
                    resolve_snapshot_type(&domain, query_type, DnsQueryRole::Default, snapshot)
                        .await,
                )
            }
            None => {
                if !localhost::is_localhost(&domain) {
                    if let Some(result) = hosts.resolve_addresses(
                        &domain,
                        Some(query_type),
                        DnsAddressFamilyPolicy::default(),
                        AddressFamily::Auto,
                    ) {
                        self.emit_observation(observation::from_address_result(
                            DnsObservedOrigin::Internal,
                            domain,
                            observation::qtype_name(query_type),
                            Some("hosts".to_owned()),
                            started,
                            &result,
                        ));
                        return result;
                    }
                }
                (
                    None,
                    self.resolve_system_type_coordinated(
                        &domain,
                        query_type,
                        DnsQueryRole::Default,
                        config_generation,
                    )
                    .await,
                )
            }
        };
        self.emit_observation(observation::from_address_result(
            DnsObservedOrigin::Internal,
            domain,
            observation::qtype_name(query_type),
            server_tag,
            started,
            &result,
        ));
        result
    }

    pub fn prepare_wire_input(&self, size: usize) -> io::Result<DnsWireInput> {
        let memory = self.wire_memory()?;
        Ok(DnsWireInput {
            buffer: wire_memory::WireBuffer::zeroed(size, memory.as_ref())?,
        })
    }
    fn wire_memory(&self) -> io::Result<Option<DnsWireMemory>> {
        match self
            .native_source
            .as_ref()
            .or_else(|| self.wire_query_coordinator.native_source())
        {
            Some(source) => source.wire_memory(),
            None => Ok(None),
        }
    }
    /// Answer one DNS datagram. Invalid requests and upstream failures are
    /// converted into FORMERR/SERVFAIL responses so clients do not time out.
    pub async fn answer_udp_query(&self, query: &[u8]) -> io::Result<DnsWireResponse> {
        let memory = self.wire_memory()?;
        self.answer_query(query)
            .await?
            .fit_udp(query, memory.as_ref())
    }

    /// Answer one DNS-over-TCP message without UDP payload truncation.
    pub async fn answer_tcp_query(&self, query: &[u8]) -> io::Result<DnsWireResponse> {
        self.answer_query(query).await
    }

    /// Build a bounded explicit failure for a query that cannot be admitted.
    pub fn busy_response(&self, query: &[u8]) -> io::Result<DnsWireResponse> {
        self.failure_stats.record_local_synthetic_servfail();
        let memory = self.wire_memory()?;
        DnsWireResponse::error(query, message::RCODE_SERVFAIL, false, memory.as_ref())?
            .fit_udp(query, memory.as_ref())
    }

    async fn answer_query(&self, query: &[u8]) -> io::Result<DnsWireResponse> {
        let started = std::time::Instant::now();
        let memory = self.wire_memory()?;
        if self.wire_query_coordinator.ensure_local_open().is_err() {
            self.failure_stats.record_local_synthetic_servfail();
            self.failure_stats.record_unique_query_failed();
            return DnsWireResponse::error(query, message::RCODE_SERVFAIL, false, memory.as_ref());
        }
        let question = match message::parse_question(query) {
            Ok(question) => question,
            Err(_) => {
                return DnsWireResponse::error(
                    query,
                    message::RCODE_FORMERR,
                    false,
                    memory.as_ref(),
                )
            }
        };
        let qtype = observation::qtype_name(question.query_type);
        let (snapshot, hosts, config_generation) = self.snapshot_with_hosts_and_generation();
        if localhost::is_localhost(&question.domain) {
            let policy = snapshot
                .as_ref()
                .map(|snapshot| snapshot.policy.address_family)
                .unwrap_or_default();
            let addresses = localhost::addresses(policy);
            self.emit_observation(DnsQueryObservation {
                occurred_at_unix_ms: observation::unix_ms(),
                origin: DnsObservedOrigin::Wire,
                qname: question.domain,
                qtype,
                server_tag: Some("localhost".to_owned()),
                outcome: DnsObservedOutcome::CacheHit,
                rcode: Some("NOERROR".to_owned()),
                answers: observation::format_answers(&addresses),
                ttl_secs: Some(message::DEFAULT_SYNTHETIC_TTL_SECONDS),
                latency_ms: observation::elapsed_ms(started),
                error: None,
            });
            return DnsWireResponse::addresses(
                query,
                &addresses,
                message::DEFAULT_SYNTHETIC_TTL_SECONDS,
                memory.as_ref(),
            );
        }
        let address_policy = snapshot.as_ref().map(|snapshot| {
            response_address_policy(
                snapshot.policy.address_family,
                snapshot
                    .fake_ip
                    .as_ref()
                    .is_some_and(|allocator| !allocator.is_excluded(&question.domain)),
            )
        });
        if address_policy.is_some_and(|policy| {
            (question.query_type == message::TYPE_A && !policy.allow_ipv4)
                || (question.query_type == message::TYPE_AAAA && !policy.allow_ipv6)
        }) {
            return DnsWireResponse::addresses(
                query,
                &[],
                message::DEFAULT_SYNTHETIC_TTL_SECONDS,
                memory.as_ref(),
            );
        }
        if let Some(host_ips) = snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.lookup_host(&question.domain))
            .or_else(|| hosts.lookup(&question.domain))
        {
            let matching: Vec<IpAddress> = host_ips
                .iter()
                .copied()
                .filter(|address| {
                    matches!(
                        (question.query_type, address),
                        (message::TYPE_A, IpAddress::V4(_))
                            | (message::TYPE_AAAA, IpAddress::V6(_))
                    )
                })
                .collect();
            self.emit_observation(DnsQueryObservation {
                occurred_at_unix_ms: observation::unix_ms(),
                origin: DnsObservedOrigin::Wire,
                qname: question.domain,
                qtype,
                server_tag: Some("hosts".to_owned()),
                outcome: DnsObservedOutcome::CacheHit,
                rcode: Some("NOERROR".to_owned()),
                answers: observation::format_answers(&matching),
                ttl_secs: Some(message::DEFAULT_SYNTHETIC_TTL_SECONDS),
                latency_ms: observation::elapsed_ms(started),
                error: None,
            });
            return DnsWireResponse::addresses(
                query,
                &matching,
                message::DEFAULT_SYNTHETIC_TTL_SECONDS,
                memory.as_ref(),
            );
        }
        if let Some(rcode) = snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.dispatch_rcode(&question.domain, DnsQueryRole::Default))
        {
            let outcome = match rcode {
                zero_config::DnsRcodeConfig::NoError => DnsObservedOutcome::UpstreamAnswer,
                zero_config::DnsRcodeConfig::NxDomain => DnsObservedOutcome::NxDomain,
                zero_config::DnsRcodeConfig::Refused => DnsObservedOutcome::Error,
            };
            self.emit_observation(DnsQueryObservation {
                occurred_at_unix_ms: observation::unix_ms(),
                origin: DnsObservedOrigin::Wire,
                qname: question.domain,
                qtype,
                server_tag: Some("rcode".to_owned()),
                outcome,
                rcode: Some(rcode.as_str().to_owned()),
                answers: Vec::new(),
                ttl_secs: Some(message::DEFAULT_NEGATIVE_TTL_SECONDS),
                latency_ms: observation::elapsed_ms(started),
                error: None,
            });
            return DnsWireResponse::error(query, rcode.wire_code(), false, memory.as_ref());
        }
        if let Some(allocator) = snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.fake_ip.as_ref())
        {
            if !allocator.is_excluded(&question.domain) {
                if question.query_type == message::TYPE_A {
                    return match allocator.alloc_ipv4(&question.domain).await {
                        Ok(Some(address)) => {
                            self.emit_observation(DnsQueryObservation {
                                occurred_at_unix_ms: observation::unix_ms(),
                                origin: DnsObservedOrigin::Wire,
                                qname: question.domain,
                                qtype,
                                server_tag: Some("fake_ip".to_owned()),
                                outcome: DnsObservedOutcome::FakeIp,
                                rcode: Some("NOERROR".to_owned()),
                                answers: observation::format_answers(&[address]),
                                ttl_secs: Some(allocator.ttl_seconds()),
                                latency_ms: observation::elapsed_ms(started),
                                error: None,
                            });
                            DnsWireResponse::addresses(
                                query,
                                &[address],
                                allocator.ttl_seconds(),
                                memory.as_ref(),
                            )
                        }
                        Ok(None) => {
                            self.failure_stats.record_local_synthetic_servfail();
                            self.failure_stats.record_unique_query_failed();
                            self.emit_observation(DnsQueryObservation {
                                occurred_at_unix_ms: observation::unix_ms(),
                                origin: DnsObservedOrigin::Wire,
                                qname: question.domain,
                                qtype,
                                server_tag: Some("fake_ip".to_owned()),
                                outcome: DnsObservedOutcome::Error,
                                rcode: Some("SERVFAIL".to_owned()),
                                answers: Vec::new(),
                                ttl_secs: None,
                                latency_ms: observation::elapsed_ms(started),
                                error: Some("fake-ip pool exhausted".to_owned()),
                            });
                            DnsWireResponse::error(
                                query,
                                message::RCODE_SERVFAIL,
                                false,
                                memory.as_ref(),
                            )
                        }
                        Err(error) => {
                            self.failure_stats.record_local_synthetic_servfail();
                            self.failure_stats.record_unique_query_failed();
                            tracing::error!(
                                %error,
                                domain = %question.domain,
                                "failed to persist Fake-IP mapping; returning SERVFAIL"
                            );
                            self.emit_observation(DnsQueryObservation {
                                occurred_at_unix_ms: observation::unix_ms(),
                                origin: DnsObservedOrigin::Wire,
                                qname: question.domain,
                                qtype,
                                server_tag: Some("fake_ip".to_owned()),
                                outcome: DnsObservedOutcome::Error,
                                rcode: Some("SERVFAIL".to_owned()),
                                answers: Vec::new(),
                                ttl_secs: None,
                                latency_ms: observation::elapsed_ms(started),
                                error: Some(error.to_string()),
                            });
                            DnsWireResponse::error(
                                query,
                                message::RCODE_SERVFAIL,
                                false,
                                memory.as_ref(),
                            )
                        }
                    };
                }
                if question.query_type == message::TYPE_AAAA {
                    if !allocator.ipv6_enabled() {
                        self.emit_observation(DnsQueryObservation {
                            occurred_at_unix_ms: observation::unix_ms(),
                            origin: DnsObservedOrigin::Wire,
                            qname: question.domain,
                            qtype,
                            server_tag: Some("fake_ip".to_owned()),
                            outcome: DnsObservedOutcome::FakeIp,
                            rcode: Some("NOERROR".to_owned()),
                            answers: Vec::new(),
                            ttl_secs: Some(allocator.ttl_seconds()),
                            latency_ms: observation::elapsed_ms(started),
                            error: None,
                        });
                        return DnsWireResponse::addresses(
                            query,
                            &[],
                            allocator.ttl_seconds(),
                            memory.as_ref(),
                        );
                    }
                    return match allocator.alloc_ipv6(&question.domain).await {
                        Ok(Some(address)) => {
                            self.emit_observation(DnsQueryObservation {
                                occurred_at_unix_ms: observation::unix_ms(),
                                origin: DnsObservedOrigin::Wire,
                                qname: question.domain,
                                qtype,
                                server_tag: Some("fake_ip".to_owned()),
                                outcome: DnsObservedOutcome::FakeIp,
                                rcode: Some("NOERROR".to_owned()),
                                answers: observation::format_answers(&[address]),
                                ttl_secs: Some(allocator.ttl_seconds()),
                                latency_ms: observation::elapsed_ms(started),
                                error: None,
                            });
                            DnsWireResponse::addresses(
                                query,
                                &[address],
                                allocator.ttl_seconds(),
                                memory.as_ref(),
                            )
                        }
                        Ok(None) => {
                            self.failure_stats.record_local_synthetic_servfail();
                            self.failure_stats.record_unique_query_failed();
                            self.emit_observation(DnsQueryObservation {
                                occurred_at_unix_ms: observation::unix_ms(),
                                origin: DnsObservedOrigin::Wire,
                                qname: question.domain,
                                qtype,
                                server_tag: Some("fake_ip".to_owned()),
                                outcome: DnsObservedOutcome::Error,
                                rcode: Some("SERVFAIL".to_owned()),
                                answers: Vec::new(),
                                ttl_secs: None,
                                latency_ms: observation::elapsed_ms(started),
                                error: Some("fake-ip ipv6 pool exhausted".to_owned()),
                            });
                            DnsWireResponse::error(
                                query,
                                message::RCODE_SERVFAIL,
                                false,
                                memory.as_ref(),
                            )
                        }
                        Err(error) => {
                            self.failure_stats.record_local_synthetic_servfail();
                            self.failure_stats.record_unique_query_failed();
                            tracing::error!(
                                %error,
                                domain = %question.domain,
                                "failed to persist IPv6 Fake-IP mapping; returning SERVFAIL"
                            );
                            self.emit_observation(DnsQueryObservation {
                                occurred_at_unix_ms: observation::unix_ms(),
                                origin: DnsObservedOrigin::Wire,
                                qname: question.domain,
                                qtype,
                                server_tag: Some("fake_ip".to_owned()),
                                outcome: DnsObservedOutcome::Error,
                                rcode: Some("SERVFAIL".to_owned()),
                                answers: Vec::new(),
                                ttl_secs: None,
                                latency_ms: observation::elapsed_ms(started),
                                error: Some(error.to_string()),
                            });
                            DnsWireResponse::error(
                                query,
                                message::RCODE_SERVFAIL,
                                false,
                                memory.as_ref(),
                            )
                        }
                    };
                }
            }
        }

        if let Some(cache) = snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.cache.as_ref())
            .cloned()
        {
            if let Some(cached) = cache
                .get_response_with_memory(
                    snapshot
                        .as_ref()
                        .expect("configured cache")
                        .query_scope(DnsQueryRole::Default),
                    &question.domain,
                    question.query_type,
                    query,
                    memory.as_ref(),
                )
                .await?
            {
                let parsed = message::parse_response(query, &cached).ok();
                self.emit_observation(DnsQueryObservation {
                    occurred_at_unix_ms: observation::unix_ms(),
                    origin: DnsObservedOrigin::Wire,
                    qname: question.domain,
                    qtype,
                    server_tag: Some("cache".to_owned()),
                    outcome: DnsObservedOutcome::CacheHit,
                    rcode: parsed
                        .as_ref()
                        .map(|p| observation::rcode_name(p.response_code))
                        .or_else(|| Some("NOERROR".to_owned())),
                    answers: parsed
                        .as_ref()
                        .map(|p| observation::format_answers(&p.addresses))
                        .unwrap_or_default(),
                    ttl_secs: parsed.and_then(|p| p.min_ttl_seconds),
                    latency_ms: observation::elapsed_ms(started),
                    error: None,
                });
                return Ok(cached);
            }
        }

        let result = match snapshot.as_ref() {
            Some(snapshot) => {
                let coordinator = snapshot.wire_query_coordinator.clone();
                let query = DnsWireResponse::copy(query, memory.as_ref())?;
                let key = QueryKey::new(
                    &question.domain,
                    question.query_type,
                    snapshot.query_scope(DnsQueryRole::Default),
                )
                .with_owned_wire_query(query.clone());
                let query_id = [query[0], query[1]];
                let domain = question.domain.clone();
                let snapshot = snapshot.clone();
                let address_policy = address_policy.expect("configured DNS has an address policy");
                let worker_memory = memory.clone();
                coordinator
                    .resolve(key, async move {
                        exchange_snapshot(
                            &query,
                            &domain,
                            question.query_type,
                            DnsQueryRole::Default,
                            &snapshot,
                        )
                        .await
                        .and_then(|exchange| {
                            exchange.response.apply_policy(
                                &query,
                                address_policy,
                                worker_memory.as_ref(),
                            )
                        })
                    })
                    .await
                    .and_then(|response| response.with_id(query_id, memory.as_ref()))
            }
            None if matches!(question.query_type, message::TYPE_A | message::TYPE_AAAA) => self
                .resolve_system_type_coordinated(
                    &question.domain,
                    question.query_type,
                    DnsQueryRole::Default,
                    config_generation,
                )
                .await
                .and_then(|addresses| {
                    DnsWireResponse::addresses(
                        query,
                        &addresses,
                        message::DEFAULT_NEGATIVE_TTL_SECONDS,
                        memory.as_ref(),
                    )
                })
                .or_else(|error| {
                    if error.kind() == io::ErrorKind::NotFound {
                        DnsWireResponse::error(
                            query,
                            message::RCODE_NXDOMAIN,
                            false,
                            memory.as_ref(),
                        )
                    } else {
                        Err(error)
                    }
                }),
            None => DnsWireResponse::error(query, message::RCODE_NOTIMP, false, memory.as_ref()),
        };
        match result.and_then(|mut response| {
            if let Some(cache) = snapshot
                .as_ref()
                .and_then(|snapshot| snapshot.cache.as_ref())
            {
                response = cache.cap_wire_response_ttls(response, memory.as_ref())?;
            }
            let parsed = message::parse_response(query, &response)?;
            Ok((response, parsed))
        }) {
            Ok((response, parsed)) => {
                let topology_is_current = snapshot.as_ref().is_none_or(ResolveSnapshot::is_current);
                if !topology_is_current {
                    tracing::debug!(
                        domain = %question.domain,
                        query_type = question.query_type,
                        query_egress_generation = snapshot
                            .as_ref()
                            .map(|snapshot| snapshot.egress_generation),
                        current_egress_generation = self.egress_interface.generation(),
                        "discarding DNS wire-cache side effects from an obsolete egress generation"
                    );
                }
                if topology_is_current {
                    if let Some(ttl_seconds) = parsed.min_ttl_seconds {
                        if let Some(reverse_mapping) = snapshot
                            .as_ref()
                            .and_then(|snapshot| snapshot.reverse_mapping.as_ref())
                        {
                            reverse_mapping
                                .record_if(&question.domain, &parsed.addresses, ttl_seconds, || {
                                    snapshot.as_ref().is_some_and(ResolveSnapshot::is_current)
                                })
                                .await;
                        }
                        if let Some(cache) = snapshot
                            .as_ref()
                            .and_then(|snapshot| snapshot.cache.as_ref())
                        {
                            let snapshot_ref = snapshot.as_ref().expect("configured cache");
                            let primary_tag = snapshot_ref
                                .selected_server_tag(&question.domain, DnsQueryRole::Default);
                            cache
                                .put_response(
                                    snapshot_ref.query_scope(DnsQueryRole::Default),
                                    &question.domain,
                                    question.query_type,
                                    DnsWireCacheValue {
                                        addresses: parsed.addresses.clone(),
                                        origin: snapshot_ref.origin_for_tag(&primary_tag, false),
                                        query: DnsWireResponse::copy(query, memory.as_ref())?,
                                        response: response.clone(),
                                        ttl_seconds,
                                    },
                                )
                                .await;
                        }
                    }
                }
                let server_tag = snapshot
                    .as_ref()
                    .map(|s| s.selected_server_tag(&question.domain, DnsQueryRole::Default));
                let outcome = match parsed.response_code {
                    message::RCODE_NOERROR => DnsObservedOutcome::UpstreamAnswer,
                    message::RCODE_NXDOMAIN => DnsObservedOutcome::NxDomain,
                    _ => DnsObservedOutcome::Error,
                };
                self.emit_observation(DnsQueryObservation {
                    occurred_at_unix_ms: observation::unix_ms(),
                    origin: DnsObservedOrigin::Wire,
                    qname: question.domain,
                    qtype,
                    server_tag,
                    outcome,
                    rcode: Some(observation::rcode_name(parsed.response_code)),
                    answers: observation::format_answers(&parsed.addresses),
                    ttl_secs: parsed.min_ttl_seconds,
                    latency_ms: observation::elapsed_ms(started),
                    error: None,
                });
                Ok(response)
            }
            Err(error) => {
                let category = observation::classify_failure_category(&error);
                if lookup_trace::extract_exchange_failure(&error).is_none() {
                    self.failure_stats.record_attempt_failure(category);
                    self.failure_stats.record_unique_query_failed();
                }
                if category != DnsFailureCategory::UpstreamServfail {
                    self.failure_stats.record_local_synthetic_servfail();
                }
                let server_tag = snapshot
                    .as_ref()
                    .map(|s| s.selected_server_tag(&question.domain, DnsQueryRole::Default));
                tracing::warn!(
                    %error,
                    domain = %question.domain,
                    failure_category = category.as_str(),
                    "DNS query failed; returning SERVFAIL"
                );
                self.emit_observation(DnsQueryObservation {
                    occurred_at_unix_ms: observation::unix_ms(),
                    origin: DnsObservedOrigin::Wire,
                    qname: question.domain,
                    qtype,
                    server_tag,
                    outcome: DnsObservedOutcome::Error,
                    rcode: Some("SERVFAIL".to_owned()),
                    answers: Vec::new(),
                    ttl_secs: None,
                    latency_ms: observation::elapsed_ms(started),
                    error: Some(error.to_string()),
                });
                DnsWireResponse::error(query, message::RCODE_SERVFAIL, false, memory.as_ref())
            }
        }
    }
}

fn response_address_policy(
    policy: DnsAddressFamilyPolicy,
    suppress_real_addresses: bool,
) -> message::ResponseAddressPolicy {
    message::ResponseAddressPolicy {
        allow_ipv4: !matches!(policy, DnsAddressFamilyPolicy::Ipv6Only),
        allow_ipv6: !matches!(policy, DnsAddressFamilyPolicy::Ipv4Only),
        suppress_real_addresses,
    }
}

impl DnsResolver for DnsSystem {
    type Error = io::Error;

    async fn resolve(&self, domain: &str) -> Result<Vec<IpAddress>, Self::Error> {
        let started = std::time::Instant::now();
        self.query_coordinator.ensure_local_open()?;
        let (snapshot, hosts, config_generation) = self.snapshot_with_hosts_and_generation();
        let snapshot = match snapshot {
            Some(s) => s,
            None => {
                if let Ok(normalized) = message::normalize_domain(domain) {
                    if !localhost::is_localhost(&normalized) {
                        if let Some(result) = hosts.resolve_addresses(
                            &normalized,
                            None,
                            DnsAddressFamilyPolicy::default(),
                            AddressFamily::Auto,
                        ) {
                            self.emit_observation(observation::from_address_result(
                                DnsObservedOrigin::Internal,
                                normalized,
                                "A/AAAA".to_owned(),
                                Some("hosts".to_owned()),
                                started,
                                &result,
                            ));
                            return result;
                        }
                    }
                }
                let result = self
                    .resolve_system_coordinated(domain, DnsQueryRole::Default, config_generation)
                    .await;
                self.emit_observation(observation::from_address_result(
                    DnsObservedOrigin::Internal,
                    domain.to_owned(),
                    "A/AAAA".to_owned(),
                    None,
                    started,
                    &result,
                ));
                return result;
            }
        };

        let domain = message::normalize_domain(domain)?;
        if localhost::is_localhost(&domain) {
            let result = resolve_snapshot(&domain, DnsQueryRole::Default, snapshot).await;
            self.emit_observation(observation::from_address_result(
                DnsObservedOrigin::Internal,
                domain,
                "A/AAAA".to_owned(),
                Some("localhost".to_owned()),
                started,
                &result,
            ));
            return result;
        }
        if let Some(result) = snapshot.resolve_host_addresses(&domain, None) {
            self.emit_observation(observation::from_address_result(
                DnsObservedOrigin::Internal,
                domain,
                "A/AAAA".to_owned(),
                Some("hosts".to_owned()),
                started,
                &result,
            ));
            return result;
        }
        if let Some(rcode) = snapshot.dispatch_rcode(&domain, DnsQueryRole::Default) {
            let result = rcode_to_address_result(&domain, rcode);
            self.emit_observation(observation::from_address_result(
                DnsObservedOrigin::Internal,
                domain,
                "A/AAAA".to_owned(),
                Some("rcode".to_owned()),
                started,
                &result,
            ));
            return result;
        }

        // Fake IP path: return synthetic IP instead of real resolution.
        if let Some(alloc) = &snapshot.fake_ip {
            if !alloc.is_excluded(&domain) {
                let result =
                    allocate_fake_addresses(alloc, &domain, snapshot.policy.address_family).await;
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
                    qname: domain,
                    qtype: "A/AAAA".to_owned(),
                    server_tag: Some("fake_ip".to_owned()),
                    outcome,
                    rcode,
                    answers,
                    ttl_secs: Some(alloc.ttl_seconds()),
                    latency_ms: observation::elapsed_ms(started),
                    error,
                });
                return result;
            }
        }

        let server_tag = Some(snapshot.selected_server_tag(&domain, DnsQueryRole::Default));
        let result = resolve_snapshot(&domain, DnsQueryRole::Default, snapshot).await;
        self.emit_observation(observation::from_address_result(
            DnsObservedOrigin::Internal,
            domain,
            "A/AAAA".to_owned(),
            server_tag,
            started,
            &result,
        ));
        result
    }
}

impl ResolveSnapshot {
    fn lookup_host(&self, domain: &str) -> Option<&[IpAddress]> {
        self.hosts.lookup(domain)
    }

    fn resolve_host_addresses(
        &self,
        domain: &str,
        query_type: Option<u16>,
    ) -> Option<io::Result<Vec<IpAddress>>> {
        self.hosts
            .resolve_addresses(domain, query_type, self.policy.address_family, self.family)
    }

    fn dispatch_rcode(
        &self,
        domain: &str,
        role: DnsQueryRole,
    ) -> Option<zero_config::DnsRcodeConfig> {
        let uses_dispatcher = match role {
            DnsQueryRole::Default => true,
            DnsQueryRole::Direct => self.policy.direct_server.is_none(),
            DnsQueryRole::Node | DnsQueryRole::Bootstrap => self.policy.node_server.is_none(),
        };
        if !uses_dispatcher {
            return None;
        }
        match self.dispatcher.select_action(domain) {
            DnsDispatchAction::Rcode(rcode) => Some(rcode),
            DnsDispatchAction::Server(_) => None,
        }
    }

    fn selected_server_tag(&self, domain: &str, role: DnsQueryRole) -> String {
        match role {
            DnsQueryRole::Default => self.dispatcher.select(domain).to_owned(),
            DnsQueryRole::Direct => self
                .policy
                .direct_server
                .as_deref()
                .unwrap_or_else(|| self.dispatcher.select(domain))
                .to_owned(),
            DnsQueryRole::Node | DnsQueryRole::Bootstrap => self
                .policy
                .node_server
                .as_deref()
                .unwrap_or_else(|| self.dispatcher.select(domain))
                .to_owned(),
        }
    }

    pub(crate) fn origin_for_tag(&self, tag: &str, fallback_used: bool) -> CacheOrigin {
        let outbound = self
            .servers
            .get(tag)
            .map(|server| server.detour.as_deref().unwrap_or("direct").to_owned());
        CacheOrigin {
            server_tag: Some(tag.to_owned()),
            outbound,
            fallback_used,
        }
    }
}

fn rcode_to_address_result(
    domain: &str,
    rcode: zero_config::DnsRcodeConfig,
) -> io::Result<Vec<IpAddress>> {
    match rcode {
        zero_config::DnsRcodeConfig::NoError => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("DNS dispatch rule returned empty NOERROR for `{domain}`"),
        )),
        zero_config::DnsRcodeConfig::NxDomain => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("DNS dispatch rule returned NXDOMAIN for `{domain}`"),
        )),
        zero_config::DnsRcodeConfig::Refused => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("DNS dispatch rule returned REFUSED for `{domain}`"),
        )),
    }
}

async fn allocate_fake_addresses(
    allocator: &FakeIpAllocator,
    domain: &str,
    policy: DnsAddressFamilyPolicy,
) -> io::Result<Vec<IpAddress>> {
    match policy {
        DnsAddressFamilyPolicy::Ipv4Only => allocator
            .alloc_ipv4(domain)
            .await?
            .map(|address| vec![address])
            .ok_or_else(|| fake_ip_exhausted("IPv4")),
        DnsAddressFamilyPolicy::Ipv6Only => {
            if !allocator.ipv6_enabled() {
                return Ok(Vec::new());
            }
            allocator
                .alloc_ipv6(domain)
                .await?
                .map(|address| vec![address])
                .ok_or_else(|| fake_ip_exhausted("IPv6"))
        }
        DnsAddressFamilyPolicy::PreferIpv4 | DnsAddressFamilyPolicy::PreferIpv6 => {
            let (ipv4, ipv6) =
                tokio::join!(allocator.alloc_ipv4(domain), allocator.alloc_ipv6(domain),);
            let ipv4 = ipv4?;
            let ipv6 = ipv6?;
            if ipv4.is_none() && (allocator.ipv6_enabled() && ipv6.is_none()) {
                return Err(fake_ip_exhausted("IPv4 and IPv6"));
            }
            if ipv4.is_none() && !allocator.ipv6_enabled() {
                return Err(fake_ip_exhausted("IPv4"));
            }
            let mut addresses = Vec::with_capacity(2);
            let ordered = if policy == DnsAddressFamilyPolicy::PreferIpv4 {
                [ipv4, ipv6]
            } else {
                [ipv6, ipv4]
            };
            addresses.extend(ordered.into_iter().flatten());
            Ok(addresses)
        }
    }
}

fn fake_ip_exhausted(family: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        format!("Fake-IP {family} pool is exhausted by live or retired addresses"),
    )
}

async fn resolve_snapshot(
    domain: &str,
    role: DnsQueryRole,
    snapshot: ResolveSnapshot,
) -> io::Result<Vec<IpAddress>> {
    match snapshot.policy.address_family {
        DnsAddressFamilyPolicy::Ipv4Only => {
            resolve_snapshot_type(domain, message::TYPE_A, role, snapshot).await
        }
        DnsAddressFamilyPolicy::Ipv6Only => {
            resolve_snapshot_type(domain, message::TYPE_AAAA, role, snapshot).await
        }
        DnsAddressFamilyPolicy::PreferIpv4 => {
            let (ipv4, ipv6) = tokio::join!(
                resolve_snapshot_type(domain, message::TYPE_A, role, snapshot.clone()),
                resolve_snapshot_type(domain, message::TYPE_AAAA, role, snapshot),
            );
            combine_address_families(ipv4, ipv6)
        }
        DnsAddressFamilyPolicy::PreferIpv6 => {
            let (ipv4, ipv6) = tokio::join!(
                resolve_snapshot_type(domain, message::TYPE_A, role, snapshot.clone()),
                resolve_snapshot_type(domain, message::TYPE_AAAA, role, snapshot),
            );
            combine_address_families(ipv6, ipv4)
        }
    }
}

fn combine_address_families(
    ipv4: io::Result<Vec<IpAddress>>,
    ipv6: io::Result<Vec<IpAddress>>,
) -> io::Result<Vec<IpAddress>> {
    let mut addresses = Vec::new();
    let mut first_error = None;
    for result in [ipv4, ipv6] {
        match result {
            Ok(mut resolved) => addresses.append(&mut resolved),
            Err(error) if first_error.is_none() => first_error = Some(error),
            Err(_) => {}
        }
    }
    if addresses.is_empty() {
        if let Some(error) = first_error {
            return Err(error);
        }
    }
    Ok(addresses)
}

async fn resolve_snapshot_type(
    domain: &str,
    query_type: u16,
    role: DnsQueryRole,
    snapshot: ResolveSnapshot,
) -> io::Result<Vec<IpAddress>> {
    snapshot.query_coordinator.ensure_local_open()?;
    if localhost::is_localhost(domain) {
        return family::filter_addresses(
            domain,
            localhost::address_records(query_type),
            snapshot.family,
        );
    }
    if let Some(result) = snapshot.resolve_host_addresses(domain, Some(query_type)) {
        return result;
    }
    if let Some(rcode) = snapshot.dispatch_rcode(domain, role) {
        return rcode_to_address_result(domain, rcode);
    }
    // 1. Check cache.
    if let Some(ref cache) = snapshot.cache {
        if let Some(ips) = cache
            .get(snapshot.query_scope(role), domain, query_type)
            .await
        {
            return Ok(ips);
        }
    }

    let coordinator = snapshot.query_coordinator.clone();
    let failure_stats = snapshot.failure_stats.clone();
    let key = QueryKey::new(domain, query_type, snapshot.query_scope(role));
    let domain = domain.to_owned();
    let work: zero_platform_tokio::contract::BoxFuture<'_, io::Result<ResolvedRecordSet>> =
        Box::pin(coordinator.resolve(key, async move {
            resolve_snapshot_type_uncached(&domain, query_type, role, snapshot).await
        }));
    let result = work.await;
    if let Err(error) = &result {
        if lookup_trace::extract_exchange_failure(error).is_none()
            && error.kind() == io::ErrorKind::WouldBlock
        {
            failure_stats.record_attempt_failure(DnsFailureCategory::BudgetRejected);
            failure_stats.record_unique_query_failed();
        }
    }
    result.map(|resolved| resolved.addresses)
}

async fn resolve_snapshot_type_uncached(
    domain: &str,
    query_type: u16,
    role: DnsQueryRole,
    snapshot: ResolveSnapshot,
) -> io::Result<ResolvedRecordSet> {
    // 2. Dispatch to the selected backend, then walk the explicit fallback
    // chain on transport failure, timeout, malformed data, or retryable RCODE.
    let memory = snapshot_wire_memory(&snapshot)?;
    let query = DnsWireResponse::query_with_ecs(
        domain,
        query_type,
        snapshot.policy.client_subnet,
        memory.as_ref(),
    )?;
    let exchange = exchange_snapshot(&query, domain, query_type, role, &snapshot).await?;
    let ExchangeSuccess {
        mut parsed,
        origin,
        attempts,
        ..
    } = exchange;
    let parsed_result = (|| {
        if parsed.response_code == message::RCODE_NOERROR {
            parsed.addresses = family::filter_addresses(domain, parsed.addresses, snapshot.family)?;
        }
        match parsed.response_code {
            message::RCODE_NOERROR if parsed.addresses.is_empty() => Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "DNS name `{domain}` has no {} records",
                    if query_type == message::TYPE_A {
                        "A"
                    } else {
                        "AAAA"
                    }
                ),
            )),
            message::RCODE_NOERROR => Ok(backends::ResolvedAddresses {
                addresses: parsed.addresses,
                ttl_seconds: parsed
                    .min_ttl_seconds
                    .unwrap_or(message::DEFAULT_NEGATIVE_TTL_SECONDS),
            }),
            message::RCODE_NXDOMAIN => Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("DNS name `{domain}` does not exist"),
            )),
            code => Err(io::Error::other(format!(
                "DNS server returned response code {code} for `{domain}`"
            ))),
        }
    })();

    let resolved = match parsed_result {
        Ok(resolved) => resolved,
        Err(error) => return Err(DnsExchangeFailure::wrap(error, origin, attempts)),
    };

    // 3. Cache on success using the upstream record TTL.
    let topology_is_current = snapshot.is_current();
    if !topology_is_current {
        tracing::debug!(
            domain,
            role = role.as_str(),
            query_type,
            query_egress_generation = snapshot.egress_generation,
            current_egress_generation = snapshot.egress_interface.generation(),
            "discarding DNS cache side effects from an obsolete egress generation"
        );
    }
    if topology_is_current && role == DnsQueryRole::Default {
        if let Some(reverse_mapping) = &snapshot.reverse_mapping {
            reverse_mapping
                .record_if(domain, &resolved.addresses, resolved.ttl_seconds, || {
                    snapshot.is_current()
                })
                .await;
        }
    }
    if topology_is_current {
        if let Some(cache) = &snapshot.cache {
            cache
                .put_with_origin(
                    snapshot.query_scope(role),
                    domain,
                    query_type,
                    resolved.addresses.clone(),
                    origin.clone(),
                    resolved.ttl_seconds,
                )
                .await;
        }
    }

    Ok(ResolvedRecordSet {
        addresses: resolved.addresses,
        origin,
        attempts,
    })
}

struct ExchangeSuccess {
    response: DnsWireResponse,
    parsed: message::ParsedDnsResponse,
    origin: CacheOrigin,
    attempts: Arc<[DnsQueryAttempt]>,
}

async fn exchange_snapshot(
    query: &[u8],
    domain: &str,
    query_type: u16,
    role: DnsQueryRole,
    snapshot: &ResolveSnapshot,
) -> io::Result<ExchangeSuccess> {
    let select_from_dispatcher = || {
        let decision = snapshot.dispatcher.select_action_trace(domain);
        let server = match decision.action {
            DnsDispatchAction::Server(server) => server,
            DnsDispatchAction::Rcode(_) => "rcode",
        };
        // Explicit `dispatch[i]` rules stay isolated from global `fallback_servers`
        // so split-DNS / intranet rules never leak to unrelated public fallbacks.
        let fallbacks = if decision.matched_dispatch_index.is_some() {
            &[][..]
        } else {
            snapshot.policy.fallback_servers.as_slice()
        };
        (server, fallbacks)
    };
    let (selected, fallbacks) = match role {
        DnsQueryRole::Default => select_from_dispatcher(),
        DnsQueryRole::Direct => match snapshot.policy.direct_server.as_deref() {
            Some(server) => (server, snapshot.policy.direct_fallback_servers.as_slice()),
            None => select_from_dispatcher(),
        },
        DnsQueryRole::Node | DnsQueryRole::Bootstrap => {
            match snapshot.policy.node_server.as_deref() {
                Some(server) => (server, snapshot.policy.node_fallback_servers.as_slice()),
                None => select_from_dispatcher(),
            }
        }
    };
    let mut tags = Vec::with_capacity(1 + fallbacks.len());
    tags.push(selected);
    for fallback in fallbacks {
        if !tags.contains(&fallback.as_str()) {
            tags.push(fallback);
        }
    }

    let mut last_error = None;
    let mut had_failure = false;
    let mut last_origin = snapshot.origin_for_tag(selected, false);
    let mut flight_attempts = Vec::with_capacity(tags.len());
    for (index, tag) in tags.iter().copied().enumerate() {
        let fallback_used = index > 0;
        let server = snapshot.servers.get(tag).ok_or_else(|| {
            DnsExchangeFailure::wrap(
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("DNS policy selected undefined backend `{tag}`"),
                ),
                CacheOrigin {
                    server_tag: Some(tag.to_owned()),
                    outbound: None,
                    fallback_used,
                },
                Arc::from(flight_attempts.clone()),
            )
        })?;
        let origin = CacheOrigin {
            server_tag: Some(tag.to_owned()),
            outbound: Some(server.detour.as_deref().unwrap_or("direct").to_owned()),
            fallback_used,
        };
        last_origin = origin.clone();
        let next = tags
            .get(index + 1)
            .and_then(|next| snapshot.servers.get(*next))
            .map(|server| server.backend.as_ref());
        let (attempt, permits_fallback, recovered_after_failure) =
            owned_root::exchange_backend_attempt(
                tag,
                server,
                query,
                snapshot,
                next,
                snapshot.policy.timeout_ms_for(tag),
            )
            .await;
        if recovered_after_failure {
            had_failure = true;
        }
        match attempt.and_then(|response| {
            let parsed = message::parse_response(query, &response)?;
            if let Some(address) = parsed.addresses.iter().find(|address| {
                let address = ip_address_to_std(**address);
                snapshot
                    .policy
                    .reject_address_cidrs
                    .iter()
                    .any(|cidr| cidr.contains(&address))
            }) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "DNS backend `{tag}` returned rejected address {}",
                        format_ip_address(address)
                    ),
                ));
            }
            if matches!(
                parsed.response_code,
                message::RCODE_NOERROR | message::RCODE_NXDOMAIN
            ) {
                Ok((response, parsed))
            } else {
                let message = format!(
                    "DNS backend `{tag}` returned retryable response code {}",
                    parsed.response_code
                );
                let response = if parsed.response_code == message::RCODE_SERVFAIL {
                    io::Error::other(observation::UpstreamServfailError::new(message))
                } else {
                    io::Error::other(message)
                };
                Err(io::Error::other(
                    zero_platform_tokio::contract::network::UpstreamRejection::new(response),
                ))
            }
        }) {
            Ok((response, parsed)) => {
                let record =
                    record_query_attempt(snapshot, domain, role, query_type, tag, server, None);
                flight_attempts.push(record);
                if had_failure {
                    snapshot.failure_stats.record_unique_query_recovered();
                }
                return Ok(ExchangeSuccess {
                    response,
                    parsed,
                    origin,
                    attempts: Arc::from(flight_attempts),
                });
            }
            Err(error) => {
                had_failure = true;
                let category = observation::classify_failure_category(&error);
                snapshot.failure_stats.record_attempt_failure(category);
                tracing::warn!(
                    %error,
                    %domain,
                    role = role.as_str(),
                    backend = %tag,
                    failure_category = category.as_str(),
                    "DNS backend attempt failed"
                );
                let record = record_query_attempt(
                    snapshot,
                    domain,
                    role,
                    query_type,
                    tag,
                    server,
                    Some(error.to_string()),
                );
                flight_attempts.push(record);
                if !permits_fallback {
                    snapshot.failure_stats.record_unique_query_failed();
                    return Err(DnsExchangeFailure::wrap(
                        error,
                        origin,
                        Arc::from(flight_attempts),
                    ));
                }
                last_error = Some(error);
            }
        }
    }
    let error = last_error.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "DNS policy has no backend")
    });
    snapshot.failure_stats.record_unique_query_failed();
    Err(DnsExchangeFailure::wrap(
        error,
        last_origin,
        Arc::from(flight_attempts),
    ))
}

fn record_query_attempt(
    snapshot: &ResolveSnapshot,
    domain: &str,
    role: DnsQueryRole,
    query_type: u16,
    server_tag: &str,
    server: &ResolverServer,
    failure_reason: Option<String>,
) -> DnsQueryAttempt {
    const QUERY_ATTEMPT_CAPACITY: usize = 256;
    let record = DnsQueryAttempt {
        domain: domain.to_owned(),
        role,
        query_type: lookup_trace::query_type_label(query_type),
        server_tag: server_tag.to_owned(),
        transport: server.backend.transport_name(),
        server_endpoints: server.backend.endpoint_labels(),
        outbound: server.detour.as_deref().unwrap_or("direct").to_owned(),
        success: failure_reason.is_none(),
        failure_reason,
    };
    let mut attempts = snapshot
        .query_attempts
        .lock()
        .expect("DNS query attempt lock poisoned");
    if attempts.len() >= QUERY_ATTEMPT_CAPACITY {
        attempts.pop_front();
    }
    attempts.push_back(record.clone());
    record
}

fn compile_standalone_dispatch(
    config: Option<&DnsConfig>,
) -> io::Result<Option<zero_router::DomainDispatcher<String>>> {
    config
        .map(|config| {
            config
                .compile_dispatch(&[], None)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
        })
        .transpose()
}

/// Format a `zero_traits::IpAddress` as a string (diagnostic display).
fn format_ip_address(ip: &IpAddress) -> String {
    match ip {
        IpAddress::V4(octets) => std::net::Ipv4Addr::from(*octets).to_string(),
        IpAddress::V6(octets) => std::net::Ipv6Addr::from(*octets).to_string(),
    }
}

fn ip_address_to_std(ip: IpAddress) -> std::net::IpAddr {
    match ip {
        IpAddress::V4(octets) => std::net::IpAddr::V4(std::net::Ipv4Addr::from(octets)),
        IpAddress::V6(octets) => std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets)),
    }
}

fn snapshot_wire_memory(snapshot: &ResolveSnapshot) -> io::Result<Option<DnsWireMemory>> {
    match snapshot
        .native_source
        .as_ref()
        .or_else(|| snapshot.query_coordinator.native_source())
    {
        Some(source) => source.wire_memory(),
        None => Ok(None),
    }
}
