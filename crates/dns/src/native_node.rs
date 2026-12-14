//! Owned Node requests share the actual resolver policy, never legacy flights.
use super::*;
use std::sync::Weak;
use zero_platform_tokio::contract::{
    context::with_deadline,
    dns::{DnsGeneration, DnsQueryContext, DnsRequest, DnsResolution, DnsService},
    BoxFuture, ChannelError, DeliveryState, Impact, Reason, Stage,
};
tokio::task_local! {
    static OPENING_DETOUR: ();
}
// Execution context only. This marker supplies no authority: the recursion
// check also requires the actual current Node query registration and Scope.
pub(crate) async fn during_detour<T>(work: impl core::future::Future<Output = T>) -> T {
    OPENING_DETOUR.scope((), work).await
}
pub(super) struct NodeQueries {
    pub(super) source: Arc<native::NativeDnsSource>,
    pub(super) coordinator: QueryCoordinator<crate::lookup_trace::ResolvedRecordSet>,
    pub(super) wire: QueryCoordinator<crate::DnsWireResponse>,
}
impl DnsSystem {
    /// Installs metadata only. The actual RuntimeHost must start its original
    /// DNS provider before this service can acquire any query socket or task.
    pub fn with_native_query_queries(mut self, source: Arc<native::NativeDnsSource>) -> Self {
        self.query_coordinator.set_native_source(source.clone());
        self.wire_query_coordinator.set_native_source(source);
        self
    }
    pub fn with_native_node_queries(mut self, source: Arc<native::NativeDnsSource>) -> Self {
        // Explicit library callers can still install one source for both
        // roles. Production supplies the independent Default source first.
        if self.query_coordinator.native_source().is_none() && self.native_source.is_none() {
            self.query_coordinator.set_native_source(source.clone());
            self.wire_query_coordinator
                .set_native_source(source.clone());
        }
        let mut coordinator =
            QueryCoordinator::with_graph_and_tasks(self.query_coordinator.shared_graph(), None);
        coordinator.set_native_source(source.clone());
        let mut wire =
            QueryCoordinator::with_graph_and_tasks(self.query_coordinator.shared_graph(), None);
        wire.set_native_source(source.clone());
        self.node_queries = Some(NodeQueries {
            wire,
            source,
            coordinator,
        });
        self
    }
    pub(super) fn use_node_source(&self, snapshot: &mut ResolveSnapshot) {
        if let Some(node) = &self.node_queries {
            snapshot.native_source = Some(node.source.clone());
            snapshot.query_coordinator = node.coordinator.clone();
            snapshot.cache = snapshot.cache.as_ref().map(DnsCache::isolated);
        }
    }
    pub fn retire_native_query_source(&self, source: &Arc<native::NativeDnsSource>) {
        if self
            .query_coordinator
            .native_source()
            .is_some_and(|actual| Arc::ptr_eq(actual, source))
        {
            self.query_coordinator.cancel_pending();
        }
        if self
            .wire_query_coordinator
            .native_source()
            .is_some_and(|actual| Arc::ptr_eq(actual, source))
        {
            self.wire_query_coordinator.cancel_pending();
        }
        if let Some(node) = &self.node_queries {
            if Arc::ptr_eq(&node.source, source) {
                node.coordinator.cancel_pending();
                node.wire.cancel_pending();
            }
        }
    }
    /// Pure wire-memory preparation for this resolver's actual installed Node
    /// provider. Deferred device setup already owns its original resolver; it
    /// must not fabricate a not-yet-built device Scope or a second executor.
    pub fn prepare_node_wire_allocation(
        &self,
        issuer: &zero_traits::packet_metadata::PacketMetadataCandidateIssuer,
    ) -> io::Result<Option<zero_platform_tokio::contract::dns::DnsWireAllocation>> {
        let node = self.node_queries.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Kernel Node wire Source is absent",
            )
        })?;
        let provider = node.source.provider()?;
        let (instance, scope) = provider.host_scope().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Kernel Node Source has no actual Scope",
            )
        })?;
        let memory = provider
            .wire_memory()
            .filter(|memory| {
                memory.matches_source(instance, &scope)
                    && node
                        .source
                        .cold_wire_memory()
                        .is_some_and(|root| memory.same_root(&root))
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Node wire allocation differs from its actual provider/Scope",
                )
            })?;
        memory.prepare_candidate_allocation(issuer)
    }
    pub fn native_node_service(self: &Arc<Self>) -> Arc<dyn DnsService> {
        Arc::new(NodeService(Arc::downgrade(self)))
    }
}
struct NodeService(Weak<DnsSystem>);
fn failure(reason: Reason) -> ChannelError {
    let mut error = ChannelError::new(Stage::Dial, reason, Impact::Session);
    error.delivery = DeliveryState::NotSubmitted;
    error
}
impl DnsService for NodeService {
    fn generation(&self) -> DnsGeneration {
        self.0
            .upgrade()
            .map(|dns| dns.generation())
            .unwrap_or(DnsGeneration::new(u64::MAX, u64::MAX))
    }
    fn resolve(
        &self,
        request: DnsRequest,
        context: DnsQueryContext,
    ) -> BoxFuture<'_, Result<DnsResolution, ChannelError>> {
        Box::pin(async move {
            let _timing = zero_platform_tokio::net_telemetry::stage(
                zero_platform_tokio::net_telemetry::Stage::Dns,
            );
            let dns = self.0.upgrade().ok_or_else(|| failure(Reason::Revoked))?;
            if request.role != DnsQueryRole::Node {
                return Err(failure(Reason::Unsupported));
            }
            let generation = dns.generation();
            if context
                .expected_generation
                .is_some_and(|expected| expected != generation)
            {
                return Err(failure(Reason::StalePlan));
            }
            let node = dns
                .node_queries
                .as_ref()
                .ok_or_else(|| failure(Reason::Unsupported))?;
            // A Node query may borrow a carrier whose peer returns a dynamic
            // hostname (for example SOCKS BND.ADDR). That peer cannot recursively
            // bootstrap through this same original Node query owner. The actual
            // Scope identity is authoritative, not a purpose string or a fake
            // SessionId. The marker applies only to detour exchange, preserving
            // ordinary ECH endpoint bootstrap in this same Node Scope as well as
            // queries from independent Default/business callers.
            if OPENING_DETOUR.try_with(|_| ()).is_ok() {
                if let Ok(caller) = OwnedDnsQueryTasks::current_witness() {
                    if node
                        .source
                        .provider()
                        .ok()
                        .and_then(|provider| provider.host_scope())
                        .is_some_and(|(_, scope)| scope.same_scope(&caller.scope_identity()))
                    {
                        return Err(failure(Reason::Unsupported).with_source(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "Node carrier requires recursive resolution in its original query Scope",
                    )));
                    }
                }
            }
            if dns.snapshot().is_none() {
                let tasks = node
                    .source
                    .tasks()
                    .map_err(|source| failure(Reason::Io).with_source(source))?;
                return tasks
                    .bootstrap(dns.resolve_native_system(
                        request,
                        context,
                        node.source.clone(),
                        node.coordinator.clone(),
                    ))
                    .await
                    .map_err(|source| failure(Reason::Io).with_source(source))?;
            }
            let mut snapshot = dns.snapshot().ok_or_else(|| failure(Reason::Unsupported))?;
            snapshot
                .ensure_query_role(DnsQueryRole::Node)
                .map_err(|source| failure(Reason::Unsupported).with_source(source))?;
            snapshot.native_source = Some(node.source.clone());
            snapshot.query_coordinator = node.coordinator.clone();
            // Native answers never borrow legacy Node proof, but both namespaces
            // share the actual configured cache's one total capacity/TTL budget.
            snapshot.cache = snapshot.cache.as_ref().map(DnsCache::isolated);
            snapshot.family = request.family;
            match request.family {
                AddressFamily::OnlyIpv4 => {
                    snapshot.policy.address_family = DnsAddressFamilyPolicy::Ipv4Only
                }
                AddressFamily::OnlyIpv6 => {
                    snapshot.policy.address_family = DnsAddressFamilyPolicy::Ipv6Only
                }
                AddressFamily::Auto => {}
            }
            let domain = message::normalize_domain(&request.name)
                .map_err(|source| failure(Reason::InvalidConfig).with_source(source))?;
            let mut network = dns.egress_interface.subscribe_generation();
            if *network.borrow() != generation.network.0 {
                return Err(failure(Reason::StalePlan));
            }
            let work = async {
                node.source
                    .tasks()?
                    .bootstrap(resolve_snapshot(&domain, DnsQueryRole::Node, snapshot))
                    .await?
            };
            let addresses = tokio::select! {biased;
                _=context.cancel.cancelled()=>return Err(failure(Reason::Cancelled)),
                _=network.changed()=>return Err(failure(Reason::StalePlan)),
                value=with_deadline(context.deadline,work)=>value.map_err(|source|failure(Reason::Timeout).with_source(source))?
                    .map_err(|source|failure(Reason::Io).with_source(source))?,
            };
            if dns.generation() != generation || context.cancel.is_cancelled() {
                return Err(failure(Reason::StalePlan));
            }
            Ok(DnsResolution {
                addresses,
                generation,
            })
        })
    }
}
