mod accepted;
mod execution;
use super::{OutboundAdapterContext, UpstreamConnectServices};
use crate::inventory::ProtocolInventory;
use crate::runtime::principal_rate_limit::PrincipalRateLimitRegistry;
pub(crate) use execution::TcpExecutionServices;
use std::sync::Arc;
use zero_dns::DnsSystem;
use zero_engine::{Engine, EngineRuntimeSnapshot};

#[derive(Clone)]
pub(crate) struct TcpRuntimeServices {
    execution: TcpExecutionServices,
    protocols: ProtocolInventory,
}
impl std::ops::Deref for TcpRuntimeServices {
    type Target = TcpExecutionServices;
    fn deref(&self) -> &Self::Target {
        &self.execution
    }
}
impl TcpRuntimeServices {
    #[cfg(feature = "managed-stream-runtime")]
    pub(crate) fn service_inventory(&self) -> ProtocolInventory {
        self.protocols.clone()
    }
    #[cfg(feature = "managed-stream-runtime")]
    pub(crate) fn service_identity(
        &self,
    ) -> Result<zero_core::component::ComponentInstanceId, zero_engine::EngineError> {
        self.protocols.allocate_resource_identity()
    }
    #[cfg(feature = "managed-stream-runtime")]
    pub(crate) fn service_original_budgets(&self) -> Arc<zero_runtime::HostOriginalBudgets> {
        self.protocols.runtime_host().original_budgets()
    }
    #[cfg(feature = "managed-stream-runtime")]
    pub(crate) fn service_node(
        &self,
        tag: &str,
    ) -> Result<crate::inventory::service::ServiceNode, zero_engine::EngineError> {
        let components = self.execution.components.as_ref().map_err(|source| {
            std::io::Error::other(crate::component::instance::retained(source.clone()))
        })?;
        let id = self
            .execution
            .snapshot
            .plan()
            .target_id(tag)
            .ok_or_else(|| std::io::Error::other("missing configured active Stream donor"))?;
        let (resolved, _) = self
            .execution
            .engine
            .resolve_target_id_in_snapshot(&self.execution.snapshot, id)
            .ok_or_else(|| std::io::Error::other("active Stream donor is unavailable"))?;
        let plan = self
            .protocols
            .prepare_service_stream(
                OutboundAdapterContext::new(self.execution.config()),
                &resolved,
                components,
            )
            .map_err(|failure| failure.error)?;
        match plan {
            Some(crate::inventory::service::ServicePlan::Single(node))
                if node.endpoint.is_some()
                    && components.has_stream_loan_provider(node.slot.role_id()) =>
            {
                Ok(node)
            }
            _ => Err(std::io::Error::other(
                "active ingress requires its actual canonical Stream loan provider",
            )
            .into()),
        }
    }

    #[cfg(feature = "managed-stream-runtime")]
    pub(crate) fn service_task_budget(
        &self,
    ) -> Arc<zero_platform_tokio::contract::scope::TaskRegistrationBudget> {
        self.protocols
            .runtime_host()
            .original_budgets()
            .component_tasks
            .clone()
    }

    #[cfg(any(test, feature = "managed-datagram-runtime"))]
    pub(crate) fn with_datagram_returns(
        mut self,
        returns: Arc<crate::component::datagram_retirement::DatagramReturns>,
    ) -> Self {
        self.execution.datagram_returns = Some(returns);
        self
    }
    pub(crate) fn with_inbound_instance(
        mut self,
        identity: zero_core::component::ComponentInstanceId,
    ) -> Self {
        if let Some(ingress) = &mut self.execution.ingress {
            ingress.role = zero_core::component::RoleInstanceId {
                component: identity.component,
                generation: identity.generation,
                role: zero_core::component::RoleId::Inbound(zero_core::component::InboundId(
                    identity.component.0,
                )),
            };
        }
        self
    }
    #[cfg(feature = "udp-runtime")]
    pub(crate) fn with_io_observer(
        mut self,
        observer: Option<Arc<dyn zero_traits::IoObserver>>,
    ) -> Self {
        self.execution.upstream = self.execution.upstream.clone().with_observer(observer);
        self
    }

    pub(crate) fn execution(&self) -> TcpExecutionServices {
        self.execution.clone()
    }
    pub(crate) fn new(
        engine: Engine,
        snapshot: Arc<EngineRuntimeSnapshot>,
        resolver: Arc<DnsSystem>,
        protocols: ProtocolInventory,
        egress_interface: zero_platform_tokio::EgressInterfaceControl,
        principal_rate_limits: PrincipalRateLimitRegistry,
        retired_datagrams: Arc<crate::component::datagram_retirement::RetiredDatagrams>,
    ) -> Self {
        let components = protocols
            .current_components(snapshot.resource_config())
            .map(Ok)
            .unwrap_or_else(|| protocols.prepare_components(snapshot.resource_config().clone()));
        Self::from_prepared(
            engine,
            (snapshot, components),
            resolver,
            protocols,
            egress_interface,
            principal_rate_limits,
            retired_datagrams,
        )
    }
    /// Same host's already retained snapshot/plan pair. Never cold-decodes or
    /// reselects Engine current during a real initializing Source operation.
    pub(crate) fn from_prepared(
        engine: Engine,
        actual: (
            Arc<EngineRuntimeSnapshot>,
            Result<
                Arc<crate::component::catalog::ComponentPlan>,
                crate::component::instance::SharedError,
            >,
        ),
        resolver: Arc<DnsSystem>,
        protocols: ProtocolInventory,
        egress_interface: zero_platform_tokio::EgressInterfaceControl,
        principal_rate_limits: PrincipalRateLimitRegistry,
        retired_datagrams: Arc<crate::component::datagram_retirement::RetiredDatagrams>,
    ) -> Self {
        let (snapshot, components) = actual;
        let happy_eyeballs_delay = snapshot
            .config()
            .runtime
            .network
            .effective_happy_eyeballs_delay();
        #[cfg(not(any(test, feature = "managed-datagram-runtime")))]
        let _ = retired_datagrams;
        Self {
            execution: TcpExecutionServices {
                engine,
                configuration_publication: snapshot.configuration_publication(),
                snapshot,
                current_source: std::sync::Weak::new(),
                upstream: UpstreamConnectServices::new(
                    resolver,
                    protocols.direct_connector(),
                    egress_interface,
                    happy_eyeballs_delay,
                ),
                principal_rate_limits,
                #[cfg(any(test, feature = "managed-datagram-runtime"))]
                retired_datagrams,
                #[cfg(any(test, feature = "managed-datagram-runtime"))]
                datagram_returns: None,
                components,
                invocation: None,
                #[cfg(any(test, feature = "managed-datagram-runtime"))]
                pending_datagram: None,
                ingress: None,
            },
            protocols,
        }
    }

    pub(crate) fn with_current_service_source(
        mut self,
        source: std::sync::Weak<crate::runtime::current_services::CurrentServiceSource>,
    ) -> Self {
        #[cfg(feature = "tls-ech-runtime")]
        if let Some(actual) = source.upgrade() {
            self.execution.upstream = self
                .execution
                .upstream
                .clone()
                .with_original_ech_owner(actual.ech_owner.clone());
        }
        self.execution.current_source = source;
        self
    }

    pub(crate) fn with_current_snapshot(&self) -> Self {
        let mut services = self.clone();
        if !services.execution.configuration_publication.is_committed() {
            // The accepted Source is Ready under its exact target snapshot;
            // Engine still publishes the old domain until final commit. Keep
            // the target's frozen options rather than initializing its request
            // loop with the old configuration. This grants no Business access.
            services.execution.components = services
                .protocols
                .prepared_components(services.execution.snapshot.resource_config())
                .unwrap_or_else(|| {
                    Err(Arc::new(crate::component::instance::invalid(
                        zero_platform_tokio::contract::Reason::StalePlan,
                        "pending Source lost its actual retained component candidate",
                    )))
                });
            return services;
        }
        services.execution.snapshot = services.engine.runtime_snapshot();
        services.execution.configuration_publication =
            services.execution.snapshot.configuration_publication();
        services.execution.upstream.set_happy_eyeballs_delay(
            services
                .execution
                .snapshot
                .config()
                .runtime
                .network
                .effective_happy_eyeballs_delay(),
        );
        // An accepted old Source may still serve established users while a
        // device replacement has a cold candidate for this same config Arc.
        // Capture the actually published plan, not that uncommitted candidate.
        services.execution.components = services
            .protocols
            .current_components(services.execution.snapshot.resource_config())
            .map(Ok)
            .unwrap_or_else(|| {
                services
                    .protocols
                    .prepare_components(services.execution.snapshot.resource_config().clone())
            });
        services
    }

    /// Refresh only the exact already owned candidate after Source StopOld.
    /// Preserve the target publication gate, ingress and caller bookkeeping.
    pub(crate) fn with_prepared_components(&self) -> Result<Self, zero_engine::EngineError> {
        let config = self.execution.snapshot.resource_config();
        let plan = self
            .protocols
            .prepared_components(config)
            .ok_or_else(|| std::io::Error::other("actual candidate components were not retained"))?
            .map_err(std::io::Error::other)?;
        let mut services = self.clone();
        services.execution.components = Ok(plan);
        Ok(services)
    }

    pub(crate) fn with_service_invocation(
        mut self,
        invocation: crate::component::direct_bridge::ServiceInvocation,
    ) -> Self {
        self.execution.invocation = Some(invocation.into());
        self
    }

    pub(crate) fn for_inbound(mut self, tag: String) -> Self {
        if self
            .execution
            .ingress
            .as_ref()
            .is_some_and(|identity| identity.tag == tag)
        {
            return self;
        }
        match self.protocols.ingress_identity(tag) {
            Ok(identity) => self.execution.ingress = Some(identity),
            Err(error) => {
                self.execution.components = Err(error);
                self.execution.ingress = None;
            }
        }
        self
    }

    pub(crate) fn with_business_identity(
        mut self,
        session: &zero_core::Session,
    ) -> Result<Self, zero_engine::EngineError> {
        if let Err(error) = &self.execution.components {
            // The retained host failure is unchanged; this actual ingress has
            // already assigned its business identity before entering dispatch.
            let mut failure = crate::component::instance::retained(error.clone());
            if session.id != 0 {
                failure
                    .session
                    .get_or_insert(zero_core::component::SessionId(session.id));
            }
            return Err(zero_engine::EngineError::Io(std::io::Error::other(failure)));
        }
        if self.execution.invocation.is_some() || session.id == 0 {
            return Ok(self);
        }
        if let Some(ingress) = &self.execution.ingress {
            self.execution.invocation = Some(crate::component::direct_bridge::Invocation {
                #[cfg(feature = "raw-ip-runtime")]
                caller_native: None,
                admitted: None,
                caller_accepted: None,
                caller_probe: None,
                identity: zero_platform_tokio::contract::context::RequestIdentity::Business(
                    Arc::new(crate::component::request::facts(session, ingress)),
                ),
                // The existing business caller has per-operation timers, with
                // no absolute total-connect timeout to silently shorten.
                deadline: None,
            });
        }
        Ok(self)
    }

    /// Only the real ingress admission return may bind this invocation. A
    /// compatibility business projection remains without controlled authority.
    pub(crate) fn with_admitted_business_identity(
        self,
        session: &zero_core::Session,
        demand: crate::component::business_demand::AdmittedBusinessDemand,
    ) -> Result<Self, zero_engine::EngineError> {
        demand.check(self.engine(), zero_core::component::SessionId(session.id))?;
        let mut services = self.with_business_identity(session)?;
        let invocation = services.execution.invocation.as_mut().ok_or_else(|| {
            zero_engine::EngineError::AdmissionDenied {
                reason: "admitted business demand requires its real ingress identity".into(),
            }
        })?;
        if !matches!(&invocation.identity,
            zero_platform_tokio::contract::context::RequestIdentity::Business(facts)
                if facts.session.0 == session.id)
        {
            return Err(zero_engine::EngineError::AdmissionDenied {
                reason: "admitted business demand cannot replace another request identity".into(),
            });
        }
        invocation.admitted = Some(demand);
        Ok(services)
    }

    /// Carries the exact existing caller obligation. This grants no native I/O,
    /// selected component membership, registration adoption, or Closed receipt.
    #[cfg(feature = "raw-ip-runtime")]
    pub(crate) fn with_caller_native(
        mut self,
        registration: Option<
            crate::runtime::inbound_operation::raw_ip::native_obligations::NativeRegistration,
        >,
    ) -> Result<Self, zero_engine::EngineError> {
        if let Some(registration) = registration {
            registration.check_open().map_err(std::io::Error::other)?;
            let invocation = self
                .execution
                .invocation
                .as_mut()
                .filter(|invocation| invocation.admitted.is_some())
                .ok_or_else(|| {
                    std::io::Error::other(
                        "native caller association requires the original admitted demand",
                    )
                })?;
            if invocation.caller_accepted.is_some() {
                return Err(std::io::Error::other("one admitted demand cannot replace its actual accepted caller with a raw caller").into());
            }
            if invocation
                .caller_native
                .as_ref()
                .is_some_and(|previous| !previous.same_slot(&registration))
            {
                return Err(std::io::Error::other(
                    "admitted invocation already belongs to another actual native caller",
                )
                .into());
            }
            invocation.caller_native = Some(registration);
        }
        Ok(self)
    }

    pub(crate) fn protocols(&self) -> &ProtocolInventory {
        &self.protocols
    }

    pub(crate) fn prepare_tcp_outbound<'a>(
        &'a self,
        resolved: &'a zero_engine::ResolvedOutbound<'a>,
        mode: zero_engine::RouteMode,
    ) -> Result<crate::inventory::PreparedTcpOutbound, crate::transport::TcpOutboundFailure> {
        // Selection observes the actual compiled plan without acquiring I/O.
        // Execution independently requires its real admitted caller or Probe.
        let components = self.execution.components.as_deref().map_err(|source| {
            crate::transport::TcpOutboundFailure {
                stage: "prepare_component",
                error: std::io::Error::other(crate::component::instance::retained(source.clone()))
                    .into(),
                upstream_endpoint: None,
                network: None,
            }
        })?;
        self.protocols.prepare_tcp_outbound(
            OutboundAdapterContext::new(self.config()),
            resolved,
            mode,
            Some(components),
        )
    }
}

#[cfg(test)]
#[path = "tcp/tests.rs"]
mod tests;
