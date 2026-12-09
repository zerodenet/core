//! Inner Packet target resolution without a fabricated native TCP endpoint.
use super::*;
use crate::protocol_registry::UpstreamConnectServices;
use std::net::SocketAddr;
use zero_platform_tokio::contract::{
    context::{ConnectFact, ConnectObserver, RequestIdentity},
    network::{CarrierContext, UpstreamOpener},
    BoxFuture,
};
mod inline_service;
#[derive(Clone)]
pub(super) struct PacketOpener {
    pub(super) services: UpstreamConnectServices,
    pub(super) binding: UpstreamBinding,
    pub(super) invocation: crate::component::direct_bridge::Invocation,
    pub(super) engine: zero_engine::Engine,
    pub(super) slot: std::sync::Weak<ComponentSlot>,
}
impl UpstreamOpener for PacketOpener {
    fn select_background_carrier(
        &self,
        binding: Option<UpstreamBinding>,
        call: CarrierContext,
    ) -> BoxFuture<'_, Result<UpstreamTransport, ChannelError>> {
        self.select_inline_service(binding, call, None)
    }
    fn select_background_carrier_observed(
        &self,
        binding: Option<UpstreamBinding>,
        call: CarrierContext,
        waiting: zero_platform_tokio::contract::network::PendingCarrierObserver,
    ) -> BoxFuture<'_, Result<UpstreamTransport, ChannelError>> {
        self.select_inline_service(binding, call, Some(waiting))
    }
    fn packet_caller(
        &self,
        binding: &UpstreamBinding,
        identity: &RequestIdentity,
        call: &CarrierContext,
    ) -> Result<zero_platform_tokio::contract::scope::TaskJoinWitness, ChannelError> {
        let failure = || {
            invalid(
                Reason::StalePlan,
                "Packet caller differs from its actual admitted invocation",
            )
        };
        if binding != &self.binding
            || binding.network_generation.0 != self.services.network_generation()
            || call.session != self.invocation.identity.session()
            || call.deadline != self.invocation.deadline
            || call.cancel.is_cancelled()
            || self.invocation.cancellation().is_cancelled()
            || !match (&self.invocation.identity, identity) {
                (RequestIdentity::Business(actual), RequestIdentity::Business(request)) => {
                    Arc::ptr_eq(actual, request)
                }
                (RequestIdentity::Service(actual), RequestIdentity::Service(request)) => {
                    actual.same_owner(request)
                }
                _ => false,
            }
        {
            return Err(failure());
        }
        if let Some(probe) = &self.invocation.caller_probe {
            if !matches!((&self.invocation.identity,identity),(RequestIdentity::Service(actual),RequestIdentity::Service(request)) if actual.same_owner(request) && actual.matches_shared(&probe.identity()))
            {
                return Err(failure());
            }
            self.slot
                .upgrade()
                .ok_or_else(failure)?
                .check_probe_caller(probe)?;
            return probe
                .witness()
                .filter(|witness| !witness.is_joined() && witness.scope_identity().resource_open())
                .ok_or_else(failure);
        }
        let RequestIdentity::Business(facts) = identity else {
            return Err(failure());
        };
        self.invocation
            .admitted
            .as_ref()
            .ok_or_else(failure)?
            .check_live(&self.engine, facts.session)
            .map_err(|source| failure().with_source(source))?;
        self.slot
            .upgrade()
            .ok_or_else(failure)?
            .check_business_carrier(identity)?;
        #[cfg(feature = "raw-ip-runtime")]
        if let Some(caller) = &self.invocation.caller_native {
            caller.check_open()?;
            return caller
                .caller_witness()
                .filter(|witness| !witness.is_joined() && witness.scope_identity().resource_open())
                .ok_or_else(failure);
        }
        if let Some(caller) = &self.invocation.caller_accepted {
            caller.check_open()?;
            return caller
                .task_join_witness()
                .filter(|witness| !witness.is_joined() && witness.scope_identity().resource_open())
                .ok_or_else(failure);
        }
        Err(failure())
    }

    fn open_stream(
        &self,
        _: &UpstreamBinding,
        _: Destination,
        _: CarrierContext,
    ) -> BoxFuture<'_, Result<zero_platform_tokio::contract::stream::BoxStream, ChannelError>> {
        Box::pin(async {
            Err(invalid(
                Reason::Unsupported,
                "inner Packet resolver has no native Stream issuer",
            ))
        })
    }
    fn open_datagram(
        &self,
        _: &UpstreamBinding,
        _: zero_platform_tokio::contract::datagram::DatagramRequest,
        _: CarrierContext,
    ) -> BoxFuture<
        '_,
        Result<zero_platform_tokio::contract::datagram::BoxDatagramSession, ChannelError>,
    > {
        Box::pin(async {
            Err(invalid(
                Reason::Unsupported,
                "inner Packet resolver has no native Datagram issuer",
            ))
        })
    }

    fn resolve_packet_target(
        &self,
        binding: &UpstreamBinding,
        destination: Destination,
        identity: RequestIdentity,
        call: CarrierContext,
    ) -> BoxFuture<'_, Result<Vec<SocketAddr>, ChannelError>> {
        let valid = binding == &self.binding
            && binding.network_generation.0 == self.services.network_generation();
        Box::pin(async move {
            if !valid {
                return Err(invalid(Reason::StalePlan, "inner Packet binding changed"));
            }
            self.services
                .resolve_inner_packet_target(destination, identity, call)
                .await
        })
    }
}
pub(super) struct PacketObserver {
    pub(super) engine: zero_engine::Engine,
    pub(super) tag: String,
    pub(super) session: Option<zero_core::component::SessionId>,
    pub(super) traffic: Arc<traffic::EstablishmentTraffic>,
    pub(super) inner: Option<Arc<dyn zero_traits::IoObserver>>,
}
impl ConnectObserver for PacketObserver {
    fn packet_flow_io(&self) -> Option<Arc<dyn zero_traits::IoObserver>> {
        self.inner.clone()
    }

    fn record(&self, session: Option<zero_core::component::SessionId>, fact: ConnectFact) {
        self.traffic.record(session, fact);
    }
    fn protocol_traffic(
        &self,
        session: Option<zero_core::component::SessionId>,
        read: u64,
        written: u64,
    ) {
        self.traffic.protocol_traffic(session, read, written);
    }
    fn packet_peer_selected(
        &self,
        session: Option<zero_core::component::SessionId>,
        peer: zero_core::component::PeerId,
    ) {
        if let Some(session) = session.filter(|session| Some(*session) == self.session) {
            self.engine
                .bind_session_peer(session.0, &self.tag, true, &peer.0);
        }
    }
}
pub(super) async fn connect(
    services: &TcpExecutionServices,
    session: &Session,
    slot: &Arc<ComponentSlot>,
    prepared: &PreparedTcpCandidate,
) -> Result<EstablishedTcpOutbound, TcpOutboundFailure> {
    let failure = |error| TcpOutboundFailure {
        stage: slot.legacy_connect_stage(),
        error: zero_engine::EngineError::Io(io::Error::other(LegacyError(error))),
        upstream_endpoint: None,
        network: None,
    };
    let plan = services
        .components
        .as_ref()
        .map_err(|source| failure(super::super::instance::retained(source.clone())))?;
    let has_logical_packet_workspaces = slot.recipe.spec().resources.iter().any(|resource| {
        matches!(
            resource,
            zero_platform_tokio::contract::component::ResourceDeclaration::LogicalPacketWorkspaces { .. }
        )
    });
    if !plan.has_device_carrier_provider(slot.role_id())
        && slot.accepted_carrier_provider().is_none()
        && !has_logical_packet_workspaces
    {
        return Err(failure(invalid(
            Reason::StalePlan,
            "endpoint-free Stream lacks its live original provider",
        )));
    }
    let invocation = services.invocation.as_ref().ok_or_else(|| {
        failure(invalid(
            Reason::Internal,
            "Packet stream requires original request identity",
        ))
    })?;
    let tag = prepared.tag.as_ref().ok_or_else(|| {
        failure(invalid(
            Reason::InvalidConfig,
            "Packet stream has no configured owner",
        ))
    })?;
    let network = services.upstream_observed(tag);
    let traffic = traffic::EstablishmentTraffic::new(network.observer());
    let binding = UpstreamBinding {
        prefix: vec![],
        dial: slot.dial.clone(),
        network_generation: NetworkGeneration(network.network_generation()),
    };
    let role = slot
        .stream(
            invocation
                .deadline
                .unwrap_or_else(|| tokio::time::Instant::now() + std::time::Duration::from_secs(5)),
        )
        .await
        .map_err(failure)?;
    let connected = role
        .connect(
            ConnectRequest {
                destination: Destination::new(session.target.clone(), session.port),
            },
            OpenContext {
                identity: invocation.identity.clone(),
                deadline: invocation.deadline,
                cancel: invocation.cancellation(),
                observer: Some(Arc::new(PacketObserver {
                    engine: services.engine().clone(),
                    tag: tag.clone(),
                    session: invocation.identity.session(),
                    traffic: traffic.clone(),
                    inner: services.outbound_io(tag, zero_api::TrafficPlane::Inner),
                })),
                upstream: UpstreamTransport::new(
                    binding.clone(),
                    Arc::new(PacketOpener {
                        services: network,
                        binding,
                        invocation: invocation.clone(),
                        engine: services.engine().clone(),
                        slot: Arc::downgrade(slot),
                    }),
                ),
            },
        )
        .await
        .map_err(failure)?;
    services.record_control_traffic(session.id, traffic.finish());
    Ok(EstablishedTcpOutbound::relay(
        tag.clone(),
        None,
        vec![],
        connected.io,
    ))
}

/// The background path already validated the selected role sequence. Its first
/// Packet role consumes only this actual setup caller, never a fabricated TCP
/// root endpoint or the first waiting business/query task.
pub(in crate::component::stream_bridge) fn business_transport(
    services: &TcpExecutionServices,
    slot: &Arc<ComponentSlot>,
    binding: UpstreamBinding,
) -> Result<UpstreamTransport, ChannelError> {
    let invocation = services.invocation.clone().ok_or_else(|| {
        invalid(
            Reason::InvalidConfig,
            "Packet relay requires its actual admitted invocation",
        )
    })?;
    let plan = services
        .components
        .as_ref()
        .map_err(|source| super::super::instance::retained(source.clone()))?;
    if !binding.prefix.is_empty()
        || binding.dial != slot.dial
        || binding.network_generation.0 != services.upstream().network_generation()
        || (!plan.has_device_carrier_provider(slot.role_id())
            && slot.accepted_carrier_provider().is_none())
    {
        return Err(invalid(
            Reason::StalePlan,
            "Packet relay source is not actually current",
        ));
    }
    let tag = plan.role_tag(slot.role_id()).ok_or_else(|| {
        invalid(
            Reason::StalePlan,
            "Packet relay has no actual configured owner",
        )
    })?;
    let opener = Arc::new(PacketOpener {
        services: services.upstream_observed(tag),
        binding: binding.clone(),
        invocation,
        engine: services.engine().clone(),
        slot: Arc::downgrade(slot),
    });
    Ok(UpstreamTransport::new(binding, opener))
}

#[cfg(any(test, feature = "managed-stream-runtime"))]
pub(in crate::component::stream_bridge) fn service_transport(
    services: UpstreamConnectServices,
    binding: UpstreamBinding,
    pending: Option<zero_platform_tokio::contract::network::PendingCarrierObserver>,
    call: CarrierContext,
) -> Result<UpstreamTransport, ChannelError> {
    // Cold selection may capture binding/epoch before the actual setup task
    // exists. IO and caller observation still require its real registration.
    Ok(UpstreamTransport::new(
        binding.clone(),
        Arc::new(ServicePacketOpener {
            services,
            binding,
            pending,
            call,
            _caller_owner: None,
        }),
    ))
}
struct ServicePacketOpener {
    // Strong only for an actual inline projection while acquisition is in
    // progress; its weak observer cannot otherwise outlive this temporary call.
    _caller_owner: Option<UpstreamTransport>,
    services: UpstreamConnectServices,
    binding: UpstreamBinding,
    pending: Option<zero_platform_tokio::contract::network::PendingCarrierObserver>,
    call: CarrierContext,
}
impl ServicePacketOpener {
    fn check(
        &self,
        binding: &UpstreamBinding,
        identity: &RequestIdentity,
        call: &CarrierContext,
    ) -> Result<zero_platform_tokio::contract::scope::TaskJoinWitness, ChannelError> {
        if binding != &self.binding
            || binding.network_generation.0 != self.services.network_generation()
            || call.session.is_some()
            || self.call.session.is_some()
            || call.deadline != self.call.deadline
            || self.call.cancel.is_cancelled()
            || call.cancel.is_cancelled()
            || !matches!(identity, RequestIdentity::Service(facts)
                if facts.origin == zero_core::request::ServiceOrigin::Runtime
                    && facts.purpose == zero_core::request::ServicePurpose::BackgroundControl)
        {
            return Err(invalid(
                Reason::StalePlan,
                "Packet background caller binding changed",
            ));
        }
        let actual = self
            .pending
            .as_ref()
            .ok_or_else(|| {
                invalid(
                    Reason::Unsupported,
                    "Packet background has no actual setup caller",
                )
            })?
            .packet_caller(identity, call)?;
        if actual.is_joined() || !actual.scope_identity().resource_open() {
            return Err(invalid(
                Reason::Revoked,
                "original Packet setup caller already stopped",
            ));
        }
        Ok(actual)
    }
}
impl UpstreamOpener for ServicePacketOpener {
    fn select_background_carrier_observed(
        &self,
        binding: Option<UpstreamBinding>,
        call: CarrierContext,
        waiting: zero_platform_tokio::contract::network::PendingCarrierObserver,
    ) -> BoxFuture<'_, Result<UpstreamTransport, ChannelError>> {
        Box::pin(async move {
            if binding.as_ref() != Some(&self.binding)
                || !self.binding.prefix.is_empty()
                || self.binding.network_generation.0 != self.services.network_generation()
                || self.call.session.is_some()
                || call.session.is_some()
                || self.call.cancel.is_cancelled()
                || call.cancel.is_cancelled()
            {
                return Err(invalid(
                    Reason::StalePlan,
                    "Packet background reselection changed its actual root or caller",
                ));
            }
            // An endpoint-free root still carries the actual setup observer
            // when its selected prefix borrows a Stream from the live Source.
            Ok(UpstreamTransport::new(
                self.binding.clone(),
                Arc::new(Self {
                    services: self.services.clone(),
                    binding: self.binding.clone(),
                    pending: Some(waiting),
                    call,
                    _caller_owner: self._caller_owner.clone(),
                }),
            ))
        })
    }
    fn packet_caller(
        &self,
        binding: &UpstreamBinding,
        identity: &RequestIdentity,
        call: &CarrierContext,
    ) -> Result<zero_platform_tokio::contract::scope::TaskJoinWitness, ChannelError> {
        self.check(binding, identity, call)
    }
    fn resolve_packet_target(
        &self,
        binding: &UpstreamBinding,
        target: Destination,
        identity: RequestIdentity,
        call: CarrierContext,
    ) -> BoxFuture<'_, Result<Vec<SocketAddr>, ChannelError>> {
        let checked = self.check(binding, &identity, &call);
        Box::pin(async move {
            checked?;
            self.services
                .resolve_inner_packet_target(target, identity, call)
                .await
        })
    }
    fn protocol_original_observer(
        &self,
    ) -> Option<zero_platform_tokio::contract::network::PendingCarrierObserver> {
        self.pending
            .as_ref()
            .and_then(|waiting| waiting.protocol_original_observer())
    }
    fn has_pending_carrier_observer(&self) -> bool {
        self.pending.is_some()
    }
    fn pending_carrier_capacity(&self, binding: &UpstreamBinding) -> Option<usize> {
        (binding == &self.binding
            && binding.network_generation.0 == self.services.network_generation())
        .then(|| self.pending.as_ref().and_then(|pending| pending.capacity()))
        .flatten()
    }
    fn retain_pending_carrier(
        &self,
        binding: &UpstreamBinding,
        adoption: zero_platform_tokio::controlled_carrier::CarrierAdoption,
    ) -> Result<(), ChannelError> {
        if binding != &self.binding
            || binding.network_generation.0 != self.services.network_generation()
            || self.call.cancel.is_cancelled()
        {
            return Err(invalid(
                Reason::StalePlan,
                "Packet background pending source changed",
            ));
        }
        self.pending
            .as_ref()
            .ok_or_else(|| {
                invalid(
                    Reason::Unsupported,
                    "Packet background has no actual pending receiver",
                )
            })?
            .retain(adoption)
    }
    fn open_stream(
        &self,
        _: &UpstreamBinding,
        _: Destination,
        _: CarrierContext,
    ) -> BoxFuture<'_, Result<zero_platform_tokio::contract::stream::BoxStream, ChannelError>> {
        Box::pin(async {
            Err(invalid(
                Reason::Unsupported,
                "Packet background grants no native Stream",
            ))
        })
    }
    fn open_datagram(
        &self,
        _: &UpstreamBinding,
        _: zero_platform_tokio::contract::datagram::DatagramRequest,
        _: CarrierContext,
    ) -> BoxFuture<
        '_,
        Result<zero_platform_tokio::contract::datagram::BoxDatagramSession, ChannelError>,
    > {
        Box::pin(async {
            Err(invalid(
                Reason::Unsupported,
                "Packet background grants no native Datagram",
            ))
        })
    }
}
