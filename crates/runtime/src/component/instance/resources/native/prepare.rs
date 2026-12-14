//! Cold construction installs declaration bindings before lifecycle start.
mod hosted;
use super::*;
use zero_core::component::ComponentInstanceId;
use zero_platform_tokio::contract::scope::TaskScopeIdentity;
impl HostResources {
    #[cfg(any(test, feature = "test-support"))]
    pub fn new(
        component: ComponentId,
        declarations: &[ResourceDeclaration],
        cancel: CancellationToken,
    ) -> Result<Arc<Self>, ChannelError> {
        Self::construct(
            component,
            declarations,
            cancel,
            None,
            None,
            Arc::default(),
            None,
            Arc::new(failures::DeclaredReceiver::protocol()),
        )
    }
    pub fn new_for_instance(
        instance: ComponentInstanceId,
        declarations: &[ResourceDeclaration],
        cancel: CancellationToken,
        scope: TaskScopeIdentity,
    ) -> Result<Arc<Self>, ChannelError> {
        Self::construct(
            instance.component,
            declarations,
            cancel,
            Some((instance, scope)),
            None,
            Arc::default(),
            None,
            Arc::new(failures::DeclaredReceiver::protocol()),
        )
    }
    #[expect(
        clippy::too_many_arguments,
        reason = "the original resource owner receives explicit same-host native, task and packet budget bindings"
    )]
    fn construct(
        component: ComponentId,
        declarations: &[ResourceDeclaration],
        cancel: CancellationToken,
        identity: Option<(ComponentInstanceId, TaskScopeIdentity)>,
        packet_source: Option<
            Arc<std::sync::OnceLock<zero_platform_tokio::controlled_carrier::CarrierOrigin>>,
        >,
        originals: Arc<crate::HostOriginalBudgets>,
        original_tasks: Option<zero_platform_tokio::contract::scope::WeakTaskRegistrar>,
        protocol_failures: Arc<failures::DeclaredReceiver>,
    ) -> Result<Arc<Self>, ChannelError> {
        let accepted = super::accepted::AcceptedSources::new(declarations)?;
        let reads = read_workspaces::ReadDeclarations::new(
            component,
            declarations,
            identity.clone(),
            originals.clone(),
        )?;
        let logical_workspaces = logical_workspaces::LogicalWorkspaces::new(
            component,
            declarations,
            identity.clone(),
            original_tasks.as_ref(),
            &originals,
        )?;
        let bounds = bound_datagram::BoundDeclarations::new(
            component,
            declarations,
            identity.clone(),
            cancel.clone(),
            originals.carrier.clone(),
        )?;
        #[cfg(any(unix, windows))]
        let processes = process::ProcessDeclarations::new(
            declarations,
            identity.clone(),
            originals.process.clone(),
        )?;
        let roots =
            root_datagram::RootDeclarations::new(component, declarations, identity.clone())?;
        let metadata = metadata::MetadataDeclarations::new(
            component,
            declarations,
            identity.clone(),
            &originals,
            original_tasks.as_ref(),
            &cancel,
        )?;
        let carriers = carrier::CarrierDeclarations::new(
            component,
            declarations,
            identity.clone(),
            cancel.clone(),
        )?;
        let metapools = metapool::MetadataPools::new(
            component,
            declarations,
            identity.clone(),
            cancel.clone(),
        )?;
        let journals = journal::Journals::new(
            declarations,
            component,
            identity.as_ref().map(|(instance, _)| *instance),
            original_tasks.as_ref(),
            &originals.carrier,
            &cancel,
        )?;
        let mut packets = Vec::new();
        let mut icmp = None;
        let mut remaining = BTreeMap::new();
        let mut tcp = BTreeMap::new();
        let mut datagram = BTreeMap::new();
        let mut files = files::FileReads::default();
        for (ordinal, declaration) in declarations.iter().enumerate() {
            match declaration {
                ResourceDeclaration::ControlledPacketDevice { name, binding } => {
                    if packets
                        .iter()
                        .any(|owner: &packet_device::PacketDeviceOwner| {
                            owner.name() == name.as_ref()
                        })
                    {
                        return Err(error(
                            component,
                            Reason::InvalidConfig,
                            "duplicate Packet device declaration",
                        ));
                    }
                    let (instance, scope) = identity.as_ref().ok_or_else(|| {
                        error(
                            component,
                            Reason::InvalidConfig,
                            "Packet device requires its actual instance and Scope",
                        )
                    })?;
                    packets.push(packet_device::PacketDeviceOwner::new(
                        ordinal,
                        *instance,
                        scope.clone(),
                        name.clone(),
                        binding.clone(),
                        cancel.clone(),
                        originals.clone(),
                        original_tasks.clone(),
                    )?);
                }

                ResourceDeclaration::NativeIcmp { .. } => {
                    if icmp.is_some() {
                        return Err(error(
                            component,
                            Reason::InvalidConfig,
                            "duplicate native ICMP declaration",
                        ));
                    }
                    let (instance, _) = identity.as_ref().ok_or_else(|| {
                        error(
                            component,
                            Reason::InvalidConfig,
                            "ICMP requires an actual instance and Scope",
                        )
                    })?;
                    let owner = super::super::icmp::HostIcmpProbeOwner::new_inbound_carrier(
                        *instance,
                        declaration,
                        cancel.clone(),
                        &originals.packet.driver_metadata_view(),
                    )?;
                    if let Some(tasks) = &original_tasks {
                        let scope = tasks.retirement_observation().ok_or_else(|| {
                            error(
                                component,
                                Reason::Revoked,
                                "ICMP original Source Scope expired",
                            )
                        })?;
                        owner.bind_original_budgets(&originals.carrier, scope)?;
                    }
                    icmp = Some(owner);
                }

                ResourceDeclaration::ProcessEndpoint { .. } => {
                    #[cfg(not(any(unix, windows)))]
                    return Err(error(
                        component,
                        Reason::Unsupported,
                        "process endpoint native provider is unavailable",
                    ));
                }
                ResourceDeclaration::Process {
                    program,
                    max_starts,
                } => {
                    if program.as_os_str().is_empty()
                        || remaining
                            .insert(program.clone(), max_starts.get())
                            .is_some()
                    {
                        return Err(error(
                            component,
                            Reason::InvalidConfig,
                            "empty or duplicate process declaration",
                        ));
                    }
                }
                ResourceDeclaration::TcpListener {
                    destination,
                    max_bind_attempts,
                    accepted,
                }
                | ResourceDeclaration::TransparentTcpListener {
                    destination,
                    max_bind_attempts,
                    accepted,
                } => {
                    let address = sockets::literal(component, destination)?;
                    let mut native = if let Some(limits) = accepted {
                        let (instance, scope) = identity.as_ref().ok_or_else(|| {
                            error(
                                component,
                                Reason::Unsupported,
                                "accepted authority requires the actual Host instance",
                            )
                        })?;
                        let tasks = original_tasks.as_ref().ok_or_else(|| {
                            error(
                                component,
                                Reason::Unsupported,
                                "accepted authority requires its actual Host registrar",
                            )
                        })?;
                        if !tasks.scope_identity().same_scope(scope) {
                            return Err(error(
                                component,
                                Reason::StalePlan,
                                "accepted registrar differs from the actual Host Scope",
                            ));
                        }
                        let mut native = zero_platform_tokio::ControlledTcpListenerOwner::new_with_accepted_graph_weak(
                            declaration, *max_bind_attempts, cancel.clone(), limits.max_sockets,
                            limits.max_tasks_per_socket, tasks,
                        )?;
                        let failures = zero_platform_tokio::AcceptedTaskFailures::prepare_weak(
                            *instance,
                            tasks,
                            &originals.packet.driver_metadata_view(),
                        )?;
                        failures.set_retained_failure_limit(8);
                        native.bind_task_failure_receiver(&failures)?;
                        native
                    } else {
                        zero_platform_tokio::ControlledTcpListenerOwner::new(
                            declaration,
                            *max_bind_attempts,
                            cancel.clone(),
                        )?
                    };
                    if let Some((instance, _)) = &identity {
                        if let Some(tasks) = &original_tasks {
                            let scope = tasks.retirement_observation().ok_or_else(|| {
                                error(
                                    component,
                                    Reason::Revoked,
                                    "actual listener Scope disappeared before root binding",
                                )
                            })?;
                            native.bind_original_totals_observed(
                                *instance,
                                scope,
                                &originals.carrier,
                            )?;
                        }
                    }
                    let owner = sockets::TcpGrant {
                        native,
                        acquired: false,
                        attempted: false,
                    };
                    if tcp
                        .insert(address, Arc::new(AsyncMutex::new(owner)))
                        .is_some()
                    {
                        return Err(error(
                            component,
                            Reason::InvalidConfig,
                            "duplicate listener declaration",
                        ));
                    }
                }
                ResourceDeclaration::DatagramListener {
                    destination,
                    max_bind_attempts,
                    max_pending_sends,
                    ..
                }
                | ResourceDeclaration::TransparentDatagramListener {
                    destination,
                    max_bind_attempts,
                    max_pending_sends,
                    ..
                } => {
                    let transparent = matches!(
                        declaration,
                        ResourceDeclaration::TransparentDatagramListener { .. }
                    );
                    let address = sockets::literal(component, destination)?;
                    let mut owner = sockets::DatagramGrant::new_with_transparent(
                        component,
                        *max_bind_attempts,
                        *max_pending_sends,
                        transparent,
                    )?;
                    if let (Some((instance, _)), Some(tasks)) = (&identity, &original_tasks) {
                        let scope = tasks.retirement_observation().ok_or_else(|| {
                            error(
                                component,
                                Reason::Revoked,
                                "actual UDP listener Scope disappeared",
                            )
                        })?;
                        owner.bind_source_totals(zero_platform_tokio::controlled_datagram::SourceDatagramTotalsBinding::new(&originals.carrier,*instance,scope,cancel.clone()))?;
                    }
                    if datagram
                        .insert(address, Arc::new(AsyncMutex::new(owner)))
                        .is_some()
                    {
                        return Err(error(
                            component,
                            Reason::InvalidConfig,
                            "duplicate listener declaration",
                        ));
                    }
                }
                ResourceDeclaration::File { path, max_bytes } => {
                    files.declare(component, path, *max_bytes)?
                }
                ResourceDeclaration::AcceptedCarrierSources { .. }
                | ResourceDeclaration::ControlledJournal { .. }
                | ResourceDeclaration::LogicalPacketWorkspaces { .. }
                | ResourceDeclaration::PacketDatagramReads { .. }
                | ResourceDeclaration::BoundOutboundDatagram { .. }
                | ResourceDeclaration::ControlledOutboundDatagram { .. }
                | ResourceDeclaration::ControlledOutboundStream { .. }
                | ResourceDeclaration::ControlledCarrierPool { .. }
                | ResourceDeclaration::ControlledServiceStream { .. }
                | ResourceDeclaration::ControlledServiceDatagram { .. }
                | ResourceDeclaration::ControlledAssociationPool { .. }
                | ResourceDeclaration::ControlledMetadataDatagram { .. }
                | ResourceDeclaration::ControlledMetadataCarrier { .. }
                | ResourceDeclaration::ControlledDatagramCarrier { .. }
                | ResourceDeclaration::ControlledNodeCarrier { .. }
                | ResourceDeclaration::ControlledNodeStream { .. }
                | ResourceDeclaration::ControlledDirectStream { .. }
                | ResourceDeclaration::ControlledDirectCarrier { .. }
                | ResourceDeclaration::MetadataDatagram { .. } => {}
                ResourceDeclaration::OutboundDatagram { .. } => {
                    return Err(error(
                        component,
                        Reason::Unsupported,
                        "outbound datagram access requires its installed dynamic host owner",
                    ));
                }
                _ => {
                    return Err(error(
                        component,
                        Reason::InvalidConfig,
                        "resource grant is not implemented",
                    ));
                }
            }
        }
        let coverage = declarations
            .iter()
            .map(|declaration| coverage::CoverageBinding::new(component, declaration))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Arc::new(Self {
            accepted,
            packet_failures: Default::default(),
            packet_calls: std::sync::OnceLock::new(),
            dependency_slots: std::sync::OnceLock::new(),
            source_pause: std::sync::OnceLock::new(),
            node_dns_source: std::sync::OnceLock::new(),
            originals,
            original_tasks,
            packet_source: packet_source.unwrap_or_default(),
            component,
            instance: identity.as_ref().map(|(instance, _)| *instance),
            icmp,
            coverage,
            carriers,
            metadata,
            metapools,
            roots,
            bounds,
            reads,
            logical_workspaces,
            packets,
            journals,
            declared_failures: Arc::default(),
            protocol_failures,
            protocol_supervision: std::sync::OnceLock::new(),
            egress: std::sync::OnceLock::new(),
            #[cfg(any(unix, windows))]
            processes,
            cancel,
            state: Mutex::new(State {
                closed: false,
                start_deadline: None,
                remaining,
                tcp,
                datagram,
                files,
                io: shutdown::NativeClose::default(),
            }),
            changed: Arc::new(tokio::sync::Notify::new()),
            cleanup: AsyncMutex::new(()),
        }))
    }
}
