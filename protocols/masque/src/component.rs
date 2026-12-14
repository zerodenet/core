//! Protocol-owned standard MASQUE QUIC inbound `ComponentFactory`.

#[path = "component/limits.rs"]
mod limits;

use crate::inbound::{
    connection, MasqueInboundBindPlan, MasqueInboundProfile, MasqueInboundProfileStore,
    StagedInbound,
};
use crate::outbound::hash_identity;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use zero_platform_tokio::contract::{
    component::*, inbound::erase_inbound, lifecycle::BuildError, ChannelError, Impact, Reason,
    Stage,
};

fn n(v: usize) -> NonZeroUsize {
    NonZeroUsize::new(v).unwrap()
}

/// Cold inbound component options for MASQUE over HTTP/3.
///
/// Credentials remain staged in `staged` and are activated once during
/// [`Factory::build`] (after `StopOld`). Dropping `Options` before `build()`
/// never mutates the live [`MasqueInboundProfileStore`].
pub struct Options {
    source_limits: InboundSourceLimits,
    listen: SocketAddr,
    server: quinn::ServerConfig,
    tls_material: Vec<Arc<zero_transport::tls::source::PreparedServer>>,
    staged: Mutex<Option<StagedInbound>>,
    identity: Arc<[u8]>,
    work_tasks: NonZeroUsize,
    work_resources: usize,
    metadata_probes: NonZeroUsize,
    metadata_attempts: NonZeroUsize,
    metadata_sends: NonZeroUsize,
    quic_connections: NonZeroUsize,
    quic_users: NonZeroUsize,
}

impl Options {
    pub fn new(
        listen: SocketAddr,
        bind: MasqueInboundBindPlan,
        profile: MasqueInboundProfile,
        store: MasqueInboundProfileStore,
        tag: &str,
        private_identity: &[u8],
    ) -> Result<Self, zero_transport::RuntimeError> {
        let (server, material) = bind.server_config()?;
        let staged = store.stage(tag, profile, bind.settings().clone());
        let identity = hash_identity(private_identity);
        Ok(Self {
            source_limits: InboundSourceLimits::default(),
            listen,
            server,
            tls_material: vec![material],
            staged: Mutex::new(Some(staged)),
            identity,
            work_tasks: n(520),
            work_resources: 257,
            metadata_probes: n(2),
            metadata_attempts: n(8),
            metadata_sends: n(2),
            quic_connections: n(8192),
            quic_users: n(65536),
        })
    }

    pub fn listen(&self) -> SocketAddr {
        self.listen
    }

    pub fn source_limits(&self) -> InboundSourceLimits {
        self.source_limits
    }

    pub fn with_inbound_source_limits(
        mut self,
        limits: InboundSourceLimits,
    ) -> Result<Self, ChannelError> {
        let limits = limits.validate()?;
        let mut identity = self.identity.to_vec();
        identity.extend_from_slice(b"actual-source-limits-v1");
        identity.extend_from_slice(&limits.datagram_associations.get().to_le_bytes());
        self.identity = identity.into();
        self.source_limits = limits;
        Ok(self)
    }

    pub fn with_inbound_work_limits(
        mut self,
        tasks: NonZeroUsize,
        resources: usize,
        requests: NonZeroUsize,
    ) -> Result<Self, ChannelError> {
        if tasks.get() > 4096 || resources > 65536 || requests.get() > 65536 {
            return Err(ChannelError::new(
                Stage::Prepare,
                Reason::InvalidConfig,
                Impact::Component,
            ));
        }
        let mut identity = self.identity.to_vec();
        identity.extend_from_slice(b"actual-inbound-work-limits-v1");
        for value in [tasks.get(), resources, requests.get()] {
            identity.extend_from_slice(&value.to_le_bytes());
        }
        self.identity = identity.into();
        self.work_tasks = tasks;
        self.work_resources = resources;
        Ok(self)
    }
}

/// Standard `ComponentFactory` for MASQUE QUIC inbound listeners.
pub struct Factory;

impl ComponentFactory for Factory {
    type Options = Options;

    fn describe(&self, options: &Options) -> ComponentSpec {
        let resources = vec![
            ResourceDeclaration::MetadataDatagram {
                source: options.listen,
                limits: options.metadata_limits(),
                max_bind_attempts: n(1),
            },
            ResourceDeclaration::DatagramAssociations {
                max_associations: options.source_limits.datagram_associations,
                max_tasks_per_association: options.work_tasks,
                max_resources_per_association: options.work_resources,
            },
        ];
        let mut spec = ComponentSpec {
            owner: ResourceOwner::Component,
            roles: vec![RoleKind::Inbound],
            dependencies: vec![],
            static_identity: options.metadata_identity(),
            task_limit: Some(n(options.quic_drivers())),
            resources,
        };
        zero_transport::tls::source::declare(&mut spec, &options.tls_material);
        spec
    }

    fn build(
        &self,
        options: Arc<Options>,
        context: BuildContext,
    ) -> Result<ComponentInstance, BuildError> {
        let staged = options
            .staged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .ok_or_else(|| {
                ChannelError::new(Stage::Prepare, Reason::StalePlan, Impact::Component)
            })?;
        let active = staged.activate().map_err(|msg| {
            ChannelError::new(Stage::Prepare, Reason::InvalidConfig, Impact::Component)
                .with_source(std::io::Error::new(std::io::ErrorKind::InvalidInput, msg))
        })?;

        let tls_resources = context.resources.clone();
        let tls_tasks = context.tasks.clone();
        let tls_cancel = context.cancel.clone();

        let (owner, source) = zero_transport::quic::source::source(
            MetadataDatagramRequest {
                ordinal: 0,
                source: options.listen,
                limits: options.metadata_limits(),
            },
            options.server.clone(),
            Vec::new(),
            zero_transport::quic::owned::OwnedEndpointLimits {
                drivers: n(options.quic_drivers()),
                users: options.quic_users,
            },
            context.resources.clone(),
            context.tasks,
            context.cancel.clone(),
            move |incoming| connection::Incoming {
                incoming,
                active: active.clone(),
            },
        );
        let lifecycle = zero_transport::runner::LifecycleChain::new().push_typed(owner);

        zero_transport::tls::source::wrap(
            ComponentInstance {
                lifecycle: lifecycle.into_boxed(),
                roles: ComponentRoles {
                    inbound: Some(erase_inbound(source)),
                    ..Default::default()
                },
            },
            options.tls_material.clone(),
            tls_resources,
            tls_tasks,
            tls_cancel,
        )
    }
}
