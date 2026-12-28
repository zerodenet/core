// This neutral memory-only view does not enable a native packet provider.
pub use zero_tun::packet_memory::{
    PacketDriverMetadataView, PacketMetadataVec, PacketRootNotifications,
};
pub(crate) mod packet_driver;
pub use packet_driver::{
    GrantedPacketServiceCaller, PacketDriverCallGrant, PacketDriverCallRetained, PacketDriverCalls,
    PacketDriverDatagramHandoff, PacketDriverDatagramRetained, PacketDriverSendBuffers,
    PacketDriverSendCopy, PacketDriverStreamGrant, PacketDriverStreamRetained, PacketDriverTarget,
};
mod packet_supplemental;
pub use packet_supplemental::PacketSupplementalMemory;
mod source_limits;
pub use source_limits::InboundSourceLimits;
mod root_datagram;
pub use root_datagram::{
    GrantedRootDatagram, RootDatagramAttemptFailure, RootDatagramAuthority, RootDatagramClosed,
    RootDatagramGrant, RootDatagramIo, RootDatagramRequest, RootDatagramRetryReceipt,
    RootDatagramUse,
};
mod accepted_datagram;
mod accepted_tcp;
pub use accepted_datagram::{AcceptedDatagramAuthority, DatagramPeerLimits};
pub use accepted_tcp::AcceptedTcpLimits;
mod bound_attempt;
mod bound_datagram;
use crate::contract::CancellationToken;
pub use bound_attempt::{BoundDatagramAttemptFailure, BoundDatagramRetryReceipt};
pub use bound_datagram::{
    BoundDatagramRequest, BoundDatagramSocket, BoundDatagramView, DatagramBindingAuthorization,
    DatagramBindingGuard, DatagramBindingId, DatagramBindingIssuer, GrantedBoundDatagram,
};
use std::{num::NonZeroUsize, path::PathBuf, sync::Arc};
use zero_core::{
    component::{ComponentId, ComponentInstanceId, ComponentRoleIds, ResourceGeneration},
    request::Destination,
};
use zero_traits::IoObserver;

mod controlled_stream;
pub use controlled_stream::ControlledStreamDemandClass;
mod packet_device;
pub use packet_device::{
    GrantedPacketDevice, PacketDeviceBinding, PacketDeviceIdentity, PacketDeviceIo,
};
mod process;
pub use process::ProcessRequest;
mod outbound_datagram;
pub use outbound_datagram::{GrantedOutboundDatagram, OutboundDatagramRequest};
mod metadata_datagram;
pub use metadata_datagram::{GrantedMetadataListener, MetadataDatagramRequest};

use super::{
    datagram::DynDatagramOutbound,
    inbound::DynInboundSource,
    lifecycle::{BuildError, DynResourceLifecycle},
    network::UpstreamTransport,
    packet::{BoxPacketSession, DynPacketOutbound},
    scope::{TaskJoinWitness, TaskRegistrar},
    stream::DynStreamOutbound,
    BoxFuture,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleKind {
    Stream,
    Datagram,
    Packet,
    Inbound,
    Observation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceOwnership {
    Owned,
    Borrowed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceDeclaration {
    /// Finite logical carriers from actual accepted Sources in this same Host.
    /// Native acquisition/close and accepted driver ACK remain with those Sources.
    AcceptedCarrierSources {
        max_sources: NonZeroUsize,
    },

    /// Dynamic internal service endpoints in the same actual Source Scope.
    ComponentTargets {
        max_sockets: NonZeroUsize,
    },
    /// Exact protocol-prepared endpoints in the actual accepted resource graph.
    InboundTargets {
        endpoints: Vec<zero_traits::FallbackEndpoint>,
        max_sockets: NonZeroUsize,
    },
    /// Bounded logical Datagram associations retained in this listener's actual
    /// Scope across physical carriers. Grants no native socket by itself.
    DatagramAssociations {
        max_associations: NonZeroUsize,
        max_tasks_per_association: NonZeroUsize,
        max_resources_per_association: usize,
    },
    /// One declared endpoint/profile and finite carrier budget. The actual host
    /// provider supplies current network/prefix bindings per acquisition. Root
    /// originals and logical donor loans retain separate original controllers.
    ControlledCarrierPool {
        endpoint: Destination,
        dial: zero_traits::DialPolicy,
        datagram: bool,
        max_sockets: NonZeroUsize,
    },
    /// Per-connection Service original with dynamic current Node/prefix binding.
    /// Its actual driver belongs to this owner/Scope but is not a shared cached
    /// pool: an awaiting caller must retain cleanup until actual handoff/close.
    ControlledServiceStream {
        endpoint: Destination,
        dial: zero_traits::DialPolicy,
        max_sockets: NonZeroUsize,
    },
    /// One physical association owner: fixed control-stream endpoint plus one
    /// protocol-negotiated Datagram peer per acquired control original. Both
    /// originals consume this same total bound. The parent is authorization
    /// lineage, never the Datagram's physical encapsulation origin.
    ControlledAssociationPool {
        endpoint: Destination,
        dial: zero_traits::DialPolicy,
        max_sockets: NonZeroUsize,
    },
    /// Exact service-root UDP peer on the actual host network generation.
    /// Live, retiring and Unknown originals share this caller-assigned bound.
    /// Default dial/no preferred source port only; no business authority.
    ControlledOutboundDatagram {
        peer: std::net::SocketAddr,
        network_generation: zero_core::component::NetworkGeneration,
        max_sockets: NonZeroUsize,
    },
    /// One actual bounded Direct business carrier owner. Its endpoint and full
    /// generation binding are supplied only by a sealed admitted demand and
    /// the original Direct resolver/candidate path, never a wildcard endpoint.
    /// This permits no service/background demand or relay prefix by itself. A
    /// distinct original host-fence Service ticket can bind a real same-Scope
    /// caller and exact literal Direct candidate without a business SessionId.
    ControlledDirectStream {
        dial: zero_traits::DialPolicy,
        max_sockets: NonZeroUsize,
    },
    /// One actual dynamic Direct owner shared by Stream and Datagram roles.
    /// A descriptor alone grants no arbitrary endpoint. Stream retains its
    /// existing Business/Service issuers; Datagram requires its distinct sealed
    /// transferred Service ticket and same-Scope setup witness. All live,
    /// failed and retiring records share this single original owner/N.
    ControlledDirectCarrier {
        dial: zero_traits::DialPolicy,
        max_sockets: NonZeroUsize,
    },
    /// Fixed proxy endpoint with a live host-selected network generation.
    /// Every acquisition still requires its original admitted business demand,
    /// registered owner and matching native reservation. Its unique Datagram
    /// views may be transferred without inventing a caller task; driver and
    /// original native closure remain independent. The ordinary root issuer
    /// grants no prefix authority; a relay requires the distinct sealed host
    /// issuer and its installed preparation over this same original control.
    ControlledNodeStream {
        endpoint: Destination,
        dial: zero_traits::DialPolicy,
        max_sockets: NonZeroUsize,
    },
    /// One taskless per-connection owner shared by real admitted Business and
    /// transferred Service views. Both demand classes consume the same native
    /// limit/registration. Business still needs its sealed host ticket and
    /// original caller witness; this descriptor grants neither. Service custody
    /// has no cached-driver handoff and remains with the awaiting caller. A
    /// nonempty prefix transfers borrowed Service custody through the distinct
    /// Service loan operation; it never authorizes root native acquisition.
    ControlledNodeCarrier {
        endpoint: Destination,
        dial: zero_traits::DialPolicy,
        max_sockets: NonZeroUsize,
    },
    /// Per-connection Service receiver of an existing DatagramLoan. The fixed
    /// endpoint/dial and original Scope constrain borrowed custody only: this
    /// declaration grants no root native I/O, shared cache or retained driver.
    ControlledServiceDatagram {
        endpoint: Destination,
        dial: zero_traits::DialPolicy,
        max_sockets: NonZeroUsize,
    },
    /// Sole actual physical stream owner, exact host-selected endpoint and full
    /// prefix/dial/network binding. Registration and users remain separately
    /// proved; this declaration alone never opens I/O or grants a task.
    ControlledOutboundStream {
        endpoint: Destination,
        binding: super::network::UpstreamBinding,
        demand: ControlledStreamDemandClass,
        /// Live, retiring and Unknown originals, not lifetime healthy opens.
        max_sockets: NonZeroUsize,
    },
    /// Packet carrier with the same original-owner, scope and transferred-view
    /// accounting as a controlled stream. Distinct from service-root queries.
    ControlledDatagramCarrier {
        endpoint: Destination,
        binding: super::network::UpstreamBinding,
        max_sockets: NonZeroUsize,
    },
    /// Ancillary UDP originals and their actual capability probes. Distinct
    /// from ordinary UDP listener authority; every count is caller-assigned.
    MetadataDatagram {
        source: std::net::SocketAddr,
        limits: crate::controlled_datagram::metadata::MetadataLimits,
        max_bind_attempts: NonZeroUsize,
    },
    /// Reusable on-demand ancillary originals, including owned capability
    /// probes. Distinct from startup-only listener grants and plain UDP.
    ControlledMetadataDatagram {
        endpoint: std::net::SocketAddr,
        dial: zero_traits::DialPolicy,
        limits: crate::controlled_datagram::metadata::MetadataLimits,
        max_origins: NonZeroUsize,
    },
    /// The same ancillary original provider, resolved through the actual host
    /// Node DNS path. Only sealed candidates for this domain/dial may acquire
    /// an original. Optional explicit ports authorize outermost port rotation;
    /// each rotation still consumes its own original controller and receipt.
    ControlledMetadataCarrier {
        endpoint: Destination,
        dial: zero_traits::DialPolicy,
        ports: Vec<u16>,
        limits: crate::controlled_datagram::metadata::MetadataLimits,
        max_origins: NonZeroUsize,
    },
    /// Native RAW/ping ICMP originals, distinct from UDP or device authority.
    /// Counts live, retiring and Unknown sockets, not generation lifetime probes.
    NativeIcmp {
        max_sockets: NonZeroUsize,
    },
    BoundOutboundDatagram {
        max_sockets: NonZeroUsize,
        max_bindings: NonZeroUsize,
    },
    /// Ephemeral UDP associations on the actual accepted TCP local interface.
    /// No arbitrary bind address, detached driver or socket duplication.
    AcceptedDatagram {
        max_sockets: NonZeroUsize,
        max_pending_sends: NonZeroUsize,
    },
    /// Transfer selected public listener transports to an external carrier.
    /// The host retains and confirms the public reservation before handoff;
    /// kernel-side listeners stay on the same-family loopback, in this Scope.
    ListenerHandoff {
        stream: bool,
        datagram: bool,
        max_probe_attempts: NonZeroUsize,
    },
    TcpListener {
        destination: Destination,
        /// None supplies no bounded accepted-child task/native authority.
        accepted: Option<AcceptedTcpLimits>,
        /// Actual native creations, including failed attempts. One successful
        /// listener per declaration; Unknown originals never grant replacement.
        max_bind_attempts: NonZeroUsize,
    },
    /// Linux `TPROXY` transparent TCP listener (`IP_TRANSPARENT` / `IPV6_TRANSPARENT`).
    TransparentTcpListener {
        destination: Destination,
        accepted: Option<AcceptedTcpLimits>,
        max_bind_attempts: NonZeroUsize,
    },
    DatagramListener {
        accepted: Option<DatagramPeerLimits>,
        destination: Destination,
        max_bind_attempts: NonZeroUsize,
        /// Waiting plus in-flight sends over the same original listener. No
        /// payload storage or worker task is implicitly allocated by this bound.
        max_pending_sends: NonZeroUsize,
    },
    /// Linux `TPROXY` transparent UDP listener (`IP_TRANSPARENT` + `IP_RECVORIGDSTADDR`).
    TransparentDatagramListener {
        accepted: Option<DatagramPeerLimits>,
        destination: Destination,
        max_bind_attempts: NonZeroUsize,
        max_pending_sends: NonZeroUsize,
    },
    /// Pure same-Host software Packet workspaces. No UDP/provider/native right.
    LogicalPacketWorkspaces {
        workspaces: [NonZeroUsize; 2],
        control_workspace: Option<NonZeroUsize>,
        supplemental: PacketSupplementalMemory,
    },
    /// Two concrete read/decode allocations for the referenced original UDP
    /// descriptor in this same spec; no native I/O or tasks are granted here.
    PacketDatagramReads {
        datagram: usize,
        workspaces: [NonZeroUsize; 2],
        /// Optional actual control-output allocation, prepaid in the same Host
        /// total Transmit lane before this descriptor attempts native IO.
        control_workspace: Option<NonZeroUsize>,
        supplemental: PacketSupplementalMemory,
    },
    /// A literal outbound peer on the actual host network generation. The
    /// current provider supports exactly one socket and one acquisition attempt
    /// (including failures), default dial policy and no preferred source port.
    OutboundDatagram {
        peer: std::net::SocketAddr,
        network_generation: zero_core::component::NetworkGeneration,
        max_sockets: NonZeroUsize,
    },
    /// One concrete host original, issued once to its same-Scope driver.
    ControlledPacketDevice {
        name: Arc<str>,
        binding: PacketDeviceBinding,
    },
    Device {
        name: Arc<str>,
        ownership: DeviceOwnership,
    },
    /// Read-only file service under one declared root. Each actual accepted
    /// session has one retained original and one bounded blocking job at a time.
    FileTree {
        root: PathBuf,
        max_sessions: NonZeroUsize,
    },
    /// One exact-path lock/read/append/atomic-replace original graph.
    /// Its provider retains native receipts independently of the caller Scope.
    ControlledJournal {
        spec: crate::journal::JournalSpec,
    },
    File {
        path: PathBuf,
        max_bytes: usize,
    },
    BackgroundCarrier,
    /// One same-job loopback handoff. It owns its actual TCP and optional
    /// same-port UDP reservations, plus at most one inline readiness probe.
    /// No task, user network grant or process start is implicit in this record.
    ProcessEndpoint {
        process_ordinal: usize,
        spec: crate::owned_process::ProcessEndpointSpec,
    },
    /// Native child starts for this component generation. Arguments and
    /// environment remain protocol-owned; containment belongs to its provider.
    Process {
        program: PathBuf,
        max_starts: NonZeroUsize,
    },
}

/// A static ownership description, resolved to IDs by the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceOwner {
    Component,
    Endpoint(Arc<str>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentSpec {
    pub owner: ResourceOwner,
    pub roles: Vec<RoleKind>,
    pub dependencies: Vec<ComponentId>,
    /// Protocol-owned, secret-free equality identity of validated static options.
    pub static_identity: Arc<[u8]>,
    pub resources: Vec<ResourceDeclaration>,
    /// Maximum registered tasks, including undelivered completion records.
    /// None grants no internal tasks; it never means unlimited capacity.
    pub task_limit: Option<NonZeroUsize>,
}

/// Unique server receiver and bounded send-only clones, with no close authority.
/// The granting host retains the exact
/// native owner/controller before creation and confirms cleanup independently.
pub struct GrantedPacketSourceDriver {
    pub origin: crate::controlled_datagram::provider::NativeDatagramOrigin,
    pub checkpoint: super::packet::PacketSourceCheckpoint,
}
/// Unique transfer of already-paid memory, including the original paid arrays.
/// `receive` includes the two `reads` as its first entries; no storage is copied.
#[cfg(feature = "native-packet-origin")]
pub struct GrantedLogicalPacketWorkspaces {
    pub reads: [zero_tun::packet_memory::NativeReadGrant; 2],
    pub control: Option<zero_tun::packet_memory::NativeReadGrant>,
    pub receive: zero_tun::packet_memory::PacketReadBatch,
    pub transmit_copy: Option<zero_tun::packet_memory::NativeReadGrant>,
    pub transmit_target: Option<zero_tun::packet_memory::NativeReadGrant>,
}
pub struct GrantedDatagramListener {
    pub rx: crate::controlled_datagram::listener::ControlledDatagramListenerRx,
    pub tx: crate::controlled_datagram::listener::ControlledDatagramListenerTx,
}

/// The host implements access only for resources declared by this component.
/// Calls are deferred until ResourceLifecycle::start, after ownership is installed.
#[derive(Debug, Clone, Copy)]
pub struct InboundListenerEndpoints {
    pub external: std::net::SocketAddr,
    pub stream: std::net::SocketAddr,
    pub datagram: std::net::SocketAddr,
}
pub trait ResourceAccess: Send + Sync {
    /// Actual owner receipt custody only, including its retiring original.
    /// False means no exact bounded receiver accepted the fault. The producer
    /// retains its original and receipt; this neither grants IO nor closes it.
    fn receive_packet_driver_failure(
        &self,
        _grant: &GrantedPacketServiceCaller,
        _source: Arc<super::ChannelError>,
    ) -> Result<bool, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Close,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }

    /// Same real Packet actor and actual host graph. This attaches cleanup
    /// custody only; it neither mints Native IO nor reconstructs a registrar.
    fn packet_driver_caller(
        &self,
        _original: &crate::controlled_carrier::CarrierOrigin,
        _driver: &super::scope::TaskJoinWitness,
        _binding: super::network::UpstreamBinding,
        _call: super::network::CarrierContext,
    ) -> Result<GrantedPacketServiceCaller, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }
    fn service_datagram_target_issuer(
        &self,
        _grant: &crate::controlled_carrier::CarrierGrant,
        _actor: &crate::contract::scope::TaskJoinWitness,
        _binding: &crate::contract::network::UpstreamBinding,
        _endpoint: &Destination,
        _identity: &crate::contract::context::RequestIdentity,
        _call: &crate::contract::network::CarrierContext,
    ) -> Result<crate::controlled_carrier::loan::ServiceDatagramTargetIssuer, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }

    /// The same declared journal controller/grant. No raw File is exported.
    fn journal(&self, _ordinal: usize) -> Result<crate::journal::JournalGrant, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }

    /// Pure sources of this exact Host declaration graph. An original's matched
    /// custody record may retain this data before IO; only its outer cleanup
    /// receiver may publish it in a lifecycle failure. Never return it through
    /// a per-slot control error or feed it back into this declaration receiver.
    /// No collection, IO, ACK or close authority.
    fn declared_resource_sources(&self) -> Option<super::lifecycle::DeclaredResourceSources> {
        None
    }

    /// Retain an actual protocol-cleanup failure in this exact Host/Scope's
    /// existing lifecycle receiver. This transfers fault metadata only, never
    /// IO, close, task, native/user completion or Host registration ACK.
    /// The source must contain only diagnostic data: do not put this receiver,
    /// its returned canonical RF, ResourceAccess or Root back into its causes.
    fn receive_protocol_failure(
        &self,
        _scope: &super::scope::TaskScopeIdentity,
        _source: &crate::contract::RetainedError,
    ) -> Result<Arc<super::lifecycle::ResourceFailure>, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Close,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }

    /// Receive diagnostic rows from an already owned actual close report.
    /// This does not authenticate a foreign acquisition: the caller must have
    /// retained and validated its original controller/adoption before IO.
    /// Task IDs/classes and RF instance/controller stay those of that report;
    /// no join, native/view close or Host registration ACK is manufactured.
    fn receive_protocol_report(
        &self,
        _scope: &super::scope::TaskScopeIdentity,
        _report: &mut super::lifecycle::CloseReport,
    ) -> Result<Option<Arc<super::lifecycle::ResourceFailure>>, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Close,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }

    /// Same actual Host metadata accounting, including allocations made before
    /// native acquisition. This grants no IO, task, native-close or policy right.
    /// A Kernel caller must propagate denial; it cannot create a local Root.
    fn packet_driver_metadata(&self) -> Result<PacketDriverMetadataView, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }
    /// Passive, per-owner diagnostic counters only. No resource authority.
    fn resource_recorder(&self) -> crate::resource_metrics::Recorder {
        Default::default()
    }
    /// The same Host's pure buffer accounting. This confers no acquisition,
    /// IO, task, native-close, logical-user or Scope authority. Missing actual
    /// production accounting cannot fall back to an independent local book.
    fn carrier_buffer_budget(&self) -> Option<crate::controlled_carrier::CarrierBufferBudget> {
        None
    }
    /// The actual same Host DNS wire allocation view. No raw Counter, limit
    /// setter, candidate/issuer or IO permission is exposed. Kernel DNS cannot
    /// replace a missing view with an independent book; headers keep their lane.
    fn dns_wire_buffer_budget(&self) -> Option<zero_traits::packet_metadata::PacketMetadataBudget> {
        None
    }

    /// Seal one actual direct resource dependency before borrowing its existing
    /// stream. Default-deny; metadata IDs alone do not authorize a loan.
    fn dependency_stream_loan_issuer(
        &self,
        _dependency: zero_core::component::ComponentInstanceId,
        _endpoint: &zero_core::request::Destination,
        _binding: &super::network::UpstreamBinding,
        _grant: &crate::controlled_carrier::CarrierGrant,
    ) -> Result<crate::controlled_carrier::loan::CarrierDependencyLoanIssuer, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }

    /// Seal the exact registered Accepted Source dependency for an existing
    /// stream reservation. This returns metadata only; no IO, Scope, task or
    /// close permission follows from a caller-provided Source ID.
    fn accepted_dependency_stream_loan_issuer(
        &self,
        _dependency: zero_core::component::ComponentInstanceId,
        _source: &crate::AcceptedTcpCarrierOrigin,
        _endpoint: &zero_core::request::Destination,
        _binding: &super::network::UpstreamBinding,
        _grant: &crate::controlled_carrier::CarrierGrant,
    ) -> Result<crate::controlled_carrier::loan::CarrierDependencyLoanIssuer, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }

    /// Metadata of this same original Packet source only; no grant or task API.
    fn packet_source_pause(&self) -> Option<Arc<super::packet::PacketSourcePause>> {
        None
    }

    #[cfg(feature = "native-packet-origin")]
    /// Consume the same actual Source wire's pre-bind launch reservation.
    /// This is no TaskId/IO authority: the original Host start fence still
    /// applies when the unique launch is consumed by the real wire body.
    fn take_packet_source_wire_launch(
        &self,
        _datagram: usize,
    ) -> Result<super::scope::TaskLaunch, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }
    /// Consume only the cold-paid declaration for this actual registered actor.
    /// These are memory promises, never native IO or a close receipt.
    #[cfg(feature = "native-packet-origin")]
    fn take_logical_packet_workspaces(
        &self,
        _ordinal: usize,
        _driver: &TaskJoinWitness,
    ) -> Result<GrantedLogicalPacketWorkspaces, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }
    fn take_packet_datagram_reads(
        &self,
        _datagram: usize,
    ) -> Result<[zero_tun::packet_memory::NativeReadGrant; 2], BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }
    #[cfg(feature = "native-packet-origin")]
    fn take_packet_datagram_receive_workspace(
        &self,
        _datagram: usize,
        _reader: usize,
    ) -> Result<zero_tun::packet_memory::NativeReadGrant, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }
    #[cfg(feature = "native-packet-origin")]
    fn take_packet_datagram_control(
        &self,
        _datagram: usize,
    ) -> Result<Option<zero_tun::packet_memory::NativeReadGrant>, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }
    #[cfg(feature = "native-packet-origin")]
    fn install_packet_source_memory(
        &self,
        _datagram: usize,
        _memory: super::packet::PacketSourceMemory,
    ) -> Result<(), BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }
    /// Same exact declared original IO/view and, when present, its actual
    /// wire registration ACK. This read grants no IO and is not whole-component
    /// Scope or publication completion. Unknown/custom providers return false.
    fn bound_datagram_retired(&self, _ordinal: usize) -> bool {
        false
    }
    /// Activate only the same cold-installed finite native provider and its
    /// host-issued binding. The source supplies no policy, callback or issuer.
    fn activate_bound_datagram(
        &self,
        _ordinal: usize,
        _driver: &super::scope::TaskJoinWitness,
    ) -> Result<DatagramBindingId, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }

    /// Deterministically close the previously bound UDP descriptor for this
    /// live driver (after its view has been returned) and open a fresh UDP
    /// descriptor bound to `expected_network_generation`.
    fn rebind_bound_datagram(
        &self,
        _ordinal: usize,
        _peer: std::net::SocketAddr,
        _expected_network_generation: zero_core::component::NetworkGeneration,
    ) -> Result<GrantedBoundDatagram, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }

    /// Reserve the same Host total before the actual software source can
    /// construct/acquire its physical ancestor. No provider is published here.
    /// Specific actual inbound Source startup; never reopens a bounded Slot's
    /// generic start phase or reconstructs authority from a Scope identity.
    fn register_software_packet_source_driver(
        &self,
        _driver: &crate::contract::scope::TaskJoinWitness,
    ) -> Result<crate::controlled_carrier::LogicalPacketProviderRegistration, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            crate::contract::Impact::Component,
        ))
    }
    /// The complete registered wire set; no representative may stand for peers.
    /// The existing singular Source entry keeps its separate real provider path.
    fn register_software_packet_source_drivers(
        &self,
        _drivers: &[TaskJoinWitness],
    ) -> Result<crate::controlled_carrier::LogicalPacketProviderRegistration, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }
    fn prepare_logical_packet_source(
        &self,
        _source: &crate::controlled_carrier::LogicalPacketProviderRegistration,
    ) -> Result<(), BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }

    /// Install only this actual Host Scope's registered software Packet driver.
    /// Its separately owned physical ancestor receives no native-close proof.
    fn install_logical_packet_source(
        &self,
        _source: crate::controlled_carrier::LogicalPacketProviderRegistration,
    ) -> Result<(), BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }

    /// Read the same actual linked Packet source dependency installed by the
    /// host. This grants no IO and cannot create a source or close receipt.
    fn packet_carrier_origin(
        &self,
    ) -> Result<crate::controlled_carrier::CarrierOrigin, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }
    /// Match the actual acquired listener controller and this same Scope's
    /// real wire task before its unique views are allowed to perform I/O.
    fn register_packet_source_driver(
        &self,
        _original: &crate::controlled_datagram::listener::DatagramListenerIdentity,
        _witness: &TaskJoinWitness,
    ) -> Result<GrantedPacketSourceDriver, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }
    fn open_component_stream(
        &self,
        _driver: &TaskJoinWitness,
        _tasks: &super::scope::WeakTaskRegistrar,
        _endpoint: zero_traits::FallbackEndpoint,
    ) -> BoxFuture<'_, Result<crate::TcpRelayStream, BuildError>> {
        Box::pin(async {
            Err(super::ChannelError::new(
                super::Stage::Prepare,
                super::Reason::Unsupported,
                super::Impact::Component,
            ))
        })
    }
    fn open_inbound_stream(
        &self,
        _caller: crate::AcceptedCaller,
        _endpoint: zero_traits::FallbackEndpoint,
    ) -> BoxFuture<'_, Result<crate::TcpRelayStream, BuildError>> {
        Box::pin(async {
            Err(super::ChannelError::new(
                super::Stage::Prepare,
                super::Reason::Unsupported,
                super::Impact::Session,
            ))
        })
    }

    fn open_accepted_datagram(
        &self,
        _caller: &crate::AcceptedCaller,
    ) -> Result<GrantedDatagramListener, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Session,
        ))
    }

    fn register_metadata_pool(
        &self,
        _ordinal: usize,
        _actual: crate::controlled_datagram::metadata_pool::MetadataPoolRegistration,
        _tasks: &crate::contract::scope::TaskRegistrar,
    ) -> Result<(), BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }
    fn open_root_datagram(
        &self,
        _request: &RootDatagramRequest,
        _query: &super::scope::TaskJoinWitness,
    ) -> Result<GrantedRootDatagram, RootDatagramAttemptFailure> {
        Err(RootDatagramAttemptFailure::denied(
            super::ChannelError::new(
                super::Stage::Prepare,
                super::Reason::Unsupported,
                super::Impact::Component,
            ),
        ))
    }
    fn close_root_datagram(
        &self,
        _usage: RootDatagramUse,
    ) -> Result<RootDatagramClosed, super::ChannelError> {
        Err(super::ChannelError::new(
            super::Stage::Close,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }

    /// Bind the already installed sole physical owner to this exact canonical
    /// declaration ordinal and actual host scope. This grants no task/session
    /// and supplies no external-user completion receipt. Default deny.
    fn register_controlled_carrier(
        &self,
        _ordinal: usize,
        _registration: crate::controlled_carrier::CarrierOwnerRegistration,
        _tasks: &TaskRegistrar,
    ) -> Result<crate::controlled_carrier::CarrierOwnerBinding, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }
    /// Accept only an opaque exact-original users/actual-join reception proof.
    /// Cleanup confirmation remains allowed after admission closes. Native main
    /// and probe receipts and host task-publication ACKs remain independent.
    fn confirm_metadata_users(
        &self,
        _ordinal: usize,
        _receipt: &crate::controlled_datagram::metadata::users::MetadataUsersClosedReceipt,
        _tasks: &TaskRegistrar,
    ) -> Result<(), BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Close,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }
    /// Inbound ancillary ICMP only. The installed host retains the original
    /// native controller before synchronous creation; no egress/process grant.
    /// The unique view must stay in that same component's actual Scope.
    fn open_inbound_file_tree(
        &self,
        _caller: crate::AcceptedCaller,
        _root: PathBuf,
    ) -> Result<crate::file::tree::FileTreeSession, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }
    fn bind_outbound_icmp(
        &self,
        attempt: crate::controlled_datagram::metadata_pool::MetadataIcmpAttempt,
    ) -> Result<crate::controlled_icmp::ControlledIcmpSocket, BuildError> {
        let _ = attempt;
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }
    fn bind_inbound_icmp(
        &self,
        _source: std::net::IpAddr,
    ) -> Result<crate::controlled_icmp::ControlledIcmpSocket, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }
    fn listen_metadata_datagram(
        &self,
        _request: MetadataDatagramRequest,
    ) -> BoxFuture<'_, Result<GrantedMetadataListener, BuildError>> {
        Box::pin(async {
            let mut failure = super::ChannelError::new(
                super::Stage::Prepare,
                super::Reason::Unsupported,
                super::Impact::Component,
            );
            failure.delivery = super::DeliveryState::NotSubmitted;
            Err(failure)
        })
    }
    /// Default deny. Success must be installed synchronously in the protocol's
    /// persistent socket owner before callbacks, generation checks or awaits.
    /// The actual host selection is returned; protocols cannot supply one.
    fn open_outbound_datagram(
        &self,
        _: OutboundDatagramRequest,
    ) -> Result<GrantedOutboundDatagram, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::InvalidConfig,
            super::Impact::Component,
        )
        .with_source(std::io::Error::other("undeclared outbound datagram")))
    }
    /// Synchronous so the persistent protocol owner can install the returned
    /// Child before any await. Default deny; only the host grants native starts.
    /// Actual public and kernel-side endpoints of a declared listener handoff.
    fn inbound_endpoints(&self) -> Result<InboundListenerEndpoints, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }
    /// Start-only, bounded readiness I/O. True means an actual connection was
    /// established and its original controller confirmed closed; never peer readiness for UDP.
    fn probe_inbound_listener(
        &self,
        _deadline: tokio::time::Instant,
    ) -> BoxFuture<'_, Result<bool, BuildError>> {
        Box::pin(async {
            Err(super::ChannelError::new(
                super::Stage::Prepare,
                super::Reason::Unsupported,
                super::Impact::Component,
            ))
        })
    }
    fn spawn_process(&self, _: ProcessRequest) -> Result<tokio::process::Child, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::InvalidConfig,
            super::Impact::Component,
        )
        .with_source(std::io::Error::other("undeclared native process")))
    }
    /// Cold original installed by the actual host before native acquisition.
    /// The existing registered actor starts/drives it; no second Scope exists.
    #[cfg(any(unix, windows))]
    fn prepare_owned_process(
        &self,
        _: ProcessRequest,
        _: &super::scope::TaskRegistrar,
    ) -> Result<std::sync::Arc<crate::owned_process::OwnedProcess>, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::InvalidConfig,
            super::Impact::Component,
        )
        .with_source(std::io::Error::other("undeclared owned process")))
    }
    /// The same declared provider's durable read-only retirement observation.
    /// Obtain this before an attempt: absence is not a no-native disposition.
    #[cfg(any(unix, windows))]
    fn process_endpoint_retirement(
        &self,
        _: usize,
    ) -> Option<std::sync::Arc<dyn crate::owned_process::ProcessEndpointRetirement>> {
        None
    }
    /// Start-only, same actual Process entry. The host stores this cold owner
    /// before it creates either native reservation. No protocol environment is read.
    #[cfg(any(unix, windows))]
    fn reserve_process_endpoint(
        &self,
        _: usize,
        _: &super::scope::TaskRegistrar,
        _: &super::scope::TaskJoinWitness,
    ) -> Result<std::sync::Arc<crate::owned_process::ProcessEndpointHandoff>, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }
    /// Explicitly associates the exact prepared job with its actual handoff.
    #[cfg(any(unix, windows))]
    fn prepare_owned_process_with_endpoint(
        &self,
        _: ProcessRequest,
        _: &super::scope::TaskRegistrar,
        _: &std::sync::Arc<crate::owned_process::ProcessEndpointHandoff>,
    ) -> Result<std::sync::Arc<crate::owned_process::OwnedProcess>, BuildError> {
        Err(super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        ))
    }
    fn select_bound_outbound_datagram(
        &self,
        _request: BoundDatagramRequest,
    ) -> Result<crate::EgressSelection, BuildError> {
        let mut failure = super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        );
        failure.delivery = super::DeliveryState::NotSubmitted;
        Err(failure)
    }
    /// Distinct default-deny capability. Never call the legacy opener and then
    /// infer a retry from its diagnostic source, delivery flag or error kind.
    #[expect(
        clippy::result_large_err,
        reason = "failed admission returns actual originals and retained cleanup custody without an unbudgeted allocation"
    )]
    fn open_bound_datagram_attempt(
        &self,
        _request: BoundDatagramRequest,
    ) -> Result<GrantedBoundDatagram, BoundDatagramAttemptFailure> {
        let mut error = super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        );
        error.delivery = super::DeliveryState::NotSubmitted;
        Err(BoundDatagramAttemptFailure::denied(error))
    }
    fn open_bound_outbound_datagram(
        &self,
        _request: BoundDatagramRequest,
    ) -> Result<GrantedBoundDatagram, BuildError> {
        let mut failure = super::ChannelError::new(
            super::Stage::Prepare,
            super::Reason::Unsupported,
            super::Impact::Component,
        );
        failure.delivery = super::DeliveryState::NotSubmitted;
        Err(failure)
    }

    fn read_file(
        &self,
        path: PathBuf,
        max_bytes: usize,
    ) -> BoxFuture<'_, Result<Vec<u8>, BuildError>>;
    fn listen_tcp(
        &self,
        address: Destination,
    ) -> BoxFuture<'_, Result<crate::ControlledTcpListener, BuildError>>;
    fn listen_datagram(
        &self,
        address: Destination,
    ) -> BoxFuture<'_, Result<GrantedDatagramListener, BuildError>>;
    /// The caller registers its actual driver first. This grants only that
    /// driver's unique I/O view; the native controller stays in HostResources.
    fn open_packet_device(
        &self,
        _name: Arc<str>,
        _driver: super::scope::TaskJoinWitness,
    ) -> BoxFuture<'_, Result<GrantedPacketDevice, BuildError>> {
        Box::pin(async {
            let mut error = super::ChannelError::new(
                super::Stage::Prepare,
                super::Reason::Unsupported,
                super::Impact::Component,
            );
            error.delivery = super::DeliveryState::NotSubmitted;
            Err(error)
        })
    }
    #[cfg(all(feature = "native-packet-origin", target_os = "macos"))]
    fn receive_packet_device_helper_failure(
        &self,
        _identity: &PacketDeviceIdentity,
        _witness: &super::scope::TaskJoinWitness,
        _source: Arc<BuildError>,
    ) -> Result<bool, BuildError> {
        Ok(false)
    }
    #[cfg(all(feature = "native-packet-origin", target_os = "macos"))]
    fn packet_device_helper_retired(
        &self,
        _identity: &PacketDeviceIdentity,
        _witness: &super::scope::TaskJoinWitness,
    ) -> bool {
        false
    }
    fn open_device(&self, name: Arc<str>) -> BoxFuture<'_, Result<BoxPacketSession, BuildError>>;
}

pub struct BuildContext {
    pub component: ComponentId,
    pub generation: ResourceGeneration,
    /// Actual generations resolved by the host's validated dependency graph.
    pub dependencies: Arc<[ComponentInstanceId]>,
    pub roles: ComponentRoleIds,
    pub resources: Arc<dyn ResourceAccess>,
    pub tasks: TaskRegistrar,
    pub cancel: CancellationToken,
    /// Granted only when the descriptor declares a background control carrier.
    pub background_carrier: Option<UpstreamTransport>,
}

impl BuildContext {
    pub fn instance(&self) -> ComponentInstanceId {
        ComponentInstanceId {
            component: self.component,
            generation: self.generation,
        }
    }
    /// Typed identity lookup only; never a recovery of private options or roles.
    pub fn dependency(&self, component: ComponentId) -> Option<ComponentInstanceId> {
        self.dependencies
            .iter()
            .find(|instance| instance.component == component)
            .copied()
    }
}

#[derive(Default)]
pub struct ComponentRoles {
    /// Actual accepted Source custody, published with real executable roles.
    /// This issues no native grant; the Slot binds the same Host Root before start.
    pub accepted_carriers: Option<Arc<crate::controlled_carrier::AcceptedCarrierProvider>>,

    pub stream: Option<Arc<dyn DynStreamOutbound>>,
    pub datagram: Option<Arc<dyn DynDatagramOutbound>>,
    pub packet: Option<Arc<dyn DynPacketOutbound>>,
    pub inbound: Option<Box<dyn DynInboundSource>>,
    pub observation: Option<Arc<dyn IoObserver>>,
}

/// There is exactly one resource owner; role handles never own device shutdown.
pub struct ComponentInstance {
    pub lifecycle: Box<dyn DynResourceLifecycle>,
    pub roles: ComponentRoles,
}

pub trait ComponentFactory: Send + Sync + 'static {
    type Options: Send + Sync + 'static;
    /// Pure description, with no resource acquisition.
    fn describe(&self, options: &Self::Options) -> ComponentSpec;
    /// Synchronous state construction only. No bind, device or task start here.
    fn build(
        &self,
        options: Arc<Self::Options>,
        context: BuildContext,
    ) -> Result<ComponentInstance, BuildError>;
}
