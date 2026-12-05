//! Bounded constructor bindings into the canonical declaration list. These
//! contain no recipes, process arguments/environment or historical resources.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::component) enum DeclaredResourceKind {
    AcceptedSources,
    ControlledOutboundStream,
    ControlledCarrierPool,
    ControlledServiceStream,
    ControlledServiceDatagram,
    ControlledDatagramCarrier,
    ControlledOutboundDatagram,
    ControlledDirectStream,
    ControlledDirectCarrier,
    ControlledPacketDevice,
    PacketDatagramReads,
    LogicalPacketWorkspaces,
    ControlledNodeStream,
    ControlledNodeCarrier,
    NativeIcmp,
    MetadataDatagram,
    ControlledMetadataDatagram,
    File,
    ControlledJournal,
    FileTree,
    TcpListener,
    DatagramListener,
    AcceptedDatagram,
    DatagramAssociations,
    InboundTargets,
    ComponentTargets,
    Process,
    Device,
    BackgroundCarrier,
    OutboundDatagram,
    BoundOutboundDatagram,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::component) enum DeclarationProvider {
    AcceptedSources(bool),
    File(usize),
    Journal(usize),
    Native(usize),
    Carrier(usize),
    Metadata(usize),
    MetadataPool(usize),
    RootDatagram(usize),
    PacketDevice(usize),
    PacketReads(usize),
    BoundDatagram(usize),
    Icmp,
    #[cfg(any(unix, windows))]
    Process(usize),
    Unaccounted,
}
#[derive(Clone, Debug)]
pub(in crate::component) struct DeclarationEvidence {
    pub ordinal: usize,
    pub kind: DeclaredResourceKind,
    /// Index into this same snapshot's actual File/native observations. The
    /// index supplies coverage only; its actual witness must still confirm.
    pub provider: DeclarationProvider,
}
pub(super) enum CoverageBinding {
    AcceptedSources,
    Carrier(DeclaredResourceKind),
    Metadata,
    MetadataPool,
    RootDatagram,
    PacketDevice,
    PacketReads,
    LogicalWorkspaces,
    BoundDatagram,
    Icmp,
    File(PathBuf),
    Journal,
    Tcp(SocketAddr),
    Datagram(SocketAddr),
    Unaccounted(DeclaredResourceKind),
}
impl CoverageBinding {
    pub(super) fn new(
        component: ComponentId,
        declaration: &ResourceDeclaration,
    ) -> Result<Self, ChannelError> {
        Ok(match declaration {
            ResourceDeclaration::AcceptedCarrierSources { .. } => Self::AcceptedSources,
            ResourceDeclaration::ControlledPacketDevice { .. } => Self::PacketDevice,
            ResourceDeclaration::PacketDatagramReads { .. } => Self::PacketReads,
            ResourceDeclaration::LogicalPacketWorkspaces { .. } => Self::LogicalWorkspaces,
            ResourceDeclaration::ControlledOutboundDatagram { .. } => Self::RootDatagram,
            ResourceDeclaration::ControlledCarrierPool { .. }
            | ResourceDeclaration::ControlledAssociationPool { .. } => {
                Self::Carrier(DeclaredResourceKind::ControlledCarrierPool)
            }
            ResourceDeclaration::ControlledServiceStream { .. } => {
                Self::Carrier(DeclaredResourceKind::ControlledServiceStream)
            }
            ResourceDeclaration::ControlledServiceDatagram { .. } => {
                Self::Carrier(DeclaredResourceKind::ControlledServiceDatagram)
            }
            ResourceDeclaration::ControlledOutboundStream { .. } => {
                Self::Carrier(DeclaredResourceKind::ControlledOutboundStream)
            }
            ResourceDeclaration::ControlledDatagramCarrier { .. } => {
                Self::Carrier(DeclaredResourceKind::ControlledDatagramCarrier)
            }
            ResourceDeclaration::ControlledNodeCarrier { .. } => {
                Self::Carrier(DeclaredResourceKind::ControlledNodeCarrier)
            }
            ResourceDeclaration::ControlledNodeStream { .. } => {
                Self::Carrier(DeclaredResourceKind::ControlledNodeStream)
            }
            ResourceDeclaration::ControlledDirectStream { .. } => {
                Self::Carrier(DeclaredResourceKind::ControlledDirectStream)
            }
            ResourceDeclaration::ControlledDirectCarrier { .. } => {
                Self::Carrier(DeclaredResourceKind::ControlledDirectCarrier)
            }
            ResourceDeclaration::ListenerHandoff { .. } => {
                return Err(super::error(
                    component,
                    zero_platform_tokio::contract::Reason::Unsupported,
                    "listener handoff requires its actual inbound host originals",
                ));
            }
            ResourceDeclaration::MetadataDatagram { .. } => Self::Metadata,
            ResourceDeclaration::ControlledMetadataDatagram { .. }
            | ResourceDeclaration::ControlledMetadataCarrier { .. } => Self::MetadataPool,
            ResourceDeclaration::NativeIcmp { .. } => Self::Icmp,
            ResourceDeclaration::FileTree { .. } => {
                Self::Unaccounted(DeclaredResourceKind::FileTree)
            }
            ResourceDeclaration::File { path, .. } => Self::File(path.clone()),
            ResourceDeclaration::ControlledJournal { .. } => Self::Journal,
            ResourceDeclaration::TcpListener { destination, .. }
            | ResourceDeclaration::TransparentTcpListener { destination, .. } => {
                Self::Tcp(sockets::literal(component, destination)?)
            }
            ResourceDeclaration::DatagramListener { destination, .. }
            | ResourceDeclaration::TransparentDatagramListener { destination, .. } => {
                Self::Datagram(sockets::literal(component, destination)?)
            }
            // This requires the actual accepted entry's original provider.
            // A normal catalog declaration alone must never qualify it.
            ResourceDeclaration::ComponentTargets { .. } => {
                Self::Unaccounted(DeclaredResourceKind::ComponentTargets)
            }
            ResourceDeclaration::InboundTargets { .. } => {
                Self::Unaccounted(DeclaredResourceKind::InboundTargets)
            }
            ResourceDeclaration::DatagramAssociations { .. } => {
                Self::Unaccounted(DeclaredResourceKind::DatagramAssociations)
            }
            ResourceDeclaration::AcceptedDatagram { .. } => {
                Self::Unaccounted(DeclaredResourceKind::AcceptedDatagram)
            }
            ResourceDeclaration::Process { .. } | ResourceDeclaration::ProcessEndpoint { .. } => {
                Self::Unaccounted(DeclaredResourceKind::Process)
            }
            ResourceDeclaration::Device { .. } => Self::Unaccounted(DeclaredResourceKind::Device),
            ResourceDeclaration::BackgroundCarrier => {
                Self::Unaccounted(DeclaredResourceKind::BackgroundCarrier)
            }
            ResourceDeclaration::OutboundDatagram { .. } => {
                Self::Unaccounted(DeclaredResourceKind::OutboundDatagram)
            }
            ResourceDeclaration::BoundOutboundDatagram { .. } => Self::BoundDatagram,
        })
    }
    pub(super) fn observe(
        &self,
        ordinal: usize,
        files: &[evidence::FileIoEvidence],
        native: &[evidence::NativeIoEvidence],
    ) -> DeclarationEvidence {
        let (kind, provider) = match self {
            Self::AcceptedSources => (DeclaredResourceKind::AcceptedSources, None),
            Self::Carrier(kind) => (*kind, None),
            Self::Icmp => (DeclaredResourceKind::NativeIcmp, None),
            Self::Metadata => (DeclaredResourceKind::MetadataDatagram, None),
            Self::MetadataPool => (DeclaredResourceKind::ControlledMetadataDatagram, None),
            Self::RootDatagram => (DeclaredResourceKind::ControlledOutboundDatagram, None),
            Self::PacketDevice => (DeclaredResourceKind::ControlledPacketDevice, None),
            Self::PacketReads => (DeclaredResourceKind::PacketDatagramReads, None),
            Self::LogicalWorkspaces => (DeclaredResourceKind::LogicalPacketWorkspaces, None),
            Self::BoundDatagram => (DeclaredResourceKind::BoundOutboundDatagram, None),
            Self::Journal => (DeclaredResourceKind::ControlledJournal, None),
            Self::File(path) => (
                DeclaredResourceKind::File,
                files
                    .iter()
                    .position(|file| &file.path == path)
                    .map(DeclarationProvider::File),
            ),
            Self::Tcp(address) => (
                DeclaredResourceKind::TcpListener,
                native
                    .iter()
                    .position(|owner| owner.tcp && &owner.address == address)
                    .map(DeclarationProvider::Native),
            ),
            Self::Datagram(address) => (
                DeclaredResourceKind::DatagramListener,
                native
                    .iter()
                    .position(|owner| !owner.tcp && &owner.address == address)
                    .map(DeclarationProvider::Native),
            ),
            Self::Unaccounted(kind) => (*kind, None),
        };
        DeclarationEvidence {
            ordinal,
            kind,
            provider: provider.unwrap_or(DeclarationProvider::Unaccounted),
        }
    }
}
impl evidence::HostIoEvidence {
    /// Physical facts only. Slot must also close admission, complete protocol
    /// cleanup and join its actual scope/transferred child graph before sealing.
    pub(in crate::component) fn physical_confirmed(&self) -> bool {
        if self.declarations.len() != self.declared_count {
            return false;
        }
        let mut files = vec![false; self.files.len()];
        let mut journals = vec![false; self.journals.len()];
        let mut metapools = vec![false; self.metapools.len()];
        let mut native = vec![false; self.native.len()];
        let mut carriers = vec![false; self.carriers.len()];
        let mut metadata = vec![false; self.metadata.len()];
        let mut roots = vec![false; self.roots.len()];
        let mut packets = vec![false; self.packets.len()];
        let mut reads = vec![false; self.reads.len()];
        let mut bounds = vec![false; self.bounds.len()];
        #[cfg(any(unix, windows))]
        let mut processes = vec![false; self.processes.len()];
        let mut icmp_seen = false;
        for (ordinal, declaration) in self.declarations.iter().enumerate() {
            if declaration.ordinal != ordinal {
                return false;
            }
            let confirmed = match declaration.provider {
                DeclarationProvider::AcceptedSources(returned)
                    if declaration.kind == DeclaredResourceKind::AcceptedSources =>
                {
                    returned
                }
                #[cfg(any(unix, windows))]
                DeclarationProvider::Process(index)
                    if declaration.kind == DeclaredResourceKind::Process =>
                {
                    match (self.processes.get(index), processes.get_mut(index)) {
                        (Some(owner), Some(seen))
                            if !*seen && owner.ordinal == ordinal && owner.registered =>
                        {
                            *seen = true;
                            owner.confirmed
                        }
                        _ => false,
                    }
                }
                DeclarationProvider::Icmp
                    if declaration.kind == DeclaredResourceKind::NativeIcmp && !icmp_seen =>
                {
                    icmp_seen = true;
                    self.icmp == Some(true)
                }
                DeclarationProvider::BoundDatagram(index)
                    if declaration.kind == DeclaredResourceKind::BoundOutboundDatagram =>
                {
                    match (self.bounds.get(index), bounds.get_mut(index)) {
                        (Some(owner), Some(seen)) if !*seen && owner.ordinal == ordinal => {
                            *seen = true;
                            owner.physical_confirmed()
                        }
                        _ => false,
                    }
                }

                DeclarationProvider::PacketDevice(index)
                    if declaration.kind == DeclaredResourceKind::ControlledPacketDevice =>
                {
                    match (self.packets.get(index), packets.get_mut(index)) {
                        (Some(owner), Some(seen)) if !*seen && owner.ordinal == ordinal => {
                            *seen = true;
                            owner.physical_confirmed()
                        }
                        _ => false,
                    }
                }

                DeclarationProvider::Journal(index)
                    if declaration.kind == DeclaredResourceKind::ControlledJournal =>
                {
                    match (self.journals.get(index), journals.get_mut(index)) {
                        (Some(owner), Some(seen)) if !*seen && owner.ordinal == ordinal => {
                            *seen = true;
                            owner.confirmed
                        }
                        _ => false,
                    }
                }
                DeclarationProvider::File(index)
                    if declaration.kind == DeclaredResourceKind::File =>
                {
                    match (self.files.get(index), files.get_mut(index)) {
                        (Some(file), Some(seen)) if !*seen => {
                            *seen = true;
                            file.physical_confirmed()
                        }
                        _ => false,
                    }
                }
                DeclarationProvider::Native(index) => {
                    match (self.native.get(index), native.get_mut(index)) {
                        (Some(owner), Some(seen))
                            if !*seen
                                && matches!(
                                    (declaration.kind, owner.tcp),
                                    (DeclaredResourceKind::TcpListener, true)
                                        | (DeclaredResourceKind::DatagramListener, false)
                                ) =>
                        {
                            *seen = true;
                            owner.confirmed || owner.known_no_acquisition
                        }
                        _ => false,
                    }
                }
                DeclarationProvider::Metadata(index)
                    if declaration.kind == DeclaredResourceKind::MetadataDatagram =>
                {
                    match (self.metadata.get(index), metadata.get_mut(index)) {
                        (Some(owner), Some(seen)) if !*seen && owner.ordinal == ordinal => {
                            *seen = true;
                            owner.physical_confirmed()
                        }
                        _ => false,
                    }
                }
                DeclarationProvider::Carrier(index)
                    if matches!(
                        declaration.kind,
                        DeclaredResourceKind::ControlledOutboundStream
                            | DeclaredResourceKind::ControlledCarrierPool
                            | DeclaredResourceKind::ControlledServiceStream
                            | DeclaredResourceKind::ControlledServiceDatagram
                            | DeclaredResourceKind::ControlledDatagramCarrier
                            | DeclaredResourceKind::ControlledNodeCarrier
                            | DeclaredResourceKind::ControlledNodeStream
                            | DeclaredResourceKind::ControlledDirectStream
                            | DeclaredResourceKind::ControlledDirectCarrier
                    ) =>
                {
                    match (self.carriers.get(index), carriers.get_mut(index)) {
                        (Some(owner), Some(seen))
                            if !*seen
                                && owner.ordinal == ordinal
                                && owner.kind == declaration.kind =>
                        {
                            *seen = true;
                            owner.physical_confirmed()
                        }
                        _ => false,
                    }
                }
                DeclarationProvider::PacketReads(index)
                    if matches!(
                        declaration.kind,
                        DeclaredResourceKind::PacketDatagramReads
                            | DeclaredResourceKind::LogicalPacketWorkspaces
                    ) =>
                {
                    match (self.reads.get(index), reads.get_mut(index)) {
                        (Some(owner), Some(seen)) if !*seen && owner.ordinal == ordinal => {
                            *seen = true;
                            owner.released
                        }
                        _ => false,
                    }
                }
                DeclarationProvider::RootDatagram(index)
                    if declaration.kind == DeclaredResourceKind::ControlledOutboundDatagram =>
                {
                    match (self.roots.get(index), roots.get_mut(index)) {
                        (Some(owner), Some(seen)) if !*seen && owner.ordinal == ordinal => {
                            *seen = true;
                            owner.physical_confirmed()
                        }
                        _ => false,
                    }
                }
                DeclarationProvider::MetadataPool(index)
                    if declaration.kind == DeclaredResourceKind::ControlledMetadataDatagram =>
                {
                    match (self.metapools.get(index), metapools.get_mut(index)) {
                        (Some(owner), Some(seen)) if !*seen && owner.ordinal == ordinal => {
                            *seen = true;
                            owner.physical_confirmed()
                        }
                        _ => false,
                    }
                }
                _ => false,
            };
            if !confirmed {
                return false;
            }
        }
        #[cfg(any(unix, windows))]
        if !processes.into_iter().all(|seen| seen) {
            return false;
        }
        icmp_seen == self.icmp.is_some()
            && files.into_iter().all(|seen| seen)
            && journals.into_iter().all(|seen| seen)
            && metapools.into_iter().all(|seen| seen)
            && native.into_iter().all(|seen| seen)
            && carriers.into_iter().all(|seen| seen)
            && metadata.into_iter().all(|seen| seen)
            && roots.into_iter().all(|seen| seen)
            && packets.into_iter().all(|seen| seen)
            && reads.into_iter().all(|seen| seen)
            && bounds.into_iter().all(|seen| seen)
    }
}

#[cfg(test)]
#[path = "../../../tests/resource_coverage.rs"]
mod tests;
