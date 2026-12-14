use super::*;
use crate::{dial, EgressSelection};
use std::net::SocketAddr;
use zero_traits::{AddressFamily, DialPolicy};

mod pending;
pub(super) use pending::PreparedRawDatagram;

#[derive(Debug)]
struct PhaseError {
    stage: &'static str,
    source: std_io::Error,
}
impl fmt::Display for PhaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.stage, self.source)
    }
}
impl std::error::Error for PhaseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}
fn phase(stage: &'static str, source: std_io::Error) -> Arc<std_io::Error> {
    Arc::new(std_io::Error::new(
        source.kind(),
        PhaseError { stage, source },
    ))
}
impl ControlledDatagramOwner {
    /// Pure policy preparation precedes socket creation. Once Socket::new
    /// succeeds, the original immediately enters this persistent owner.
    pub fn acquire(
        &mut self,
        peer: SocketAddr,
        preferred_port: Option<u16>,
        policy: &DialPolicy,
        selection: &EgressSelection,
    ) -> Result<ControlledDatagramSocket, DatagramAcquisitionError> {
        self.acquire_with_egress(peer, preferred_port, policy, selection, None)
    }
    /// Same persistent ownership as [`Self::acquire`], retaining `egress_control`
    /// so every non-blocking send syscall re-verifies bound-FD protection under
    /// the protector-transition read lock.
    pub fn acquire_with_egress(
        &mut self,
        peer: SocketAddr,
        preferred_port: Option<u16>,
        policy: &DialPolicy,
        selection: &EgressSelection,
        egress_control: Option<&crate::EgressInterfaceControl>,
    ) -> Result<ControlledDatagramSocket, DatagramAcquisitionError> {
        let socket =
            self.acquire_raw_with_egress(peer, preferred_port, policy, selection, egress_control)?;
        self.register_native(socket)
    }
    pub(super) fn acquire_raw_with_egress(
        &mut self,
        peer: SocketAddr,
        preferred_port: Option<u16>,
        policy: &DialPolicy,
        selection: &EgressSelection,
        egress_control: Option<&crate::EgressInterfaceControl>,
    ) -> Result<ControlledDatagramSocket, DatagramAcquisitionError> {
        let (entry, acquiring) = self.reserve()?;
        let (source, interface, v6_only, routing_mark) =
            match prepare_native(peer, preferred_port, policy, selection) {
                Ok(prepared) => prepared,
                Err(source) => return Err(self.no_native(&entry, phase("prepare", source))),
            };
        let bound_protector = selection
            .socket_protector_handle()
            .filter(|_| crate::socket_protector::SOCKET_PROTECTOR_EFFECTIVE);
        self.acquire_native(
            entry,
            acquiring,
            source,
            preferred_port,
            v6_only,
            interface,
            egress_control.cloned(),
            selection.socket_protector_ref(),
            bound_protector,
            routing_mark,
            false,
        )
    }
    /// Bind an exact server address without outbound policy or port fallback.
    pub(crate) fn bind_process_reservation(
        &mut self,
        source: SocketAddr,
    ) -> Result<ControlledDatagramSocket, DatagramAcquisitionError> {
        self.bind_native_listener(source)
    }
    pub(super) fn bind_native_listener(
        &mut self,
        source: SocketAddr,
    ) -> Result<ControlledDatagramSocket, DatagramAcquisitionError> {
        self.bind_native_listener_with_protector(source, None)
    }
    pub(super) fn bind_native_listener_with_protector(
        &mut self,
        source: SocketAddr,
        protector: Option<&dyn crate::SocketProtector>,
    ) -> Result<ControlledDatagramSocket, DatagramAcquisitionError> {
        let socket = self.bind_raw_listener_with_protector(source, protector)?;
        self.register_native(socket)
    }
    pub(super) fn bind_native_listener_with_protector_handle(
        &mut self,
        source: SocketAddr,
        protector: Option<crate::socket_protector::SocketProtectorHandle>,
    ) -> Result<ControlledDatagramSocket, DatagramAcquisitionError> {
        let socket = self.bind_raw_listener_with_protector_handle(source, protector)?;
        self.register_native(socket)
    }
    pub(super) fn bind_native_transparent_listener(
        &mut self,
        source: SocketAddr,
    ) -> Result<ControlledDatagramSocket, DatagramAcquisitionError> {
        let (entry, acquiring) = self.reserve()?;
        let socket = self.acquire_native(
            entry, acquiring, source, None, false, None, None, None, None, None, true,
        )?;
        self.register_native(socket)
    }
    pub(super) fn bind_raw_listener(
        &mut self,
        source: SocketAddr,
    ) -> Result<ControlledDatagramSocket, DatagramAcquisitionError> {
        self.bind_raw_listener_with_protector(source, None)
    }
    pub(super) fn bind_raw_listener_with_protector(
        &mut self,
        source: SocketAddr,
        protector: Option<&dyn crate::SocketProtector>,
    ) -> Result<ControlledDatagramSocket, DatagramAcquisitionError> {
        let (entry, acquiring) = self.reserve()?;
        self.acquire_native(
            entry, acquiring, source, None, false, None, None, protector, None, None, false,
        )
    }
    pub(super) fn bind_raw_listener_with_protector_handle(
        &mut self,
        source: SocketAddr,
        protector: Option<crate::socket_protector::SocketProtectorHandle>,
    ) -> Result<ControlledDatagramSocket, DatagramAcquisitionError> {
        let (entry, acquiring) = self.reserve()?;
        let bound_protector = protector
            .clone()
            .filter(|_| crate::socket_protector::SOCKET_PROTECTOR_EFFECTIVE);
        let protector_ref = protector
            .as_ref()
            .map(crate::socket_protector::SocketProtectorHandle::as_dyn);
        self.acquire_native(
            entry,
            acquiring,
            source,
            None,
            false,
            None,
            None,
            protector_ref,
            bound_protector,
            None,
            false,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn acquire_native(
        &mut self,
        entry: Arc<Entry>,
        acquiring: AcquisitionGuard,
        source: SocketAddr,
        preferred_port: Option<u16>,
        v6_only: bool,
        interface: Option<EgressInterface>,
        egress_control: Option<crate::EgressInterfaceControl>,
        protector: Option<&dyn crate::SocketProtector>,
        bound_protector: Option<crate::socket_protector::SocketProtectorHandle>,
        routing_mark: Option<u32>,
        transparent: bool,
    ) -> Result<ControlledDatagramSocket, DatagramAcquisitionError> {
        // A create panic/unknown return cannot leave a Reserved sentinel that
        // retirement could misread as known-no-native after the guard drops.
        *entry.lock() = NativeHandleState::Unknown(entry.uncertain.clone());
        let original = match create_native(source) {
            Ok(socket) => socket,
            Err(source) => return Err(self.no_native(&entry, phase("create_socket", source))),
        };
        *entry.lock() = NativeHandleState::Raw(original);
        let configured = {
            let native = entry.lock();
            let NativeHandleState::Raw(original) = &*native else {
                unreachable!("same synchronous acquisition owner")
            };
            configure(
                original,
                source,
                preferred_port,
                v6_only,
                interface.as_ref(),
                protector,
                routing_mark,
                transparent,
            )
        };
        if let Err(source) = configured {
            return Err(self.failed_configuration(&entry, Arc::new(source)));
        }
        let protected_at_bind = crate::socket_protector::SOCKET_PROTECTOR_EFFECTIVE
            && (protector.is_some() || bound_protector.is_some());
        entry
            .view_live
            .store(true, std::sync::atomic::Ordering::Release);
        Ok(ControlledDatagramSocket {
            entry,
            interface,
            egress_control,
            bound_protector,
            protected_at_bind,
            acquiring: Some(acquiring),
        })
    }
    fn failed_configuration(
        &mut self,
        entry: &Arc<Entry>,
        source: Arc<std_io::Error>,
    ) -> DatagramAcquisitionError {
        *entry
            .acquisition_failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(source.clone());
        let outcome = match entry.close() {
            Ok(receipt) => AcquisitionOutcome::Closed(receipt),
            Err(_) => AcquisitionOutcome::Unknown(entry.id),
        };
        self.reap_confirmed(); // Persist actual confirmation before return.
        entry.source_failed_return();
        self.acquisition_error(Some(entry.id), outcome, source)
    }
    /// Typed internal registration. The original stays in its entry before
    /// metadata setup and across this consuming runtime boundary.
    pub(super) fn register_native(
        &mut self,
        mut socket: ControlledDatagramSocket,
    ) -> Result<ControlledDatagramSocket, DatagramAcquisitionError> {
        let entry = &socket.entry;
        #[cfg(any(test, feature = "test-support"))]
        if let Some(gate) = &self.registration_pause {
            gate.arrive(entry);
        }
        let interface = &socket.interface;
        let egress_control = socket.egress_control.clone();
        let bound_protector = socket.bound_protector.clone();
        let protected_at_bind = socket.protected_at_bind;
        {
            let mut native = entry.lock();
            // from_std consumes the original. Install Unknown before crossing
            // that boundary; neither an error nor unwind fabricates a close.
            let NativeHandleState::Raw(original) = std::mem::replace(
                &mut *native,
                NativeHandleState::Unknown(entry.uncertain.clone()),
            ) else {
                unreachable!("original installed before native registration")
            };
            match tokio::net::UdpSocket::from_std(original) {
                Ok(inner) => {
                    *native = NativeHandleState::Live(TokioDatagramSocket {
                        inner,
                        egress_interface: interface.clone(),
                        egress_control,
                        bound_protector,
                        protected_at_bind,
                        observer: None,
                    })
                }
                Err(source) => {
                    let source = phase("register_socket", source);
                    *entry
                        .acquisition_failure
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(source.clone());
                    *native = NativeHandleState::Unknown(source.clone());
                    return Err(self.acquisition_error(
                        Some(entry.id),
                        AcquisitionOutcome::Unknown(entry.id),
                        source,
                    ));
                }
            }
        }
        socket.acquiring.take();
        Ok(socket)
    }
    fn no_native(
        &mut self,
        entry: &Arc<Entry>,
        source: Arc<std_io::Error>,
    ) -> DatagramAcquisitionError {
        *entry.lock() = NativeHandleState::NoNative;
        self.reap_confirmed();
        entry.source_failed_return();
        self.acquisition_error(Some(entry.id), AcquisitionOutcome::KnownNoNative, source)
    }
}
type NativePreparation = (SocketAddr, Option<EgressInterface>, bool, Option<u32>);

fn prepare_native(
    peer: SocketAddr,
    preferred_port: Option<u16>,
    policy: &DialPolicy,
    selection: &EgressSelection,
) -> std_io::Result<NativePreparation> {
    let dial = dial::prepare(peer, policy, selection)?;
    let mut source = match dial.source {
        Some(source) => source,
        None => crate::egress::datagram_bind_address(dial.peer, dial.interface.as_ref())?,
    };
    source.set_port(preferred_port.unwrap_or(0));
    let v6_only = policy
        .effective_family()
        .is_ok_and(|family| family == AddressFamily::OnlyIpv6);
    Ok((source, dial.interface, v6_only, dial.routing_mark))
}

fn create_native(source: SocketAddr) -> std_io::Result<std::net::UdpSocket> {
    #[cfg(not(windows))]
    let original = socket2::Socket::new_raw(
        socket2::Domain::for_address(source),
        super::flags::creation_type(),
        Some(socket2::Protocol::UDP),
    );
    #[cfg(windows)]
    let original = {
        use windows_sys::Win32::Networking::WinSock::{IPPROTO_UDP, SOCK_DGRAM};
        crate::windows_socket::new(source.is_ipv4(), SOCK_DGRAM, IPPROTO_UDP)
    };
    original.map(Into::into)
}

// Keep the independent native bind/protection flags explicit at this boundary.
#[allow(clippy::too_many_arguments)]
fn configure(
    original: &std::net::UdpSocket,
    source: SocketAddr,
    preferred: Option<u16>,
    v6_only: bool,
    interface: Option<&EgressInterface>,
    protector: Option<&dyn crate::SocketProtector>,
    routing_mark: Option<u32>,
    transparent: bool,
) -> std_io::Result<()> {
    let socket = socket2::SockRef::from(original);
    super::flags::configure(&socket)
        .map_err(|source| std_io::Error::other(phase("configure_native_flags", source)))?;
    // Fail-closed: protect strictly before bind or any network I/O.
    crate::socket_protector::protect_socket(original, protector)
        .map_err(|source| std_io::Error::other(phase("protect_socket", source)))?;
    if source.is_ipv6() && v6_only {
        socket
            .set_only_v6(true)
            .map_err(|source| std_io::Error::other(phase("set_only_v6", source)))?;
    }
    if transparent {
        dial::transparent::configure_transparent_udp_listener(&socket, source)
            .map_err(|source| std_io::Error::other(phase("configure_transparent", source)))?;
    }
    let source = dial::udp_bind::bind_source(&socket, source, preferred)
        .map_err(|source| std_io::Error::other(phase("bind_source", source)))?;
    if let Some(interface) = interface {
        crate::egress::bind_udp_to_interface(original, source, interface)
            .map_err(|source| std_io::Error::other(phase("bind_interface", source)))?;
    }
    dial::apply_routing_mark(&socket, routing_mark)
        .map_err(|source| std_io::Error::other(phase("configure_mark", source)))?;
    original
        .set_nonblocking(true)
        .map_err(|source| std_io::Error::other(phase("set_nonblocking", source)))
}
