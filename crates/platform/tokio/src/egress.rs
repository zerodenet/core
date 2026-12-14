use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};

#[cfg(windows)]
use tokio::net::TcpSocket;
mod dial;
mod dns;
#[cfg(any(unix, windows))]
mod process_endpoint;
#[cfg(any(unix, windows))]
pub(crate) use process_endpoint::process_endpoint_selection;
mod packet_selection;
mod route_probe;
use route_probe::route_source_for;

/// Stable identity of the physical interface that must bypass an active TUN
/// default route. Both fields are retained because Linux binds by name while
/// macOS and Windows bind by interface index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressInterface {
    name: Arc<str>,
    index: u32,
    socket_mark: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressRouteLookupStatus {
    Skipped,
    Resolved,
    Failed,
}

impl EgressRouteLookupStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Skipped => "skipped",
            Self::Resolved => "resolved",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressBindingReason {
    ExplicitDialPolicy,
    Loopback,
    NoConfiguredInterface,
    SocketProtector,
    SocketProtectorRequired,
    TunEgressUnavailable,
    SystemRoute,
    TunRoute,
    TunAddressesUnavailable,
    RouteLookupFailed,
}

impl EgressBindingReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ExplicitDialPolicy => "explicit_dial_policy",
            Self::Loopback => "loopback",
            Self::NoConfiguredInterface => "no_configured_interface",
            Self::SocketProtector => "socket_protector",
            Self::SocketProtectorRequired => "socket_protector_required",
            Self::TunEgressUnavailable => "tun_egress_unavailable",
            Self::SystemRoute => "system_route",
            Self::TunRoute => "tun_route",
            Self::TunAddressesUnavailable => "tun_addresses_unavailable",
            Self::RouteLookupFailed => "route_lookup_failed",
        }
    }
}

/// Route probe and binding decision captured before an outbound socket is
/// opened. Keeping the decision intact lets upper layers attach the same facts
/// to successful and failed flow records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressSelection {
    pub(crate) dial_policy: Option<zero_traits::DialPolicy>,
    pub(crate) dial_source_address: Option<SocketAddr>,
    pub(crate) socket_protector: Option<crate::socket_protector::SocketProtectorHandle>,
    interface: Option<EgressInterface>,
    configured_interface: Option<EgressInterface>,
    generation: u64,
    tun_active: bool,
    unavailable_reason: Option<String>,
    route_source: Option<IpAddr>,
    route_lookup_status: EgressRouteLookupStatus,
    route_lookup_error: Option<String>,
    binding_reason: EgressBindingReason,
}

impl EgressSelection {
    /// Concrete port-zero bind source, including destination-dependent Windows
    /// selection. Socket pools must retain it in their binding identity.
    pub fn dial_source_address(&self) -> Option<SocketAddr> {
        self.dial_source_address
    }

    pub fn interface(&self) -> Option<&EgressInterface> {
        self.interface.as_ref()
    }

    pub fn configured_interface(&self) -> Option<&EgressInterface> {
        self.configured_interface.as_ref()
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn tun_active(&self) -> bool {
        self.tun_active
    }

    pub fn unavailable_reason(&self) -> Option<&str> {
        self.unavailable_reason.as_deref()
    }

    pub fn route_source(&self) -> Option<IpAddr> {
        self.route_source
    }

    pub fn route_lookup_status(&self) -> EgressRouteLookupStatus {
        self.route_lookup_status
    }

    pub fn route_lookup_error(&self) -> Option<&str> {
        self.route_lookup_error.as_deref()
    }

    pub fn binding_reason(&self) -> EgressBindingReason {
        self.binding_reason
    }

    pub fn socket_protector(&self) -> Option<Arc<dyn crate::SocketProtector>> {
        self.socket_protector
            .clone()
            .map(crate::socket_protector::SocketProtectorHandle::into_arc)
    }

    pub(crate) fn socket_protector_handle(
        &self,
    ) -> Option<crate::socket_protector::SocketProtectorHandle> {
        self.socket_protector.clone()
    }

    pub(crate) fn socket_protector_ref(&self) -> Option<&dyn crate::SocketProtector> {
        self.socket_protector
            .as_ref()
            .map(crate::socket_protector::SocketProtectorHandle::as_dyn)
    }

    /// Capture the bound-FD protection credential used when opening a socket
    /// from this selection so subsequent sends can re-verify against the active
    /// `SocketProtector` under [`EgressInterfaceControl::guard_bound_fd_send_with_protection`].
    pub fn bound_fd_protection(&self) -> BoundFdProtection {
        let bound_protector = self
            .socket_protector_handle()
            .filter(|_| crate::socket_protector::SOCKET_PROTECTOR_EFFECTIVE);
        let protected_at_bind =
            crate::socket_protector::SOCKET_PROTECTOR_EFFECTIVE && self.socket_protector.is_some();
        BoundFdProtection {
            bound_protector,
            protected_at_bind,
        }
    }

    pub fn ensure_connectable(&self) -> io::Result<()> {
        match self.binding_reason {
            EgressBindingReason::TunEgressUnavailable => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "TUN capture route is active but no physical egress interface is available",
            )),
            EgressBindingReason::SocketProtectorRequired => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Android outbound sockets require an installed SocketProtector before connecting",
            )),
            _ => Ok(()),
        }
    }

    pub(crate) fn verify_bound_fd_protection(
        &self,
        peer: SocketAddr,
        bound_protector: Option<&crate::socket_protector::SocketProtectorHandle>,
    ) -> io::Result<()> {
        self.ensure_connectable()?;
        if peer.ip().is_loopback() {
            return Ok(());
        }
        if crate::socket_protector::SOCKET_PROTECTOR_EFFECTIVE {
            if let Some(required) = self.socket_protector.as_ref() {
                if bound_protector != Some(required) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "UDP listener FD was not protected by the active SocketProtector; refusing send to non-loopback peer",
                    ));
                }
            }
        }
        Ok(())
    }
}

impl EgressInterface {
    pub fn new(name: impl Into<Arc<str>>, index: u32) -> io::Result<Self> {
        let name = name.into();
        if name.is_empty() || index == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "egress interface requires a non-empty name and non-zero index",
            ));
        }
        Ok(Self {
            name,
            index,
            socket_mark: None,
        })
    }

    /// Attach the firewall identity required by a strict-route policy.
    ///
    /// Linux applies this value with `SO_MARK` before binding or connecting
    /// the socket. Other platforms retain the identity so topology updates do
    /// not silently strip it while their platform leak guard is active.
    pub fn with_socket_mark(mut self, mark: u32) -> io::Result<Self> {
        if mark == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "egress socket mark must be non-zero",
            ));
        }
        self.socket_mark = Some(mark);
        Ok(self)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn index(&self) -> u32 {
        self.index
    }

    pub fn socket_mark(&self) -> Option<u32> {
        self.socket_mark
    }
}

/// Shared selector read by every TCP and UDP socket factory. Updating the
/// selector does not mutate existing sockets; it only affects new flows.
#[derive(Debug, Clone, Default)]
pub struct EgressInterfaceControl(Arc<RwLock<EgressInterfaces>>, Arc<EgressTransitionGates>);

#[derive(Debug, Default)]
struct EgressTransitionGates {
    /// Short-lived synchronous gate serializing non-blocking bound-FD send
    /// syscalls (read lock) against `set_socket_protector` and topology /
    /// generation transitions (write lock). NEVER held across `.await` or
    /// blocking operations.
    send: RwLock<()>,
    /// Admission gate for blocking OS DNS (`getaddrinfo` / `to_socket_addrs`).
    /// Blocking lookups hold a read lock; `set_socket_protector(Some(_))`
    /// publishes the new protector first and then acquires a write lock to
    /// drain in-flight OS lookups before returning.
    os_dns: RwLock<()>,
}

/// Bound-FD protection credential captured at socket bind time from an
/// [`EgressSelection`]. Used with
/// [`EgressInterfaceControl::guard_bound_fd_send_with_protection`] to verify
/// every subsequent non-blocking send against protector rotations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundFdProtection {
    bound_protector: Option<crate::socket_protector::SocketProtectorHandle>,
    protected_at_bind: bool,
}

impl BoundFdProtection {
    /// Unprotected sentinel for sockets created without an `EgressSelection`.
    pub fn unprotected() -> Self {
        Self {
            bound_protector: None,
            protected_at_bind: false,
        }
    }

    /// Fail closed on Android if an unmanaged socket without an
    /// `EgressInterfaceControl` attempts to send to a non-loopback peer
    /// without bind-time protection.
    pub fn verify_unmanaged_send(&self, peer: SocketAddr) -> io::Result<()> {
        self.verify_unmanaged_send_with_policy(peer, cfg!(target_os = "android"))
    }

    pub fn verify_unmanaged_send_with_policy(
        &self,
        peer: SocketAddr,
        require_protector_for_non_loopback: bool,
    ) -> io::Result<()> {
        if require_protector_for_non_loopback
            && !peer.ip().is_loopback()
            && !self.protected_at_bind
            && self.bound_protector.is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Android UDP socket FD requires SocketProtector for non-loopback send",
            ));
        }
        Ok(())
    }
}

/// Synchronous guard held strictly across a single non-blocking bound-FD send
/// syscall after verifying the FD's bound `SocketProtector` matches the active
/// protector. Must never be held across `.await`.
pub struct BoundFdSendGuard<'a> {
    _guard: std::sync::RwLockReadGuard<'a, ()>,
}

/// Guard held by a blocking OS DNS (`getaddrinfo` / `to_socket_addrs`) thread
/// so `set_socket_protector(Some(_))` drains in-flight OS lookups before
/// returning.
pub struct OsDnsGuard<'a> {
    _guard: std::sync::RwLockReadGuard<'a, ()>,
}

/// Complete address-family state captured for transactional route changes.
/// Keeping the unavailable reason alongside the interface prevents a failed
/// route install from turning a known degraded family back into an unknown
/// startup state during rollback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressFamilySnapshot {
    interface: Option<EgressInterface>,
    unavailable_reason: Option<String>,
}

impl EgressFamilySnapshot {
    pub fn interface(&self) -> Option<&EgressInterface> {
        self.interface.as_ref()
    }

    pub fn unavailable_reason(&self) -> Option<&str> {
        self.unavailable_reason.as_deref()
    }
}

#[derive(Debug, Default)]
struct EgressInterfaces {
    system_dns_override: Option<Vec<IpAddr>>,
    ipv4: Option<EgressInterface>,
    ipv6: Option<EgressInterface>,
    ipv4_unavailable_reason: Option<String>,
    ipv6_unavailable_reason: Option<String>,
    tunnel_addresses: Vec<IpAddr>,
    socket_protector: Option<crate::socket_protector::SocketProtectorHandle>,
    protector_pins: usize,
    generation: u64,
    generation_updates: Option<tokio::sync::watch::Sender<u64>>,
    ipv6_to_ipv4_fallbacks: u64,
}

#[derive(Debug, Clone)]
struct EgressSelectionSnapshot {
    configured_interface: Option<EgressInterface>,
    socket_protector: Option<crate::socket_protector::SocketProtectorHandle>,
    generation: u64,
    tun_active: bool,
    unavailable_reason: Option<String>,
}

impl EgressSelectionSnapshot {
    pub(super) fn has_effective_protector(&self) -> bool {
        crate::socket_protector::SOCKET_PROTECTOR_EFFECTIVE && self.socket_protector.is_some()
    }
}

/// RAII guard pinning an installed effective `SocketProtector` while an
/// externally managed TUN session is active. Dropping this guard automatically
/// releases the pin on stop, start failure, or async cancellation.
#[derive(Debug)]
pub struct SocketProtectorPin {
    control: EgressInterfaceControl,
}

impl Drop for SocketProtectorPin {
    fn drop(&mut self) {
        let mut interfaces = self
            .control
            .0
            .write()
            .expect("egress interface lock poisoned");
        interfaces.protector_pins = interfaces.protector_pins.saturating_sub(1);
    }
}

impl EgressSelection {
    fn from_snapshot(
        snapshot: &EgressSelectionSnapshot,
        interface: Option<EgressInterface>,
        route_source: Option<IpAddr>,
        route_lookup_status: EgressRouteLookupStatus,
        route_lookup_error: Option<String>,
        binding_reason: EgressBindingReason,
    ) -> Self {
        Self {
            dial_policy: None,
            dial_source_address: None,
            socket_protector: snapshot.socket_protector.clone(),
            interface,
            configured_interface: snapshot.configured_interface.clone(),
            generation: snapshot.generation,
            tun_active: snapshot.tun_active,
            unavailable_reason: snapshot.unavailable_reason.clone(),
            route_source,
            route_lookup_status,
            route_lookup_error,
            binding_reason,
        }
    }
}

impl EgressInterfaceControl {
    /// Monotonic version of the published physical-egress and TUN topology.
    /// Long-lived socket owners use this value to rebuild sockets created
    /// against an older topology without coupling to platform route watchers.
    pub fn generation(&self) -> u64 {
        self.0
            .read()
            .expect("egress interface lock poisoned")
            .generation
    }

    /// Subscribe to topology changes so persistent device owners can rebuild
    /// their carriers even when no new configuration is applied.
    pub fn subscribe_generation(&self) -> tokio::sync::watch::Receiver<u64> {
        let mut interfaces = self.0.write().expect("egress interface lock poisoned");
        let generation = interfaces.generation;
        interfaces
            .generation_updates
            .get_or_insert_with(|| tokio::sync::watch::channel(generation).0)
            .subscribe()
    }

    /// Serialize topology/generation mutations against non-blocking bound-FD
    /// sends under the strict lock order `self.1.send` -> `self.0`.
    fn write_topology<R>(&self, update: impl FnOnce(&mut EgressInterfaces) -> R) -> R {
        let _send_write = self
            .1
            .send
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut interfaces = self.0.write().expect("egress interface lock poisoned");
        update(&mut interfaces)
    }

    /// Invalidate network-dependent caches after route repair or an explicit
    /// recovery request, even when the interface identity is unchanged.
    pub fn invalidate_network(&self) {
        self.write_topology(bump_generation);
    }

    /// Install, replace, or clear the platform outbound socket protector hook
    /// (for example Android `VpnService.protect(fd)`).
    ///
    /// Advances the network generation whenever the protector changes so pooled
    /// outbound connections and DNS clients rebuild sockets under the new hook.
    /// Clearing to `None` is refused while an external TUN session pins the
    /// active protector.
    pub fn set_socket_protector(
        &self,
        protector: Option<Arc<dyn crate::SocketProtector>>,
    ) -> io::Result<()> {
        let handle = protector.map(crate::socket_protector::SocketProtectorHandle::new);
        let installed = handle.is_some();
        self.write_topology(|interfaces| {
            if handle.is_none() && interfaces.protector_pins > 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "cannot clear SocketProtector while an external TUN session is active",
                ));
            }
            if interfaces.socket_protector != handle {
                interfaces.socket_protector = handle;
                bump_generation(interfaces);
            }
            Ok(())
        })?;
        // Strictly after releasing `interfaces` and `send`, drain any in-flight
        // blocking OS DNS lookups so none can overlap with protected mode.
        if crate::socket_protector::SOCKET_PROTECTOR_EFFECTIVE && installed {
            let _os_dns_drain = self
                .1
                .os_dns
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        Ok(())
    }

    /// Acquire a short synchronous read lock over the protector-transition gate
    /// and verify that `bound_protector` still matches the active
    /// `SocketProtector` for `peer`. Callers MUST run only a single non-blocking
    /// send syscall while holding this guard and NEVER hold it across `.await`.
    pub(crate) fn guard_bound_fd_send(
        &self,
        peer: SocketAddr,
        bound_protector: Option<&crate::socket_protector::SocketProtectorHandle>,
    ) -> io::Result<BoundFdSendGuard<'_>> {
        self.guard_bound_fd_send_with_selection(peer, bound_protector)
            .map(|(_, guard)| guard)
    }

    /// Same single-syscall read guard as [`Self::guard_bound_fd_send`],
    /// returning the verified [`EgressSelection`] captured under the guard.
    pub(crate) fn guard_bound_fd_send_with_selection(
        &self,
        peer: SocketAddr,
        bound_protector: Option<&crate::socket_protector::SocketProtectorHandle>,
    ) -> io::Result<(EgressSelection, BoundFdSendGuard<'_>)> {
        let guard = self
            .1
            .send
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let selection = self.select_for_packet_send(peer);
        selection.verify_bound_fd_protection(peer, bound_protector)?;
        Ok((selection, BoundFdSendGuard { _guard: guard }))
    }

    /// Acquire a short synchronous read lock over the protector-transition gate
    /// and verify that `protection` captured at bind time still matches the
    /// active `SocketProtector` for `peer`. Callers MUST run only a single
    /// non-blocking send syscall while holding this guard and NEVER hold it
    /// across `.await`.
    pub fn guard_bound_fd_send_with_protection(
        &self,
        peer: SocketAddr,
        protection: &BoundFdProtection,
    ) -> io::Result<BoundFdSendGuard<'_>> {
        self.guard_bound_fd_send(peer, protection.bound_protector.as_ref())
    }

    /// Require an effective platform `SocketProtector` and pin it against being
    /// cleared to `None` until the returned RAII guard is dropped.
    pub fn pin_socket_protector(&self) -> io::Result<SocketProtectorPin> {
        if !crate::socket_protector::SOCKET_PROTECTOR_EFFECTIVE {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SocketProtector is not effective on this platform",
            ));
        }
        let mut interfaces = self.0.write().expect("egress interface lock poisoned");
        if interfaces.socket_protector.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "external TUN requires an installed SocketProtector before start",
            ));
        }
        interfaces.protector_pins = interfaces
            .protector_pins
            .checked_add(1)
            .ok_or_else(|| io::Error::other("socket protector pin count overflow"))?;
        Ok(SocketProtectorPin {
            control: self.clone(),
        })
    }

    /// Whether an effective platform socket protector is currently installed
    /// (always `false` on non-Unix platforms where `protect_fd` is a no-op).
    pub fn has_effective_socket_protector(&self) -> bool {
        crate::socket_protector::SOCKET_PROTECTOR_EFFECTIVE
            && self
                .0
                .read()
                .expect("egress interface lock poisoned")
                .socket_protector
                .is_some()
    }

    /// Read the currently installed outbound socket protector, if any.
    pub fn socket_protector(&self) -> Option<Arc<dyn crate::SocketProtector>> {
        self.socket_protector_handle()
            .map(crate::socket_protector::SocketProtectorHandle::into_arc)
    }

    pub(crate) fn socket_protector_handle(
        &self,
    ) -> Option<crate::socket_protector::SocketProtectorHandle> {
        self.0
            .read()
            .expect("egress interface lock poisoned")
            .socket_protector
            .clone()
    }

    /// Whether unprotected OS DNS (`getaddrinfo` / `to_socket_addrs`) must be
    /// refused. On Android OS DNS bypasses `VpnService.protect`, so it is
    /// always disabled; on other Unix hosts it is disabled whenever an
    /// effective `SocketProtector` is installed.
    pub fn os_dns_disabled(&self) -> bool {
        cfg!(target_os = "android") || self.has_effective_socket_protector()
    }

    /// Fail closed if unprotected OS DNS resolution is disallowed.
    pub fn ensure_os_dns_allowed(&self) -> io::Result<()> {
        if self.os_dns_disabled() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "system DNS resolver is disabled on Android or while SocketProtector is active; configure an explicit protected upstream DNS server",
            ));
        }
        Ok(())
    }

    /// Acquire an OS DNS admission guard for a blocking `getaddrinfo` /
    /// `to_socket_addrs` call. Fails closed on Android or while an effective
    /// `SocketProtector` is installed. While held, `set_socket_protector(Some(_))`
    /// waits for this lookup to drain before returning.
    pub fn try_acquire_os_dns_guard(&self) -> io::Result<OsDnsGuard<'_>> {
        // Fast-path fail closed before waiting behind a draining
        // `set_socket_protector(Some(_))` writer on `os_dns`.
        self.ensure_os_dns_allowed()?;
        let guard = self
            .1
            .os_dns
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.ensure_os_dns_allowed()?;
        Ok(OsDnsGuard { _guard: guard })
    }

    /// Acquire an OS DNS admission guard while also verifying that the network
    /// topology generation has not advanced since `expected_generation`.
    pub fn try_acquire_os_dns_guard_for_generation(
        &self,
        expected_generation: u64,
    ) -> io::Result<OsDnsGuard<'_>> {
        // Fast-path fail closed before waiting behind a draining
        // `set_socket_protector(Some(_))` writer on `os_dns`.
        self.ensure_os_dns_allowed()?;
        let guard = self
            .1
            .os_dns
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let interfaces = self.0.read().expect("egress interface lock poisoned");
        if cfg!(target_os = "android")
            || (crate::socket_protector::SOCKET_PROTECTOR_EFFECTIVE
                && interfaces.socket_protector.is_some())
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "system DNS resolver is disabled on Android or while SocketProtector is active; configure an explicit protected upstream DNS server",
            ));
        }
        if interfaces.generation != expected_generation {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "system DNS lookup rejected after network generation or protector change",
            ));
        }
        drop(interfaces);
        Ok(OsDnsGuard { _guard: guard })
    }

    /// Advance the topology generation at most once for `expected_generation`
    /// when a bound socket observes same-generation source/interface drift.
    pub fn invalidate_generation(&self, expected_generation: u64) -> bool {
        self.write_topology(|interfaces| {
            if interfaces.generation != expected_generation {
                return false;
            }
            bump_generation(interfaces);
            true
        })
    }

    pub fn current(&self) -> Option<EgressInterface> {
        let interfaces = self.0.read().expect("egress interface lock poisoned");
        interfaces.ipv4.clone().or_else(|| interfaces.ipv6.clone())
    }

    pub fn current_for(&self, ipv6: bool) -> Option<EgressInterface> {
        let interfaces = self.0.read().expect("egress interface lock poisoned");
        if ipv6 {
            interfaces.ipv6.clone()
        } else {
            interfaces.ipv4.clone()
        }
    }

    pub fn record_ipv6_to_ipv4_fallback(&self) {
        let mut interfaces = self.0.write().expect("egress interface lock poisoned");
        interfaces.ipv6_to_ipv4_fallbacks = interfaces.ipv6_to_ipv4_fallbacks.saturating_add(1);
    }

    pub fn ipv6_to_ipv4_fallbacks(&self) -> u64 {
        self.0
            .read()
            .expect("egress interface lock poisoned")
            .ipv6_to_ipv4_fallbacks
    }

    pub fn snapshot_for(&self, ipv6: bool) -> EgressFamilySnapshot {
        let interfaces = self.0.read().expect("egress interface lock poisoned");
        let (interface, unavailable_reason) = if ipv6 {
            (
                interfaces.ipv6.clone(),
                interfaces.ipv6_unavailable_reason.clone(),
            )
        } else {
            (
                interfaces.ipv4.clone(),
                interfaces.ipv4_unavailable_reason.clone(),
            )
        };
        EgressFamilySnapshot {
            interface,
            unavailable_reason,
        }
    }

    pub fn restore_for(&self, ipv6: bool, snapshot: EgressFamilySnapshot) {
        self.write_topology(|interfaces| {
            let topology_changed = if ipv6 {
                let changed = interfaces.ipv6 != snapshot.interface
                    || interfaces.ipv6_unavailable_reason != snapshot.unavailable_reason;
                interfaces.ipv6 = snapshot.interface;
                interfaces.ipv6_unavailable_reason = snapshot.unavailable_reason;
                changed
            } else {
                let changed = interfaces.ipv4 != snapshot.interface
                    || interfaces.ipv4_unavailable_reason != snapshot.unavailable_reason;
                interfaces.ipv4 = snapshot.interface;
                interfaces.ipv4_unavailable_reason = snapshot.unavailable_reason;
                changed
            };
            if topology_changed {
                bump_generation(interfaces);
            }
        });
    }

    /// Whether the owning platform has published an authoritative state for
    /// this address family. `false` means startup has not completed; an
    /// explicitly unavailable family is known even though it has no interface.
    pub fn is_known_for(&self, ipv6: bool) -> bool {
        let interfaces = self.0.read().expect("egress interface lock poisoned");
        if ipv6 {
            interfaces.ipv6.is_some() || interfaces.ipv6_unavailable_reason.is_some()
        } else {
            interfaces.ipv4.is_some() || interfaces.ipv4_unavailable_reason.is_some()
        }
    }

    /// Select a forced physical egress only when the system route for `peer`
    /// would otherwise send the socket back through the active TUN device.
    ///
    /// More-specific routes through a LAN, VPN, or another local interface
    /// keep normal kernel routing. Failure to probe is fail-safe: the physical
    /// egress remains selected so an unknown route cannot create a TUN loop.
    pub fn current_for_peer(&self, peer: SocketAddr) -> Option<EgressInterface> {
        self.select_for_peer(peer).interface
    }

    pub fn try_current_for_peer(&self, peer: SocketAddr) -> io::Result<Option<EgressInterface>> {
        let selection = self.select_for_peer(peer);
        selection.ensure_connectable()?;
        Ok(selection.interface)
    }

    fn selection_snapshot(&self, peer: SocketAddr) -> (EgressSelectionSnapshot, Vec<IpAddr>) {
        let interfaces = self.0.read().expect("egress interface lock poisoned");
        (
            EgressSelectionSnapshot::capture(&interfaces, peer),
            interfaces.tunnel_addresses.clone(),
        )
    }

    pub fn select_for_peer(&self, peer: SocketAddr) -> EgressSelection {
        let (snapshot, tunnel_addresses) = self.selection_snapshot(peer);
        if let Some(selection) = packet_selection::without_probe(&snapshot, peer) {
            return selection;
        }
        let physical = snapshot.configured_interface.clone();
        // When an effective SocketProtector is installed (e.g. Android VPN),
        // skip the unprotected raw UDP route probe so we never violate the
        // protect-before-connect contract or misread VPN-captured routes.
        if snapshot.has_effective_protector() {
            return EgressSelection::from_snapshot(
                &snapshot,
                physical,
                None,
                EgressRouteLookupStatus::Skipped,
                None,
                EgressBindingReason::SocketProtector,
            );
        }
        let no_physical_interface = physical.is_none();
        if no_physical_interface && tunnel_addresses.is_empty() {
            let (route_source, route_lookup_status, route_lookup_error) =
                match route_source_for(peer) {
                    Ok(source) => (Some(source), EgressRouteLookupStatus::Resolved, None),
                    Err(error) => (
                        None,
                        EgressRouteLookupStatus::Failed,
                        Some(error.to_string()),
                    ),
                };
            return EgressSelection::from_snapshot(
                &snapshot,
                None,
                route_source,
                route_lookup_status,
                route_lookup_error,
                // A loopback source is not authoritative evidence that a TUN
                // capture route is active. Local filters and stale host routes
                // can produce the same source selection after TUN state has
                // already been withdrawn. Only explicit published TUN state
                // may require a physical egress.
                EgressBindingReason::NoConfiguredInterface,
            );
        }
        let (route_source, route_lookup_status, route_lookup_error) = match route_source_for(peer) {
            Ok(source) => (Some(source), EgressRouteLookupStatus::Resolved, None),
            Err(error) => (
                None,
                EgressRouteLookupStatus::Failed,
                Some(error.to_string()),
            ),
        };
        let route_is_captured = route_source
            .is_some_and(|source| source.is_loopback() || tunnel_addresses.contains(&source));
        let (interface, binding_reason) = match (physical, route_is_captured, route_source) {
            (Some(physical), true, _) => (Some(physical), EgressBindingReason::TunRoute),
            (Some(_), false, Some(_)) => (None, EgressBindingReason::SystemRoute),
            // An interface index is not proof that the peer's address family
            // has a usable route. Fail closed when the OS route probe itself
            // fails so a stale or cross-family publication cannot silently
            // re-enter the active TUN capture route.
            (Some(_), false, None) => (None, EgressBindingReason::TunEgressUnavailable),
            (None, _, _) => (None, EgressBindingReason::TunEgressUnavailable),
        };
        EgressSelection::from_snapshot(
            &snapshot,
            interface,
            route_source,
            route_lookup_status,
            route_lookup_error,
            binding_reason,
        )
    }

    pub fn replace_tunnel_addresses(&self, addresses: impl IntoIterator<Item = IpAddr>) {
        let mut addresses: Vec<_> = addresses.into_iter().collect();
        addresses.sort_unstable();
        addresses.dedup();
        self.write_topology(|interfaces| {
            if interfaces.tunnel_addresses != addresses {
                interfaces.tunnel_addresses = addresses;
                bump_generation(interfaces);
            }
        });
    }

    pub fn replace(&self, interface: Option<EgressInterface>) -> Option<EgressInterface> {
        self.write_topology(|interfaces| {
            let previous = interfaces.ipv4.clone().or_else(|| interfaces.ipv6.clone());
            let topology_changed = interfaces.ipv4 != interface
                || interfaces.ipv6 != interface
                || interfaces.ipv4_unavailable_reason.is_some()
                || interfaces.ipv6_unavailable_reason.is_some();
            interfaces.ipv4 = interface.clone();
            interfaces.ipv6 = interface;
            interfaces.ipv4_unavailable_reason = None;
            interfaces.ipv6_unavailable_reason = None;
            if topology_changed {
                bump_generation(interfaces);
            }
            previous
        })
    }

    pub fn replace_for(&self, ipv6: bool, interface: Option<EgressInterface>) {
        self.write_topology(|interfaces| {
            let topology_changed = if ipv6 {
                let changed =
                    interfaces.ipv6 != interface || interfaces.ipv6_unavailable_reason.is_some();
                interfaces.ipv6 = interface;
                interfaces.ipv6_unavailable_reason = None;
                changed
            } else {
                let changed =
                    interfaces.ipv4 != interface || interfaces.ipv4_unavailable_reason.is_some();
                interfaces.ipv4 = interface;
                interfaces.ipv4_unavailable_reason = None;
                changed
            };
            if topology_changed {
                bump_generation(interfaces);
            }
        });
    }

    pub fn mark_unavailable_for(&self, ipv6: bool, reason: impl Into<String>) {
        let reason = reason.into();
        self.write_topology(|interfaces| {
            let topology_changed = if ipv6 {
                let changed = interfaces.ipv6.is_some()
                    || interfaces.ipv6_unavailable_reason.as_deref() != Some(reason.as_str());
                interfaces.ipv6 = None;
                interfaces.ipv6_unavailable_reason = Some(reason);
                changed
            } else {
                let changed = interfaces.ipv4.is_some()
                    || interfaces.ipv4_unavailable_reason.as_deref() != Some(reason.as_str());
                interfaces.ipv4 = None;
                interfaces.ipv4_unavailable_reason = Some(reason);
                changed
            };
            if topology_changed {
                bump_generation(interfaces);
            }
        });
    }

    pub fn clear(&self) {
        self.write_topology(|interfaces| {
            let topology_changed = interfaces.ipv4.is_some()
                || interfaces.ipv6.is_some()
                || interfaces.ipv4_unavailable_reason.is_some()
                || interfaces.ipv6_unavailable_reason.is_some()
                || !interfaces.tunnel_addresses.is_empty();
            interfaces.ipv4 = None;
            interfaces.ipv6 = None;
            interfaces.ipv4_unavailable_reason = None;
            interfaces.ipv6_unavailable_reason = None;
            interfaces.tunnel_addresses.clear();
            interfaces.ipv6_to_ipv4_fallbacks = 0;
            if topology_changed {
                bump_generation(interfaces);
            }
        });
    }

    /// Trigger an explicit physical network-change generation bump.
    ///
    /// Mobile hosts (`ConnectivityManager.NetworkCallback` on Android,
    /// `NWPathMonitor` on iOS) invoke this on Wi-Fi <-> cellular transitions,
    /// VPN rebinds, or wake-from-sleep so Zero's orchestration layer retires
    /// stale carriers and rebuilds them on the new network path.
    pub fn notify_network_change(
        &self,
        ipv4: Option<EgressInterface>,
        ipv6: Option<EgressInterface>,
    ) -> u64 {
        self.write_topology(|interfaces| {
            if ipv4.is_some() {
                interfaces.ipv4 = ipv4;
                interfaces.ipv4_unavailable_reason = None;
            }
            if ipv6.is_some() {
                interfaces.ipv6 = ipv6;
                interfaces.ipv6_unavailable_reason = None;
            }
            bump_generation(interfaces);
            interfaces.generation
        })
    }
}

fn bump_generation(interfaces: &mut EgressInterfaces) {
    interfaces.generation = interfaces
        .generation
        .checked_add(1)
        .expect("egress topology generation exhausted");
    if let Some(updates) = &interfaces.generation_updates {
        updates.send_replace(interfaces.generation);
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn bind_tcp_to_interface(
    socket: &impl std::os::fd::AsRawFd,
    _peer: SocketAddr,
    interface: &EgressInterface,
) -> io::Result<()> {
    bind_fd_to_interface(socket.as_raw_fd(), interface)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn bind_udp_to_interface(
    socket: &std::net::UdpSocket,
    _local: SocketAddr,
    interface: &EgressInterface,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    bind_fd_to_interface(socket.as_raw_fd(), interface)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn bind_fd_to_interface(fd: std::os::fd::RawFd, interface: &EgressInterface) -> io::Result<()> {
    if let Some(mark) = interface.socket_mark() {
        set_socket_mark(fd, mark)?;
    }
    let name = std::ffi::CString::new(interface.name()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name contains a nul byte",
        )
    })?;
    let result = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            name.as_bytes_with_nul().len() as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_socket_mark(fd: std::os::fd::RawFd, mark: u32) -> io::Result<()> {
    let result = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&mark as *const u32).cast(),
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub(crate) fn bind_tcp_to_interface(
    socket: &impl std::os::fd::AsRawFd,
    peer: SocketAddr,
    interface: &EgressInterface,
) -> io::Result<()> {
    bind_fd_to_index(socket.as_raw_fd(), peer.is_ipv6(), interface.index())
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub(crate) fn bind_udp_to_interface(
    socket: &std::net::UdpSocket,
    local: SocketAddr,
    interface: &EgressInterface,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    bind_fd_to_index(socket.as_raw_fd(), local.is_ipv6(), interface.index())
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub(crate) fn bind_fd_to_index(fd: std::os::fd::RawFd, ipv6: bool, index: u32) -> io::Result<()> {
    let (level, option) = if ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
    } else {
        (libc::IPPROTO_IP, libc::IP_BOUND_IF)
    };
    let result = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            (&index as *const u32).cast(),
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(windows)]
pub(crate) fn bind_tcp_to_interface(
    socket: &TcpSocket,
    peer: SocketAddr,
    interface: &EgressInterface,
) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;

    // IP_UNICAST_IF alone leaves source-address selection to the stack. With
    // split-default Wintun routes active, Windows can then select a loopback
    // or tunnel source even though the outgoing interface is physical, and
    // connect(2) fails with WSAEHOSTUNREACH for otherwise reachable peers.
    // Resolve and bind the source owned by the selected physical interface
    // before constraining the unicast interface.
    if !socket
        .local_addr()
        .is_ok_and(|address| !address.ip().is_unspecified())
    {
        socket.bind(windows_source_address(peer, interface.index())?)?;
    }
    bind_socket_to_index(socket.as_raw_socket(), peer.is_ipv6(), interface.index())
}

#[cfg(windows)]
pub(crate) fn bind_udp_to_interface(
    socket: &std::net::UdpSocket,
    local: SocketAddr,
    interface: &EgressInterface,
) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    bind_socket_to_index(socket.as_raw_socket(), local.is_ipv6(), interface.index())
}

#[cfg(windows)]
fn bind_socket_to_index(
    socket: std::os::windows::io::RawSocket,
    ipv6: bool,
    index: u32,
) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, WSAGetLastError, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF,
        SOCKET_ERROR,
    };
    let (level, option, value) = if ipv6 {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, index)
    } else {
        (IPPROTO_IP, IP_UNICAST_IF, index.to_be())
    };
    let result = unsafe {
        setsockopt(
            socket as usize,
            level,
            option,
            (&value as *const u32).cast(),
            std::mem::size_of::<u32>() as i32,
        )
    };
    if result != SOCKET_ERROR {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
    }
}

#[cfg(windows)]
pub(crate) fn datagram_bind_address(
    peer: SocketAddr,
    interface: Option<&EgressInterface>,
) -> io::Result<SocketAddr> {
    match interface.filter(|_| !peer.ip().is_loopback()) {
        Some(interface) => windows_source_address(peer, interface.index()),
        None => Ok(wildcard_address(peer)),
    }
}

#[cfg(windows)]
fn windows_source_address(peer: SocketAddr, interface_index: u32) -> io::Result<SocketAddr> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2};
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
        SOCKADDR_IN6_0, SOCKADDR_INET,
    };

    let destination = match peer {
        SocketAddr::V4(address) => SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(address.ip().octets()),
                    },
                },
                sin_zero: [0; 8],
            },
        },
        SocketAddr::V6(address) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: address.flowinfo(),
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 {
                        Byte: address.ip().octets(),
                    },
                },
                Anonymous: SOCKADDR_IN6_0 {
                    sin6_scope_id: address.scope_id(),
                },
            },
        },
    };
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = unsafe { std::mem::zeroed::<SOCKADDR_INET>() };
    let status = unsafe {
        GetBestRoute2(
            std::ptr::null(),
            interface_index,
            std::ptr::null(),
            &destination,
            0,
            &mut route,
            &mut source,
        )
    };
    if status != 0 {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!(
                "resolve source address for Windows interface {interface_index}: {}",
                io::Error::from_raw_os_error(status as i32)
            ),
        ));
    }

    match unsafe { source.si_family } {
        AF_INET => Ok(SocketAddr::new(
            IpAddr::V4(std::net::Ipv4Addr::from(unsafe {
                source.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()
            })),
            0,
        )),
        AF_INET6 => {
            let source = unsafe { source.Ipv6 };
            Ok(SocketAddr::V6(std::net::SocketAddrV6::new(
                std::net::Ipv6Addr::from(unsafe { source.sin6_addr.u.Byte }),
                0,
                source.sin6_flowinfo,
                unsafe { source.Anonymous.sin6_scope_id },
            )))
        }
        family => Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("Windows route query returned address family {family}"),
        )),
    }
}

#[cfg(not(windows))]
pub(crate) fn datagram_bind_address(
    peer: SocketAddr,
    _interface: Option<&EgressInterface>,
) -> io::Result<SocketAddr> {
    Ok(wildcard_address(peer))
}

fn wildcard_address(peer: SocketAddr) -> SocketAddr {
    if peer.is_ipv4() {
        SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
    }
}

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        windows
    ))
))]
pub(crate) fn bind_tcp_to_interface(
    _socket: &impl std::os::fd::AsRawFd,
    _peer: SocketAddr,
    _interface: &EgressInterface,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "egress interface binding is unsupported on this platform",
    ))
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn bind_tcp_to_interface(
    _socket: &tokio::net::TcpSocket,
    _peer: SocketAddr,
    _interface: &EgressInterface,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "egress interface binding is unsupported on this platform",
    ))
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    windows
)))]
pub(crate) fn bind_udp_to_interface(
    _socket: &std::net::UdpSocket,
    _local: SocketAddr,
    _interface: &EgressInterface,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "egress interface binding is unsupported on this platform",
    ))
}

mod observation;
pub use observation::EgressReadObservation;
