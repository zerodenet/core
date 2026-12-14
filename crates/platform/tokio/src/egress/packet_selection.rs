//! Select a route for the already-owned datagram listener without a probe socket.
use super::*;

impl EgressInterfaceControl {
    pub(crate) fn select_for_packet_send(&self, peer: SocketAddr) -> EgressSelection {
        let interfaces = self.0.read().expect("egress interface lock poisoned");
        let snapshot = EgressSelectionSnapshot::capture(&interfaces, peer);
        without_probe(&snapshot, peer).unwrap_or_else(|| {
            // With TUN active, the route owner has already published the
            // physical egress for this family. Scope the actual datagram to
            // that interface so the kernel resolves the route outside TUN.
            let (interface, reason) = match (
                snapshot.tun_active,
                &snapshot.configured_interface,
                snapshot.has_effective_protector(),
            ) {
                (true, Some(physical), _) => {
                    (Some(physical.clone()), EgressBindingReason::TunRoute)
                }
                (true, None, true) => (None, EgressBindingReason::SocketProtector),
                (true, None, false) => (None, EgressBindingReason::TunEgressUnavailable),
                (false, _, true) => (None, EgressBindingReason::SocketProtector),
                (false, _, false) => (None, EgressBindingReason::NoConfiguredInterface),
            };
            EgressSelection::from_snapshot(
                &snapshot,
                interface,
                None,
                EgressRouteLookupStatus::Skipped,
                None,
                reason,
            )
        })
    }
}
impl EgressSelectionSnapshot {
    pub(super) fn capture(interfaces: &EgressInterfaces, peer: SocketAddr) -> Self {
        let (configured_interface, unavailable_reason) = if peer.is_ipv6() {
            (&interfaces.ipv6, &interfaces.ipv6_unavailable_reason)
        } else {
            (&interfaces.ipv4, &interfaces.ipv4_unavailable_reason)
        };
        Self {
            configured_interface: configured_interface.clone(),
            socket_protector: interfaces.socket_protector.clone(),
            generation: interfaces.generation,
            tun_active: !interfaces.tunnel_addresses.is_empty(),
            unavailable_reason: unavailable_reason.clone(),
        }
    }
}
/// Both selectors use the same snapshot and the same no-probe decisions. No
/// read/check/unlock/re-read window may turn a denied route into a native probe.
pub(super) fn without_probe(
    snapshot: &EgressSelectionSnapshot,
    peer: SocketAddr,
) -> Option<EgressSelection> {
    without_probe_with_policy(snapshot, peer, cfg!(target_os = "android"))
}

pub(super) fn without_probe_with_policy(
    snapshot: &EgressSelectionSnapshot,
    peer: SocketAddr,
    require_protector_for_non_loopback: bool,
) -> Option<EgressSelection> {
    let (interface, reason) = if peer.ip().is_loopback() {
        (None, EgressBindingReason::Loopback)
    } else if require_protector_for_non_loopback && !snapshot.has_effective_protector() {
        // On Android without an installed SocketProtector, never run an
        // unprotected UDP route probe or return NoConfiguredInterface for
        // non-loopback peers: fail closed before any socket creation.
        (None, EgressBindingReason::SocketProtectorRequired)
    } else if peer.ip().is_unspecified() {
        // Preserve the existing family-marker semantics, including fail closed
        // when TUN is known active but physical egress is absent.
        match (
            snapshot.configured_interface.clone(),
            snapshot.tun_active,
            snapshot.has_effective_protector(),
        ) {
            (None, false, false) => (None, EgressBindingReason::NoConfiguredInterface),
            (None, _, true) => (None, EgressBindingReason::SocketProtector),
            (None, true, false) => (None, EgressBindingReason::TunEgressUnavailable),
            (Some(physical), false, _) => {
                (Some(physical), EgressBindingReason::TunAddressesUnavailable)
            }
            (Some(physical), true, _) => (Some(physical), EgressBindingReason::TunRoute),
        }
    } else if !snapshot.tun_active {
        (
            Some(snapshot.configured_interface.clone()?),
            EgressBindingReason::TunAddressesUnavailable,
        )
    } else {
        return None;
    };
    Some(EgressSelection::from_snapshot(
        snapshot,
        interface,
        None,
        EgressRouteLookupStatus::Skipped,
        None,
        reason,
    ))
}

#[cfg(test)]
#[path = "../../tests/egress/packet_selection.rs"]
mod tests;
