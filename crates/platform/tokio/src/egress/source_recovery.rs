//! Darwin can select an address removed during sleep even on a brand new TCP
//! socket. Remember only negative evidence; never cache a replacement route.
//! A later demand under the same policy gets one live lookup, not a new dial
//! loop, a network-generation broadcast, or a change to the system route.
use super::{EgressBindingReason, EgressInterfaceControl, EgressSelection};
use crate::{dial::interfaces, TcpConnectError};
use std::{
    collections::VecDeque,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};
mod route;

pub(super) type FailedSources = VecDeque<(SocketAddr, Ipv4Addr, Instant)>;
const LIMIT: usize = 16;
const LIFETIME: Duration = Duration::from_secs(60);

impl EgressSelection {
    pub(crate) fn automatic_ipv4(&self, peer: SocketAddr) -> bool {
        matches!(peer.ip(), IpAddr::V4(ip) if usable(ip))
            && !self.tun_active
            && self.binding_reason == EgressBindingReason::NoConfiguredInterface
            && self.interface.is_none()
            && self.dial_source_address.is_none()
            && self
                .dial_policy
                .as_ref()
                .is_some_and(|p| p.source_ip.is_none() && p.interface.is_none())
    }
}

fn usable(ip: Ipv4Addr) -> bool {
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !ip.is_link_local()
}

impl EgressInterfaceControl {
    pub(crate) fn note_failed_source(
        &self,
        peer: SocketAddr,
        generation: u64,
        error: &TcpConnectError,
    ) {
        if error.stage() != "connect_socket"
            || error.interface_bound()
            || error.error().kind() != io::ErrorKind::AddrNotAvailable
        {
            return;
        }
        let Some(SocketAddr::V4(local)) = error.local_addr() else {
            return;
        };
        if !usable(*local.ip()) {
            return;
        }
        let mut topology = self.0.write().expect("egress interface lock poisoned");
        if topology.generation != generation {
            return;
        }
        let failures = &mut topology.failed_sources;
        failures.retain(|(target, _, _)| *target != peer);
        if failures.len() == LIMIT {
            failures.pop_front();
        }
        failures.push_back((peer, *local.ip(), Instant::now()));
    }

    pub(crate) fn recovery_source(&self, peer: SocketAddr, generation: u64) -> Option<SocketAddr> {
        self.recovery_with(peer, generation, || interfaces::read().ok(), route::index)
    }

    fn recovery_with(
        &self,
        peer: SocketAddr,
        generation: u64,
        inventory: impl FnOnce() -> Option<Vec<interfaces::LocalInterface>>,
        route: impl FnOnce(Ipv4Addr) -> Option<u32>,
    ) -> Option<SocketAddr> {
        let IpAddr::V4(ip) = peer.ip() else {
            return None;
        };
        let removed = {
            let topology = self.0.read().expect("egress interface lock poisoned");
            if topology.generation != generation {
                return None;
            }
            topology
                .failed_sources
                .iter()
                .find(|(target, _, at)| *target == peer && at.elapsed() < LIFETIME)?
                .1
        };
        // A port shortage can also cause EADDRNOTAVAIL. Never override a
        // still-local source, or guess the default interface across a VPN.
        let interfaces = inventory()?;
        if interfaces
            .iter()
            .any(|i| i.addresses.contains(&IpAddr::V4(removed)))
        {
            return None;
        }
        let index = route(ip)?;
        let interface = interfaces.iter().find(|i| i.ipv4_index == index)?;
        let mut choices = interface.addresses.iter().filter_map(|addr| match addr {
            IpAddr::V4(ip) if usable(*ip) => Some(*ip),
            _ => None,
        });
        let source = choices.next()?;
        if choices.next().is_some() || self.generation() != generation {
            return None;
        }
        Some(SocketAddr::from((source, 0)))
    }
}

#[cfg(test)]
mod tests;
