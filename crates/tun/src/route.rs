use std::io;
use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

mod file_originals;
mod local;
pub use local::{tun_local_address_facts, tun_local_addresses};
mod journal;
pub use file_originals::{RouteFileFaults, RouteFileOriginals};
mod leak;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
mod monitor;
mod reconcile;
#[cfg(target_os = "windows")]
mod windows;

use journal::{RouteJournal, RouteLease};
pub use leak::{strict_route_socket_mark, SystemLeakGuard};
pub use monitor::RouteChangeMonitor;
pub use reconcile::RouteReconcileOutcome;

/// Concrete route installation inputs; this description starts no work.
#[derive(Clone, Copy, Debug)]
pub struct RouteInstallRequest<'a> {
    pub tun_name: &'a str,
    pub recovery_key: &'a str,
    pub address: IpAddr,
    pub netmask: IpAddr,
    pub captured: &'a [IpNet],
    pub excluded: &'a [IpAddr],
    /// The standard Kernel Source supplies its existing metadata Root.
    /// Independent callers can explicitly supply None; the retained Kernel
    /// file provider requires the actual same-Source metadata Root.
    pub metadata: Option<&'a crate::packet_memory::PacketDriverMetadataView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteInterface {
    name: String,
    index: u32,
}

/// Native reachability of one address family through the physical network.
///
/// This is deliberately separate from the route-installation carrier kept by
/// `SystemRouteGuard`: a platform may use an interface from the other address
/// family to install TUN capture routes, but that does not make native sockets
/// for this family connectable through that interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressUnavailableReason {
    NoDefaultRoute,
    NoUsableAddress,
    InterfaceDown,
    RouteLookupFailed,
}

impl EgressUnavailableReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoDefaultRoute => "no_default_route",
            Self::NoUsableAddress => "no_usable_address",
            Self::InterfaceDown => "interface_down",
            Self::RouteLookupFailed => "route_lookup_failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "value", rename_all = "snake_case")]
pub enum FamilyEgressState {
    Available(RouteInterface),
    Unavailable(EgressUnavailableReason),
    Unknown,
}

impl FamilyEgressState {
    pub fn available_interface(&self) -> Option<&RouteInterface> {
        match self {
            Self::Available(interface) => Some(interface),
            Self::Unavailable(_) | Self::Unknown => None,
        }
    }

    pub fn unavailable_reason(&self) -> Option<EgressUnavailableReason> {
        match self {
            Self::Unavailable(reason) => Some(*reason),
            Self::Available(_) | Self::Unknown => None,
        }
    }
}

impl RouteInterface {
    pub(crate) fn new(name: String, index: u32) -> io::Result<Self> {
        if name.is_empty() || index == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "default route has no usable interface",
            ));
        }
        Ok(Self { name, index })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn index(&self) -> u32 {
        self.index
    }
}

#[cfg(target_os = "linux")]
pub use linux::SystemRouteGuard;
#[cfg(target_os = "macos")]
pub use macos::SystemRouteGuard;
#[cfg(target_os = "windows")]
pub use windows::SystemRouteGuard;

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
#[derive(Debug)]
pub struct SystemRouteGuard;

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
impl SystemRouteGuard {
    pub fn install(
        _tun_name: &str,
        _recovery_key: &str,
        _address: IpAddr,
        _netmask: IpAddr,
        _captured: &[IpNet],
        _excluded: &[IpAddr],
    ) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "automatic TUN routes are unsupported on this platform",
        ))
    }

    pub fn install_with_egress(
        _tun_name: &str,
        _recovery_key: &str,
        _address: IpAddr,
        _netmask: IpAddr,
        _captured: &[IpNet],
        _excluded: &[IpAddr],
        _publish_egress: impl FnOnce(&FamilyEgressState) -> io::Result<()>,
    ) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "automatic TUN routes are unsupported on this platform",
        ))
    }

    pub fn install_retained_with_egress(
        _original: &mut Option<Self>,
        _request: RouteInstallRequest<'_>,
        _publish_egress: impl FnOnce(&FamilyEgressState) -> io::Result<()>,
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "automatic TUN routes are unsupported on this platform",
        ))
    }

    pub fn close_retained(&mut self) -> io::Result<()> {
        Ok(())
    }

    pub fn egress(&self) -> &RouteInterface {
        unreachable!("unsupported route guard cannot be constructed")
    }

    pub fn family_egress(&self) -> &FamilyEgressState {
        unreachable!("unsupported route guard cannot be constructed")
    }

    pub fn is_ipv6(&self) -> bool {
        unreachable!("unsupported route guard cannot be constructed")
    }

    pub fn reconcile(&mut self, _excluded: &[IpAddr]) -> io::Result<RouteReconcileOutcome> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "automatic TUN routes are unsupported on this platform",
        ))
    }

    pub fn close(self) -> io::Result<()> {
        Ok(())
    }
}

pub fn split_default_route_prefixes(address: IpAddr) -> [&'static str; 2] {
    if address.is_ipv4() {
        ["0.0.0.0/1", "128.0.0.0/1"]
    } else {
        ["::/1", "8000::/1"]
    }
}

pub fn capture_route_prefixes(address: IpAddr, included: &[IpNet]) -> Vec<IpNet> {
    capture_route_prefixes_with_exclusions(address, included, &[])
}

/// Compile one address family's automatic capture routes from positive and
/// negative destination CIDRs. Exclusions are represented by splitting the
/// captured prefixes, so excluded traffic keeps the system route without a
/// second platform-specific bypass state.
pub fn capture_route_prefixes_with_exclusions(
    address: IpAddr,
    included: &[IpNet],
    excluded: &[IpNet],
) -> Vec<IpNet> {
    let mut prefixes: Vec<IpNet> = if included.is_empty() {
        split_default_route_prefixes(address)
            .into_iter()
            .map(|prefix| prefix.parse().expect("split-default CIDR is valid"))
            .collect()
    } else {
        included
            .iter()
            .copied()
            .filter(|prefix| prefix.addr().is_ipv6() == address.is_ipv6())
            .collect()
    };
    for excluded in excluded
        .iter()
        .copied()
        .filter(|prefix| prefix.addr().is_ipv6() == address.is_ipv6())
    {
        prefixes = prefixes
            .into_iter()
            .flat_map(|prefix| subtract_prefix(prefix, excluded))
            .collect();
    }
    prefixes.sort_unstable();
    prefixes.dedup();
    prefixes
}

fn subtract_prefix(captured: IpNet, excluded: IpNet) -> Vec<IpNet> {
    if captured.addr().is_ipv6() != excluded.addr().is_ipv6() {
        return vec![captured];
    }
    if excluded.prefix_len() <= captured.prefix_len() && excluded.contains(&captured.network()) {
        return Vec::new();
    }
    if captured.prefix_len() < excluded.prefix_len() && captured.contains(&excluded.network()) {
        return split_prefix(captured)
            .into_iter()
            .flat_map(|child| subtract_prefix(child, excluded))
            .collect();
    }
    vec![captured]
}

fn split_prefix(prefix: IpNet) -> [IpNet; 2] {
    let next = prefix.prefix_len() + 1;
    match prefix {
        IpNet::V4(prefix) => {
            let first = u32::from(prefix.network());
            let second = first | (1_u32 << (32 - next));
            [
                IpNet::new(IpAddr::V4(first.into()), next).expect("IPv4 child prefix is valid"),
                IpNet::new(IpAddr::V4(second.into()), next).expect("IPv4 child prefix is valid"),
            ]
        }
        IpNet::V6(prefix) => {
            let first = u128::from(prefix.network());
            let second = first | (1_u128 << (128 - next));
            [
                IpNet::new(IpAddr::V6(first.into()), next).expect("IPv6 child prefix is valid"),
                IpNet::new(IpAddr::V6(second.into()), next).expect("IPv6 child prefix is valid"),
            ]
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn command_error(program: &str, arguments: &[String], stderr: &[u8]) -> io::Error {
    io::Error::other(format!(
        "`{program} {}` failed: {}",
        arguments.join(" "),
        String::from_utf8_lossy(stderr).trim()
    ))
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn host_prefix(address: IpAddr) -> String {
    format!("{address}/{}", if address.is_ipv4() { 32 } else { 128 })
}

fn family_exclusions(excluded: &[IpAddr], ipv6: bool) -> Vec<IpAddr> {
    let mut excluded = excluded
        .iter()
        .copied()
        .filter(|address| address.is_ipv6() == ipv6)
        .collect::<Vec<_>>();
    excluded.sort_unstable();
    excluded.dedup();
    excluded
}

/// Keep explicit host bypasses only while this address family has a native
/// physical egress. A cross-family carrier can install the TUN capture routes,
/// but it cannot carry a same-family host route for an otherwise unreachable
/// DNS/bootstrap endpoint.
fn family_exclusions_for_egress(
    excluded: &[IpAddr],
    ipv6: bool,
    family_egress: &FamilyEgressState,
) -> Vec<IpAddr> {
    if family_egress.available_interface().is_some() {
        family_exclusions(excluded, ipv6)
    } else {
        Vec::new()
    }
}

/// Host bypasses must not override an existing connected on-link subnet route
/// that is already more specific than every TUN capture prefix containing
/// `peer` (for example, a router gateway DNS server `192.168.1.1` covered by
/// `192.168.1.0/24` when TUN captures `0.0.0.0/1` and `128.0.0.0/1`).
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows", test))]
pub(crate) fn requires_host_bypass(peer: IpAddr, captured: &[IpNet], connected: &[IpNet]) -> bool {
    let Some(capture_length) = captured
        .iter()
        .filter(|prefix| prefix.contains(&peer))
        .map(IpNet::prefix_len)
        .max()
    else {
        return false;
    };
    !connected
        .iter()
        .any(|prefix| prefix.contains(&peer) && prefix.prefix_len() > capture_length)
}

#[cfg(test)]
mod tests;
