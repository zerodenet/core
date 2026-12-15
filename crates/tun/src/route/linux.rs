mod audit;
mod owned;

use std::ffi::CStr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;

use ipnet::IpNet;

use super::reconcile::{reconcile_route_state, RouteReconcileState};
use super::{
    command_error, family_exclusions_for_egress, host_prefix, requires_host_bypass,
    EgressUnavailableReason, FamilyEgressState, RouteInterface, RouteJournal, RouteLease,
};

#[derive(Debug)]
pub struct SystemRouteGuard {
    /// Carrier used by route installation and exclusion maintenance.
    egress: RouteInterface,
    /// Native socket reachability for the TUN address family.
    family_egress: FamilyEgressState,
    /// Usable unicast addresses observed on the selected physical carrier.
    egress_addresses: Vec<IpAddr>,
    tun_name: String,
    ipv6: bool,
    gateway: Option<String>,
    captured: Vec<IpNet>,
    excluded: Vec<IpAddr>,
    journal: RouteJournal,
    stale: Option<RouteJournal>,
    recovered: bool,
}

#[derive(Debug)]
struct LinuxRoute {
    dev: String,
    gateway: Option<String>,
    metric: u32,
}

struct LinuxEgressSelection {
    carrier: RouteInterface,
    gateway: Option<String>,
    family: FamilyEgressState,
    addresses: Vec<IpAddr>,
}

impl SystemRouteGuard {
    pub fn install(
        tun_name: &str,
        recovery_key: &str,
        address: IpAddr,
        netmask: IpAddr,
        captured: &[IpNet],
        excluded: &[IpAddr],
    ) -> io::Result<Self> {
        Self::install_with_egress(
            tun_name,
            recovery_key,
            address,
            netmask,
            captured,
            excluded,
            |_| Ok(()),
        )
    }

    pub fn install_with_egress(
        tun_name: &str,
        recovery_key: &str,
        address: IpAddr,
        netmask: IpAddr,
        captured: &[IpNet],
        excluded: &[IpAddr],
        publish_egress: impl FnOnce(&FamilyEgressState) -> io::Result<()>,
    ) -> io::Result<Self> {
        let mut original = None;
        Self::install_retained_with_egress(
            &mut original,
            super::RouteInstallRequest {
                tun_name,
                recovery_key,
                address,
                netmask,
                captured,
                excluded,
                metadata: None,
            },
            publish_egress,
        )?;
        Ok(original.take().expect("same installed route original"))
    }

    pub fn egress(&self) -> &RouteInterface {
        &self.egress
    }

    pub fn family_egress(&self) -> &FamilyEgressState {
        &self.family_egress
    }

    pub fn is_ipv6(&self) -> bool {
        self.ipv6
    }

    /// Re-resolve the physical interface, reconcile intent, and verify/repair
    /// actual OS routes without replacing the TUN device.
    pub fn reconcile(&mut self, excluded: &[IpAddr]) -> io::Result<super::RouteReconcileOutcome> {
        let selected = select_physical_egress(self.ipv6, &self.tun_name)?;
        let connected = connected_networks(&self.tun_name)?;
        let desired_exclusions = desired_host_exclusions(
            excluded,
            self.ipv6,
            &selected.family,
            &self.captured,
            &connected,
        );
        let family_changed = self.family_egress != selected.family;
        let addresses_changed = self.egress_addresses != selected.addresses;
        let mut outcome =
            reconcile_route_state(self, selected.carrier, selected.gateway, desired_exclusions)?;
        self.family_egress = selected.family;
        self.egress_addresses = selected.addresses;
        outcome.egress_or_gateway_changed |= family_changed || addresses_changed;
        Ok(outcome)
    }

    pub fn close(mut self) -> io::Result<()> {
        self.close_retained()
    }

    /// A failed cleanup leaves the exact original and unclosed entries usable
    /// by the same owner; callers remove their slot only after this succeeds.
    pub fn close_retained(&mut self) -> io::Result<()> {
        if self.journal.owned_closed() {
            return Ok(());
        }
        self.cleanup()?;
        self.journal.close_owned()
    }

    fn add(&self, prefix: &str) -> io::Result<()> {
        let mut arguments = family_arguments(self.ipv6);
        arguments.extend([
            "route".to_owned(),
            "add".to_owned(),
            prefix.to_owned(),
            "dev".to_owned(),
            self.tun_name.clone(),
            "metric".to_owned(),
            "0".to_owned(),
        ]);
        run_ip(&arguments).map(|_| ())
    }

    fn remove(&self, prefix: &str) -> io::Result<()> {
        remove_route(self.ipv6, &self.tun_name, prefix)
    }

    fn install_exclusion(&mut self, peer: IpAddr) -> io::Result<()> {
        self.journal.record_exclusion(peer)?;
        add_exclusion(self.ipv6, &self.egress, self.gateway.as_deref(), peer)
    }

    fn reconcile_exclusions(&mut self, desired: &[IpAddr]) -> io::Result<()> {
        let added = desired
            .iter()
            .copied()
            .filter(|peer| !self.excluded.contains(peer))
            .collect::<Vec<_>>();
        for peer in added {
            self.install_exclusion(peer)?;
        }
        let stale = self
            .excluded
            .clone()
            .into_iter()
            .filter(|peer| !desired.contains(peer) && self.journal.excluded.contains(peer))
            .collect::<Vec<_>>();
        for peer in stale {
            remove_exclusion(self.ipv6, self.egress.name(), self.gateway.as_deref(), peer)?;
            self.journal.forget_exclusion(peer)?;
        }
        Ok(())
    }

    fn install_exclusions(&mut self, excluded: &[IpAddr]) -> io::Result<()> {
        for peer in excluded.iter().copied() {
            self.install_exclusion(peer)?;
        }
        Ok(())
    }

    fn remove_owned_exclusions(&mut self) -> io::Result<()> {
        for peer in self.journal.excluded.clone().into_iter().rev() {
            remove_exclusion(self.ipv6, self.egress.name(), self.gateway.as_deref(), peer)?;
            self.journal.forget_exclusion(peer)?;
        }
        Ok(())
    }

    fn cleanup(&mut self) -> io::Result<()> {
        self.recover_stale()?;
        let ipv6 = self.ipv6;
        let tun_name = &self.tun_name;
        let egress_name = self.egress.name();
        let gateway = self.gateway.as_deref();
        self.journal.cleanup(
            |prefix| remove_route(ipv6, tun_name, prefix),
            |peer| remove_exclusion(ipv6, egress_name, gateway, peer),
        )
    }
}

fn select_physical_egress(ipv6: bool, tun_name: &str) -> io::Result<LinuxEgressSelection> {
    match default_interface(ipv6, tun_name) {
        Ok((carrier, gateway)) => {
            let addresses = interface_usable_addresses(carrier.name(), ipv6).unwrap_or_default();
            Ok(LinuxEgressSelection {
                family: FamilyEgressState::Available(carrier.clone()),
                carrier,
                gateway,
                addresses,
            })
        }
        Err(error) => {
            let (carrier, gateway) = default_interface(!ipv6, tun_name).map_err(|fallback| {
                io::Error::new(
                    fallback.kind(),
                    format!(
                        "default route unavailable for the TUN address family ({error}); fallback family also unavailable ({fallback})"
                    ),
                )
            })?;
            Ok(LinuxEgressSelection {
                carrier,
                gateway,
                family: FamilyEgressState::Unavailable(EgressUnavailableReason::NoDefaultRoute),
                addresses: Vec::new(),
            })
        }
    }
}

fn desired_host_exclusions(
    excluded: &[IpAddr],
    ipv6: bool,
    family_egress: &FamilyEgressState,
    captured: &[IpNet],
    connected: &[IpNet],
) -> Vec<IpAddr> {
    family_exclusions_for_egress(excluded, ipv6, family_egress)
        .into_iter()
        .filter(|peer| requires_host_bypass(*peer, captured, connected))
        .collect()
}

fn interface_usable_addresses(name: &str, ipv6: bool) -> io::Result<Vec<IpAddr>> {
    let mut head = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    struct Addresses(*mut libc::ifaddrs);
    impl Drop for Addresses {
        fn drop(&mut self) {
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let _addresses = Addresses(head);
    let mut addresses = Vec::new();
    let mut current = head;
    while !current.is_null() {
        let entry = unsafe { &*current };
        current = entry.ifa_next;
        if entry.ifa_name.is_null()
            || unsafe { CStr::from_ptr(entry.ifa_name) }.to_bytes() != name.as_bytes()
        {
            continue;
        }
        let required = (libc::IFF_UP | libc::IFF_RUNNING) as u32;
        if entry.ifa_flags & required != required
            || entry.ifa_flags & libc::IFF_LOOPBACK as u32 != 0
        {
            continue;
        }
        if let Some(address) = unsafe { linux_sockaddr_ip(entry.ifa_addr) }
            .filter(|address| address.is_ipv6() == ipv6 && usable_unicast_address(*address))
        {
            addresses.push(address);
        }
    }
    addresses.sort_unstable();
    addresses.dedup();
    Ok(addresses)
}

fn connected_networks(tun_name: &str) -> io::Result<Vec<IpNet>> {
    let mut head = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    struct Addresses(*mut libc::ifaddrs);
    impl Drop for Addresses {
        fn drop(&mut self) {
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let _addresses = Addresses(head);
    let mut networks = Vec::new();
    let mut current = head;
    while !current.is_null() {
        let entry = unsafe { &*current };
        current = entry.ifa_next;
        let required = (libc::IFF_UP | libc::IFF_RUNNING) as u32;
        if entry.ifa_flags & required != required
            || entry.ifa_flags & libc::IFF_POINTOPOINT as u32 != 0
            || entry.ifa_name.is_null()
        {
            continue;
        }
        let name = unsafe { CStr::from_ptr(entry.ifa_name) }.to_string_lossy();
        if name == tun_name {
            continue;
        }
        if let (Some(address), Some(mask)) =
            (unsafe { linux_sockaddr_ip(entry.ifa_addr) }, unsafe {
                linux_sockaddr_ip(entry.ifa_netmask)
            })
        {
            if let Ok(network) = IpNet::with_netmask(address, mask) {
                networks.push(network.trunc());
            }
        }
    }
    networks.sort_unstable();
    networks.dedup();
    Ok(networks)
}

unsafe fn linux_sockaddr_ip(address: *const libc::sockaddr) -> Option<IpAddr> {
    if address.is_null() {
        return None;
    }
    match (*address).sa_family as i32 {
        libc::AF_INET => {
            let sin = &*address.cast::<libc::sockaddr_in>();
            Some(IpAddr::V4(Ipv4Addr::from(
                sin.sin_addr.s_addr.to_ne_bytes(),
            )))
        }
        libc::AF_INET6 => {
            let sin6 = &*address.cast::<libc::sockaddr_in6>();
            Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
        }
        _ => None,
    }
}

fn usable_unicast_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            !address.is_unspecified()
                && !address.is_loopback()
                && !address.is_link_local()
                && !address.is_multicast()
                && !address.is_broadcast()
        }
        IpAddr::V6(address) => {
            !address.is_unspecified()
                && !address.is_loopback()
                && !address.is_unicast_link_local()
                && !address.is_multicast()
        }
    }
}

impl RouteReconcileState for SystemRouteGuard {
    fn repair_routes(&mut self) -> io::Result<bool> {
        self.audit_routes()
    }

    type Gateway = Option<String>;

    fn current_egress(&self) -> &RouteInterface {
        &self.egress
    }

    fn current_gateway(&self) -> &Self::Gateway {
        &self.gateway
    }

    fn current_exclusions(&self) -> &[IpAddr] {
        &self.excluded
    }

    fn owned_exclusions(&self) -> Vec<IpAddr> {
        self.journal.excluded.clone()
    }

    fn reconcile_exclusions(&mut self, desired: &[IpAddr]) -> io::Result<()> {
        SystemRouteGuard::reconcile_exclusions(self, desired)
    }

    fn remove_owned_exclusions(&mut self) -> io::Result<()> {
        SystemRouteGuard::remove_owned_exclusions(self)
    }

    fn replace_egress(&mut self, egress: RouteInterface, gateway: Self::Gateway) -> io::Result<()> {
        self.journal.replace_egress_borrowed(
            &egress,
            gateway.as_deref().map(crate::route::journal::Gateway::Text),
        )?;
        self.egress = egress;
        self.gateway = gateway;
        Ok(())
    }

    fn install_exclusions(&mut self, excluded: &[IpAddr]) -> io::Result<()> {
        SystemRouteGuard::install_exclusions(self, excluded)
    }

    fn set_current_exclusions(&mut self, excluded: Vec<IpAddr>) {
        self.excluded = excluded;
    }
}

fn add_exclusion(
    ipv6: bool,
    egress: &RouteInterface,
    gateway: Option<&str>,
    peer: IpAddr,
) -> io::Result<()> {
    let mut arguments = family_arguments(ipv6);
    arguments.extend(["route".to_owned(), "add".to_owned(), host_prefix(peer)]);
    if let Some(gateway) = gateway {
        arguments.extend(["via".to_owned(), gateway.to_owned()]);
    }
    arguments.extend(["dev".to_owned(), egress.name().to_owned()]);
    run_ip(&arguments).map(|_| ())
}

fn cleanup_stale_routes(journal: &mut RouteJournal) -> io::Result<()> {
    journal.cleanup_record(
        |record, prefix| remove_route(record.ipv6, &record.tun_name, prefix),
        |record, peer| {
            remove_exclusion(
                record.ipv6,
                record.egress.name(),
                record.gateway.as_deref(),
                peer,
            )
        },
    )
}

fn remove_route(ipv6: bool, tun_name: &str, prefix: &str) -> io::Result<()> {
    let mut arguments = family_arguments(ipv6);
    arguments.extend([
        "route".to_owned(),
        "del".to_owned(),
        prefix.to_owned(),
        "dev".to_owned(),
        tun_name.to_owned(),
    ]);
    run_ip_remove(&arguments)
}

fn remove_exclusion(
    ipv6: bool,
    egress_name: &str,
    gateway: Option<&str>,
    peer: IpAddr,
) -> io::Result<()> {
    let mut arguments = family_arguments(ipv6);
    arguments.extend(["route".to_owned(), "del".to_owned(), host_prefix(peer)]);
    if let Some(gateway) = gateway {
        arguments.extend(["via".to_owned(), gateway.to_owned()]);
    }
    arguments.extend(["dev".to_owned(), egress_name.to_owned()]);
    run_ip_remove(&arguments)
}

impl Drop for SystemRouteGuard {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

fn default_interface(ipv6: bool, tun_name: &str) -> io::Result<(RouteInterface, Option<String>)> {
    let mut arguments = family_arguments(ipv6);
    arguments.extend(["route".to_owned(), "show".to_owned(), "default".to_owned()]);
    let output = run_ip(&arguments)?;
    let route = parse_default_routes(&output)?
        .into_iter()
        .filter(|route| route.dev != tun_name)
        .min_by_key(|route| route.metric)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "default route not found"))?;
    let name = route.dev;
    let name_c = std::ffi::CString::new(name.as_str()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "interface name contains a nul byte",
        )
    })?;
    let index = unsafe { libc::if_nametoindex(name_c.as_ptr()) };
    RouteInterface::new(name, index).map(|interface| (interface, route.gateway))
}

fn parse_default_routes(output: &[u8]) -> io::Result<Vec<LinuxRoute>> {
    let output = std::str::from_utf8(output).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Linux default route output is not UTF-8: {error}"),
        )
    })?;
    output
        .lines()
        .filter_map(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            (fields.first() == Some(&"default")).then_some(fields)
        })
        .map(|fields| {
            let value_after = |name: &str| {
                fields
                    .iter()
                    .position(|field| *field == name)
                    .and_then(|index| fields.get(index + 1))
                    .copied()
            };
            let dev = value_after("dev").ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Linux default route has no interface: {}", fields.join(" ")),
                )
            })?;
            let metric = value_after("metric")
                .map(str::parse::<u32>)
                .transpose()
                .map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("parse Linux default route metric: {error}"),
                    )
                })?
                .unwrap_or_default();
            Ok(LinuxRoute {
                dev: dev.to_owned(),
                gateway: value_after("via").map(str::to_owned),
                metric,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests;

fn family_arguments(ipv6: bool) -> Vec<String> {
    if ipv6 {
        vec!["-6".to_owned()]
    } else {
        vec!["-4".to_owned()]
    }
}

fn run_ip(arguments: &[String]) -> io::Result<Vec<u8>> {
    let output = Command::new("ip")
        .args(arguments)
        .output()
        .map_err(|error| io::Error::new(error.kind(), format!("execute `ip`: {error}")))?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(command_error("ip", arguments, &output.stderr))
    }
}

fn run_ip_remove(arguments: &[String]) -> io::Result<()> {
    let output = Command::new("ip")
        .args(arguments)
        .output()
        .map_err(|error| io::Error::new(error.kind(), format!("execute `ip`: {error}")))?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    if output.status.success()
        || stderr.contains("No such process")
        || stderr.contains("Cannot find device")
        || stderr.contains("No such file")
    {
        Ok(())
    } else {
        Err(command_error("ip", arguments, &output.stderr))
    }
}
