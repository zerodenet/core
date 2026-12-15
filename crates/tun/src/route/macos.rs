mod audit;
mod cleanup;
mod owned;
mod recovery;

use std::io;
use std::net::IpAddr;
use std::process::Command;

use ipnet::IpNet;

use super::reconcile::{reconcile_route_state, with_rollback_error, RouteReconcileState};
use super::{
    command_error, family_exclusions_for_egress, EgressUnavailableReason, FamilyEgressState,
    RouteInterface, RouteJournal, RouteLease,
};

mod exclusions;
mod interfaces;
mod scoped;

use scoped::{combine_cleanup_errors, ensure_scoped_bypass, gateway_matches_family};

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
    tun_gateway: Option<String>,
    local_addresses: [Option<IpAddr>; 3],
    excluded: Vec<IpAddr>,
    captured: Vec<IpNet>,
    journal: RouteJournal,
    stale: Option<RouteJournal>,
    recovered: bool,
}

struct MacosEgressSelection {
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
        let connected = exclusions::connected_networks(&self.tun_name)?;
        let desired_exclusions =
            family_exclusions_for_egress(excluded, self.ipv6, &selected.family)
                .into_iter()
                .filter(|peer| {
                    !self.local_addresses.contains(&Some(*peer))
                        && exclusions::requires_host_bypass(*peer, &self.captured, &connected)
                        && (self.journal.excluded.contains(peer)
                            || !exclusions::has_native_route(*peer, &self.captured, &self.tun_name))
                })
                .collect::<Vec<_>>();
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
        let _context = self.journal.cleanup_context()?;
        self.cleanup()?;
        self.journal.close_owned()
    }

    fn install_exclusion(&mut self, peer: IpAddr) -> io::Result<()> {
        self.journal.record_exclusion(peer)?;
        add_exclusion(&self.egress, self.gateway.as_deref(), self.ipv6, peer)
    }

    fn install_scoped_bypass(&mut self) -> io::Result<()> {
        if self.journal.scoped_bypass || !gateway_matches_family(self.ipv6, self.gateway.as_deref())
        {
            return Ok(());
        }
        if !ensure_scoped_bypass(self.ipv6, &self.egress, self.gateway.as_deref())? {
            return Ok(());
        }
        if let Err(error) = self.journal.record_scoped_bypass() {
            let rollback =
                cleanup::remove_scoped_bypass(self.ipv6, &self.egress, self.gateway.as_deref());
            return Err(with_rollback_error(error, rollback));
        }
        Ok(())
    }

    fn remove_owned_scoped_bypass(&mut self) -> io::Result<()> {
        if !self.journal.scoped_bypass {
            return Ok(());
        }
        cleanup::remove_scoped_bypass(self.ipv6, &self.egress, self.gateway.as_deref())?;
        self.journal.forget_scoped_bypass()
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
            cleanup::remove_exclusion(self.ipv6, &self.egress, self.gateway.as_deref(), peer)?;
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
            cleanup::remove_exclusion(self.ipv6, &self.egress, self.gateway.as_deref(), peer)?;
            self.journal.forget_exclusion(peer)?;
        }
        Ok(())
    }

    fn cleanup(&mut self) -> io::Result<()> {
        self.recover_stale()?;
        let pending = recovery::pending(&mut self.journal);
        let bypass = self.remove_owned_scoped_bypass();
        let routes = cleanup_recorded_routes(&mut self.journal);
        combine_cleanup_errors(pending, combine_cleanup_errors(bypass, routes))
    }
}

fn select_physical_egress(ipv6: bool, tun_name: &str) -> io::Result<MacosEgressSelection> {
    match usable_default_interface(ipv6, tun_name) {
        Ok((carrier, gateway, addresses)) => Ok(MacosEgressSelection {
            family: FamilyEgressState::Available(carrier.clone()),
            carrier,
            gateway,
            addresses,
        }),
        Err((reason, error)) => {
            let (carrier, gateway, _) = usable_default_interface(!ipv6, tun_name).map_err(|(_, fallback)| {
                io::Error::new(
                    fallback.kind(),
                    format!(
                        "default route unavailable for the TUN address family ({error}); fallback family also unavailable ({fallback})"
                    ),
                )
            })?;
            Ok(MacosEgressSelection {
                carrier,
                gateway,
                family: FamilyEgressState::Unavailable(reason),
                addresses: Vec::new(),
            })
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
        let old_egress = self.egress.clone();
        let old_gateway = self.gateway.clone();
        self.remove_owned_scoped_bypass()?;
        if let Err(error) = self.journal.replace_egress_borrowed(
            &egress,
            gateway.as_deref().map(crate::route::journal::Gateway::Text),
        ) {
            let rollback = self.install_scoped_bypass();
            return Err(with_rollback_error(error, rollback));
        }
        self.egress = egress;
        self.gateway = gateway;
        if let Err(error) = self.install_scoped_bypass() {
            let rollback = (|| {
                self.journal.replace_egress_borrowed(
                    &old_egress,
                    old_gateway
                        .as_deref()
                        .map(crate::route::journal::Gateway::Text),
                )?;
                self.egress = old_egress;
                self.gateway = old_gateway;
                self.install_scoped_bypass()
            })();
            return Err(with_rollback_error(error, rollback));
        }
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
    egress: &RouteInterface,
    gateway: Option<&str>,
    ipv6: bool,
    peer: IpAddr,
) -> io::Result<()> {
    let mut arguments = vec![
        "-n".to_owned(),
        "add".to_owned(),
        family(ipv6).to_owned(),
        "-host".to_owned(),
        peer.to_string(),
    ];
    if let Some(gateway) = gateway {
        arguments.push(gateway.to_owned());
    } else {
        arguments.extend(["-interface".to_owned(), egress.name().to_owned()]);
    }
    run_route(&arguments).map(|_| ())
}

fn cleanup_stale_routes(journal: &mut RouteJournal) -> io::Result<()> {
    let pending = recovery::pending(journal);
    let bypass = if journal.scoped_bypass {
        cleanup::remove_scoped_bypass(journal.ipv6, &journal.egress, journal.gateway.as_deref())
            .and_then(|()| journal.forget_scoped_bypass())
    } else {
        Ok(())
    };
    let routes = cleanup_recorded_routes(journal);
    combine_cleanup_errors(pending, combine_cleanup_errors(bypass, routes))
}

fn cleanup_recorded_routes(journal: &mut RouteJournal) -> io::Result<()> {
    journal.cleanup_record(
        |record, prefix| {
            if recovery::legacy_capture(record) {
                return recovery::confirm_absent_with(
                    &record.path,
                    &record.tun_name,
                    record.ipv6,
                    prefix,
                    "legacy journal lacks original capture identity",
                    || audit::table::read(record.ipv6),
                );
            }
            cleanup::remove_capture(
                record.ipv6,
                &record.tun_name,
                record.tun_index,
                record.capture_gateway.as_deref(),
                prefix,
            )
        },
        |record, peer| {
            cleanup::remove_exclusion(record.ipv6, &record.egress, record.gateway.as_deref(), peer)
        },
    )
}

fn route_add_arguments(
    ipv6: bool,
    tun_name: &str,
    tun_gateway: Option<&str>,
    prefix: &str,
) -> Vec<String> {
    let mut arguments = vec![
        "-n".to_owned(),
        "add".to_owned(),
        family(ipv6).to_owned(),
        prefix.to_owned(),
    ];
    if let Some(gateway) = tun_gateway {
        arguments.push(gateway.to_owned());
    } else {
        arguments.extend(["-interface".to_owned(), tun_name.to_owned()]);
    }
    arguments
}

fn route_remove_arguments(ipv6: bool, prefix: &str) -> Vec<String> {
    vec![
        "-n".to_owned(),
        "delete".to_owned(),
        family(ipv6).to_owned(),
        prefix.to_owned(),
    ]
}

impl Drop for SystemRouteGuard {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

type NativeEgressResult =
    Result<(RouteInterface, Option<String>, Vec<IpAddr>), (EgressUnavailableReason, io::Error)>;

fn usable_default_interface(ipv6: bool, tun_name: &str) -> NativeEgressResult {
    let (interface, gateway) = default_interface(ipv6, tun_name)
        .map_err(|error| (EgressUnavailableReason::NoDefaultRoute, error))?;
    match interfaces::usable_addresses(interface.name(), ipv6)
        .map_err(|error| (EgressUnavailableReason::RouteLookupFailed, error))?
    {
        Ok(addresses) => Ok((interface, gateway, addresses)),
        Err(reason) => Err((
            reason,
            io::Error::new(
                io::ErrorKind::NotConnected,
                format!(
                    "{} egress {}: {}",
                    if ipv6 { "IPv6" } else { "IPv4" },
                    interface.name(),
                    reason.as_str()
                ),
            ),
        )),
    }
}

fn default_interface(ipv6: bool, tun_name: &str) -> io::Result<(RouteInterface, Option<String>)> {
    let arguments = [
        "-n".to_owned(),
        "get".to_owned(),
        family(ipv6).to_owned(),
        "default".to_owned(),
    ];
    let output = run_route(&arguments)?;
    let (name, gateway) = parse_default_route(&output, tun_name)?;
    let name_c = std::ffi::CString::new(name.as_str()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "interface name contains a nul byte",
        )
    })?;
    let index = unsafe { libc::if_nametoindex(name_c.as_ptr()) };
    RouteInterface::new(name, index).map(|interface| (interface, gateway))
}

fn parse_default_route(output: &[u8], tun_name: &str) -> io::Result<(String, Option<String>)> {
    let output = std::str::from_utf8(output).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("macOS default route output is not UTF-8: {error}"),
        )
    })?;
    let name = output
        .lines()
        .filter_map(|line| line.trim().strip_prefix("interface:"))
        .map(str::trim)
        .find(|name| !name.is_empty() && *name != tun_name)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "default route not found"))?
        .to_owned();
    let gateway = output
        .lines()
        .filter_map(|line| line.trim().strip_prefix("gateway:"))
        .map(str::trim)
        .find(|gateway| !gateway.is_empty())
        .map(str::to_owned);
    Ok((name, gateway))
}

#[cfg(test)]
mod tests;

fn family(ipv6: bool) -> &'static str {
    if ipv6 {
        "-inet6"
    } else {
        "-inet"
    }
}

fn run_route(arguments: &[String]) -> io::Result<crate::macos_privilege::CommandBytes> {
    let program = route_program();
    let output = if arguments.iter().any(|argument| argument == "get") {
        crate::macos_privilege::route_query(arguments).unwrap_or_else(|| {
            Command::new(program)
                .args(arguments)
                .output()
                .map(crate::macos_privilege::CommandOutput::library)
        })
    } else {
        crate::macos_privilege::output(program, arguments)
    }?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(command_error(program, arguments, &output.stderr))
    }
}

fn run_route_remove(arguments: &[String]) -> io::Result<()> {
    let program = route_program();
    let output = crate::macos_privilege::output(program, arguments)?;
    let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
    if output.status.success()
        || stderr.contains("not in table")
        || stderr.contains("not found")
        || stderr.contains("no such process")
    {
        Ok(())
    } else {
        Err(command_error(program, arguments, &output.stderr))
    }
}

fn route_program() -> &'static str {
    if std::path::Path::new("/sbin/route").exists() {
        "/sbin/route"
    } else {
        "route"
    }
}
