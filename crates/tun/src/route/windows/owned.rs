//! Native installation retains the original before mutation or failed recovery.
use super::*;
impl SystemRouteGuard {
    /// Install into the caller's persistent original slot before changing
    /// native routes. Errors retain this exact lease, journal and partial work.
    pub fn install_retained_with_egress(
        original: &mut Option<Self>,
        request: crate::route::RouteInstallRequest<'_>,
        publish_egress: impl FnOnce(&FamilyEgressState) -> io::Result<()>,
    ) -> io::Result<()> {
        if original.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "previous route original still requires confirmed cleanup",
            ));
        }
        let crate::route::RouteInstallRequest {
            tun_name,
            recovery_key,
            address,
            netmask: _,
            captured,
            excluded,
            metadata,
        } = request;
        let lease = RouteLease::acquire(recovery_key, address.is_ipv6(), metadata)?;
        let tun_index = interface_by_name(tun_name)?;
        let ipv6 = address.is_ipv6();
        let selected = select_physical_egress(ipv6, tun_index)?;
        let egress = selected.carrier;
        let gateway = selected.gateway;
        let connected = connected_networks(ipv6, tun_index)?;
        let desired_exclusions =
            desired_host_exclusions(excluded, ipv6, &selected.family, captured, &connected);
        let journal = RouteJournal::new_borrowed(
            lease,
            tun_name,
            address.is_ipv6(),
            tun_index,
            &egress,
            Some(crate::route::journal::Gateway::Address(gateway)),
        )?;
        *original = Some(Self {
            egress,
            family_egress: selected.family,
            egress_addresses: selected.addresses,
            ipv6,
            gateway,
            tun_gateway: synthetic_tun_gateway(address)?,
            tun_index,
            captured: captured.to_vec(),
            excluded: desired_exclusions.clone(),
            journal,
            stale: None,
            recovered: false,
        });
        let guard = original.as_mut().expect("same installed route original");
        guard.recover_stale()?;
        publish_egress(&guard.family_egress)?;
        for peer in desired_exclusions {
            guard.install_exclusion(peer)?;
        }
        for prefix in captured {
            let prefix = prefix.to_string();
            guard.remove(&prefix)?;
            guard.journal.record_route(&prefix)?;
            guard.add(&prefix)?;
        }
        guard.audit_routes()?;
        Ok(())
    }
    pub fn install_retained_with_files(
        original: &mut Option<Self>,
        files: &mut crate::route::RouteFileOriginals,
        request: crate::route::RouteInstallRequest<'_>,
        publish_egress: impl FnOnce(&FamilyEgressState) -> io::Result<()>,
    ) -> io::Result<()> {
        if original.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "previous route original still requires confirmed cleanup",
            ));
        }
        let crate::route::RouteInstallRequest {
            tun_name,
            recovery_key,
            address,
            netmask: _,
            captured,
            excluded,
            metadata,
        } = request;
        let memory = metadata.ok_or_else(|| {
            io::Error::other("Kernel retained route File requires its actual Source metadata Root")
        })?;
        RouteLease::acquire_retained(files, recovery_key, address.is_ipv6(), memory)?;
        let lease = files
            .pending
            .as_ref()
            .expect("same pending route File original");
        let tun_index = interface_by_name(tun_name)?;
        let ipv6 = address.is_ipv6();
        let selected = select_physical_egress(ipv6, tun_index)?;
        let egress = selected.carrier;
        let gateway = selected.gateway;
        let connected = connected_networks(ipv6, tun_index)?;
        let desired_exclusions =
            desired_host_exclusions(excluded, ipv6, &selected.family, captured, &connected);
        let mut journal = RouteJournal::prepare_borrowed(
            lease,
            tun_name,
            address.is_ipv6(),
            tun_index,
            &egress,
            Some(crate::route::journal::Gateway::Address(gateway)),
        )?;
        let tun_gateway = synthetic_tun_gateway(address)?;
        journal._lease = files.pending.take();
        *original = Some(Self {
            egress,
            family_egress: selected.family,
            egress_addresses: selected.addresses,
            ipv6,
            gateway,
            tun_gateway,
            tun_index,
            captured: captured.to_vec(),
            excluded: desired_exclusions.clone(),
            journal,
            stale: None,
            recovered: false,
        });
        let guard = original.as_mut().expect("same installed route original");
        guard.recover_stale()?;
        publish_egress(&guard.family_egress)?;
        for peer in desired_exclusions {
            guard.install_exclusion(peer)?;
        }
        for prefix in captured {
            let prefix = prefix.to_string();
            guard.remove(&prefix)?;
            guard.journal.record_route(&prefix)?;
            guard.add(&prefix)?;
        }
        guard.audit_routes()?;
        Ok(())
    }
    pub(super) fn recover_stale(&mut self) -> io::Result<()> {
        if self.recovered {
            return Ok(());
        }
        if self.stale.is_none() {
            let lease = self
                .journal
                ._lease
                .as_ref()
                .expect("same original route lease");
            self.stale = RouteJournal::load(lease, self.ipv6)?;
        }
        if let Some(stale) = self.stale.as_mut() {
            cleanup_stale_routes(stale)?;
        }
        self.stale.take();
        self.recovered = true;
        Ok(())
    }
}
