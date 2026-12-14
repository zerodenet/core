//! Native route originals stay in this same state throughout failed SDK work.
use super::*;
use zero_tun::{RouteFileOriginals, RouteInstallRequest, SystemLeakGuard, SystemRouteGuard};
pub(super) struct Native {
    pub spec: RouteRuntimeSpec,
    families: Families,
    leak: Option<SystemLeakGuard>,
    memory: zero_tun::packet_memory::PacketDriverMetadataView,
    _inputs: zero_tun::packet_memory::PacketMetadataCredit,
    diagnostics: super::diagnostics::RouteDiagnostics,
}
struct Family {
    original: Option<SystemRouteGuard>,
    files: RouteFileOriginals,
    installed: bool,
}
#[derive(Clone)]
pub(in crate::inbound::tun) struct Snapshot {
    pub exclusions: Vec<IpAddr>,
    pub v4: Option<String>,
    pub v6: Option<String>,
    pub error: Option<String>,
    pub healthy: bool,
    pub outcome: zero_tun::RouteReconcileOutcome,
}
impl Native {
    pub(super) fn families_layout(
        count: usize,
    ) -> Result<
        zero_tun::packet_memory::PacketMetadataLayout,
        zero_tun::packet_memory::PacketMemoryError,
    > {
        zero_tun::packet_memory::PacketMetadataLayout::array::<Family>(count)
    }
    pub(super) fn from_prepaid(
        spec: RouteRuntimeSpec,
        credit: zero_tun::packet_memory::PacketMetadataCredit,
        inputs: zero_tun::packet_memory::PacketMetadataCredit,
        memory: zero_tun::packet_memory::PacketDriverMetadataView,
        diagnostics: super::diagnostics::RouteDiagnostics,
    ) -> Result<Self, ChannelError> {
        let expected = Self::families_layout(spec.addresses.len()).map_err(|source| {
            error(Reason::Capacity, "route family layout overflow").with_source(source)
        })?;
        if credit.layout() != expected {
            return Err(error(Reason::Internal, "route family credit mismatch"));
        }
        let actual = zero_tun::packet_memory::PacketMetadataLayout::array::<(IpAddr, IpAddr)>(
            spec.addresses.capacity(),
        )
        .and_then(|layout| {
            layout.checked_add(zero_tun::packet_memory::PacketMetadataLayout::array::<
                ipnet::IpNet,
            >(spec.include_cidrs.capacity())?)
        })
        .and_then(|layout| {
            layout.checked_add(zero_tun::packet_memory::PacketMetadataLayout::array::<
                ipnet::IpNet,
            >(spec.exclude_cidrs.capacity())?)
        })
        .and_then(|layout| {
            layout.checked_add(zero_tun::packet_memory::PacketMetadataLayout::array::<u8>(
                spec.recovery_key.capacity(),
            )?)
        })
        .map_err(|source| {
            error(Reason::Capacity, "actual route input layout overflow").with_source(source)
        })?;
        if inputs.layout() != actual || spec.tun_name.capacity() != 0 {
            return Err(error(
                Reason::Internal,
                "route input allocations do not match their prepaid layout",
            ));
        }
        let mut families = Box::<[Family]>::new_uninit_slice(spec.addresses.len());
        for family in &mut families {
            family.write(Family {
                original: None,
                files: RouteFileOriginals::new(diagnostics.files().clone()),
                installed: false,
            });
        }
        Ok(Self {
            spec,
            families: Families {
                values: unsafe { families.assume_init() },
                _credit: credit,
            },
            leak: None,
            memory,
            _inputs: inputs,
            diagnostics,
        })
    }
    pub(super) fn diagnostics(&self) -> super::diagnostics::RouteDiagnostics {
        self.diagnostics.clone()
    }
    #[cfg(target_os = "macos")]
    pub(super) fn requires_helper(&self) -> bool {
        !self.spec.addresses.is_empty()
            || self.spec.strict_route
            || self.spec.dns_hijack
            || self.leak.is_some()
    }
    pub fn install(
        &mut self,
        name: String,
        exclusions: &[IpAddr],
        egress: &zero_platform_tokio::EgressInterfaceControl,
    ) -> io::Result<Snapshot> {
        self.spec.tun_name = name;
        self.reconcile(exclusions, egress)
    }
    pub fn reconcile(
        &mut self,
        exclusions: &[IpAddr],
        egress: &zero_platform_tokio::EgressInterfaceControl,
    ) -> io::Result<Snapshot> {
        let mut outcome = zero_tun::RouteReconcileOutcome::default();
        let mut failed = None;
        let mut failed_v4 = false;
        let mut failed_v6 = false;
        let mark = self
            .spec
            .strict_route
            .then(|| strict_route_socket_mark(&self.spec.recovery_key));
        for ((address, netmask), slot) in self.spec.addresses.iter().zip(self.families.iter_mut()) {
            let result = if slot.installed {
                slot.original
                    .as_mut()
                    .expect("same installed family")
                    .reconcile(exclusions)
            } else {
                // Partial installation cannot be overwritten by a retry. Close
                // its exact guard first; failure preserves it in this slot.
                if let Some(original) = slot.original.as_mut() {
                    original.close_retained()?;
                    slot.original.take();
                }
                // An earlier failure may precede guard construction. Retire
                // that exact staged lease/FD before another acquisition.
                slot.files.retire_pending()?;
                let captured = zero_tun::capture_route_prefixes_with_exclusions(
                    *address,
                    &self.spec.include_cidrs,
                    &self.spec.exclude_cidrs,
                );
                SystemRouteGuard::install_retained_with_files(
                    &mut slot.original,
                    &mut slot.files,
                    RouteInstallRequest {
                        tun_name: &self.spec.tun_name,
                        recovery_key: &self.spec.recovery_key,
                        address: *address,
                        netmask: *netmask,
                        captured: &captured,
                        excluded: exclusions,
                        metadata: Some(&self.memory),
                    },
                    |state| publish_family_egress(egress, address.is_ipv6(), state, mark),
                )
                .map(|()| {
                    slot.installed = true;
                    zero_tun::RouteReconcileOutcome {
                        egress_or_gateway_changed: true,
                        exclusions_changed: false,
                        routes_repaired: false,
                    }
                })
            };
            match result {
                Ok(actual) => {
                    outcome = outcome.merge(actual);
                    let original = slot.original.as_ref().expect("same installed family");
                    publish_family_egress(
                        egress,
                        address.is_ipv6(),
                        original.family_egress(),
                        mark,
                    )?;
                    log_route_install_carrier_selected(
                        original,
                        egress.generation(),
                        "source_owned_reconcile",
                    );
                }
                Err(error) if self.spec.strict_route => return Err(error),
                Err(error) => {
                    let message = error.to_string();
                    egress.mark_unavailable_for(address.is_ipv6(), &message);
                    if address.is_ipv6() {
                        failed_v6 = true;
                    } else {
                        failed_v4 = true;
                    }
                    failed.get_or_insert(message);
                }
            }
        }
        let protected = self
            .spec
            .addresses
            .iter()
            .flat_map(|(address, _)| {
                zero_tun::capture_route_prefixes_with_exclusions(
                    *address,
                    &self.spec.include_cidrs,
                    &self.spec.exclude_cidrs,
                )
            })
            .collect::<Vec<_>>();
        if self.spec.strict_route {
            if let Some(original) = self.leak.as_mut() {
                outcome = outcome.merge(original.reconcile(&protected, exclusions)?);
            } else {
                SystemLeakGuard::install_retained(
                    &mut self.leak,
                    &self.spec.tun_name,
                    &self.spec.recovery_key,
                    &protected,
                    exclusions,
                )?;
                outcome.exclusions_changed = true;
            }
        }
        let name = |ipv6| {
            if (ipv6 && failed_v6) || (!ipv6 && failed_v4) {
                return None;
            }
            self.families
                .iter()
                .filter(|slot| slot.installed)
                .filter_map(|slot| slot.original.as_ref())
                .find(|original| original.is_ipv6() == ipv6)
                .and_then(|original| original.family_egress().available_interface())
                .map(|interface| interface.name().to_owned())
        };
        Ok(Snapshot {
            exclusions: exclusions.to_vec(),
            v4: name(false),
            v6: name(true),
            healthy: failed.is_none() && self.families.iter().all(|slot| slot.installed),
            error: failed,
            outcome,
        })
    }
    pub fn close(&mut self) -> io::Result<()> {
        let mut failures = Vec::new();
        if let Some(original) = self.leak.as_mut() {
            match original.close_retained() {
                Ok(()) => {
                    self.leak.take();
                }
                Err(error) => {
                    failures.push(error);
                }
            }
        }
        for slot in self.families.iter_mut().rev() {
            if let Some(original) = slot.original.as_mut() {
                match original.close_retained() {
                    Ok(()) => {
                        slot.original.take();
                        slot.installed = false;
                    }
                    Err(error) => {
                        failures.push(error);
                    }
                }
            }
        }
        for slot in self.families.iter_mut().rev() {
            // A failed guard retains its own lease. Independent pending files
            // from before guard construction still have their actual owner.
            if let Err(source) = slot.files.retire_pending() {
                failures.push(source);
            }
            if slot.files.has_pending() {
                // Custody is only a negative gate. Empty never substitutes
                // for the guard's positive close, Scope joins or Host ACK.
                failures.push(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "same staged route File originals remain owned",
                ));
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(io::Error::other(NativeCloseFailures(failures)))
        }
    }
}

#[derive(Debug)]
struct NativeCloseFailures(Vec<io::Error>);
impl std::fmt::Display for NativeCloseFailures {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (index, source) in self.0.iter().enumerate() {
            if index != 0 {
                f.write_str("; ")?;
            }
            source.fmt(f)?;
        }
        Ok(())
    }
}
impl std::error::Error for NativeCloseFailures {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.first().map(|source| source as _)
    }
}

// Concrete array owner; actual Box deallocates BEFORE its exact layout refunds.
struct Families {
    values: Box<[Family]>,
    _credit: zero_tun::packet_memory::PacketMetadataCredit,
}
impl std::ops::Deref for Families {
    type Target = [Family];
    fn deref(&self) -> &[Family] {
        &self.values
    }
}
impl std::ops::DerefMut for Families {
    fn deref_mut(&mut self) -> &mut [Family] {
        &mut self.values
    }
}
