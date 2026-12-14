use std::io;
use std::net::IpAddr;

use super::RouteInterface;

/// Structured outcome of reconciling system TUN routes or leak-protection rules.
///
/// Separating desired egress/exclusion transitions from local OS route repairs
/// prevents external capture-route churn (for example, macOS `wifip2pd` deleting
/// a single TUN route that Zero immediately re-adds) from triggering global
/// network-generation invalidation when physical egress context is unchanged.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RouteReconcileOutcome {
    /// Physical egress interface, gateway, family reachability, or TUN index changed.
    pub egress_or_gateway_changed: bool,
    /// Host bypass / exclusion policy set changed.
    pub exclusions_changed: bool,
    /// One or more OS routes or firewall rules were re-installed locally while
    /// physical egress context remained unchanged.
    pub routes_repaired: bool,
}

impl RouteReconcileOutcome {
    pub const fn any_change(self) -> bool {
        self.egress_or_gateway_changed || self.exclusions_changed || self.routes_repaired
    }

    /// True only when underlying physical egress, gateway, family availability,
    /// or exclusion policy actually changed and upstream network generations
    /// must be invalidated.
    pub const fn invalidates_network(self) -> bool {
        self.egress_or_gateway_changed || self.exclusions_changed
    }

    pub const fn merge(self, other: Self) -> Self {
        Self {
            egress_or_gateway_changed: self.egress_or_gateway_changed
                || other.egress_or_gateway_changed,
            exclusions_changed: self.exclusions_changed || other.exclusions_changed,
            routes_repaired: self.routes_repaired || other.routes_repaired,
        }
    }
}

pub(super) trait RouteReconcileState {
    type Gateway: Clone + PartialEq;

    /// Observe and repair OS routes even when the desired topology is unchanged.
    fn repair_routes(&mut self) -> io::Result<bool>;
    fn current_egress(&self) -> &RouteInterface;
    fn current_gateway(&self) -> &Self::Gateway;
    fn current_exclusions(&self) -> &[IpAddr];
    fn owned_exclusions(&self) -> Vec<IpAddr>;
    fn reconcile_exclusions(&mut self, desired: &[IpAddr]) -> io::Result<()>;
    fn remove_owned_exclusions(&mut self) -> io::Result<()>;
    fn replace_egress(&mut self, egress: RouteInterface, gateway: Self::Gateway) -> io::Result<()>;
    fn install_exclusions(&mut self, excluded: &[IpAddr]) -> io::Result<()>;
    fn set_current_exclusions(&mut self, excluded: Vec<IpAddr>);
}

pub(super) fn reconcile_route_state<T: RouteReconcileState>(
    state: &mut T,
    desired_egress: RouteInterface,
    desired_gateway: T::Gateway,
    desired_exclusions: Vec<IpAddr>,
) -> io::Result<RouteReconcileOutcome> {
    let mut outcome =
        reconcile_desired_state(state, desired_egress, desired_gateway, desired_exclusions)?;
    // Desired state and the journal are intent/ownership, never proof that the
    // operating system retained a route across a link flap or sleep/wake.
    outcome.routes_repaired = state.repair_routes()?;
    Ok(outcome)
}

fn reconcile_desired_state<T: RouteReconcileState>(
    state: &mut T,
    desired_egress: RouteInterface,
    desired_gateway: T::Gateway,
    desired_exclusions: Vec<IpAddr>,
) -> io::Result<RouteReconcileOutcome> {
    let target_changed =
        state.current_egress() != &desired_egress || state.current_gateway() != &desired_gateway;
    let exclusions_changed = state.current_exclusions() != desired_exclusions;
    if !target_changed && !exclusions_changed {
        return Ok(RouteReconcileOutcome::default());
    }
    if !target_changed {
        let old_exclusions = state.current_exclusions().to_vec();
        let old_owned = state.owned_exclusions();
        if let Err(error) = state.reconcile_exclusions(&desired_exclusions) {
            let rollback = (|| {
                state.remove_owned_exclusions()?;
                state.install_exclusions(&old_owned)?;
                state.set_current_exclusions(old_exclusions);
                Ok::<_, io::Error>(())
            })();
            return Err(with_rollback_error(error, rollback));
        }
        state.set_current_exclusions(desired_exclusions);
        return Ok(RouteReconcileOutcome {
            egress_or_gateway_changed: false,
            exclusions_changed: true,
            routes_repaired: false,
        });
    }

    let old_egress = state.current_egress().clone();
    let old_gateway = state.current_gateway().clone();
    let old_exclusions = state.current_exclusions().to_vec();
    let old_owned = state.owned_exclusions();
    let apply = (|| {
        state.remove_owned_exclusions()?;
        state.replace_egress(desired_egress, desired_gateway)?;
        state.install_exclusions(&desired_exclusions)?;
        state.set_current_exclusions(desired_exclusions);
        Ok(())
    })();
    if let Err(error) = apply {
        let rollback = (|| {
            state.remove_owned_exclusions()?;
            state.replace_egress(old_egress, old_gateway)?;
            state.install_exclusions(&old_owned)?;
            state.set_current_exclusions(old_exclusions);
            Ok::<_, io::Error>(())
        })();
        return Err(with_rollback_error(error, rollback));
    }
    Ok(RouteReconcileOutcome {
        egress_or_gateway_changed: true,
        exclusions_changed,
        routes_repaired: false,
    })
}

pub(super) fn with_rollback_error(error: io::Error, rollback: io::Result<()>) -> io::Error {
    match rollback {
        Ok(()) => error,
        Err(rollback) => io::Error::new(
            error.kind(),
            format!("route reconciliation failed ({error}); rollback also failed ({rollback})"),
        ),
    }
}

#[cfg(test)]
mod tests;
