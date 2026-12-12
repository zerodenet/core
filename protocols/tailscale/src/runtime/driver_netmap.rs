//! NetMap reconciliation, node-key rotation, and DERP/STUN selection helpers for [`NodeDriver`].

use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use tokio::sync::mpsc;
use zero_platform_tokio::contract::CancellationToken;

use crate::dns::MagicDnsTable;
use crate::filter::PacketFilter;
use crate::key::NodePrivate;
use crate::magicsock::Magicsock;
use crate::routes::{RouteOptions, RoutePlan};
use crate::tailcfg::{DerpMap, FilterRule, MapResponse};
use crate::validation::IpPrefix;

use super::control_loop::ControlUpdate;
use super::derp_pool::DerpPool;
use super::derp_selector::DerpProbeOutcome;
use super::driver::NodeDriver;
use super::{NodeConfig, NodeEvent, NodePhase};

const MAX_STUN_REGIONS: usize = 3;
const MAX_STUN_ENDPOINTS: usize = 6;

impl NodeDriver {
    pub(crate) async fn handle_map_response(
        &mut self,
        resp: MapResponse,
        derp_pool: &mut DerpPool,
        control_update_tx: &mpsc::Sender<ControlUpdate>,
        child_cancel: &CancellationToken,
        probe_tx: &mpsc::Sender<Vec<DerpProbeOutcome>>,
    ) {
        let delta = match self.netmap.apply(resp) {
            Ok(delta) => delta,
            Err(err) => {
                tracing::warn!(%err, "failed to apply MapResponse to NetMap");
                return;
            }
        };

        if self.netmap.self_node().is_none() {
            return;
        }

        if delta.derp_map_changed {
            derp_pool.update_derp_map(self.netmap.derp_map().clone());
        }

        let route_opts = RouteOptions {
            exit_node: self.config.exit_node.clone(),
            accept_routes: self.config.accept_routes,
        };
        let plan = RoutePlan::from_netmap(&self.netmap, &route_opts);
        let self_addrs = self.netmap.self_addresses();

        if delta.filter_changed || delta.self_changed {
            let filter_rules_owned: Option<Vec<FilterRule>> = self
                .netmap
                .effective_packet_filter()
                .map(|refs| refs.into_iter().cloned().collect());
            let advertised = effective_advertised_routes(&self.config);
            self.filter = PacketFilter::new(
                self_addrs.clone(),
                advertised,
                filter_rules_owned.as_deref(),
            );
        }

        let new_dns = MagicDnsTable::from_netmap(&self.netmap, plan.selected_exit_node);
        *self.dns_table.write().unwrap_or_else(|e| e.into_inner()) = new_dns;

        let now = Instant::now();
        let self_home_hint = self
            .netmap
            .self_node()
            .map_or(0, |self_node| self_node.home_derp);
        if let Some(next_home) = self.derp_selector.reconcile_derp_map(
            self.netmap.derp_map(),
            now,
            self.magicsock.home_derp(),
            self_home_hint,
        ) {
            self.switch_home_derp(
                next_home,
                "derp_map_reconcile",
                derp_pool,
                control_update_tx,
            );
        } else if delta.derp_map_changed && self.magicsock.home_derp() != 0 {
            derp_pool.ensure_region(self.magicsock.home_derp());
        }

        if delta.derp_map_changed {
            self.maybe_spawn_derp_probe(child_cancel, probe_tx);
        }

        let has_derp_map = self
            .netmap
            .derp_map()
            .regions
            .as_ref()
            .is_some_and(|regions| !regions.is_empty());
        if has_derp_map && self.udp_socket.is_some() && !self.initial_stun_sent {
            self.initial_stun_sent = true;
            self.send_stun_probes().await;
        }

        if plan.selected_exit_node_stable_id != self.selected_exit_node_stable_id {
            self.selected_exit_node_stable_id = plan.selected_exit_node_stable_id.clone();
            let _ = control_update_tx.try_send(ControlUpdate::ExitNodeId(
                self.selected_exit_node_stable_id.clone(),
            ));
        }

        if let Err(err) = self.magicsock.apply_netmap(&self.netmap, &plan) {
            tracing::warn!(%err, "failed to apply NetMap to Magicsock");
        }

        let addrs_changed = {
            let mut guard = self
                .self_addresses
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if *guard != self_addrs {
                *guard = self_addrs.clone();
                true
            } else {
                false
            }
        };

        let _ = self.magicsock.take_snapshot_dirty();
        {
            let mut snap = self.snapshot.write().unwrap_or_else(|e| e.into_inner());
            if snap.phase != NodePhase::Stopped {
                snap.phase = NodePhase::Running;
            }
            snap.self_node_key = self.magicsock.our_node_key();
            snap.self_addresses = self_addrs.clone();
            snap.home_derp = self.magicsock.home_derp();
            snap.selected_exit_node = self.selected_exit_node_stable_id.clone();
            snap.magic_dns_suffix = self.netmap.magic_dns_suffix();
            snap.connected_derp_regions = derp_pool.connected_regions();
            snap.peers = self.magicsock.peer_snapshot();
            snap.last_error = None;
        }

        if addrs_changed {
            self.send_event(NodeEvent::SelfAddressesChanged(self_addrs))
                .await;
        }
    }

    pub(crate) fn handle_node_key_rotated(
        &mut self,
        new_priv: NodePrivate,
        derp_pool: &mut DerpPool,
    ) {
        self.node_state.node_private = new_priv.clone();
        let prev_home = self.magicsock.home_derp();
        match Magicsock::new(&new_priv, self.disco_priv.clone(), self.config.mtu) {
            Ok(mut rebuilt) => {
                rebuilt.set_home_derp(prev_home);
                if !self.local_udp_endpoints.is_empty() {
                    let _ = rebuilt.set_local_endpoints(self.local_udp_endpoints.clone());
                }
                if self.netmap.self_node().is_some() {
                    let route_opts = RouteOptions {
                        exit_node: self.config.exit_node.clone(),
                        accept_routes: self.config.accept_routes,
                    };
                    let plan = RoutePlan::from_netmap(&self.netmap, &route_opts);
                    let _ = rebuilt.apply_netmap(&self.netmap, &plan);
                }
                self.magicsock = rebuilt;
            }
            Err(err) => {
                tracing::error!(%err, "failed to rebuild Magicsock after node key rotation");
            }
        }
        derp_pool.rotate_node_key(new_priv);
        self.refresh_live_snapshot(derp_pool);
    }
}

pub(crate) fn effective_advertised_routes(config: &NodeConfig) -> Vec<IpPrefix> {
    let mut routes = config.advertise_routes.clone();
    if config.advertise_exit_node {
        for raw in ["0.0.0.0/0", "::/0"] {
            if let Ok(prefix) = IpPrefix::parse(raw) {
                if !routes.contains(&prefix) {
                    routes.push(prefix);
                }
            }
        }
    }
    routes
}

/// Literal and domain-only STUN endpoints extracted from a [`DerpMap`].
#[derive(Debug, Default)]
pub(crate) struct StunTargets {
    pub addrs: Vec<SocketAddr>,
    pub domains: Vec<(String, u16)>,
}

pub(crate) fn collect_stun_targets(derp_map: &DerpMap, region_order: &[u16]) -> StunTargets {
    let mut targets = StunTargets::default();
    let Some(regions) = derp_map.regions.as_ref() else {
        return targets;
    };

    let mut probed_regions = 0usize;
    for &region_id in region_order {
        if probed_regions >= MAX_STUN_REGIONS
            || targets.addrs.len() + targets.domains.len() >= MAX_STUN_ENDPOINTS
        {
            break;
        }
        let Some(Some(region)) = regions.get(&region_id) else {
            continue;
        };

        let before = targets.addrs.len() + targets.domains.len();
        for node in &region.nodes {
            if targets.addrs.len() + targets.domains.len() >= MAX_STUN_ENDPOINTS {
                break;
            }
            let Some(stun_port) = node.effective_stun_port() else {
                continue;
            };
            let mut node_has_ip = false;
            if let Some(ip) = parse_derp_ip(&node.ipv4) {
                let addr = SocketAddr::new(ip, stun_port);
                if !targets.addrs.contains(&addr) {
                    targets.addrs.push(addr);
                }
                node_has_ip = true;
            }
            if targets.addrs.len() + targets.domains.len() < MAX_STUN_ENDPOINTS {
                if let Some(ip) = parse_derp_ip(&node.ipv6) {
                    let addr = SocketAddr::new(ip, stun_port);
                    if !targets.addrs.contains(&addr) {
                        targets.addrs.push(addr);
                    }
                    node_has_ip = true;
                }
            }
            if !node_has_ip && targets.addrs.len() + targets.domains.len() < MAX_STUN_ENDPOINTS {
                let host = node.host_name.trim();
                if host.is_empty() {
                    continue;
                }
                if let Ok(ip) = host.parse::<IpAddr>() {
                    let addr = SocketAddr::new(ip, stun_port);
                    if !targets.addrs.contains(&addr) {
                        targets.addrs.push(addr);
                    }
                } else {
                    let candidate = (host.to_string(), stun_port);
                    if !targets.domains.contains(&candidate) {
                        targets.domains.push(candidate);
                    }
                }
            }
        }
        if targets.addrs.len() + targets.domains.len() > before {
            probed_regions += 1;
        }
    }
    targets
}

fn parse_derp_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return None;
    }
    trimmed.parse::<IpAddr>().ok()
}
