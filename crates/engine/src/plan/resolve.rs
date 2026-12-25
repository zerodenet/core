//! Resolution of target plans into executable outbound selections.

use rand::Rng;
use zero_config::OutboundRuntimeKind;

use crate::groups::OutboundGroupStateStore;

use super::{EnginePlan, OutboundTarget, TargetId, TargetKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OutboundIdentity(usize);

impl OutboundIdentity {
    pub const fn from_config_index(index: usize) -> Self {
        Self(index)
    }

    pub const fn config_index(self) -> usize {
        self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedLeafOutbound<'a> {
    Direct {
        tag: Option<&'a str>,
        dial_policy: zero_traits::DialPolicy,
        dial_generation: u64,
    },
    Block {
        tag: Option<&'a str>,
    },
    Proxy {
        identity: OutboundIdentity,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedOutbound<'a> {
    Single(ResolvedLeafOutbound<'a>),
    Fallback {
        candidates: Vec<ResolvedLeafOutbound<'a>>,
    },
    /// Chain of proxies connected sequentially.  Each hop's connection
    /// is established through the previous hop's TCP stream.
    Relay {
        chain: Vec<ResolvedLeafOutbound<'a>>,
    },
}

/// Side-effect-free structural snapshot of a target's currently active route
/// selection.
///
/// Unlike [`resolve_deterministic_target_path`], this also covers dynamic
/// candidate pools (`fallback`, `load_balance`) and arbitrary nesting with
/// `selector` / `url_test` without advancing round-robin cursors or invoking
/// randomness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTargetRoute {
    /// Pre-order structural walk of the active target graph.
    pub nodes: Vec<ResolvedTargetRouteNode>,
    /// True only when the active route resolves to a single deterministic leaf
    /// or relay chain (no `fallback` or `load_balance` on the active path), so
    /// HTTP keep-alive connection reuse is safe.
    pub poolable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedTargetRouteNode {
    Outbound(TargetId),
    Selector(TargetId),
    UrlTest(TargetId),
    Relay { id: TargetId, hops: usize },
    Fallback { id: TargetId, candidates: usize },
    LoadBalance { id: TargetId, candidates: usize },
}

pub(crate) fn resolve_target_id<'a>(
    plan: &'a EnginePlan,
    outbound_group_state: &OutboundGroupStateStore,
    target_id: TargetId,
) -> Option<ResolvedOutbound<'a>> {
    let mut stack = Vec::new();
    resolve_target_inner(plan, outbound_group_state, target_id, &mut stack, &mut None)
}

// The optional index identifies the passive selection retained when no
// carrier is eligible. It is local to this resolution, including nested groups.
struct FlowSelector<'a> {
    select: &'a mut dyn FnMut(TargetId, TargetId) -> (TargetId, Option<usize>),
    retained: &'a mut Vec<(usize, OutboundIdentity)>,
}

pub(crate) fn resolve_target_id_with_urltest_selector<'a>(
    plan: &'a EnginePlan,
    outbound_group_state: &OutboundGroupStateStore,
    target_id: TargetId,
    select: &mut dyn FnMut(TargetId, TargetId) -> (TargetId, Option<usize>),
    retained: &mut Vec<(usize, OutboundIdentity)>,
) -> Option<ResolvedOutbound<'a>> {
    let mut stack = Vec::new();
    resolve_target_inner(
        plan,
        outbound_group_state,
        target_id,
        &mut stack,
        &mut Some(FlowSelector { select, retained }),
    )
}

pub(crate) fn resolve_target_chains(
    plan: &EnginePlan,
    outbound_group_state: &OutboundGroupStateStore,
    target_id: TargetId,
) -> Vec<Vec<TargetId>> {
    let mut stack = Vec::new();
    resolve_target_chains_inner(plan, outbound_group_state, target_id, &mut stack)
}

/// Resolve `target_id` without side effects into a structural snapshot of its
/// currently active route selection together with keep-alive poolability.
///
/// Unlike [`resolve_deterministic_target_path`], `fallback` and `load_balance`
/// candidate pools are expanded in static plan order (without advancing
/// round-robin cursors or invoking randomness) with `poolable = false`, so
/// callers can detect `selector` / `url_test` switches into, out of, or nested
/// inside candidate pools while keeping HTTP connection pooling disabled for
/// dynamic groups.
pub(crate) fn resolve_target_route(
    plan: &EnginePlan,
    outbound_group_state: &OutboundGroupStateStore,
    target_id: TargetId,
) -> Option<ResolvedTargetRoute> {
    let mut visiting = Vec::new();
    let mut nodes = Vec::new();
    let mut poolable = true;
    resolve_target_route_inner(
        plan,
        outbound_group_state,
        target_id,
        false,
        &mut visiting,
        &mut nodes,
        &mut poolable,
    )?;
    Some(ResolvedTargetRoute { nodes, poolable })
}

fn resolve_target_route_inner(
    plan: &EnginePlan,
    outbound_group_state: &OutboundGroupStateStore,
    target_id: TargetId,
    inside_pool: bool,
    visiting: &mut Vec<TargetId>,
    nodes: &mut Vec<ResolvedTargetRouteNode>,
    poolable: &mut bool,
) -> Option<()> {
    if visiting.contains(&target_id) {
        return None;
    }
    let target = plan.target(target_id)?;
    let start_len = nodes.len();
    visiting.push(target_id);
    let resolved = match target.kind() {
        TargetKind::Outbound(_) => {
            nodes.push(ResolvedTargetRouteNode::Outbound(target_id));
            Some(())
        }
        TargetKind::Selector(selector) => {
            let selected = outbound_group_state
                .selector_selected_target(target_id)
                .unwrap_or_else(|| selector.initial_member());
            nodes.push(ResolvedTargetRouteNode::Selector(target_id));
            resolve_target_route_inner(
                plan,
                outbound_group_state,
                selected,
                inside_pool,
                visiting,
                nodes,
                poolable,
            )
        }
        TargetKind::UrlTest(urltest) => {
            let selected = outbound_group_state
                .selected_target(target_id)
                .unwrap_or_else(|| urltest.initial_member());
            nodes.push(ResolvedTargetRouteNode::UrlTest(target_id));
            resolve_target_route_inner(
                plan,
                outbound_group_state,
                selected,
                inside_pool,
                visiting,
                nodes,
                poolable,
            )
        }
        TargetKind::Relay(relay) => {
            // `append_candidates` ignores relay branches inside fallback/load_balance.
            if inside_pool {
                None
            } else {
                nodes.push(ResolvedTargetRouteNode::Relay {
                    id: target_id,
                    hops: relay.chain().len(),
                });
                let mut ok = Some(());
                for &member_id in relay.chain() {
                    let mut hop_poolable = true;
                    if resolve_target_route_inner(
                        plan,
                        outbound_group_state,
                        member_id,
                        false,
                        visiting,
                        nodes,
                        &mut hop_poolable,
                    )
                    .is_none()
                        || !hop_poolable
                    {
                        ok = None;
                        break;
                    }
                }
                ok
            }
        }
        TargetKind::Fallback(fallback) => {
            *poolable = false;
            let header_index = nodes.len();
            nodes.push(ResolvedTargetRouteNode::Fallback {
                id: target_id,
                candidates: 0,
            });
            let mut valid_candidates = 0usize;
            for &member_id in fallback.members() {
                let mut child_poolable = false;
                if resolve_target_route_inner(
                    plan,
                    outbound_group_state,
                    member_id,
                    true,
                    visiting,
                    nodes,
                    &mut child_poolable,
                )
                .is_some()
                {
                    valid_candidates += 1;
                }
            }
            if valid_candidates == 0 {
                None
            } else {
                nodes[header_index] = ResolvedTargetRouteNode::Fallback {
                    id: target_id,
                    candidates: valid_candidates,
                };
                Some(())
            }
        }
        TargetKind::LoadBalance(lb) => {
            // Never call `loadbalance_next_pick` or consume randomness here:
            // route fingerprinting must be strictly side-effect-free so
            // round-robin order and same-path fallback cooldown are preserved.
            *poolable = false;
            let header_index = nodes.len();
            nodes.push(ResolvedTargetRouteNode::LoadBalance {
                id: target_id,
                candidates: 0,
            });
            let mut valid_candidates = 0usize;
            for &member_id in lb.members() {
                let mut child_poolable = false;
                if resolve_target_route_inner(
                    plan,
                    outbound_group_state,
                    member_id,
                    true,
                    visiting,
                    nodes,
                    &mut child_poolable,
                )
                .is_some()
                {
                    valid_candidates += 1;
                }
            }
            if valid_candidates == 0 {
                None
            } else {
                nodes[header_index] = ResolvedTargetRouteNode::LoadBalance {
                    id: target_id,
                    candidates: valid_candidates,
                };
                Some(())
            }
        }
    };
    visiting.pop();
    if resolved.is_none() {
        nodes.truncate(start_len);
    }
    resolved
}

/// Resolve `target_id` without side effects when its effective execution path
/// is completely determined by the current snapshot and group state.
///
/// Returns `None` when resolution depends on per-connection rotation or
/// runtime candidate probing (`load_balance`, `fallback`), hits a cycle, or
/// encounters a missing target.
pub(crate) fn resolve_deterministic_target_path(
    plan: &EnginePlan,
    outbound_group_state: &OutboundGroupStateStore,
    target_id: TargetId,
) -> Option<Vec<TargetId>> {
    let mut visiting = Vec::new();
    let mut path = Vec::new();
    resolve_deterministic_target_path_inner(
        plan,
        outbound_group_state,
        target_id,
        &mut visiting,
        &mut path,
    )?;
    Some(path)
}

fn resolve_deterministic_target_path_inner(
    plan: &EnginePlan,
    outbound_group_state: &OutboundGroupStateStore,
    target_id: TargetId,
    visiting: &mut Vec<TargetId>,
    path: &mut Vec<TargetId>,
) -> Option<()> {
    if visiting.contains(&target_id) {
        return None;
    }
    let target = plan.target(target_id)?;
    visiting.push(target_id);
    path.push(target_id);
    let resolved = match target.kind() {
        TargetKind::Outbound(_) => Some(()),
        TargetKind::Selector(selector) => {
            let selected = outbound_group_state
                .selector_selected_target(target_id)
                .unwrap_or_else(|| selector.initial_member());
            resolve_deterministic_target_path_inner(
                plan,
                outbound_group_state,
                selected,
                visiting,
                path,
            )
        }
        TargetKind::UrlTest(urltest) => {
            let selected = outbound_group_state
                .selected_target(target_id)
                .unwrap_or_else(|| urltest.initial_member());
            resolve_deterministic_target_path_inner(
                plan,
                outbound_group_state,
                selected,
                visiting,
                path,
            )
        }
        TargetKind::Relay(relay) => {
            let mut ok = Some(());
            for &member_id in relay.chain() {
                if resolve_deterministic_target_path_inner(
                    plan,
                    outbound_group_state,
                    member_id,
                    visiting,
                    path,
                )
                .is_none()
                {
                    ok = None;
                    break;
                }
            }
            ok
        }
        TargetKind::Fallback(_) | TargetKind::LoadBalance(_) => None,
    };
    visiting.pop();
    resolved
}

fn resolve_target_inner<'a>(
    plan: &'a EnginePlan,
    outbound_group_state: &OutboundGroupStateStore,
    target_id: TargetId,
    stack: &mut Vec<TargetId>,
    urltest_selector: &mut Option<FlowSelector<'_>>,
) -> Option<ResolvedOutbound<'a>> {
    if stack.contains(&target_id) {
        return None;
    }
    stack.push(target_id);
    let resolved = resolve_target_kind(
        plan,
        outbound_group_state,
        target_id,
        stack,
        urltest_selector,
    );
    stack.pop();
    resolved
}

fn resolve_target_kind<'a>(
    plan: &'a EnginePlan,
    outbound_group_state: &OutboundGroupStateStore,
    target_id: TargetId,
    stack: &mut Vec<TargetId>,
    urltest_selector: &mut Option<FlowSelector<'_>>,
) -> Option<ResolvedOutbound<'a>> {
    let target = plan.target(target_id)?;
    match target.kind() {
        TargetKind::Outbound(outbound) => Some(ResolvedOutbound::Single(resolve_leaf_outbound(
            target.tag(),
            outbound,
        ))),
        TargetKind::Selector(selector) => {
            let selected = outbound_group_state
                .selector_selected_target(target_id)
                .unwrap_or_else(|| selector.initial_member());
            resolve_target_inner(
                plan,
                outbound_group_state,
                selected,
                stack,
                urltest_selector,
            )
        }
        TargetKind::Relay(relay) => {
            let mut chain = Vec::with_capacity(relay.chain().len());
            for &member_id in relay.chain() {
                let resolved = resolve_target_inner(
                    plan,
                    outbound_group_state,
                    member_id,
                    stack,
                    urltest_selector,
                )?;
                match resolved {
                    ResolvedOutbound::Single(leaf) => chain.push(leaf),
                    // A deterministic relay member has the same serial wire
                    // semantics as listing its leaves here in their order.
                    // Fallback alternatives still cannot form one relay hop.
                    ResolvedOutbound::Relay { chain: nested } => chain.extend(nested),
                    ResolvedOutbound::Fallback { .. } => return None,
                }
            }
            Some(ResolvedOutbound::Relay { chain })
        }
        TargetKind::Fallback(fallback) => {
            let mut candidates = Vec::new();
            for &member_id in fallback.members() {
                let Some(resolved) = resolve_target_inner(
                    plan,
                    outbound_group_state,
                    member_id,
                    stack,
                    urltest_selector,
                ) else {
                    continue;
                };
                append_candidates(&mut candidates, resolved);
            }

            (!candidates.is_empty()).then_some(ResolvedOutbound::Fallback { candidates })
        }
        TargetKind::UrlTest(urltest) => {
            let default_selected = outbound_group_state
                .selected_target(target_id)
                .unwrap_or_else(|| urltest.initial_member());
            let (selected, retained_index) = urltest_selector
                .as_mut()
                .map(|flow| (flow.select)(target_id, default_selected))
                .unwrap_or((default_selected, None));
            let resolved = resolve_target_inner(
                plan,
                outbound_group_state,
                selected,
                stack,
                urltest_selector,
            )?;
            // Bind the retained selection to the actual resolved carrier(s).
            // Re-resolving would race selector changes and rotate load balancers.
            if let (Some(index), Some(flow)) = (retained_index, urltest_selector.as_mut()) {
                let carriers = match &resolved {
                    ResolvedOutbound::Single(leaf) => std::slice::from_ref(leaf),
                    ResolvedOutbound::Fallback { candidates } => candidates.as_slice(),
                    ResolvedOutbound::Relay { chain } => {
                        chain.first().map(std::slice::from_ref).unwrap_or_default()
                    }
                };
                for leaf in carriers {
                    if let ResolvedLeafOutbound::Proxy { identity } = leaf {
                        flow.retained.push((index, *identity));
                    }
                }
            }
            Some(resolved)
        }
        TargetKind::LoadBalance(lb) => {
            let member_count = lb.members().len();
            let index = match lb.strategy() {
                zero_config::LoadBalanceStrategy::RoundRobin => {
                    outbound_group_state.loadbalance_next_pick(target_id, member_count)
                }
                zero_config::LoadBalanceStrategy::Random => {
                    rand::rng().random_range(0..member_count)
                }
            };

            // Picked member first, remaining members follow in original order.
            let mut ordered = Vec::with_capacity(member_count);
            ordered.push(lb.members()[index]);
            ordered.extend(
                lb.members()
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != index)
                    .map(|(_, &member_id)| member_id),
            );

            let mut candidates = Vec::new();
            for &member_id in &ordered {
                let Some(resolved) = resolve_target_inner(
                    plan,
                    outbound_group_state,
                    member_id,
                    stack,
                    urltest_selector,
                ) else {
                    continue;
                };
                append_candidates(&mut candidates, resolved);
            }

            (!candidates.is_empty()).then_some(ResolvedOutbound::Fallback { candidates })
        }
    }
}

fn resolve_leaf_outbound<'a>(
    tag: &'a str,
    outbound: &'a OutboundTarget,
) -> ResolvedLeafOutbound<'a> {
    match outbound.runtime_kind() {
        OutboundRuntimeKind::Direct => ResolvedLeafOutbound::Direct {
            tag: Some(tag),
            dial_policy: outbound.dial_policy().clone(),
            dial_generation: outbound.dial_generation(),
        },
        OutboundRuntimeKind::Block => ResolvedLeafOutbound::Block { tag: Some(tag) },
        OutboundRuntimeKind::Proxy => ResolvedLeafOutbound::Proxy {
            identity: OutboundIdentity::from_config_index(outbound.outbound_index()),
        },
    }
}

fn append_candidates<'a>(
    candidates: &mut Vec<ResolvedLeafOutbound<'a>>,
    resolved: ResolvedOutbound<'a>,
) {
    match resolved {
        ResolvedOutbound::Single(candidate) => candidates.push(candidate),
        ResolvedOutbound::Fallback { candidates: nested } => candidates.extend(nested),
        ResolvedOutbound::Relay { .. } => {} // relay inside fallback is not meaningful
    }
}

fn resolve_target_chains_inner(
    plan: &EnginePlan,
    outbound_group_state: &OutboundGroupStateStore,
    target_id: TargetId,
    stack: &mut Vec<TargetId>,
) -> Vec<Vec<TargetId>> {
    let Some(target) = plan.target(target_id) else {
        return Vec::new();
    };

    if stack.contains(&target_id) {
        return Vec::new();
    }

    stack.push(target_id);
    let chains = match target.kind() {
        TargetKind::Outbound(_) => vec![stack.clone()],
        TargetKind::Selector(selector) => {
            let selected = outbound_group_state
                .selector_selected_target(target_id)
                .unwrap_or_else(|| selector.initial_member());
            resolve_target_chains_inner(plan, outbound_group_state, selected, stack)
        }
        TargetKind::Fallback(fallback) => fallback
            .members()
            .iter()
            .flat_map(|member_id| {
                resolve_target_chains_inner(plan, outbound_group_state, *member_id, stack)
            })
            .collect(),
        TargetKind::Relay(relay) => {
            // Relay chains go through every hop in order; expand nested groups
            // so the reported chain reflects each hop's active selection.
            let mut full_chain = stack.clone();
            let mut valid = true;
            for &member_id in relay.chain() {
                let mut visiting = stack.clone();
                let mut hop_path = Vec::new();
                if resolve_deterministic_target_path_inner(
                    plan,
                    outbound_group_state,
                    member_id,
                    &mut visiting,
                    &mut hop_path,
                )
                .is_some()
                {
                    full_chain.extend(hop_path);
                } else {
                    valid = false;
                    break;
                }
            }
            if valid {
                vec![full_chain]
            } else {
                Vec::new()
            }
        }
        TargetKind::UrlTest(urltest) => {
            let selected = outbound_group_state
                .selected_target(target_id)
                .unwrap_or_else(|| urltest.initial_member());
            resolve_target_chains_inner(plan, outbound_group_state, selected, stack)
        }
        TargetKind::LoadBalance(lb) => lb
            .members()
            .iter()
            .flat_map(|member_id| {
                resolve_target_chains_inner(plan, outbound_group_state, *member_id, stack)
            })
            .collect(),
    };
    stack.pop();
    chains
}
