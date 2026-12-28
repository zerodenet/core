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

impl<'a> ResolvedOutbound<'a> {
    /// Pin a resolved outbound to a single concrete member without fallback
    /// switching. Returns `None` for relay chains or empty fallback groups.
    pub fn pin_single(self) -> Option<Self> {
        match self {
            Self::Single(leaf) => Some(Self::Single(leaf)),
            Self::Fallback { mut candidates } => candidates.drain(..).next().map(Self::Single),
            Self::Relay { .. } => None,
        }
    }

    /// Returns `true` when this outbound is a single `block` leaf.
    pub fn is_single_block(&self) -> bool {
        matches!(self, Self::Single(ResolvedLeafOutbound::Block { .. }))
    }

    /// Returns the concrete outbound tag when this outbound is pinned to a
    /// single leaf member.
    pub fn single_outbound_tag(&self, config: &zero_config::RuntimeConfig) -> Option<String> {
        let Self::Single(leaf) = self else {
            return None;
        };
        Some(match leaf {
            ResolvedLeafOutbound::Direct { tag, .. } => (*tag).unwrap_or("direct").to_owned(),
            ResolvedLeafOutbound::Block { tag } => (*tag).unwrap_or("block").to_owned(),
            ResolvedLeafOutbound::Proxy { identity } => config
                .outbounds
                .get(identity.config_index())
                .map(|outbound| outbound.tag.clone())
                .unwrap_or_else(|| format!("outbound#{}", identity.config_index())),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticSingleOutboundError {
    NotFound,
    Cycle,
    RelayUnsupported,
    LoadBalanceUnsupported,
    EmptyGroup,
    EndpointUnadmitted,
}

/// Owned, concrete single-outbound descriptor resolved strictly read-only for
/// diagnostics. Holds owned tag strings so callers can carry it across async
/// boundaries without extending borrowed plan lifetimes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiagnosticPinnedOutbound {
    Direct {
        tag: Option<String>,
        dial_policy: zero_traits::DialPolicy,
        dial_generation: u64,
    },
    Block {
        tag: Option<String>,
    },
    Proxy {
        tag: String,
        identity: OutboundIdentity,
    },
}

impl DiagnosticPinnedOutbound {
    pub(crate) fn from_single_resolved(
        resolved: ResolvedOutbound<'_>,
        config: &zero_config::RuntimeConfig,
    ) -> Result<Self, DiagnosticSingleOutboundError> {
        let ResolvedOutbound::Single(leaf) = resolved else {
            return Err(DiagnosticSingleOutboundError::EmptyGroup);
        };
        Ok(match leaf {
            ResolvedLeafOutbound::Direct {
                tag,
                dial_policy,
                dial_generation,
            } => Self::Direct {
                tag: tag.map(str::to_owned),
                dial_policy,
                dial_generation,
            },
            ResolvedLeafOutbound::Block { tag } => Self::Block {
                tag: tag.map(str::to_owned),
            },
            ResolvedLeafOutbound::Proxy { identity } => {
                let tag = config
                    .outbounds
                    .get(identity.config_index())
                    .map(|outbound| outbound.tag.clone())
                    .unwrap_or_else(|| format!("outbound#{}", identity.config_index()));
                Self::Proxy { tag, identity }
            }
        })
    }

    pub fn actual_outbound_tag(&self) -> &str {
        match self {
            Self::Direct { tag, .. } => tag.as_deref().unwrap_or("direct"),
            Self::Block { tag } => tag.as_deref().unwrap_or("block"),
            Self::Proxy { tag, .. } => tag.as_str(),
        }
    }

    pub fn is_block(&self) -> bool {
        matches!(self, Self::Block { .. })
    }

    /// Borrow as a concrete single `ResolvedOutbound<'_>` strictly tied to
    /// `&self`'s lifetime.
    pub fn as_resolved(&self) -> ResolvedOutbound<'_> {
        match self {
            Self::Direct {
                tag,
                dial_policy,
                dial_generation,
            } => ResolvedOutbound::Single(ResolvedLeafOutbound::Direct {
                tag: tag.as_deref(),
                dial_policy: dial_policy.clone(),
                dial_generation: *dial_generation,
            }),
            Self::Block { tag } => ResolvedOutbound::Single(ResolvedLeafOutbound::Block {
                tag: tag.as_deref(),
            }),
            Self::Proxy { identity, .. } => ResolvedOutbound::Single(ResolvedLeafOutbound::Proxy {
                identity: *identity,
            }),
        }
    }
}

pub(crate) fn resolve_single_outbound_readonly<'a>(
    plan: &'a EnginePlan,
    outbound_group_state: &OutboundGroupStateStore,
    target_id: TargetId,
) -> Result<ResolvedOutbound<'a>, DiagnosticSingleOutboundError> {
    let mut stack = Vec::new();
    resolve_single_outbound_readonly_inner(plan, outbound_group_state, target_id, &mut stack)
}

fn resolve_single_outbound_readonly_inner<'a>(
    plan: &'a EnginePlan,
    outbound_group_state: &OutboundGroupStateStore,
    target_id: TargetId,
    stack: &mut Vec<TargetId>,
) -> Result<ResolvedOutbound<'a>, DiagnosticSingleOutboundError> {
    if stack.contains(&target_id) {
        return Err(DiagnosticSingleOutboundError::Cycle);
    }
    let target = plan
        .target(target_id)
        .ok_or(DiagnosticSingleOutboundError::NotFound)?;
    stack.push(target_id);
    let resolved = match target.kind() {
        TargetKind::Outbound(outbound) => Ok(ResolvedOutbound::Single(resolve_leaf_outbound(
            target.tag(),
            outbound,
        ))),
        TargetKind::Selector(selector) => {
            let selected = outbound_group_state
                .selector_selected_target(target_id)
                .unwrap_or_else(|| selector.initial_member());
            resolve_single_outbound_readonly_inner(plan, outbound_group_state, selected, stack)
        }
        TargetKind::UrlTest(urltest) => {
            let selected = outbound_group_state
                .selected_target(target_id)
                .unwrap_or_else(|| urltest.initial_member());
            resolve_single_outbound_readonly_inner(plan, outbound_group_state, selected, stack)
        }
        TargetKind::Fallback(fallback) => {
            let Some(&first) = fallback.members().first() else {
                stack.pop();
                return Err(DiagnosticSingleOutboundError::EmptyGroup);
            };
            resolve_single_outbound_readonly_inner(plan, outbound_group_state, first, stack)
        }
        TargetKind::Relay(_) => Err(DiagnosticSingleOutboundError::RelayUnsupported),
        TargetKind::LoadBalance(_) => Err(DiagnosticSingleOutboundError::LoadBalanceUnsupported),
    };
    stack.pop();
    resolved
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
            // Relay chains go through all proxies in order.
            let mut full_chain = stack.clone();
            for &member_id in relay.chain() {
                full_chain.push(member_id);
            }
            vec![full_chain]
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
