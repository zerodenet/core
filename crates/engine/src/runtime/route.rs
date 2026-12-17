use std::net::IpAddr;
use std::sync::Arc;

use zero_config::ModeConfig;
use zero_core::Address;
use zero_router::{RouteAction, RouteContext};

use super::{Engine, EngineRuntimeSnapshot, RouteDecision, RouteTrace};

mod cache;
pub use cache::IpRouteCache;

/// A route decision and whether real destination IPs are still needed.
/// This is an in-process execution contract; the public trace format is unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteEvaluation {
    pub trace: RouteTrace,
    pub needs_resolution: bool,
}

impl Engine {
    /// Evaluate routing and DNS requirements together against the same mode and
    /// snapshot. A matched bypass is final; an ordinary match can still be
    /// overridden by an unresolved IP bypass. This method never performs I/O.
    pub fn evaluate_route_in_snapshot(
        &self,
        snapshot: &EngineRuntimeSnapshot,
        address: &Address,
        sni: Option<&str>,
        inbound_tag: Option<&str>,
        resolved_ips: &[IpAddr],
    ) -> RouteEvaluation {
        self.evaluate_route_context_in_snapshot(
            snapshot,
            RouteContext::new(address)
                .with_sni(sni)
                .with_inbound_tag(inbound_tag),
            resolved_ips,
        )
    }

    pub fn evaluate_route_context_in_snapshot(
        &self,
        snapshot: &EngineRuntimeSnapshot,
        context: RouteContext<'_>,
        resolved_ips: &[IpAddr],
    ) -> RouteEvaluation {
        let mode = self.mode.lock().unwrap_or_else(|e| e.into_inner()).clone();
        evaluate(snapshot, &mode, context, resolved_ips, true)
    }

    /// Replay only answers obtained for this routing pass. Callers with
    /// pre-existing addresses use `evaluate_route_context_in_snapshot`.
    pub fn route_after_lookup_in_snapshot(
        &self,
        snapshot: &EngineRuntimeSnapshot,
        context: RouteContext<'_>,
        answers: &[IpAddr],
    ) -> RouteTrace {
        let mode = self.mode.lock().unwrap_or_else(|e| e.into_inner()).clone();
        evaluate(snapshot, &mode, context, answers, false).trace
    }

    /// Reuse pure IP rule evaluation within one snapshot and proxy mode.
    /// Target resolution, group scheduling, admission and executable resource
    /// preparation remain the caller's responsibility on every use.
    pub fn evaluate_ip_route_cached_in_snapshot(
        &self,
        snapshot: &Arc<EngineRuntimeSnapshot>,
        address: IpAddr,
        inbound_tag: Option<&str>,
        cache: &mut IpRouteCache,
    ) -> RouteEvaluation {
        // Mode is independently mutable while a snapshot is being staged or
        // replaced. The cache identity and evaluation must use this same read.
        let mode = self.mode.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(evaluation) = cache.get(snapshot, &mode, inbound_tag, address) {
            return evaluation;
        }
        let destination = match address {
            IpAddr::V4(address) => Address::Ipv4(address.octets()),
            IpAddr::V6(address) => Address::Ipv6(address.octets()),
        };
        let evaluation = evaluate(
            snapshot,
            &mode,
            RouteContext::new(&destination).with_inbound_tag(inbound_tag),
            &[],
            true,
        );
        cache.insert(address, evaluation.clone());
        evaluation
    }
}

fn evaluate(
    snapshot: &EngineRuntimeSnapshot,
    mode: &ModeConfig,
    context: RouteContext<'_>,
    resolved_ips: &[IpAddr],
    mut visible: bool,
) -> RouteEvaluation {
    let normalized_address = match context.address {
        Address::Domain(_) => context.address.as_ip_literal().map(Address::from_ip),
        _ => None,
    };
    let context = match normalized_address.as_ref() {
        Some(address) => RouteContext { address, ..context },
        None => context,
    };
    let exception =
        snapshot
            .bypass
            .decide_trace_with_visibility(context, resolved_ips, &mut visible);
    if matches!(exception.action, RouteAction::Direct) {
        return RouteEvaluation {
            trace: RouteTrace {
                decision: RouteDecision::Direct,
                mode: mode.kind().to_owned(),
                route_mode: zero_router::RouteMode::Auto,
                matched_rule: None,
            },
            needs_resolution: false,
        };
    }
    let trace = match mode {
        ModeConfig::Rule => {
            let trace =
                snapshot
                    .router
                    .decide_trace_with_visibility(context, resolved_ips, &mut visible);
            let decision = match trace.action {
                RouteAction::Route(tag) => RouteDecision::Route(tag),
                RouteAction::Direct => RouteDecision::Direct,
                RouteAction::Reject => RouteDecision::Reject,
            };
            RouteTrace {
                decision,
                mode: mode.kind().to_owned(),
                route_mode: trace.mode,
                matched_rule: trace.matched_rule.map(|matched| crate::MatchedRouteRule {
                    index: matched.index,
                    condition: matched.condition,
                }),
            }
        }
        ModeConfig::Direct => RouteTrace {
            decision: RouteDecision::Direct,
            mode: mode.kind().to_owned(),
            route_mode: zero_router::RouteMode::Auto,
            matched_rule: None,
        },
        ModeConfig::Global { outbound } => RouteTrace {
            decision: RouteDecision::Route(outbound.clone()),
            mode: mode.kind().to_owned(),
            route_mode: zero_router::RouteMode::Auto,
            matched_rule: None,
        },
    };
    // Static demand preserves legacy routing, including short-circuited
    // ordinary leaves. Visibility is advanced only by actual traversal.
    // A lookup must also be permitted with any subset of the markers:
    // clearing one must never turn an allowed lookup into a table hit.
    let needs_resolution = resolved_ips.is_empty()
        && matches!(context.address, Address::Domain(_))
        && !matches!(mode, ModeConfig::Direct)
        && (snapshot.bypass.requires_resolved_ip()
            || (matches!(mode, ModeConfig::Rule)
                && trace.matched_rule.is_none()
                && snapshot.router.requires_resolved_ip()
                && !snapshot.router.may_gain_unresolved_match(context)))
        && !snapshot.bypass.may_gain_unresolved_match(context);
    RouteEvaluation {
        trace,
        needs_resolution,
    }
}
