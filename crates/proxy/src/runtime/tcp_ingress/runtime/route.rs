use zero_core::Session;
use zero_engine::{
    CompletedSessionRecord, EngineError, PassiveRelayOutcome, PassiveRelaySelection,
    ResolvedOutbound, RouteDecision, RouteTrace,
};

use crate::logging::log_session_accepted;
use crate::runtime::passive_relay_health::{classify_relay_outcome, is_unexpected_eof};

use super::model::TcpIngressRuntime;

impl TcpIngressRuntime {
    pub(crate) fn select_http_redirect(
        &self,
        destination: &zero_core::request::Destination,
    ) -> Option<(u16, String)> {
        crate::runtime::http_redirect::select_redirect_destination(
            &self.services.config().route.url_rewrite,
            &destination.address,
            destination.port,
        )
    }

    pub(crate) async fn route_trace(&self, session: &Session) -> RouteTrace {
        let trace =
            crate::runtime::route_runtime::route_trace_for_session(&self.services, session).await;
        self.services
            .engine()
            .record_session_route(session.id, &trace);
        trace
    }

    // Keep the decision projection beside the route trace for inbound callers.
    #[allow(dead_code)]
    pub(crate) async fn route_decision(&self, session: &Session) -> RouteDecision {
        self.route_trace(session).await.decision
    }

    pub(crate) fn resolve_outbound(
        &self,
        action: &RouteDecision,
        session: &Session,
        retained: impl FnMut(&PassiveRelaySelection, &str),
    ) -> Result<(ResolvedOutbound<'static>, Vec<PassiveRelaySelection>), EngineError> {
        self.services
            .engine()
            .resolve_flow_with_retained_members(
                self.services.snapshot(),
                action.clone(),
                &session.target,
                session.port,
                retained,
            )
            .map(|(resolved, _, selections)| (resolved, selections))
    }

    pub(crate) fn log_session_accepted(&self, session: &Session, action: &RouteDecision) {
        log_session_accepted(session, action, self.services.config().mode.kind());
    }

    pub(crate) fn set_session_outbound(
        &self,
        session: &Session,
        remote: Option<&(String, u16)>,
        relay_chain: Vec<(String, String)>,
        network: Option<zero_engine::FlowNetworkObservation>,
    ) {
        if let Some(network) = network {
            self.record_session_network(session.id, network);
        }
        self.services.engine().set_session_outbound_with_path(
            session,
            remote.map(|(host, port)| (host.as_str(), *port)),
            relay_chain,
        );
    }

    pub(crate) fn record_session_network(
        &self,
        session_id: u64,
        network: zero_engine::FlowNetworkObservation,
    ) {
        self.services
            .engine()
            .record_session_network(session_id, network);
    }

    pub(crate) fn record_passive_relay_outcome(
        &self,
        selections: &[PassiveRelaySelection],
        session: &Session,
        outcome: zero_engine::PassiveRelayOutcome,
    ) {
        for selection in selections {
            self.services.engine().record_passive_relay_outcome(
                selection,
                &session.target,
                session.port,
                outcome,
            );
        }
    }

    pub(in crate::runtime::tcp_ingress) fn record_completed_relay(
        &self,
        selections: &[PassiveRelaySelection],
        session: &Session,
        record: &CompletedSessionRecord,
        error: Option<&EngineError>,
    ) {
        let outcome = classify_relay_outcome(record, error);
        self.record_passive_relay_outcome(selections, session, outcome);

        // The encrypted address header alone is not business traffic. An EOF
        // on a multi-hop relay cannot be charged to one carrier without proof.
        if outcome == PassiveRelayOutcome::Failure
            && record.inbound_rx_bytes > 0
            && record.path.relay_chain.is_empty()
            && error.is_some_and(is_unexpected_eof)
        {
            if let Some(tag) = record.outbound_tag.as_deref() {
                self.services
                    .engine()
                    .record_outbound_relay_eof_in_snapshot(
                        self.services.snapshot(),
                        tag,
                        &record.target,
                    );
            }
        }
    }
}
