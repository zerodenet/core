use super::super::socket::DispatchDirectReceive;
#[cfg(feature = "upstream-association-runtime")]
use tokio::time::Instant as TokioInstant;

use crate::logging::log_session_finished;
use crate::runtime::udp_dispatch::model::UdpFlowCancellation;
use crate::runtime::udp_dispatch::UdpDispatch;
use crate::runtime::udp_flow::response_join::ResponseSetLease;
use crate::runtime::udp_flow::sessions::CompletedUdpFlow;
#[cfg(feature = "upstream-association-runtime")]
use crate::runtime::udp_flow::state::UpstreamUdpPoll;

#[cfg(feature = "upstream-association-runtime")]
pub(crate) struct UpstreamAssociationView<'a> {
    pub(crate) outbound_tag: &'a str,
}

#[cfg(feature = "upstream-association-runtime")]
pub(crate) struct ClosedUpstreamAssociation {
    pub(crate) outbound_tag: String,
    pub(crate) server: String,
    pub(crate) port: u16,
}

impl UdpDispatch {
    /// Drain cancellation signals that arrived while an outer transport was
    /// detached. Returns true when the authenticated association itself must
    /// be closed.
    pub(crate) fn finish_pending_cancellations(&mut self) -> bool {
        while let Ok(cancellation) = self.cancel_rx.try_recv() {
            if self.finish_cancelled_flow(cancellation) {
                return true;
            }
        }
        false
    }

    /// Borrow direct socket and chain_tasks for `select!` polling.
    #[cfg(feature = "udp-runtime")]
    pub(crate) fn poll_sockets(
        &mut self,
    ) -> (
        DispatchDirectReceive<'_>,
        &mut ResponseSetLease,
        &mut tokio::sync::mpsc::UnboundedReceiver<UdpFlowCancellation>,
    ) {
        self.direct_socket.refresh_if_stale();
        (
            self.direct_socket.receiver(),
            self.flow_state.chain_tasks(),
            &mut self.cancel_rx,
        )
    }

    /// Borrow all polling sources simultaneously for `select!` loops.
    #[cfg(feature = "upstream-association-runtime")]
    pub(crate) fn poll_refs(
        &mut self,
    ) -> (
        DispatchDirectReceive<'_>,
        UpstreamUdpPoll<'_>,
        Option<TokioInstant>,
        &mut ResponseSetLease,
        &mut tokio::sync::mpsc::UnboundedReceiver<UdpFlowCancellation>,
    ) {
        let services = self.runtime.services();
        let retired = services.packet_path_execution().tcp().retired_datagrams();
        let (upstream_udp, upstream_idle_deadline, chain_tasks) =
            self.flow_state.poll_refs(retired);
        self.direct_socket.refresh_if_stale();
        (
            self.direct_socket.receiver(),
            upstream_udp,
            upstream_idle_deadline,
            chain_tasks,
            &mut self.cancel_rx,
        )
    }

    /// Finish a cancelled UDP flow. Authenticated UDP associations are closed
    /// by their outer relay loop so a revoked credential cannot create a new
    /// flow on an already-authenticated carrier.
    pub(crate) fn finish_cancelled_flow(&mut self, cancellation: UdpFlowCancellation) -> bool {
        self.direct_socket.retire_session(cancellation.session_id);
        #[cfg(feature = "managed-udp-runtime")]
        self.flow_state.release_session(cancellation.session_id);
        let Some(completed) = self.flows.finish_cancelled(cancellation.session_id) else {
            return cancellation.close_association;
        };
        let close_association = cancellation.close_association
            || completed
                .record
                .auth
                .as_ref()
                .is_some_and(|auth| auth.principal_key.is_some());
        if !completed.passive_health_confirmed {
            self.runtime.record_passive_relay_target_outcome(
                &completed.passive_relay_selections,
                &completed.record.target,
                completed.record.port,
                zero_engine::PassiveRelayOutcome::Neutral,
            );
        }
        log_session_finished(
            &completed.record,
            completed
                .upstream
                .as_ref()
                .map(|(server, port)| (server.as_str(), *port)),
        );
        close_association
    }

    /// Release logical UDP sessions whose upstream receiver terminated due to
    /// component revocation or cancellation, returning transferred carrier
    /// views promptly so StopOld does not wait on idle ingress loops.
    pub(crate) fn release_revoked_logical_flows(
        &mut self,
        error: &zero_engine::EngineError,
    ) -> usize {
        #[cfg(feature = "managed-stream-runtime")]
        {
            let sessions = self.flow_state.revoked_logical_sessions_for_error(error);
            let count = sessions.len();
            for session_id in sessions {
                let _ = self.finish_cancelled_flow(UdpFlowCancellation::new(session_id, false));
            }
            count
        }
        #[cfg(not(feature = "managed-stream-runtime"))]
        {
            let _ = error;
            0
        }
    }

    /// True when a chain UDP receive error reflects expected upstream/component
    /// revocation or cancellation rather than an unexpected transport fault.
    pub(crate) fn is_expected_chain_revocation(error: &zero_engine::EngineError) -> bool {
        #[cfg(feature = "managed-stream-runtime")]
        {
            crate::runtime::udp_flow::registered::is_terminal_revocation(error)
        }
        #[cfg(not(feature = "managed-stream-runtime"))]
        {
            let _ = error;
            false
        }
    }

    /// View of the active upstream association, if established.
    #[cfg(feature = "upstream-association-runtime")]
    pub(crate) fn upstream_association_view(&self) -> Option<UpstreamAssociationView<'_>> {
        self.flow_state
            .upstream_association_view()
            .map(|association| UpstreamAssociationView {
                outbound_tag: association.outbound_tag,
            })
    }

    #[cfg(feature = "upstream-association-runtime")]
    pub(crate) fn touch_upstream_idle(&mut self, timeout: std::time::Duration) {
        self.flow_state.touch_upstream_idle(timeout);
    }

    /// Drop the active upstream association after a receive error.
    #[cfg(feature = "upstream-association-runtime")]
    pub(crate) fn drop_upstream_association(&mut self) -> Option<ClosedUpstreamAssociation> {
        self.flow_state
            .drop_upstream_association()
            .map(|closed| ClosedUpstreamAssociation {
                outbound_tag: closed.outbound_tag,
                server: closed.server,
                port: closed.port,
            })
    }

    #[cfg(feature = "upstream-association-runtime")]
    pub(crate) fn drop_idle_upstream_association(&mut self) -> Option<ClosedUpstreamAssociation> {
        self.flow_state
            .close_idle_upstream()
            .map(|closed| ClosedUpstreamAssociation {
                outbound_tag: closed.outbound_tag,
                server: closed.server,
                port: closed.port,
            })
    }

    /// Finish all tracked flows and close upstreams.
    pub(crate) fn finish_all(self) -> Vec<CompletedUdpFlow> {
        self.finish_retaining_io().0
    }

    #[cfg(all(
        test,
        feature = "managed-stream-runtime",
        feature = "managed-datagram-runtime"
    ))]
    pub(crate) fn response_owner_for_test(
        &self,
    ) -> std::sync::Arc<crate::runtime::udp_flow::response_join::ResponseSetOwner> {
        self.flow_state.response_owner()
    }

    /// The standard accepted owner retains the exact native set/response Set
    /// after finishing flows. Cancellation never discards their close ledgers.
    pub(crate) fn finish_retaining_io(
        mut self,
    ) -> (
        Vec<CompletedUdpFlow>,
        super::super::socket::DispatchDirectSockets,
        std::sync::Arc<crate::runtime::udp_flow::response_join::ResponseSetOwner>,
    ) {
        let responses = self.flow_state.response_owner();
        #[cfg(feature = "upstream-association-runtime")]
        self.flow_state.close_all_upstreams();

        let completed = self.flows.finish_all();
        for flow in &completed {
            if !flow.passive_health_confirmed {
                self.runtime.record_passive_relay_target_outcome(
                    &flow.passive_relay_selections,
                    &flow.record.target,
                    flow.record.port,
                    zero_engine::PassiveRelayOutcome::Neutral,
                );
            }
        }
        (completed, self.direct_socket, responses)
    }
}
