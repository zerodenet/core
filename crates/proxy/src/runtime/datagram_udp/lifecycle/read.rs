use zero_core::{DatagramUdpResponder, InboundUdpDispatch};
use zero_engine::EngineError;

use super::relay::DatagramUdpLoopContext;
use crate::runtime::udp_dispatch::UdpDispatch;

/// Outcome of per-packet dispatch inside a datagram UDP relay loop.
///
/// Ordinary per-flow dispatch failures are returned separately from fatal
/// transport/driver errors so callers (such as hosted TUN UDP) can apply
/// recreate/exhaustion backoff without poisoning native close-receipt ledgers.
pub(crate) struct DatagramDispatchFailure {
    pub(crate) error: EngineError,
    pub(crate) resource_exhausted: bool,
}

pub(crate) enum DatagramRelayOutcome {
    Completed,
    DispatchFailed(DatagramDispatchFailure),
}

/// Tracks dispatch outcomes for a dedicated (non-shared) UDP association so
/// first-packet failures and OS socket buffer exhaustion (`WSAENOBUFS` /
/// `ENOBUFS`) propagate to the association supervisor after the inbound queue
/// drains instead of exiting as `Completed` and clearing recreate backoff.
#[derive(Default)]
pub(super) struct AssociationDispatchState {
    established_any: bool,
    last_error: Option<EngineError>,
    exhausted_error: Option<EngineError>,
}

impl AssociationDispatchState {
    pub(super) fn record_error(&mut self, error: EngineError) {
        if matches!(error, EngineError::AdmissionDenied { .. })
            || crate::runtime::udp_flow::result::packet_rejected_before_submission(&error)
        {
            return;
        }
        if zero_platform_tokio::is_buffer_exhausted_error(&error) {
            // Preserve the first real OS buffer exhaustion error while draining
            // subsequent packets (e.g., AdmissionDenied or ordinary unreachable).
            self.exhausted_error.get_or_insert(error);
        } else {
            self.last_error = Some(error);
        }
    }

    pub(super) fn into_outcome(self, shared_listener: bool) -> DatagramRelayOutcome {
        if shared_listener {
            return DatagramRelayOutcome::Completed;
        }
        if let Some(error) = self.exhausted_error {
            return DatagramRelayOutcome::DispatchFailed(DatagramDispatchFailure {
                error,
                resource_exhausted: true,
            });
        }
        if !self.established_any {
            if let Some(error) = self.last_error {
                return DatagramRelayOutcome::DispatchFailed(DatagramDispatchFailure {
                    error,
                    resource_exhausted: false,
                });
            }
        }
        DatagramRelayOutcome::Completed
    }
}

pub(super) async fn process_datagram_read<S, R>(
    context: &DatagramUdpLoopContext<'_>,
    dispatch: &mut UdpDispatch,
    responder: &mut R,
    state: &mut AssociationDispatchState,
    read: Result<Option<InboundUdpDispatch>, zero_core::Error>,
) -> bool
where
    S: Send,
    R: DatagramUdpResponder<S>,
{
    let inbound_dispatch = match read {
        Ok(Some(inbound_dispatch)) => inbound_dispatch,
        Ok(None) => return false,
        Err(error) => {
            tracing::warn!(error = %error, "datagram udp inbound read/decode error");
            return false;
        }
    };
    let auth = context.auth.or_else(|| responder.auth());
    match context
        .runtime
        .dispatch_inbound_packet(dispatch, &inbound_dispatch, auth, responder.client_addr())
        .await
    {
        // Blocked dispatches finish their business session without installing
        // a response flow. Publishing them as live mappings would retain TUN
        // associations that can never receive an answer.
        Ok(session_id) if dispatch.contains_session(session_id) => {
            state.established_any = true;
            responder.on_dispatch_success(session_id, &inbound_dispatch);
        }
        Ok(_) => {}
        Err(zero_engine::EngineError::AdmissionDenied { reason }) => {
            tracing::debug!(%reason, "datagram UDP flow start suppressed by backoff")
        }
        Err(error) => {
            tracing::warn!(error = %error, "datagram udp dispatch failed");
            if !responder.shared_listener() {
                state.record_error(error);
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use zero_platform_tokio::contract::{ChannelError, DeliveryState, Impact, Reason, Stage};

    #[test]
    fn first_buffer_exhaustion_error_is_preserved_across_drain_backoff_and_ordinary_errors() {
        let mut state = AssociationDispatchState {
            established_any: true,
            ..Default::default()
        };
        let first_enobufs = EngineError::Io(std::io::Error::other(
            zero_platform_tokio::buffer_exhausted_io_error(),
        ));
        state.record_error(first_enobufs);

        // Subsequent packets hitting per-target flow backoff or ordinary
        // unreachable errors during drain must not overwrite the exhaustion.
        state.record_error(EngineError::AdmissionDenied {
            reason: "UDP flow is cooling down".to_owned(),
        });
        state.record_error(EngineError::Io(std::io::Error::new(
            std::io::ErrorKind::HostUnreachable,
            "ordinary host unreachable",
        )));

        match state.into_outcome(false) {
            DatagramRelayOutcome::DispatchFailed(failure) => {
                assert!(failure.resource_exhausted);
                assert!(zero_platform_tokio::is_buffer_exhausted_error(
                    &failure.error
                ));
            }
            DatagramRelayOutcome::Completed => {
                panic!("first OS buffer exhaustion error must survive queue drain");
            }
        }
    }

    #[test]
    fn local_packet_rejection_and_ordinary_unreachable_do_not_trigger_global_exhaustion() {
        let mut rejected = ChannelError::new(Stage::Send, Reason::Unsupported, Impact::Datagram);
        rejected.delivery = DeliveryState::NotSubmitted;

        let mut local_only = AssociationDispatchState::default();
        local_only.record_error(std::io::Error::other(rejected).into());
        assert!(
            matches!(
                local_only.into_outcome(false),
                DatagramRelayOutcome::Completed
            ),
            "pre-submission single-packet rejection must not trigger association backoff or exhaustion"
        );

        for kind in [
            std::io::ErrorKind::ConnectionRefused,
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::HostUnreachable,
            std::io::ErrorKind::NetworkUnreachable,
            std::io::ErrorKind::AddrNotAvailable,
            std::io::ErrorKind::TimedOut,
        ] {
            let mut state = AssociationDispatchState::default();
            state.record_error(EngineError::Io(std::io::Error::new(
                kind,
                "ordinary datagram error",
            )));
            match state.into_outcome(false) {
                DatagramRelayOutcome::DispatchFailed(failure) => {
                    assert!(
                        !failure.resource_exhausted,
                        "ordinary {kind:?} must never trigger cross-source buffer exhaustion"
                    );
                }
                DatagramRelayOutcome::Completed => {
                    panic!(
                        "unestablished first-packet {kind:?} should still apply per-source backoff"
                    );
                }
            }
        }

        let mut shared = AssociationDispatchState::default();
        shared.record_error(EngineError::Io(
            zero_platform_tokio::buffer_exhausted_io_error(),
        ));
        assert!(matches!(
            shared.into_outcome(true),
            DatagramRelayOutcome::Completed
        ));
    }
}
