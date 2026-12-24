use tokio::select;
use zero_core::DatagramUdpResponder;
use zero_engine::EngineError;

use super::read::{
    process_datagram_read, AssociationDispatchState, BufferExhaustionNotifier, DatagramRelayOutcome,
};
use super::relay::DatagramUdpLoopContext;
use super::response::{handle_chain_result, handle_direct_response};
use crate::runtime::udp_dispatch::UdpDispatch;

pub(super) async fn run_loop<S, R>(
    context: &DatagramUdpLoopContext<'_>,
    source: &S,
    responder: &mut R,
    dispatch: &mut UdpDispatch,
    direct_buf: &mut [u8],
    on_buffer_exhausted: Option<BufferExhaustionNotifier>,
) -> Result<DatagramRelayOutcome, EngineError>
where
    S: Send,
    R: DatagramUdpResponder<S>,
{
    let mut dispatch_state = AssociationDispatchState::new(on_buffer_exhausted);
    loop {
        let (direct_sock, chain_tasks, cancel_rx) = dispatch.poll_sockets();
        select! {
            read = responder.read_inbound_dispatch(source) => {
                if !process_datagram_read::<S, R>(
                    context,
                    dispatch,
                    responder,
                    &mut dispatch_state,
                    read,
                )
                .await
                {
                    break;
                }
            }
            recv = direct_sock.recv_from_addr(direct_buf) => {
                let (n, sender) = recv?;
                handle_direct_response(context, source, responder, dispatch, sender, &direct_buf[..n]).await;
            }
            Some(chain_result) = chain_tasks.join_next_with_id() => {
                handle_chain_result(context, dispatch, source, responder, chain_result).await;
            }
            Some(session_id) = cancel_rx.recv() => {
                if dispatch.finish_cancelled_flow(session_id) && !responder.shared_listener() {
                    break;
                }
            }
        }
    }

    Ok(dispatch_state.into_outcome(responder.shared_listener()))
}
