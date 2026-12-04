//! Bounded reverse delivery for packets forwarded through a shared device.

#[cfg(any(feature = "peer-raw-ip-runtime", test))]
use std::io;
use std::{
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

mod budget;
pub(crate) use budget::PacketReturnTotals;
mod delivery;
mod limits;
mod maintenance;
mod prune;
mod registration;
#[cfg(feature = "peer-raw-ip-runtime")]
mod tcp_fence;
mod translated;
#[cfg(feature = "peer-raw-ip-runtime")]
pub(in crate::runtime::raw_ip::device) use tcp_fence::TcpReturnFence;

use tokio::sync::mpsc;
use zero_stack::packet;
use zero_tun::packet_memory::PacketMetadataVec;

const MAX_RETURN_ROUTES: usize = 1_024;
const MAX_OBSERVATIONS: usize = 4_096;
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Default)]
pub(crate) struct PacketReturns {
    budget: budget::ReturnBudget,
    row_limits: ReturnRowLimits,
    receive_incomplete: std::sync::atomic::AtomicBool,
    routes: Mutex<PacketMetadataVec<(IpAddr, ReturnRoute)>>,
    drop_observer: Option<Arc<dyn zero_traits::IoObserver>>,
    observations: Mutex<PacketMetadataVec<(packet::PacketConversationKey, ReturnObservation)>>,
    conversations: Mutex<PacketMetadataVec<(packet::PacketConversationKey, ReturnConversation)>>,
    translated: Mutex<zero_stack::echo_translation::EchoTranslation<TranslatedReturn>>,
}

struct ReturnRowLimits {
    routes: usize,
    conversations: usize,
    observations: usize,
}
impl Default for ReturnRowLimits {
    fn default() -> Self {
        Self {
            routes: MAX_RETURN_ROUTES,
            conversations: 8192,
            observations: MAX_OBSERVATIONS,
        }
    }
}
struct ReturnConversation {
    replies: zero_stack::packet_output::PacketSender,
    touched: Instant,
}
struct ReturnObservation {
    replies: zero_stack::packet_output::PacketSender,
    observer: Option<Arc<dyn zero_traits::IoObserver>>,
    touched: Instant,
}
#[derive(Clone)]
struct TranslatedReturn {
    replies: zero_stack::packet_output::PacketSender,
    observer: Option<Arc<dyn zero_traits::IoObserver>>,
}

#[cfg(any(feature = "peer-raw-ip-runtime", test))]
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum ReturnSource {
    #[cfg(test)]
    Legacy(u64),
    #[cfg(feature = "peer-raw-ip-runtime")]
    Endpoint {
        endpoint: zero_core::component::EndpointId,
        generation: zero_core::component::ResourceGeneration,
        peer: Option<zero_core::component::PeerId>,
    },
}
struct ReturnRoute {
    #[cfg(any(feature = "peer-raw-ip-runtime", test))]
    ingress_id: ReturnSource,
    replies: zero_stack::packet_output::PacketSender,
    touched: Instant,
}

impl PacketReturns {
    pub(crate) fn defer_notifications(&self) -> zero_tun::packet_memory::PacketRootNotifications {
        self.budget.defer_notifications()
    }
    #[cfg(feature = "peer-raw-ip-runtime")]
    pub(crate) fn budget_usage(&self) -> ((usize, usize), (usize, usize)) {
        self.budget.usage()
    }
    pub(crate) fn quiescent(&self) -> bool {
        self.budget.quiescent()
            && self
                .translated
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .is_empty()
    }

    /// Preserve forwarding when the correlated boundary cannot account for
    /// every received fragment. Never publish a partial count as complete.
    pub(crate) fn lose_receive_coverage(&self) {
        if !self
            .receive_incomplete
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            // New records also observe receive_incomplete. No snapshot table:
            // borrow one exact observer, unlock, then execute its callback.
            for index in 0..self.row_limits.observations {
                let observer = {
                    let rows = self.observations.lock().unwrap_or_else(|e| e.into_inner());
                    let Some((_, row)) = rows.get(index) else {
                        break;
                    };
                    row.observer.clone()
                };
                if let Some(observer) = observer {
                    observer.receive_coverage_lost();
                }
            }
        }
    }
    #[cfg(test)]
    pub(crate) fn with_drop_observer(
        drop_observer: Option<Arc<dyn zero_traits::IoObserver>>,
    ) -> Self {
        Self {
            drop_observer,
            ..Self::default()
        }
    }
    pub(crate) fn retain_transmit_reply_for(
        &self,
        packet: zero_traits::PacketBuffer,
        mtu: u16,
        layout: zero_stack::packet_output::memory::PacketWireMemory,
    ) -> Result<zero_traits::PacketBuffer, zero_traits::PacketBuffer> {
        self.budget
            .retain_transmit_return(packet, mtu, layout)
            .map_err(|failure| failure.original)
    }
    pub(crate) async fn retain_transmit_reply_wait(
        &self,
        packet: zero_traits::PacketBuffer,
        mtu: u16,
        layout: zero_stack::packet_output::memory::PacketWireMemory,
    ) -> Result<zero_traits::PacketBuffer, zero_platform_tokio::contract::ChannelError> {
        self.budget
            .retain_transmit_return_wait(packet, mtu, layout)
            .await
            .map_err(|failure| {
                zero_platform_tokio::contract::ChannelError::new(
                    zero_platform_tokio::contract::Stage::Receive,
                    zero_platform_tokio::contract::Reason::Capacity,
                    zero_platform_tokio::contract::Impact::Packet,
                )
                .with_source(failure)
            })
    }
    pub(super) fn queue_reply(
        &self,
        replies: &zero_stack::packet_output::PacketSender,
        packet: zero_traits::PacketBuffer,
    ) -> Result<(), mpsc::error::TrySendError<zero_traits::PacketBuffer>> {
        let packet = match replies.return_mtu() {
            Some(mtu) => self
                .budget
                .retain_for_return(packet, mtu)
                .map_err(|failure| {
                tracing::trace!(cause = ?failure.cause, bytes = failure.original.len(), "same original Packet return admission rejected");
                failure.original
            }),
            // Explicit pre-standard library sinks only. Actual Source sinks
            // carry their separately validated original link MTU.
            None => self.budget.retain(packet),
        }
        .map_err(mpsc::error::TrySendError::Full)?;
        replies.try_send_buffer(packet)
    }
    fn discard(
        &self,
        observer: Option<&dyn zero_traits::IoObserver>,
        reason: zero_traits::PacketDropReason,
    ) {
        if let Some(observer) = observer {
            observer.dropped_reason(reason);
        }
        if let Some(observer) = &self.drop_observer {
            observer.dropped_reason(reason);
        }
    }
    fn send_reply(
        &self,
        replies: &zero_stack::packet_output::PacketSender,
        packet: zero_traits::PacketBuffer,
        observer: Option<&dyn zero_traits::IoObserver>,
    ) {
        if let Err(error) = self.queue_reply(replies, packet) {
            self.discard(
                observer,
                match error {
                    mpsc::error::TrySendError::Full(_) => zero_traits::PacketDropReason::QueueFull,
                    mpsc::error::TrySendError::Closed(_) => {
                        zero_traits::PacketDropReason::QueueClosed
                    }
                },
            );
        }
    }

    #[cfg(test)]
    pub(crate) fn deliver(&self, packet: &[u8]) -> bool {
        if self.deliver_correlated(packet) {
            return true;
        }
        self.deliver_native(packet.to_vec().into()).is_ok()
    }

    /// Move a native return into its bounded channel; misses return ownership.
    pub(crate) fn deliver_owned(
        &self,
        packet: zero_traits::PacketBuffer,
    ) -> Result<(), zero_traits::PacketBuffer> {
        if self.deliver_correlated(&packet) {
            return Ok(());
        }
        self.deliver_native(packet)
    }

    #[cfg(feature = "peer-raw-ip-runtime")]
    pub(crate) async fn deliver_owned_wait(
        &self,
        packet: zero_traits::PacketBuffer,
    ) -> Result<Option<zero_traits::PacketBuffer>, zero_platform_tokio::contract::ChannelError>
    {
        let Some(packet) = self.deliver_correlated_owned_wait(packet).await? else {
            return Ok(None);
        };
        self.deliver_native_wait(packet).await
    }
}

#[cfg(test)]
#[path = "returns/tests.rs"]
mod tests;
