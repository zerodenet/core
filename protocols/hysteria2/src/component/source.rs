//! One component source polls its finite declared listeners without extra workers.
use super::*;
use futures_util::future::select_all;
use zero_platform_tokio::contract::{context::AcceptContext, ChannelError};
pub(super) struct Group {
    pub sources: Vec<Box<dyn DynInboundSource>>,
}
impl InboundSource for Group {
    type Handshake = PendingInbound;
    async fn next(
        &mut self,
        context: AcceptContext,
    ) -> Result<Option<PendingInbound>, ChannelError> {
        let futures: Vec<_> = self
            .sources
            .iter_mut()
            .map(|source| source.next(context.clone()))
            .collect();
        let (result, index, remaining) = select_all(futures).await;
        drop(remaining);
        let length = self.sources.len();
        self.sources.rotate_left((index + 1) % length);
        result
    }
}
