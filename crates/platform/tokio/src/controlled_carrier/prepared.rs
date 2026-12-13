use super::{adoption::CarrierAdoption, connect_error, error, slot::Slot, view::CarrierIo};
use crate::{
    contract::{CancellationToken, ChannelError, DeliveryState, Reason, Stage},
    EgressInterfaceControl, PendingTcpConnect,
};
use std::sync::Arc;
use tokio::time::Instant;
use zero_core::component::NetworkGeneration;
mod rejection;
/// The persistent owner already holds the original native control. Dropping an
/// unpolled or pending open retires the slot; it never drops the sole control.
pub type CarrierStreamPreparation = Arc<
    dyn Fn(
            crate::contract::stream::BoxStream,
        ) -> crate::contract::BoxFuture<
            'static,
            Result<crate::contract::stream::BoxStream, ChannelError>,
        > + Send
        + Sync,
>;
pub struct PreparedCarrier {
    pub(super) preparation: Option<CarrierStreamPreparation>,
    pub(super) pending: PendingTcpConnect,
    pub(super) slot: Arc<Slot>,
    pub(super) egress: Arc<EgressInterfaceControl>,
    pub(super) generation: NetworkGeneration,
    pub(super) cancel: CancellationToken,
    pub(super) authorization: Option<CancellationToken>,
    pub(super) end: Instant,
    pub(super) endpoint_observer: Option<Arc<dyn super::CarrierEndpointObserver>>,
    pub(super) session: Option<zero_core::component::SessionId>,
    pub(super) business: Option<super::CarrierBusinessGrant>,
    pub(super) service: Option<super::CarrierServiceGrant>,
    pub(super) transferred: bool,
    pub(super) dns: Option<(
        Arc<dyn crate::contract::dns::DnsService>,
        crate::contract::dns::DnsGeneration,
    )>,
}
pub struct ControlledCarrier {
    io: CarrierIo,
    adoption: CarrierAdoption,
    endpoints: super::CarrierEndpoints,
}
impl ControlledCarrier {
    pub fn endpoints(&self) -> &super::CarrierEndpoints {
        &self.endpoints
    }
    pub fn into_parts(self) -> (CarrierIo, CarrierAdoption) {
        (self.io, self.adoption)
    }
    pub fn adoption(&self) -> &CarrierAdoption {
        &self.adoption
    }
}
impl PreparedCarrier {
    /// Host-selected protocol wrapping runs with the same original control and
    /// view-live guard installed; cancellation retains that original for close.
    pub fn with_stream_preparation(
        mut self,
        prepare: CarrierStreamPreparation,
    ) -> Result<Self, ChannelError> {
        if self.preparation.is_some()
            || !self
                .business
                .as_ref()
                .is_some_and(|business| business.is_relay())
        {
            return Err(error(
                self.slot.instance,
                Stage::Prepare,
                Reason::InvalidConfig,
                DeliveryState::NotSubmitted,
            ));
        }
        self.preparation = Some(prepare);
        Ok(self)
    }
    pub fn with_endpoint_observer(
        mut self,
        observer: Arc<dyn super::CarrierEndpointObserver>,
    ) -> Self {
        self.endpoint_observer = Some(observer);
        self
    }
    pub async fn open(self, deadline: Instant) -> Result<ControlledCarrier, ChannelError> {
        self.open_with_deadline(Some(deadline)).await
    }
    /// None preserves the original native operation end, not an invented total
    /// business handshake deadline. Explicit callers can only shorten that end.
    pub async fn open_with_deadline(
        self,
        deadline: Option<Instant>,
    ) -> Result<ControlledCarrier, ChannelError> {
        let session = self.session;
        self.open_operation(deadline).await.map_err(|mut error| {
            if error.session.is_none() {
                error.session = session;
            }
            error
        })
    }
    #[inline(never)]
    fn open_operation(
        self,
        deadline: Option<Instant>,
    ) -> impl std::future::Future<Output = Result<ControlledCarrier, ChannelError>> {
        crate::local_poll(self.open_inner(deadline))
    }

    async fn open_inner(
        mut self,
        deadline: Option<Instant>,
    ) -> Result<ControlledCarrier, ChannelError> {
        if self
            .business
            .as_ref()
            .is_some_and(|business| business.is_relay())
            && self.preparation.is_none()
        {
            return Err(error(
                self.slot.instance,
                Stage::Prepare,
                Reason::InvalidConfig,
                DeliveryState::NotSubmitted,
            ));
        }
        if let Some(business) = &self.business {
            business.check_liveness()?;
        }
        if let Some(service) = &self.service {
            service.check_liveness()?;
        }
        if self.egress.generation() != self.generation.0
            || self
                .dns
                .as_ref()
                .is_some_and(|(resolver, generation)| resolver.generation() != *generation)
        {
            return Err(error(
                self.slot.instance,
                Stage::Dial,
                Reason::StalePlan,
                DeliveryState::Unknown,
            ));
        }
        self.slot.check_process_endpoint().map_err(|source| {
            error(
                self.slot.instance,
                Stage::Dial,
                Reason::StalePlan,
                DeliveryState::Unknown,
            )
            .with_source(source)
        })?;
        let end = deadline.map_or(self.end, |deadline| self.end.min(deadline));
        let business_cancel = self
            .business
            .as_ref()
            .map(|business| business.cancellation())
            .or_else(|| self.service.as_ref().map(|service| service.cancellation()));
        let cancelled = async {
            match &business_cancel {
                Some(cancel) => cancel.cancelled().await,
                None => std::future::pending::<()>().await,
            }
        };
        let authorization = self.authorization.clone();
        let revoked = async {
            match &authorization {
                Some(cancel) => cancel.cancelled().await,
                None => std::future::pending::<()>().await,
            }
        };
        let peer = self.pending.selected_peer();
        let slot_cancel = self.slot.cancel.clone();
        let connect = self
            .pending
            .connect_checked(end, Some((&self.egress, self.generation.0)));
        // Nested debug protocol drivers still use the default native stack.
        #[cfg(debug_assertions)]
        let connect = Box::pin(connect);
        let socket = tokio::select! {biased;
            _ = cancelled => return Err(error(self.slot.instance, Stage::Dial, Reason::Cancelled, DeliveryState::Unknown)),
            _ = revoked => return Err(error(self.slot.instance, Stage::Dial, Reason::Revoked, DeliveryState::Unknown)),
            _ = self.cancel.cancelled() => return Err(error(self.slot.instance, Stage::Dial, Reason::Cancelled, DeliveryState::Unknown)),
            _ = slot_cancel.cancelled() => return Err(error(self.slot.instance, Stage::Dial, Reason::Revoked, DeliveryState::Unknown)),
            result = connect => match result {
                Ok(socket) => socket,
                Err(source) => return Err(rejection::reject_connect(&self.slot, peer, source, end).await),
            },
        };
        if self.slot.cancel.is_cancelled()
            || self.cancel.is_cancelled()
            || self
                .authorization
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
        {
            return Err(error(
                self.slot.instance,
                Stage::Dial,
                Reason::Cancelled,
                DeliveryState::Unknown,
            ));
        }
        if self.egress.generation() != self.generation.0
            || self
                .dns
                .as_ref()
                .is_some_and(|(resolver, generation)| resolver.generation() != *generation)
        {
            return Err(error(
                self.slot.instance,
                Stage::Dial,
                Reason::StalePlan,
                DeliveryState::Unknown,
            ));
        }
        if let Some(business) = &self.business {
            business.check_liveness().map_err(|mut failure| {
                failure.delivery = DeliveryState::Unknown;
                failure
            })?;
        }
        if let Some(service) = &self.service {
            service.check_liveness().map_err(|mut failure| {
                failure.delivery = DeliveryState::Unknown;
                failure
            })?;
        }
        self.slot.check_process_endpoint().map_err(|source| {
            error(
                self.slot.instance,
                Stage::Dial,
                Reason::StalePlan,
                DeliveryState::Unknown,
            )
            .with_source(source)
        })?;
        // Read real socket facts before boxing; original native control is
        // already persistent. No enclosing carrier lock surrounds these getters.
        let endpoints = super::CarrierEndpoints {
            origin: crate::controlled_carrier::endpoints::EndpointOriginal::Carrier(
                Arc::downgrade(&self.slot),
            ),
            local: Some(socket.local_addr().map_err(|source| {
                error(
                    self.slot.instance,
                    Stage::Dial,
                    Reason::Io,
                    DeliveryState::Unknown,
                )
                .with_source(source)
            })?),
            peer: socket.peer_addr().map_err(|source| {
                error(
                    self.slot.instance,
                    Stage::Dial,
                    Reason::Io,
                    DeliveryState::Unknown,
                )
                .with_source(source)
            })?,
        };
        {
            let mut state = self.slot.state();
            state.view_live = true;
            state.endpoints = Some(endpoints.clone());
        }
        let mut carrier = ControlledCarrier {
            io: CarrierIo {
                bypass: None,
                io: Some(Box::pin(socket)),
                slot: self.slot.clone(),
            },
            adoption: CarrierAdoption {
                slot: self.slot.clone(),
            },
            endpoints,
        };
        // CarrierIo now owns the view-live guard: callback panic/drop restores
        // view accounting while retaining the original native control.
        if let Some(observer) = &self.endpoint_observer {
            observer.connected(&carrier.endpoints);
        }
        if let Some(prepare) = &self.preparation {
            let body = carrier.io.io.take().expect("original carrier body");
            let work = prepare(body);
            let fail = |reason| {
                error(
                    self.slot.instance,
                    Stage::Dial,
                    reason,
                    DeliveryState::Unknown,
                )
            };
            let body = tokio::select! { biased;
                _=self.cancel.cancelled()=>return Err(fail(Reason::Cancelled)),
                _=self.slot.cancel.cancelled()=>return Err(fail(Reason::Revoked)),
                value=crate::contract::context::with_deadline(deadline, work)=>value.map_err(|source|fail(Reason::Timeout).with_source(source))??,
            };
            carrier.io.io = Some(body);
        }
        self.transferred = true;
        Ok(carrier)
    }
}
impl Drop for PreparedCarrier {
    fn drop(&mut self) {
        self.slot.state().opening = false;
        if !self.transferred {
            self.slot.cancel.cancel();
        }
        self.slot.notify();
    }
}
