use super::{state::Physical, *};
use crate::grpc::pool::Cached;
use std::{
    future::Future,
    sync::{atomic::Ordering, Arc},
};
use zero_platform_tokio::contract::{
    lifecycle::TaskClass,
    network::{CarrierContext, PendingCarrierObserver},
    DeliveryState,
};

// Borrow the iterator so the if-let keeps the unvisited snapshot alive
// through client.open as before. Never store the observer on the client.
fn cached_client(
    clients: &mut std::vec::IntoIter<Arc<NativeClient>>,
    demand: &Demand,
    waiting: Option<&PendingCarrierObserver>,
) -> Result<Option<Arc<NativeClient>>, ChannelError> {
    let client = clients.find(|client| client.binding == demand.binding && !client.closed());
    if let (Some(client), Some(waiting)) = (&client, waiting) {
        waiting.retain(client.life.physical.adoption.clone())?;
    }
    Ok(client)
}

impl Managed {
    pub(super) async fn wait<T>(
        &self,
        demand: &Demand,
        operation: impl Future<Output = Result<T, ChannelError>>,
    ) -> Result<T, ChannelError> {
        tokio::select! {biased;
            _=self.cancel.cancelled()=>Err(error(self.instance,Stage::Prepare,Reason::Revoked)),
            _=self.scope_cancel.cancelled()=>Err(error(self.instance,Stage::Prepare,Reason::Revoked)),
            _=demand.cancel.cancelled()=>Err(demand_error(self.instance,Reason::Cancelled)),
            result=zero_platform_tokio::contract::context::with_deadline(demand.deadline,operation)=>result.map_err(|source|demand_error(self.instance,Reason::Timeout).with_source(source))?,
        }
    }
    // Share admission and physical setup, not the stream's read/write polls.
    #[inline(never)]
    pub(super) fn open(
        self: &Arc<Self>,
        demand: Demand,
        waiting: Option<PendingCarrierObserver>,
    ) -> impl Future<Output = Result<NativeGrpcStream, ChannelError>> + '_ {
        crate::local_poll(self.open_inner(demand, waiting))
    }

    async fn open_inner(
        self: &Arc<Self>,
        demand: Demand,
        waiting: Option<PendingCarrierObserver>,
    ) -> Result<NativeGrpcStream, ChannelError> {
        if (!self.options.selected_background && demand.binding != *self.upstream.binding())
            || demand.binding.dial != self.options.settings.dial
        {
            let mut error = error(self.instance, Stage::Prepare, Reason::StalePlan);
            error.delivery = DeliveryState::NotSubmitted;
            return Err(error);
        }
        if !self.ready() {
            return Err(error(self.instance, Stage::Prepare, Reason::Revoked));
        }
        if demand.cancel.is_cancelled() {
            return Err(demand_error(self.instance, Reason::Cancelled));
        }
        if demand
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            let mut error = demand_error(self.instance, Reason::Timeout);
            error.delivery = DeliveryState::NotSubmitted;
            return Err(error);
        }
        let selected = if self.options.selected_background {
            self.wait(
                &demand,
                self.upstream.select_background_carrier(
                    Some(demand.binding.clone()),
                    CarrierContext {
                        session: None,
                        deadline: demand.deadline,
                        cancel: demand.cancel.clone(),
                    },
                ),
            )
            .await?
        } else {
            self.upstream.clone()
        };
        if selected.binding() != &demand.binding {
            return Err(error(self.instance, Stage::Prepare, Reason::StalePlan));
        }
        if self.options.selected_background {
            self.admit_epoch(&demand, selected.carrier_dns_generation())
                .await?;
        }
        let totals = self.totals.lock().unwrap().clone();
        let lease = self.budget.reserve(self.instance, totals.as_ref())?;
        let pool = self
            .options
            .pool
            .upgrade()
            .ok_or_else(|| error(self.instance, Stage::Prepare, Reason::Revoked))?;
        let cached = pool.cached.lock().unwrap().clone();
        if let Some(Cached::Owned(clients)) = cached {
            if let Some(client) =
                cached_client(&mut clients.into_iter(), &demand, waiting.as_ref())?
            {
                return client.open(self, &demand, lease).await;
            }
        }
        let _guard = self.serialize_binding(&demand).await?;
        if !self.ready() || pool.retired.load(Ordering::Acquire) {
            return Err(error(self.instance, Stage::Prepare, Reason::Revoked));
        }
        let cached = pool.cached.lock().unwrap().clone();
        if let Some(Cached::Owned(clients)) = cached {
            if let Some(client) =
                cached_client(&mut clients.into_iter(), &demand, waiting.as_ref())?
            {
                return client.open(self, &demand, lease).await;
            }
        }
        self.wait(&demand, self.reap_demand(demand.deadline))
            .await?;
        let client = self.create(&demand, waiting).await?;
        if !self.ready() || pool.retired.load(Ordering::Acquire) {
            return Err(error(self.instance, Stage::Prepare, Reason::Revoked));
        }
        let retired = {
            let epoch = self.epoch.lock().unwrap();
            self.verify_epoch_state(
                &epoch,
                &demand.binding,
                self.upstream.carrier_dns_generation(),
            )?;
            let mut cache = pool.cached.lock().unwrap();
            if !self.ready() || pool.retired.load(Ordering::Acquire) {
                return Err(error(self.instance, Stage::Prepare, Reason::Revoked));
            }
            if cache.is_none() {
                *cache = Some(Cached::Owned(Vec::new()));
            }
            let Some(Cached::Owned(clients)) = cache.as_mut() else {
                return Err(error(self.instance, Stage::Prepare, Reason::StalePlan));
            };
            let retired = clients
                .extract_if(.., |client| client.closed())
                .collect::<Vec<_>>();
            clients.push(client.clone());
            retired
        };
        // User/source destruction stays outside the actual publication locks.
        drop(retired);
        client.open(self, &demand, lease).await
    }
    pub(super) async fn create_attempt(
        self: &Arc<Self>,
        demand: &Demand,
        waiting: Option<zero_platform_tokio::contract::network::PendingCarrierObserver>,
        candidates: Option<Arc<super::candidates::Candidates>>,
        attempted: &mut Option<Arc<Physical>>,
    ) -> Result<Arc<NativeClient>, ChannelError> {
        self.verify_epoch(&demand.binding, self.upstream.carrier_dns_generation())?;
        if !self.ready() {
            return Err(error(self.instance, Stage::Prepare, Reason::Revoked));
        }
        if demand.cancel.is_cancelled() {
            return Err(demand_error(self.instance, Reason::Cancelled));
        }
        if demand
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(demand_error(self.instance, Reason::Timeout));
        }
        let (mut grant, physical, body) = self.install_original(demand, attempted)?;
        let (view, preparation) = if self.options.scoped_preparation {
            let (view, preparation) = grant.claim_preparing_driver_view()?;
            (view, Some(preparation))
        } else {
            (grant.claim_driver_view()?, None)
        };
        *physical.view.lock().unwrap() = Some(view);
        // The receiver and exact native cancellation are installed before the
        // actual caller or Node provider can await resolution/connect/TLS/H2.
        let waiting = waiting.or_else(|| self.upstream.observed_pending_carrier());
        if let Some(waiting) = &waiting {
            waiting.retain(physical.adoption.clone())?;
        }
        let owner = self.clone();
        let preparing_physical = physical.clone();
        let operation_demand = Demand {
            deadline: demand.deadline,
            cancel: physical.stop.clone(),
            binding: demand.binding.clone(),
        };
        let memory = self
            .resources
            .upgrade()
            .ok_or_else(|| error(self.instance, Stage::Prepare, Reason::Revoked))?
            .packet_driver_metadata()?;
        let instance = self.instance;
        let operation = move |caller| {
            super::setup::Frame::new(
                owner.prepare_original(
                    preparing_physical,
                    operation_demand,
                    grant,
                    waiting,
                    caller,
                    candidates,
                ),
                &memory,
                instance,
            )
        };
        let prepared = self
            .wait(demand, async {
                if let Some(preparation) = preparation {
                    super::setup::run(self, &physical, preparation, move |caller| async move {
                        operation(Some(caller))?.await
                    })
                    .await
                } else {
                    operation(None)?.await
                }
            })
            .await?;
        let (client, driver) = prepared.split(|connection| {
            NativeClient::prepare(
                connection,
                physical.clone(),
                self.options.stream_limit.get(),
                &physical.stop,
                demand.binding.clone(),
            )
        });
        let stop = client.life.stop.clone();
        let scope_stop = self.scope_cancel.clone();
        let instance = self.instance;
        let (_,witness)=physical.adoption.spawn_driver(&self.tasks,TaskClass::Auxiliary,driver,|driver|async move {
            let _body=body;
            tokio::select! {biased;
                _=stop.cancelled()=>Ok(()),
                _=scope_stop.cancelled()=>Ok(()),
                result=driver=>result.map_err(|source|error(instance,Stage::Receive,Reason::Io).with_source(source)),
            }
        })?;
        *physical.witness.lock().unwrap() = Some(witness.clone());
        if let Some(preparation) = physical.adoption.preparation() {
            preparation.publish_driver(&witness)?;
        }
        if let Some(children) = &physical.protocols {
            if let Err(source) = children.receive_driver(&physical.adoption) {
                physical.adoption.request_retirement();
                children.request_return();
                return Err(source);
            }
        }
        Ok(client)
    }
}
fn demand_error(instance: ComponentInstanceId, reason: Reason) -> ChannelError {
    let mut error = ChannelError::new(Stage::Handshake, reason, Impact::Session);
    error.component = Some(instance.component);
    error
}
