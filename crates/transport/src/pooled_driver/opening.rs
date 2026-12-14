//! Original physical preparation; protocol TLS/auth still supplies one closure.
use super::{failure, Driver, ManagedPool, Physical};
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
};
use zero_platform_tokio::{
    contract::{
        network::{CarrierContext, PendingCarrierObserver, UpstreamBinding},
        scope::TaskJoinWitness,
        ChannelError, Reason, Stage,
    },
    controlled_carrier::{CarrierDriver, CarrierGrant, CarrierIo},
};
// Private, per-opening envelope. The connection always travels with the
// original tagged driver, even when a cancelled caller drops the receiver.
pub(super) type Connection = Box<dyn std::any::Any + Send>;
type Handshake =
    Pin<Box<dyn Future<Output = Result<(Connection, Driver), crate::RuntimeError>> + Send>>;
pub(super) type Prepare = Box<dyn FnOnce(CarrierIo) -> Handshake + Send>;

pub(super) fn handshake<C: Send + 'static>(
    future: impl Future<Output = Result<(C, Driver), crate::RuntimeError>> + Send + 'static,
) -> Handshake {
    Box::pin(async move {
        let (connection, driver) = future.await?;
        Ok((Box::new(connection) as Connection, driver))
    })
}

pub(super) struct OriginalOpening {
    pub(super) physical: Arc<Physical>,
    pub(super) binding: UpstreamBinding,
    pub(super) call: CarrierContext,
    pub(super) grant: CarrierGrant,
    pub(super) waiting: Option<PendingCarrierObserver>,
    pub(super) caller: Option<TaskJoinWitness>,
    pub(super) candidates: Option<Arc<super::candidates::Candidates>>,
}
impl ManagedPool {
    pub(super) fn publish_prepared_driver(
        &self,
        record: &Physical,
        witness: &TaskJoinWitness,
    ) -> Result<(), ChannelError> {
        if self.options.scoped_preparation {
            record
                .original
                .preparation()
                .ok_or_else(|| failure(self.instance, Stage::Prepare, Reason::StalePlan))?
                .publish_driver(witness)?;
        }
        Ok(())
    }
    pub(super) async fn settle_failed(
        &self,
        record: &Arc<Physical>,
        deadline: tokio::time::Instant,
    ) -> Result<(), ChannelError> {
        record.release_installed_pending();
        let report = record.original.retire(deadline).await?;
        self.settled.lock().unwrap().append(report);
        if let Some(children) = &record.protocols {
            let _returned = children.wait_returned(deadline).await?;
            children.reclaim_returned();
        }
        let pending = record.pending.lock().unwrap().clone();
        for original in pending {
            let report = original.retire(deadline).await?;
            self.settled.lock().unwrap().append(report);
        }
        record.release_installed_pending();
        self.harvest();
        Ok(())
    }

    pub(super) async fn prepare_original(
        self: Arc<Self>,
        opening: OriginalOpening,
        prepare: Arc<Mutex<Option<Prepare>>>,
    ) -> Result<CarrierDriver<(Connection, Driver)>, ChannelError> {
        let OriginalOpening {
            physical,
            binding,
            call,
            grant,
            waiting,
            caller,
            candidates,
        } = opening;
        let physical_call = CarrierContext {
            session: None,
            deadline: call.deadline,
            cancel: physical.stop.clone(),
        };
        let pending = if self.options.scoped_preparation {
            Some(super::pending::transport(
                self.clone(),
                physical.clone(),
                binding.clone(),
                physical_call.clone(),
                waiting,
                caller.ok_or_else(|| failure(self.instance, Stage::Prepare, Reason::StalePlan))?,
            )?)
        } else {
            None
        };
        let selected = if let Some(pending) = &pending {
            self.upstream
                .select_background_carrier_observed(
                    Some(binding.clone()),
                    physical_call.clone(),
                    pending.pending_carrier_observer(),
                )
                .await?
        } else {
            // The fixed library API already owns this inline preparation and
            // its later original driver. No synthetic setup task or witness.
            self.upstream
                .select_background_carrier(Some(binding.clone()), physical_call.clone())
                .await?
        };
        if selected.binding() != &binding {
            return Err(failure(self.instance, Stage::Prepare, Reason::StalePlan));
        }
        self.verify_epoch(&binding).map_err(|source| {
            failure(self.instance, Stage::Prepare, Reason::StalePlan).with_source(source)
        })?;
        let raw = if binding.prefix.is_empty() && self.stream_dependency.is_none() {
            let prepared = candidates
                .ok_or_else(|| failure(self.instance, Stage::Prepare, Reason::Internal))?
                .prepare(&selected, self.options.endpoint.clone(), grant)
                .await?;
            prepared
                .open_with_deadline(call.deadline)
                .await?
                .into_parts()
                .0
        } else {
            let dependency = self.stream_dependency_for(&binding);
            let issuer = if let Some(dependency) = dependency {
                Some(
                    self.resources
                        .upgrade()
                        .ok_or_else(|| failure(self.instance, Stage::Prepare, Reason::Revoked))?
                        .dependency_stream_loan_issuer(
                            dependency,
                            &self.options.endpoint,
                            &binding,
                            &grant,
                        )?,
                )
            } else {
                None
            };
            let loan = selected
                .borrow_stream(self.options.endpoint.clone(), physical_call.clone())
                .await?;
            let matches_dependency =
                dependency.is_none_or(|expected| loan.owner.original().instance() == expected);
            // Install the actual controller even on a rejected foreign loan.
            // The same persistent record then closes it, never bare Drop.
            let raw = match issuer {
                Some(issuer) => grant.adopt_dependency_stream_loan(
                    &binding,
                    self.options.endpoint.clone(),
                    &physical_call,
                    loan,
                    issuer,
                )?,
                None => grant.adopt_stream_loan(
                    &binding,
                    self.options.endpoint.clone(),
                    &physical_call,
                    loan,
                )?,
            };
            if !matches_dependency {
                return Err(failure(self.instance, Stage::Prepare, Reason::StalePlan));
            }
            raw
        };
        // Only after native connect succeeded is the protocol's single owning
        // callback consumed. A refused address therefore preserves it for the
        // next actual candidate, never for retrying an authenticated session.
        let prepare = { prepare.lock().unwrap().take() }
            .ok_or_else(|| failure(self.instance, Stage::Handshake, Reason::Internal))?;
        let prepared = if self.options.preparation_jobs {
            // The actual tag is retained before protocol TLS can move IO into
            // a rejected decoy job. It is consumed once by success or that job.
            let (raw, tag) = raw.into_driver().split(|raw| (raw, ()));
            *physical.driver_input.lock().unwrap() = Some(tag);
            let driver = prepare(raw)
                .await
                .map_err(|source| handshake_error(self.instance, source))?;
            physical
                .driver_input
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| failure(self.instance, Stage::Handshake, Reason::StalePlan))?
                .try_map(|()| Ok::<_, ChannelError>(driver))?
        } else {
            raw.prepare_driver(prepare)
                .await
                .map_err(|source| handshake_error(self.instance, source))?
        };
        physical.release_installed_pending();
        self.verify_epoch(&binding).map_err(|source| {
            failure(self.instance, Stage::Prepare, Reason::StalePlan).with_source(source)
        })?;
        Ok(prepared)
    }
}

fn handshake_error(
    instance: zero_core::component::ComponentInstanceId,
    source: crate::RuntimeError,
) -> ChannelError {
    let rejected = false;
    #[cfg(feature = "tls")]
    let rejected = rejected || crate::tls::is_peer_certificate_rejection(&source);
    #[cfg(feature = "ws")]
    let rejected = rejected
        || matches!(
            &source,
            crate::RuntimeError::Io(error)
                if matches!(
                    error.get_ref().and_then(|cause| cause.downcast_ref::<tokio_tungstenite::tungstenite::Error>()),
                    Some(tokio_tungstenite::tungstenite::Error::Http(response))
                        if response.status().is_client_error()
                )
        );
    if rejected {
        use zero_platform_tokio::contract::{network::UpstreamRejection, DeliveryState, Impact};
        let mut error = ChannelError::new(Stage::Handshake, Reason::Io, Impact::Session)
            .with_source(UpstreamRejection::new(source));
        error.component = Some(instance.component);
        error.delivery = DeliveryState::NotSubmitted;
        return error;
    }
    failure(instance, Stage::Handshake, Reason::Io).with_source(source)
}
