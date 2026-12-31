//! Both demand classes consume one actual finite owner before first I/O.
use super::*;
use zero_core::request::{ServiceOrigin, ServicePurpose};
use zero_platform_tokio::contract::{context::RequestIdentity, scope::TaskJoinWitness};
use zero_platform_tokio::controlled_carrier::{CarrierAdmissionClass, CarrierRetirementObserver};

/// Classify per-request admission priority without upgrading the entire
/// outbound owner. Only trusted Runtime control/DNS/health/bootstrap service
/// calls may draw from the Host critical reserve; local hard caps and global
/// conservation still apply to every request.
pub(super) fn admission_class_for_context(context: &OpenContext) -> CarrierAdmissionClass {
    match &context.identity {
        RequestIdentity::Service(facts)
            if facts.origin == ServiceOrigin::Runtime
                && matches!(
                    facts.purpose,
                    ServicePurpose::HealthProbe
                        | ServicePurpose::DnsQuery
                        | ServicePurpose::Bootstrap
                        | ServicePurpose::BackgroundControl
                ) =>
        {
            CarrierAdmissionClass::Critical
        }
        _ => CarrierAdmissionClass::Standard,
    }
}

impl Outbound {
    pub(super) fn reserve_transfer(
        &self,
        caller: Option<TaskJoinWitness>,
    ) -> Result<Arc<Transfer>, ChannelError> {
        self.reserve_transfer_with_class(caller, CarrierAdmissionClass::Standard)
    }

    pub(super) fn reserve_transfer_with_class(
        &self,
        caller: Option<TaskJoinWitness>,
        request_class: CarrierAdmissionClass,
    ) -> Result<Arc<Transfer>, ChannelError> {
        let meter = self.transfers.meter();
        let admitted = meter.start();
        let limit = self.limit.get();
        let max_opening = self.max_opening.get().min(limit);
        if let Err(err) = self
            .transfers
            .check_capacity(limit, max_opening, self.tasks.is_none())
        {
            if err.reason == Reason::Capacity {
                self.grants.clear_fair_contender();
            }
            return Err(err);
        }
        // The Host book may wake unrelated owners. Never call grant admission
        // or drop a refused reservation under the Transfer book lock.
        let mut grant = self
            .grants
            .reserve_observed_with_class(meter, request_class)?;
        let (view, preparation) = match (&caller, &self.tasks) {
            (Some(caller), Some(_)) => {
                let (view, preparation) = grant.claim_preparing_user_view(caller)?;
                (view, Some(preparation))
            }
            (Some(_), None) => (grant.claim_user_view()?, None),
            (None, Some(_)) => {
                let (view, preparation) = grant.claim_preparing_transferred_view()?;
                (view, Some(preparation))
            }
            (None, None) => (grant.claim_transferred_view()?, None),
        };
        let inserted = {
            let mut book = self.transfers.lock();
            if let Err(err) = book.check(limit, max_opening, meter) {
                Err((err, grant, view))
            } else {
                let transfer = Arc::new(Transfer {
                    ticket: self.transfers.ticket(&book),
                    driver_input: Mutex::new(None),
                    stop: grant.cancellation(),
                    adoption: grant.adoption(),
                    grant: Mutex::new(Some(grant)),
                    view: Mutex::new(Some(view)),
                    owner: Arc::new(tokio::sync::Mutex::new(None)),
                    caller,
                    preparation,
                    pending: Mutex::new(Vec::new()),
                    preparing: Mutex::new(None),
                    cleanup: Default::default(),
                    cleanup_network: self.cleanup_network.clone(),
                    retained_prefix: Default::default(),
                    published: false.into(),
                    opening: true.into(),
                });
                let observer: Arc<dyn CarrierRetirementObserver> = transfer.clone();
                let observed = transfer
                    .grant
                    .lock()
                    .unwrap()
                    .as_mut()
                    .unwrap()
                    .observe_retirement(Arc::downgrade(&observer));
                if let Err(err) = observed {
                    let grant = transfer.grant.lock().unwrap().take();
                    let view = transfer.view.lock().unwrap().take();
                    Err((err, grant.unwrap(), view.unwrap()))
                } else {
                    book.insert(transfer.clone(), meter, admitted);
                    let reached_local_cap =
                        book.len() >= limit || book.opening_count() >= max_opening;
                    Ok((transfer, reached_local_cap))
                }
            }
        };
        let (transfer, reached_local_cap) = match inserted {
            Ok(pair) => pair,
            Err((err, grant, view)) => {
                drop(grant);
                drop(view);
                if err.reason == Reason::Capacity {
                    self.grants.clear_fair_contender();
                }
                return Err(err);
            }
        };
        // Outside the Transfer book lock, relinquish fair-handover head status
        // if this owner is currently full (explicit local limit or opening cap)
        // so eligible siblings behind it are not blocked until CONTENDER_TTL.
        if reached_local_cap && self.transfers.is_at_capacity(limit, max_opening) {
            self.grants.clear_fair_contender();
        }
        Ok(transfer)
    }
}
