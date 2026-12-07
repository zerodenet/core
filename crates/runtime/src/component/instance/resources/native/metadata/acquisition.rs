use super::*;
use zero_platform_tokio::controlled_datagram::{
    metadata::GrantedMetadataDatagram, AcquisitionOutcome,
};
impl HostResources {
    pub(in crate::component::instance::resources::native) fn bind_metadata(
        &self,
        request: MetadataDatagramRequest,
    ) -> Result<GrantedMetadataListener, ChannelError> {
        let (_, scope) = self
            .metadata
            .identity
            .as_ref()
            .ok_or_else(|| self.denied())?;
        // Scope observations can release the last temporary strong owner. Never
        // make this call under resource/native/cleanup locks.
        if !scope.registration_open() {
            return Err(error(
                self.component,
                Reason::Revoked,
                "metadata host scope is not started/open",
            ));
        }
        self.listener_phase(
            &self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )?;
        let entry = self
            .metadata
            .entries
            .get(&request.ordinal)
            .ok_or_else(|| self.denied())?;
        if entry.source != request.source || entry.limits != request.limits {
            return Err(self.denied());
        }
        let mut native = entry.lock().ok_or_else(|| {
            error(
                self.component,
                Reason::Capacity,
                "metadata original owner is busy",
            )
        })?;
        self.listener_phase(
            &self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )?;
        if native.closing {
            return Err(error(
                self.component,
                Reason::Revoked,
                "metadata owner is closing",
            ));
        }
        native.observe_originals(self.component);
        if native.main_busy || native.probes_busy {
            return Err(error(
                self.component,
                Reason::Capacity,
                "metadata native evidence is busy",
            ));
        }
        if let Some(unknown) = native
            .main
            .unknown
            .first()
            .or_else(|| native.probes.unknown.first())
        {
            let mut failure = error(
                self.component,
                Reason::Io,
                "metadata original disposition remains unknown",
            );
            failure.delivery = zero_platform_tokio::contract::DeliveryState::Unknown;
            return Err(failure.with_source(evidence::NativeSource(unknown.source.clone())));
        }
        if native.remaining == 0 {
            return Err(error(
                self.component,
                Reason::Capacity,
                "metadata bind attempt budget exhausted",
            ));
        }
        if let Some(totals) = &native.totals {
            totals.reserve()?;
        }
        native.remaining -= 1;
        native.attempted = true;
        // The owner was installed during cold construction. Panics, failed
        // registration and later rejection cannot drop its actual originals.
        let granted = native
            .owner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .bind_with_egress(entry.source, self.egress.get());
        let GrantedMetadataDatagram { rx, tx, control } = match granted {
            Ok(grant) => grant,
            Err(source) => {
                let mut failure = error(self.component, Reason::Io, "metadata acquisition failed");
                failure.delivery = match source.outcome {
                    AcquisitionOutcome::Unknown(_) => {
                        zero_platform_tokio::contract::DeliveryState::Unknown
                    }
                    _ => zero_platform_tokio::contract::DeliveryState::NotSubmitted,
                };
                failure = failure.with_source(source);
                let source = native
                    .first_fault
                    .get_or_insert_with(|| Arc::new(failure))
                    .clone();
                native.observe_originals(self.component);
                return Err(crate::component::instance::retained(source));
            }
        };
        native.controls.push(control);
        let instance = self
            .metadata
            .identity
            .as_ref()
            .ok_or_else(|| self.denied())?
            .0;
        native
            .controls
            .last()
            .unwrap()
            .register_source_provider(instance, scope.clone())
            .map_err(|source| {
                error(
                    self.component,
                    Reason::StalePlan,
                    "Metadata original Source binding failed",
                )
                .with_source(source)
            })?;
        let (issuer, users_claim) = match native
            .controls
            .last_mut()
            .expect("installed same original control")
            .claim_views(scope.clone())
        {
            Ok(value) => value,
            Err(source) => {
                let failure = Arc::new(
                    error(
                        self.component,
                        Reason::Io,
                        "metadata users claim issuance failed",
                    )
                    .with_source(source),
                );
                let source = native.first_fault.get_or_insert(failure).clone();
                native.observe_originals(self.component);
                return Err(crate::component::instance::retained(source));
            }
        };
        // Persist the private original issuer before any observation transfer,
        // external callback, postcheck, or release of the unique public claim.
        let claim_index = native.users.retain(issuer);
        let observation = match native
            .controls
            .last_mut()
            .expect("installed same original control")
            .take_observation()
        {
            Ok(observation) => observation,
            Err(source) => {
                let failure = Arc::new(
                    error(
                        self.component,
                        Reason::Io,
                        "metadata observation transfer failed",
                    )
                    .with_source(source),
                );
                let source = native.first_fault.get_or_insert(failure).clone();
                native.observe_originals(self.component);
                return Err(crate::component::instance::retained(source));
            }
        };
        let phase = self.listener_phase(
            &self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        if let Err(failure) = phase {
            native.closing = true;
            let close = native.prepare_close();
            drop(native);
            let _original_failure = close.try_close();
            if let Some(mut native) = entry.lock() {
                native.observe_originals(self.component);
            }
            drop(close);
            return Err(failure);
        }
        native.observe_originals(self.component);
        // No callback/await lies between this durable transfer obligation and
        // returning the original views plus their unique claim to the caller.
        native.users.transferred(claim_index);
        Ok(GrantedMetadataListener {
            scope: scope.clone(),
            rx,
            tx,
            observation,
            users_claim: Some(users_claim),
        })
    }
}
