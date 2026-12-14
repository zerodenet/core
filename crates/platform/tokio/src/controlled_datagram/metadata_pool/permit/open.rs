use super::*;
use crate::contract::network::UpstreamBinding;
use std::net::SocketAddr;
use zero_core::request::Destination;

/// Crate-private sealed resolver projection, never a new public opener SPI.
pub(crate) struct MetadataCandidate<'a> {
    pub instance: ComponentInstanceId,
    pub binding: &'a UpstreamBinding,
    pub endpoint: &'a Destination,
    pub peer: SocketAddr,
    pub dns_generation: Option<crate::contract::dns::DnsGeneration>,
    pub egress: &'a crate::EgressInterfaceControl,
    pub observer: Option<Arc<dyn zero_traits::IoObserver>>,
}

impl MetadataPoolPermit {
    pub fn open(
        &self,
        query: &TaskJoinWitness,
        egress: &crate::EgressInterfaceControl,
        generation: zero_core::component::NetworkGeneration,
        end: tokio::time::Instant,
    ) -> Result<GrantedMetadataListener, ChannelError> {
        let (peer, endpoint, binding) = self.literal_candidate(generation)?;
        self.open_candidate(
            query,
            self.literal_target(peer, &endpoint, &binding, egress),
            Some(end),
            || Ok(()),
        )
    }

    /// Open the exact declared literal endpoint, awaiting pre-bind protection.
    pub async fn open_async(
        &self,
        query: &TaskJoinWitness,
        egress: &crate::EgressInterfaceControl,
        generation: zero_core::component::NetworkGeneration,
        end: tokio::time::Instant,
    ) -> Result<GrantedMetadataListener, ChannelError> {
        let (peer, endpoint, binding) = self.literal_candidate(generation)?;
        self.open_candidate_async(
            query,
            self.literal_target(peer, &endpoint, &binding, egress),
            Some(end),
            None,
            || Ok(()),
        )
        .await
    }

    fn literal_candidate(
        &self,
        generation: zero_core::component::NetworkGeneration,
    ) -> Result<(SocketAddr, Destination, UpstreamBinding), ChannelError> {
        let owner = self
            .0
            .owner
            .upgrade()
            .ok_or_else(|| error(Reason::Revoked, "metadata pool dropped"))?;
        let bound = owner
            .state
            .lock()
            .expect("metadata pool poisoned")
            .bound
            .clone()
            .ok_or_else(|| error(Reason::InvalidConfig, "unregistered metadata pool"))?;
        let ResourceDeclaration::ControlledMetadataDatagram { endpoint, dial, .. } =
            &bound.declaration
        else {
            return Err(error(
                Reason::InvalidConfig,
                "dynamic metadata requires sealed host candidates",
            ));
        };
        let binding = UpstreamBinding {
            prefix: vec![],
            dial: dial.clone(),
            network_generation: generation,
        };
        let endpoint_fact = Destination::new(
            match endpoint.ip() {
                std::net::IpAddr::V4(ip) => zero_core::Address::Ipv4(ip.octets()),
                std::net::IpAddr::V6(ip) => zero_core::Address::Ipv6(ip.octets()),
            },
            endpoint.port(),
        );
        Ok((*endpoint, endpoint_fact, binding))
    }

    fn literal_target<'a>(
        &self,
        peer: SocketAddr,
        endpoint: &'a Destination,
        binding: &'a UpstreamBinding,
        egress: &'a crate::EgressInterfaceControl,
    ) -> MetadataCandidate<'a> {
        MetadataCandidate {
            instance: self.0.instance,
            binding,
            endpoint,
            peer,
            dns_generation: None,
            egress,
            observer: None,
        }
    }

    pub(crate) fn open_candidate(
        &self,
        query: &TaskJoinWitness,
        target: MetadataCandidate<'_>,
        end: Option<tokio::time::Instant>,
        validate: impl Fn() -> Result<(), ChannelError>,
    ) -> Result<GrantedMetadataListener, ChannelError> {
        let (owner, bound, selection) = self.validate_candidate(query, &target, end, &validate)?;
        let (mut native, selection) = self.begin_acquisition(&target, selection)?;
        let grant = native
            .owner
            .acquire_with_egress(
                target.peer,
                &target.binding.dial,
                &selection,
                Some(target.egress),
            )
            .map_err(acquisition_failure)?;
        self.finish_candidate(native, grant, query, target, &owner, &bound, end, validate)
    }

    pub(crate) async fn open_candidate_async(
        &self,
        query: &TaskJoinWitness,
        target: MetadataCandidate<'_>,
        end: Option<tokio::time::Instant>,
        caller_cancel: Option<&CancellationToken>,
        validate: impl Fn() -> Result<(), ChannelError>,
    ) -> Result<GrantedMetadataListener, ChannelError> {
        let (owner, bound, selection) = self.validate_candidate(query, &target, end, &validate)?;
        let mut prepared = {
            let (mut native, selection) = self.begin_acquisition(&target, selection)?;
            native
                .owner
                .prepare_async_with_egress(
                    target.peer,
                    &target.binding.dial,
                    &selection,
                    Some(target.egress),
                )
                .map_err(acquisition_failure)?
        };
        // The paid original remains guarded; no pool/native lock is held across protection.
        let acquired = tokio::select! { biased;
            _ = owner.cancel.cancelled() => return Err(error(Reason::Revoked, "metadata owner retired during protection")),
            _ = bound.host_cancel.cancelled() => return Err(error(Reason::Revoked, "metadata host retired during protection")),
            _ = async {
                match caller_cancel {
                    Some(cancel) => cancel.cancelled().await,
                    None => std::future::pending::<()>().await,
                }
            } => return Err(error(Reason::Cancelled, "metadata caller cancelled during protection")),
            result = prepared.protect_and_configure(end, self.0.protocol_stop.get()) => result,
        };
        let mut native = self.0.native()?;
        let acquired = acquired.and_then(|()| {
            if prepared.is_retired() {
                Err(prepared.record_failure(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "metadata original retired during protection",
                )))
            } else {
                Ok(())
            }
        });
        if let Err(source) = acquired {
            let reason = match source.kind() {
                std::io::ErrorKind::TimedOut => Reason::Timeout,
                std::io::ErrorKind::Interrupted => Reason::Cancelled,
                std::io::ErrorKind::NotConnected
                    if target.egress.generation() != target.binding.network_generation.0 =>
                {
                    Reason::StalePlan
                }
                _ => Reason::Io,
            };
            let err = native.owner.fail_async_with_egress(prepared, source);
            return Err(error(reason, "metadata original acquisition failed").with_source(err));
        }
        let grant = native
            .owner
            .finish_async_with_egress(prepared.finish(), target.peer, Some(target.egress.clone()))
            .map_err(acquisition_failure)?;
        self.finish_candidate(native, grant, query, target, &owner, &bound, end, validate)
    }

    fn validate_candidate(
        &self,
        query: &TaskJoinWitness,
        target: &MetadataCandidate<'_>,
        end: Option<tokio::time::Instant>,
        validate: &impl Fn() -> Result<(), ChannelError>,
    ) -> Result<(Arc<Shared>, Arc<binding::Authority>, crate::EgressSelection), ChannelError> {
        let owner = self
            .0
            .owner
            .upgrade()
            .ok_or_else(|| error(Reason::Revoked, "metadata pool dropped"))?;
        let bound = owner
            .state
            .lock()
            .expect("metadata pool poisoned")
            .bound
            .clone()
            .ok_or_else(|| error(Reason::InvalidConfig, "unregistered metadata pool"))?;
        bound.check(&owner, query)?;
        if !self
            .0
            .caller
            .get()
            .is_some_and(|caller| query.same_registration(caller))
            || target.instance != self.0.instance
            || !target.binding.prefix.is_empty()
        {
            return Err(error(
                Reason::StalePlan,
                "metadata candidate belongs to another owner or caller",
            ));
        }
        let permitted = match &bound.declaration {
            ResourceDeclaration::ControlledMetadataDatagram { endpoint, dial, .. } => {
                target.peer == *endpoint && target.binding.dial == *dial
            }
            ResourceDeclaration::ControlledMetadataCarrier {
                endpoint,
                dial,
                ports,
                ..
            } => {
                target.endpoint == endpoint
                    && target.binding.dial == *dial
                    && if ports.is_empty() {
                        target.peer.port() == endpoint.port
                    } else {
                        ports.contains(&target.peer.port())
                    }
            }
            _ => false,
        };
        if !permitted {
            return Err(error(
                Reason::StalePlan,
                "metadata candidate differs from its original declaration",
            ));
        }
        validate()?;
        if end.is_some_and(|end| tokio::time::Instant::now() >= end) {
            return Err(error(
                Reason::Timeout,
                "metadata operation deadline elapsed",
            ));
        }
        let selection = target
            .egress
            .select_for_peer_with_policy(target.peer, &target.binding.dial)
            .map_err(|source| {
                error(Reason::Io, "metadata egress selection failed").with_source(source)
            })?;
        if selection.generation() != target.binding.network_generation.0 {
            return Err(error(Reason::StalePlan, "metadata network changed"));
        }
        Ok((owner, bound, selection))
    }

    fn begin_acquisition(
        &self,
        target: &MetadataCandidate<'_>,
        selection: crate::EgressSelection,
    ) -> Result<
        (
            std::sync::MutexGuard<'_, Native>,
            super::super::sources::memory::Allocation<crate::EgressSelection>,
        ),
        ChannelError,
    > {
        let mut native = self.0.native()?;
        if native.wire_closed
            || native.attempted
            || self.0.closed.get().is_some()
            || self
                .0
                .protocol_stop
                .get()
                .is_some_and(CancellationToken::is_cancelled)
        {
            return Err(error(
                Reason::Revoked,
                "metadata original was already attempted",
            ));
        }
        native.attempted = true;
        let selection = match native.selection_credit.take() {
            Some(credit) => super::super::sources::memory::Allocation::Hosted(
                zero_traits::packet_metadata::PacketMetadataArc::from_prepaid(selection, credit)
                    .unwrap_or_else(|_| panic!("original selection prepaid")),
            ),
            None => super::super::sources::memory::Allocation::Library(Arc::new(selection)),
        };
        native.selection = Some((selection.clone(), target.egress.clone()));
        Ok((native, selection))
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_candidate(
        &self,
        mut native: std::sync::MutexGuard<'_, Native>,
        grant: super::super::super::metadata::GrantedMetadataDatagram,
        query: &TaskJoinWitness,
        target: MetadataCandidate<'_>,
        owner: &Shared,
        bound: &binding::Authority,
        end: Option<tokio::time::Instant>,
        validate: impl Fn() -> Result<(), ChannelError>,
    ) -> Result<GrantedMetadataListener, ChannelError> {
        let super::super::super::metadata::GrantedMetadataDatagram { rx, tx, control } = grant;
        native.control = Some(control);
        native
            .control
            .as_mut()
            .expect("installed original control")
            .set_observer(target.observer)
            .map_err(|source| {
                error(Reason::Io, "metadata observation failed").with_source(source)
            })?;
        let (issuer, claim) = native
            .control
            .as_mut()
            .expect("installed original control")
            .claim_views(bound.scope.clone())
            .map_err(|source| error(Reason::Io, "metadata claim failed").with_source(source))?;
        native.issuer = Some(issuer);
        let observation = native
            .control
            .as_mut()
            .expect("installed original control")
            .take_observation()
            .map_err(|source| {
                error(Reason::Io, "metadata observation failed").with_source(source)
            })?;
        native.endpoints = Some((
            tx.local_addr().map_err(|source| {
                error(Reason::Io, "metadata local address failed").with_source(source)
            })?,
            target.peer,
        ));
        native.binding = Some((
            target.endpoint.clone(),
            target.binding.clone(),
            target.dns_generation,
        ));
        bound.check(owner, query)?;
        validate()?;
        if end.is_some_and(|end| tokio::time::Instant::now() >= end) {
            return Err(error(
                Reason::Timeout,
                "metadata operation deadline elapsed during acquisition",
            ));
        }
        if target.egress.generation() != target.binding.network_generation.0 {
            return Err(error(
                Reason::StalePlan,
                "metadata network changed during acquisition",
            ));
        }
        if self
            .0
            .protocol_stop
            .get()
            .is_some_and(CancellationToken::is_cancelled)
        {
            return Err(error(
                Reason::Revoked,
                "original protocol retired during acquisition",
            ));
        }
        native.transferred = true;
        owner
            .state
            .lock()
            .expect("metadata pool poisoned")
            .last_binding = native.binding.clone();
        owner.changed.notify_waiters();
        Ok(GrantedMetadataListener {
            scope: bound.scope.clone(),
            rx,
            tx,
            observation,
            users_claim: Some(claim),
        })
    }
}

fn acquisition_failure(source: super::super::super::DatagramAcquisitionError) -> ChannelError {
    error(Reason::Io, "metadata original acquisition failed").with_source(source)
}
