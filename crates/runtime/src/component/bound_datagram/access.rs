use super::*;
use std::{net::SocketAddr, path::PathBuf};
use zero_core::request::Destination;
use zero_platform_tokio::{
    contract::{
        component::{BoundDatagramAttemptFailure, GrantedBoundDatagram, ResourceAccess},
        packet::BoxPacketSession,
        BoxFuture,
    },
    controlled_datagram::AcquisitionOutcome,
    EgressSelection,
};
impl HostBoundDatagramResources {
    /// Deterministically close the live driver's previously bound UDP socket
    /// (after its view has been returned) and open a fresh UDP socket bound to
    /// `expected`, keeping the same component/Scope/driver alive.
    pub fn rebind(
        &self,
        peer: SocketAddr,
        expected: NetworkGeneration,
    ) -> Result<(DatagramBindingId, GrantedBoundDatagram), ChannelError> {
        if let Some(scope) = &self.scope {
            let witness = self
                .driver
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if !scope.resource_open()
                || !witness.as_ref().is_some_and(|driver| {
                    !driver.is_joined() && scope.same_scope(&driver.scope_identity())
                })
            {
                return Err(error(
                    self.instance,
                    Reason::Revoked,
                    "original UDP driver Scope is no longer open",
                ));
            }
        }
        let (source, controls) = {
            let state = self.state();
            self.ensure_available(&state, true)?;
            if state.originals.values().any(|original| {
                original
                    .view
                    .as_ref()
                    .is_some_and(|view| !view.is_returned())
            }) {
                return Err(error(
                    self.instance,
                    Reason::Capacity,
                    "original bound UDP view must be returned before rebind",
                ));
            }
            let source = state
                .source
                .clone()
                .or_else(|| state.bindings.values().next_back().map(|b| b.source()))
                .ok_or_else(|| {
                    error(
                        self.instance,
                        Reason::Revoked,
                        "host UDP binding source unavailable for rebind",
                    )
                })?;
            let controls: Vec<_> = state
                .originals
                .values()
                .filter_map(|original| original.control.clone())
                .collect();
            (source, controls)
        };
        // Deterministically close every old native UDP descriptor outside the
        // owner lock before acquiring a replacement descriptor.
        for control in &controls {
            if let Err(close) = control.close() {
                let mut state = self.state();
                self.collect(&mut state);
                let mut failure = error(
                    self.instance,
                    Reason::Io,
                    "old bound UDP close failed during network rebind",
                )
                .with_source(close);
                failure.delivery = DeliveryState::Unknown;
                return Err(failure);
            }
        }
        let token = {
            let mut state = self.state();
            self.ensure_available(&state, true)?;
            let native = state.owner.take_report();
            state.pending_closed += native.confirmed_closed;
            state.unknown = !native.unconfirmed.is_empty();
            state.retained_live = native.retained_live;
            if let Some(unknown) = native.unconfirmed.first() {
                state.fault.get_or_insert_with(|| {
                    Arc::new(
                        error(
                            self.instance,
                            Reason::Io,
                            "original host UDP close/acquisition remains unknown",
                        )
                        .with_source(unknown.source.clone()),
                    )
                });
            }
            // Reap confirmed-closed originals whose transferred view was already
            // returned, even while the live wire driver task continues running.
            let removed: Vec<_> = state
                .originals
                .keys()
                .copied()
                .filter(|id| {
                    let original = &state.originals[id];
                    !state.owner.retains(*id)
                        && original.view.as_ref().is_none_or(|view| view.is_returned())
                })
                .collect();
            for id in removed {
                if let Some(original) = state.originals.remove(&id) {
                    state.retired_originals.push(original);
                }
            }
            if !state.originals.is_empty() || state.owner.occupied() > 0 {
                return Err(error(
                    self.instance,
                    Reason::Capacity,
                    "old bound UDP descriptor did not finish closing before rebind",
                ));
            }
            if let Some(fault) = &state.fault {
                return Err(retained(fault.clone()));
            }
            for binding in state.bindings.values() {
                binding.revoke();
            }
            state.bindings.clear();
            source.check_current(expected)?;
            source.policy().validate().map_err(|cause| {
                error(
                    self.instance,
                    Reason::InvalidConfig,
                    "invalid host UDP binding policy",
                )
                .with_source(cause)
            })?;
            let sequence = state.next_binding;
            state.next_binding = sequence.checked_add(1).ok_or_else(|| {
                error(
                    self.instance,
                    Reason::Capacity,
                    "host UDP binding identity exhausted",
                )
            })?;
            let token = self.issuer.issue(sequence);
            state.bindings.insert(
                sequence,
                Arc::new(Binding::new(source, expected, self.cancel.clone())),
            );
            token
        };
        let granted = self
            .open_bound_datagram_attempt(BoundDatagramRequest {
                binding: token.clone(),
                peer,
                expected_network_generation: expected,
            })
            .map_err(BoundDatagramAttemptFailure::into_error)?;
        Ok((token, granted))
    }
}
impl ResourceAccess for HostBoundDatagramResources {
    fn select_bound_outbound_datagram(
        &self,
        request: BoundDatagramRequest,
    ) -> Result<EgressSelection, ChannelError> {
        let binding = self.binding(&request)?;
        binding.select(request.peer, request.expected_network_generation)
    }
    fn open_bound_outbound_datagram(
        &self,
        request: BoundDatagramRequest,
    ) -> Result<GrantedBoundDatagram, ChannelError> {
        self.open_bound_datagram_attempt(request)
            .map_err(BoundDatagramAttemptFailure::into_error)
    }
    fn open_bound_datagram_attempt(
        &self,
        request: BoundDatagramRequest,
    ) -> Result<GrantedBoundDatagram, BoundDatagramAttemptFailure> {
        let binding = self
            .binding(&request)
            .map_err(BoundDatagramAttemptFailure::denied)?;
        let selected = binding
            .select(request.peer, request.expected_network_generation)
            .map_err(BoundDatagramAttemptFailure::denied)?;
        if let Some(totals) = &self.totals {
            let _ = totals.snapshot(); // actual positive ACK/native/user harvest, before owner lock.
        }
        let mut state = self.state();
        self.ensure_available(&state, true)
            .map_err(BoundDatagramAttemptFailure::denied)?;
        if !state
            .bindings
            .get(&request.binding.sequence())
            .is_some_and(|actual| Arc::ptr_eq(actual, &binding))
        {
            return Err(BoundDatagramAttemptFailure::denied(error(
                self.instance,
                Reason::StalePlan,
                "host UDP binding changed during selection",
            )));
        }
        binding
            .check_current(request.expected_network_generation)
            .map_err(BoundDatagramAttemptFailure::denied)?;
        self.collect(&mut state);
        let native = state.owner.occupied();
        let tracked_native = state
            .originals
            .keys()
            .filter(|id| state.owner.retains(**id))
            .count();
        // Count the union, including an actual retained failed attempt whose
        // caller unwound before publishing its record, and all retiring views.
        let retained = state
            .originals
            .len()
            .checked_add(native.saturating_sub(tracked_native))
            .ok_or_else(|| {
                BoundDatagramAttemptFailure::denied(error(
                    self.instance,
                    Reason::Capacity,
                    "original UDP responsibility count exhausted",
                ))
            })?;
        if retained >= self.max_sockets.get() {
            return Err(BoundDatagramAttemptFailure::denied(error(
                self.instance,
                Reason::Capacity,
                "original UDP capacity includes pending/retiring views and drivers",
            )));
        }
        let acquired = state.owner.acquire_with_egress(
            request.peer,
            binding.preferred_port(),
            binding.policy(),
            &selected,
            binding.egress_control(),
        );
        let socket = match acquired {
            Ok(socket) => {
                let control = state
                    .owner
                    .take_control(&socket)
                    .expect("fresh original UDP view has one unissued controller");
                state.originals.insert(
                    socket.reservation(),
                    Original {
                        binding: request.binding.sequence(),
                        control: Some(Arc::new(control)),
                        view: None,
                    },
                );
                self.collect(&mut state);
                socket
            }
            Err(source) => {
                state
                    .first_acquisition_source
                    .get_or_insert_with(|| source.source.clone());
                if matches!(source.outcome, AcquisitionOutcome::Unknown(_)) {
                    if let Some(id) = source.reservation {
                        state.originals.insert(
                            id,
                            Original {
                                binding: request.binding.sequence(),
                                control: None,
                                view: None,
                            },
                        );
                    }
                }
                self.collect(&mut state);
                return Err(self.issuer.acquisition_failure(
                    &request,
                    error(
                        self.instance,
                        Reason::Io,
                        "host UDP original acquisition failed",
                    ),
                    source,
                    &state.owner,
                ));
            }
        };
        let control = state
            .originals
            .get(&socket.reservation())
            .and_then(|original| original.control.clone())
            .expect("actual successful original retains its same controller");
        drop(state);
        if let Some(driver) = self.driver_witness() {
            let registered = control
                .register_provider(self.instance, driver.scope_identity())
                .and_then(|_| control.register_driver(&control.identity(), &driver));
            if let Err(source) = registered {
                let closed = control.close();
                let mut state = self.state();
                self.collect(&mut state);
                let failure = if let Err(close) = closed {
                    let mut failure = error(
                        self.instance,
                        Reason::Io,
                        "original UDP provider registration cleanup remains unknown",
                    )
                    .with_source(close);
                    failure.delivery = DeliveryState::Unknown;
                    failure
                } else {
                    error(
                        self.instance,
                        Reason::StalePlan,
                        "actual UDP provider registration rejected",
                    )
                    .with_source(source)
                };
                return Err(BoundDatagramAttemptFailure::denied(failure));
            }
        }
        // The original already resides in the persistent native owner. A stale
        // completion is closed there, never dropped or replayed via legacy I/O.
        if let Err(failure) = binding.check_current(request.expected_network_generation) {
            let _ = socket.close();
            self.collect(&mut self.state());
            return Err(BoundDatagramAttemptFailure::denied(failure));
        }
        let id = socket.reservation();
        let granted = GrantedBoundDatagram::from_host(socket, request.binding, selected, binding);
        let view = granted.socket.return_observation();
        let mut state = self.state();
        self.ensure_available(&state, true)
            .map_err(BoundDatagramAttemptFailure::denied)?;
        let original = state.originals.get_mut(&id).ok_or_else(|| {
            BoundDatagramAttemptFailure::denied(error(
                self.instance,
                Reason::StalePlan,
                "original UDP registration was removed before view transfer",
            ))
        })?;
        if !original
            .control
            .as_ref()
            .is_some_and(|control| view.matches_control(control))
        {
            return Err(BoundDatagramAttemptFailure::denied(error(
                self.instance,
                Reason::StalePlan,
                "UDP view does not belong to this original controller",
            )));
        }
        original.view = Some(view);
        drop(state);
        Ok(granted)
    }
    fn read_file(&self, _: PathBuf, _: usize) -> BoxFuture<'_, Result<Vec<u8>, ChannelError>> {
        Box::pin(async {
            Err(error(
                self.instance,
                Reason::Unsupported,
                "UDP grant does not authorize files",
            ))
        })
    }
    fn listen_tcp(
        &self,
        _: Destination,
    ) -> BoxFuture<'_, Result<zero_platform_tokio::ControlledTcpListener, ChannelError>> {
        Box::pin(async {
            Err(error(
                self.instance,
                Reason::Unsupported,
                "UDP grant does not authorize TCP listeners",
            ))
        })
    }
    fn listen_datagram(
        &self,
        _: Destination,
    ) -> BoxFuture<
        '_,
        Result<zero_platform_tokio::contract::component::GrantedDatagramListener, ChannelError>,
    > {
        Box::pin(async {
            Err(error(
                self.instance,
                Reason::Unsupported,
                "outbound UDP grant is not an inbound listener grant",
            ))
        })
    }
    fn open_device(&self, _: Arc<str>) -> BoxFuture<'_, Result<BoxPacketSession, ChannelError>> {
        Box::pin(async {
            Err(error(
                self.instance,
                Reason::Unsupported,
                "UDP grant does not authorize devices",
            ))
        })
    }
}
