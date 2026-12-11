//! Stream and datagram outbound roles backed by a live Tailscale node.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Weak},
};

use ::tailscale::runtime::TailscaleNodeHandle;
use zero_core::{
    request::{DatagramTargets, Destination},
    Address,
};
use zero_platform_tokio::{
    contract::{
        admission::SessionAdmission,
        context::OpenContext,
        datagram::{BoxDatagramSession, DatagramRequest, DynDatagramOutbound},
        network::CarrierContext,
        scope::TaskScopeIdentity,
        stream::{BoxStream, ConnectRequest, Connected, DynStreamOutbound, PeerConfirmation},
        BoxFuture, ChannelError, DeliveryState, Impact, Reason, Stage,
    },
    controlled_carrier::loan::{DatagramLoan, StreamLoan},
};

use super::component::LiveTailscaleNode;
use crate::runtime::raw_ip::{PacketFlowBorrow, SharedRawIpDevice};

pub(super) struct TailscaleCarrier {
    live: Weak<LiveTailscaleNode>,
    admission: Arc<SessionAdmission>,
    scope: TaskScopeIdentity,
}

impl TailscaleCarrier {
    pub(super) fn new(
        live: Weak<LiveTailscaleNode>,
        admission: Arc<SessionAdmission>,
        scope: TaskScopeIdentity,
    ) -> Self {
        Self {
            live,
            admission,
            scope,
        }
    }

    fn upgrade_live(
        &self,
    ) -> Result<
        (
            Arc<LiveTailscaleNode>,
            TailscaleNodeHandle,
            Arc<SharedRawIpDevice>,
        ),
        ChannelError,
    > {
        let live = self
            .live
            .upgrade()
            .filter(|node| !node.cancel.is_cancelled())
            .ok_or_else(|| session_error(Stage::Prepare, Reason::Revoked))?;
        let handle = live
            .node
            .get()
            .cloned()
            .ok_or_else(|| session_error(Stage::Dial, Reason::Revoked))?;
        let device = live
            .device
            .get()
            .filter(|dev| dev.is_usable())
            .cloned()
            .ok_or_else(|| session_error(Stage::Dial, Reason::Revoked))?;
        Ok((live, handle, device))
    }

    async fn resolve_target(
        &self,
        node: &TailscaleNodeHandle,
        destination: &Destination,
        context: &OpenContext,
    ) -> Result<(SocketAddr, IpAddr), ChannelError> {
        let port = destination.port;
        let candidates = match &destination.address {
            Address::Ipv4(octets) => {
                vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::from(*octets)), port)]
            }
            Address::Ipv6(octets) => {
                vec![SocketAddr::new(IpAddr::V6(Ipv6Addr::from(*octets)), port)]
            }
            Address::Domain(host) => {
                if let Some(ips) = node.resolve_magic_dns(host) {
                    ips.into_iter()
                        .map(|ip| SocketAddr::new(ip, port))
                        .collect()
                } else if let Ok(ip) = host.parse::<IpAddr>() {
                    vec![SocketAddr::new(ip, port)]
                } else {
                    let carrier_ctx = CarrierContext {
                        session: context.identity.session(),
                        deadline: context.deadline,
                        cancel: context.cancel.clone(),
                    };
                    match context
                        .upstream
                        .resolve_packet_target(
                            destination.clone(),
                            context.identity.clone(),
                            carrier_ctx,
                        )
                        .await
                    {
                        Ok(addrs) if !addrs.is_empty() => addrs,
                        _ => {
                            let resolved = tokio::select! {
                                _ = context.cancel.cancelled() => {
                                    return Err(session_error(Stage::Dial, Reason::Cancelled));
                                }
                                res = tokio::net::lookup_host((host.as_str(), port)) => {
                                    res.map_err(|err| {
                                        session_error(Stage::Dial, Reason::Io).with_source(err)
                                    })?
                                }
                            };
                            resolved.collect()
                        }
                    }
                }
            }
        };

        if candidates.is_empty() {
            return Err(
                session_error(Stage::Dial, Reason::Io).with_source(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "tailscale destination resolved to no addresses",
                )),
            );
        }

        for peer in candidates {
            if let Some(local) = node.local_address_for(peer.ip()) {
                return Ok((peer, local));
            }
        }

        Err(
            session_error(Stage::Dial, Reason::Io).with_source(io::Error::new(
                io::ErrorKind::NotConnected,
                "tailscale node has no local tailnet address for target address family",
            )),
        )
    }

    fn flow_borrow(&self, context: &OpenContext) -> Result<PacketFlowBorrow, ChannelError> {
        let carrier_ctx = CarrierContext {
            session: context.identity.session(),
            deadline: context.deadline,
            cancel: context.cancel.clone(),
        };
        let caller = context
            .upstream
            .packet_caller(&context.identity, &carrier_ctx)?;
        let custody = context
            .upstream
            .packet_driver_custody(&context.identity, &carrier_ctx)?;
        Ok(PacketFlowBorrow {
            caller,
            custody,
            observer: context
                .observer
                .as_ref()
                .and_then(|observer| observer.packet_flow_io()),
        })
    }
}

impl DynStreamOutbound for TailscaleCarrier {
    fn connect(
        &self,
        request: ConnectRequest,
        context: OpenContext,
    ) -> BoxFuture<'_, Result<Connected<BoxStream>, ChannelError>> {
        Box::pin(async move {
            let session = self.admission.check(&context)?;
            let (_live, node, device) = self
                .upgrade_live()
                .map_err(|err| self.admission.attach(err, session))?;
            let (peer, local) = self
                .resolve_target(&node, &request.destination, &context)
                .await
                .map_err(|err| self.admission.attach(err, session))?;
            let borrowed = self
                .flow_borrow(&context)
                .map_err(|err| self.admission.attach(err, session))?;
            let connected = device
                .open_standard_stream(&self.scope, local, peer, context, borrowed)
                .map_err(|err| self.admission.attach(err, session))?;
            let io = connected
                .io
                .establish()
                .await
                .map_err(|err| self.admission.attach(err, session))?;
            Ok(Connected {
                io: Box::pin(io) as BoxStream,
                peer_confirmation: PeerConfirmation::Confirmed,
            })
        })
    }

    fn connect_carrier(
        &self,
        request: ConnectRequest,
        context: OpenContext,
    ) -> BoxFuture<'_, Result<Connected<StreamLoan>, ChannelError>> {
        Box::pin(async move {
            let session = self.admission.check(&context)?;
            let (live, node, device) = self
                .upgrade_live()
                .map_err(|err| self.admission.attach(err, session))?;
            let (peer, local) = self
                .resolve_target(&node, &request.destination, &context)
                .await
                .map_err(|err| self.admission.attach(err, session))?;
            let original = live.carrier_origin.get().cloned().ok_or_else(|| {
                self.admission
                    .attach(session_error(Stage::Prepare, Reason::Revoked), session)
            })?;
            let borrowed = self
                .flow_borrow(&context)
                .map_err(|err| self.admission.attach(err, session))?;
            let retained = borrowed
                .custody
                .as_ref()
                .map(|actual| actual.reserve_stream(&original))
                .transpose()
                .map_err(|err| self.admission.attach(err, session))?;
            let connected = device
                .open_standard_stream(&self.scope, local, peer, context, borrowed)
                .map_err(|err| self.admission.attach(err, session))?;
            let loan = connected
                .io
                .into_loan(original)
                .map_err(|err| self.admission.attach(err, session))?;
            let loan = match retained {
                Some(actual) => actual
                    .install(loan)
                    .map_err(|err| self.admission.attach(err, session))?,
                None => loan,
            };
            Ok(Connected {
                io: loan,
                peer_confirmation: connected.peer_confirmation,
            })
        })
    }
}

impl DynDatagramOutbound for TailscaleCarrier {
    fn open(
        &self,
        request: DatagramRequest,
        context: OpenContext,
    ) -> BoxFuture<'_, Result<BoxDatagramSession, ChannelError>> {
        Box::pin(async move {
            let session_id = self.admission.check(&context)?;
            let (_live, node, device) = self
                .upgrade_live()
                .map_err(|err| self.admission.attach(err, session_id))?;
            let DatagramTargets::Fixed(target) = &request.targets else {
                return Err(self.admission.error(
                    session_id,
                    Stage::Prepare,
                    Reason::InvalidConfig,
                    DeliveryState::NotSubmitted,
                ));
            };
            let (peer, local) = self
                .resolve_target(&node, target, &context)
                .await
                .map_err(|err| self.admission.attach(err, session_id))?;
            let borrowed = self
                .flow_borrow(&context)
                .map_err(|err| self.admission.attach(err, session_id))?;
            let (session, _receiver) = device
                .open_standard_datagram(&self.scope, local, peer, request, context, borrowed)
                .map_err(|err| self.admission.attach(err, session_id))?;
            Ok(session)
        })
    }

    fn open_carrier(
        &self,
        request: DatagramRequest,
        context: OpenContext,
    ) -> BoxFuture<'_, Result<DatagramLoan, ChannelError>> {
        Box::pin(async move {
            let session_id = self.admission.check(&context)?;
            let (live, node, device) = self
                .upgrade_live()
                .map_err(|err| self.admission.attach(err, session_id))?;
            let association = request.association;
            let DatagramTargets::Fixed(target) = &request.targets else {
                return Err(self.admission.error(
                    session_id,
                    Stage::Prepare,
                    Reason::InvalidConfig,
                    DeliveryState::NotSubmitted,
                ));
            };
            let target = target.clone();
            let (peer, local) = self
                .resolve_target(&node, &target, &context)
                .await
                .map_err(|err| self.admission.attach(err, session_id))?;
            let original = live.carrier_origin.get().cloned().ok_or_else(|| {
                self.admission
                    .attach(session_error(Stage::Prepare, Reason::Revoked), session_id)
            })?;
            let borrowed = self
                .flow_borrow(&context)
                .map_err(|err| self.admission.attach(err, session_id))?;
            let (session, receiver) = device
                .open_standard_datagram(&self.scope, local, peer, request, context, borrowed)
                .map_err(|err| self.admission.attach(err, session_id))?;
            let mut loan = DatagramLoan::new(session, original, association, target);
            let observation = loan.receiver_observation();
            receiver
                .bind(observation, &mut loan.owner)
                .map_err(|err| self.admission.attach(err, session_id))?;
            Ok(loan)
        })
    }
}

fn session_error(stage: Stage, reason: Reason) -> ChannelError {
    let mut err = ChannelError::new(stage, reason, Impact::Session);
    err.delivery = DeliveryState::NotSubmitted;
    err
}
