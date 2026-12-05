use std::io;
use std::path::Path;

use zero_platform_tokio::{TcpRelayStream, TokioSocket};
use zero_traits::{GrpcTransportProfile, ServerTlsProfile, WebSocketTransportProfile};
use zero_transport::inbound_stack::InboundStreamStack;
use zero_transport::profile::{OwnedGrpcProfile, OwnedH2Profile, OwnedWebSocketProfile};
use zero_transport::tls;
use zero_transport::RuntimeError;

use super::options::{VmessInboundOptionsRef, VmessInboundUserRef};

#[derive(Clone)]
pub struct VmessInboundListenerRequest {
    profile: crate::inbound::VmessInboundProfile,
    material: PreparedMaterial,
}
#[derive(Clone)]
struct PreparedMaterial {
    tls_acceptor: Option<tls::TlsAcceptor>,
    tls_material: Option<std::sync::Arc<tls::source::PreparedServer>>,
    ws: Option<OwnedWebSocketProfile>,
    grpc: Option<OwnedGrpcProfile>,
    protocol_name: &'static str,
    mux_response_backlog: crate::mux::MuxResponseBacklogPolicy,
}
/// Fully typed cold users and transport material. No active profile is acquired
/// or changed before activate at the host's accepted listener installation.
pub struct PreparedVmessInboundListenerRequest {
    material: PreparedMaterial,
    update: super::runtime::PreparedVmessInboundProfile,
}
impl PreparedVmessInboundListenerRequest {
    pub(crate) fn tls_material(&self) -> Option<std::sync::Arc<tls::source::PreparedServer>> {
        self.material.tls_material.clone()
    }
    pub fn activate(self) -> Result<VmessInboundListenerRequest, RuntimeError> {
        let profile = self.update.activate()?;
        Ok(VmessInboundListenerRequest {
            profile,
            material: self.material,
        })
    }
}

impl VmessInboundListenerRequest {
    pub const ERROR_PROTOCOL_NAME: &'static str = "vmess";
    pub const UDP_PROTOCOL: &'static str = "vmess_udp";
    pub const MUX_PROTOCOL: &'static str = "vmess_mux";
    pub const PANIC_MESSAGE: &'static str = "vmess mux task panicked";
    pub const ABORT_ON_END: bool = false;
    pub const READ_ERROR_LOG: &'static str = "vmess mux frame read failed";

    fn prepare_options<'a, I, TTls, TWs, TGrpc>(
        source_dir: Option<&Path>,
        options: VmessInboundOptionsRef<'a, I, TTls, TWs, TGrpc>,
    ) -> Result<(crate::inbound::PreparedVmessInboundUsers, PreparedMaterial), RuntimeError>
    where
        I: IntoIterator<Item = VmessInboundUserRef<'a>>,
        TTls: ServerTlsProfile + ?Sized,
        TWs: WebSocketTransportProfile + ?Sized,
        TGrpc: GrpcTransportProfile + ?Sized,
    {
        let VmessInboundOptionsRef {
            users,
            tls,
            ws,
            grpc,
            mux_response_backlog_frames,
            mux_response_backlog_bytes,
        } = options;
        let users = crate::inbound::PreparedVmessInboundUsers::from_config_users(users)?;
        let mux_response_backlog = crate::mux::MuxResponseBacklogPolicy::from_config(
            mux_response_backlog_frames,
            mux_response_backlog_bytes,
        )?;
        let protocol_name = match (ws, grpc) {
            (Some(_), Some(_)) => {
                return Err(RuntimeError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "vmess: ws and grpc are mutually exclusive",
                )));
            }
            (Some(_), None) => "vmess+ws",
            (None, Some(_)) => "vmess+grpc",
            (None, None) => "vmess",
        };

        let tls_material = tls
            .map(|profile| tls::source::PreparedServer::new(profile, source_dir, false))
            .transpose()?;
        let material = PreparedMaterial {
            tls_acceptor: tls_material.as_ref().map(|material| material.acceptor()),
            tls_material,
            ws: ws.map(OwnedWebSocketProfile::from_profile),
            grpc: grpc.map(OwnedGrpcProfile::from_profile),
            protocol_name,
            mux_response_backlog,
        };
        Ok((users, material))
    }
    pub fn from_options_refs<'a, I, TTls, TWs, TGrpc>(
        source_dir: Option<&Path>,
        options: VmessInboundOptionsRef<'a, I, TTls, TWs, TGrpc>,
    ) -> Result<Self, RuntimeError>
    where
        I: IntoIterator<Item = VmessInboundUserRef<'a>>,
        TTls: ServerTlsProfile + ?Sized,
        TWs: WebSocketTransportProfile + ?Sized,
        TGrpc: GrpcTransportProfile + ?Sized,
    {
        let (users, material) = Self::prepare_options(source_dir, options)?;
        Ok(Self {
            profile: users.into_profile(),
            material,
        })
    }
    pub fn from_options_refs_staged<'a, I, TTls, TWs, TGrpc>(
        source_dir: Option<&Path>,
        options: VmessInboundOptionsRef<'a, I, TTls, TWs, TGrpc>,
        runtime: &super::runtime::VmessTransportRuntime,
        tag: &str,
    ) -> Result<PreparedVmessInboundListenerRequest, RuntimeError>
    where
        I: IntoIterator<Item = VmessInboundUserRef<'a>>,
        TTls: ServerTlsProfile + ?Sized,
        TWs: WebSocketTransportProfile + ?Sized,
        TGrpc: GrpcTransportProfile + ?Sized,
    {
        let (users, material) = Self::prepare_options(source_dir, options)?;
        Ok(PreparedVmessInboundListenerRequest {
            material,
            update: runtime.stage_inbound_profile(tag, users),
        })
    }
    pub fn with_profile(mut self, profile: crate::inbound::VmessInboundProfile) -> Self {
        self.profile = profile;
        self
    }

    pub fn protocol_name(&self) -> &'static str {
        self.material.protocol_name
    }

    pub fn error_protocol_name(&self) -> &'static str {
        Self::ERROR_PROTOCOL_NAME
    }

    pub async fn accept_route(
        self,
        socket: TokioSocket,
    ) -> Result<
        crate::mux::VmessInboundAcceptedStream<crate::stream::VmessAeadStream<TcpRelayStream>>,
        RuntimeError,
    > {
        let stream = self.accept_carrier(socket).await?;
        self.profile
            .accept_client_owned(
                crate::inbound::VmessInbound,
                stream,
                self.material.mux_response_backlog,
            )
            .await
            .map_err(RuntimeError::from)
    }
    pub async fn accept_standard_request(
        self,
        socket: TokioSocket,
        context: zero_platform_tokio::contract::context::HandshakeContext,
    ) -> Result<
        zero_platform_tokio::contract::inbound::AcceptedRequest,
        zero_platform_tokio::contract::ChannelError,
    > {
        use zero_platform_tokio::contract::{context::InboundConnectionFacts, inbound::*};
        let mut connection = InboundConnectionFacts::from_stream(&socket);
        let caller = context.accepted.as_ref().ok_or_else(|| {
            zero_platform_tokio::contract::ChannelError::new(
                zero_platform_tokio::contract::Stage::Prepare,
                zero_platform_tokio::contract::Reason::Revoked,
                zero_platform_tokio::contract::Impact::Session,
            )
        })?;
        let stack = InboundStreamStack {
            ws: self.material.ws.as_ref(),
            grpc: self.material.grpc.as_ref(),
            h2: None::<&OwnedH2Profile>,
        };
        let carrier = match &self.material.tls_acceptor {
            Some(acceptor) => {
                let (stream, tls_metadata) = zero_transport::inbound_stack::accept_tls_inbound_stream_stack_scoped_with_metadata(
                    socket,
                    acceptor,
                    stack,
                    "vmess: ws and grpc are mutually exclusive",
                    caller,
                )
                .await
                .map_err(crate::component::inbound::datagram::failure)?;
                connection.verified_client_identity = tls_metadata.verified_client_identity;
                stream
            }
            None => zero_transport::inbound_stack::accept_inbound_stream_stack_scoped(
                socket,
                stack,
                "vmess: ws and grpc are mutually exclusive",
                caller,
            )
            .await
            .map_err(crate::component::inbound::datagram::failure)?,
        };
        let (request, stream) = self
            .profile
            .accept_request_stream(crate::inbound::VmessInbound, carrier)
            .await
            .map_err(crate::component::inbound::datagram::failure)?;
        if request.is_mux() {
            let auth = connection
                .bind_client_identity(Some(request.auth))
                .expect("client identity binding preserves Some(SessionAuth)");
            return crate::mux::standard_source(
                stream,
                auth,
                self.material.mux_response_backlog,
                &context,
                connection,
            );
        }
        let network = request.network;
        let destination = request.destination;
        let facts = connection.request(
            &context,
            zero_core::ProtocolType::new("vmess"),
            Some(destination.clone()),
            Some(request.auth),
        )?;
        if network == zero_core::Network::Tcp {
            Ok(AcceptedRequest::Stream(accept_stream(
                crate::component::inbound::TcpReply::new(stream, facts)?,
            )))
        } else {
            let sender = connection.effective_source.ok_or_else(|| {
                zero_platform_tokio::contract::ChannelError::new(
                    zero_platform_tokio::contract::Stage::Prepare,
                    zero_platform_tokio::contract::Reason::InvalidConfig,
                    zero_platform_tokio::contract::Impact::Session,
                )
            })?;
            Ok(AcceptedRequest::Datagram(accept_datagram(
                crate::component::inbound::datagram::Reply {
                    stream,
                    facts,
                    sender,
                    session: crate::udp::VmessInboundUdpSession::new(
                        destination.address,
                        destination.port,
                    ),
                },
            )))
        }
    }

    async fn accept_carrier(&self, socket: TokioSocket) -> Result<TcpRelayStream, RuntimeError> {
        let stack = InboundStreamStack {
            ws: self.material.ws.as_ref(),
            grpc: self.material.grpc.as_ref(),
            h2: None::<&OwnedH2Profile>,
        };
        match &self.material.tls_material {
            Some(material) => {
                let acceptor = material.library_acceptor()?;
                zero_transport::inbound_stack::accept_tls_inbound_stream_stack(
                    socket,
                    &acceptor,
                    stack,
                    "vmess: ws and grpc are mutually exclusive",
                )
                .await
            }
            None => {
                zero_transport::inbound_stack::accept_inbound_stream_stack(
                    socket,
                    stack,
                    "vmess: ws and grpc are mutually exclusive",
                )
                .await
            }
        }
    }
}
