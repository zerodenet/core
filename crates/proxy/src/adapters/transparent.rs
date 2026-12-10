//! Built-in Linux `TPROXY` and `REDIRECT` transparent proxy inbound adapters.
//!
//! Policy, native sockets, and task ownership stay host-owned via
//! `TransparentTcpListener` / `TransparentDatagramListener` / `TcpListener`.
#[cfg(feature = "managed-datagram-runtime")]
mod udp;

use std::{io, net::SocketAddr, num::NonZeroUsize, sync::Arc};
use zero_config::{InboundConfig, InboundProtocolConfig, RuntimeOptionsConfig, TransparentNetwork};
use zero_core::{
    request::{Destination, RequestFacts},
    Address, ProtocolType,
};
use zero_engine::EngineError;
use zero_platform_tokio::{
    contract::{
        component::{
            AcceptedTcpLimits, BuildContext, ComponentFactory, ComponentInstance, ComponentRoles,
            ComponentSpec, InboundSourceLimits, ResourceDeclaration, ResourceOwner, RoleKind,
        },
        context::{HandshakeContext, InboundConnectionFacts},
        inbound::{
            accept_stream, erase_inbound, tcp, AcceptedRequest, InboundHandshake, ReplyOutcome,
            StreamReply,
        },
        lifecycle::{erase_lifecycle, BuildError},
        ChannelError, Impact, Reason, Stage,
    },
    TcpRelayStream, TokioSocket,
};
use zero_traits::{
    ProtocolCapabilityDescriptor, ProtocolCapabilityLevel, ProtocolCapabilityState,
    ProtocolMetadata, ProtocolNetworkCapability,
};

use crate::adapters::identity::NamedProtocolAdapter;

#[derive(Default)]
pub(crate) struct TproxyAdapter;

impl NamedProtocolAdapter for TproxyAdapter {
    const PROTOCOL_NAME: &'static str = "tproxy";
    const FEATURE_NAME: &'static str = "core";
    const HAS_OUTBOUND: bool = false;

    fn validate_inbound_config(&self, config: &InboundConfig) -> Result<(), EngineError> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = config;
            Err(EngineError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "tproxy inbound requires Linux",
            )))
        }
        #[cfg(target_os = "linux")]
        {
            let InboundProtocolConfig::Tproxy { network } = &config.protocol else {
                return Ok(());
            };
            if matches!(network, TransparentNetwork::Udp)
                && !cfg!(feature = "datagram-route-runtime")
            {
                return Err(EngineError::CompiledFeatureDisabled {
                    kind: "standalone inbound UDP",
                    tag: config.tag.clone(),
                    protocol: "tproxy",
                    feature: "datagram-route-runtime",
                });
            }
            let wants_udp = matches!(network, TransparentNetwork::Udp)
                || (matches!(network, TransparentNetwork::Both) && config.udp.enabled);
            if wants_udp && !cfg!(feature = "managed-datagram-runtime") {
                return Err(EngineError::CompiledFeatureDisabled {
                    kind: "inbound UDP",
                    tag: config.tag.clone(),
                    protocol: "tproxy",
                    feature: "managed-datagram-runtime",
                });
            }
            Ok(())
        }
    }
}

impl ProtocolMetadata for TproxyAdapter {
    fn descriptor(&self) -> ProtocolCapabilityDescriptor {
        let tcp_state = if cfg!(target_os = "linux") {
            ProtocolCapabilityState::supported()
        } else {
            ProtocolCapabilityState::unsupported(&["linux"])
        };
        let udp_state = if !cfg!(target_os = "linux") {
            ProtocolCapabilityState::unsupported(&["linux"])
        } else if cfg!(feature = "managed-datagram-runtime") {
            ProtocolCapabilityState::supported()
        } else {
            ProtocolCapabilityState::unsupported(&["managed-datagram-runtime"])
        };
        ProtocolCapabilityDescriptor {
            protocol: "tproxy",
            feature: "core",
            status: if cfg!(target_os = "linux") {
                ProtocolCapabilityLevel::Supported
            } else {
                ProtocolCapabilityLevel::Unsupported
            },
            compatibility_baseline: "kernel_builtin",
            inbound: ProtocolNetworkCapability::new(tcp_state, udp_state),
            outbound: ProtocolNetworkCapability::new(
                ProtocolCapabilityState::not_applicable(),
                ProtocolCapabilityState::not_applicable(),
            ),
            transports: &["tcp", "udp"],
            mux: ProtocolCapabilityState::not_applicable(),
            limitations: &["linux_only"],
        }
    }
}

#[derive(Default)]
pub(crate) struct RedirectAdapter;

impl NamedProtocolAdapter for RedirectAdapter {
    const PROTOCOL_NAME: &'static str = "redirect";
    const FEATURE_NAME: &'static str = "core";
    const HAS_OUTBOUND: bool = false;

    fn validate_inbound_config(&self, _config: &InboundConfig) -> Result<(), EngineError> {
        #[cfg(not(target_os = "linux"))]
        {
            Err(EngineError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "redirect inbound requires Linux",
            )))
        }
        #[cfg(target_os = "linux")]
        {
            Ok(())
        }
    }
}

impl ProtocolMetadata for RedirectAdapter {
    fn descriptor(&self) -> ProtocolCapabilityDescriptor {
        let tcp_state = if cfg!(target_os = "linux") {
            ProtocolCapabilityState::supported()
        } else {
            ProtocolCapabilityState::unsupported(&["linux"])
        };
        ProtocolCapabilityDescriptor {
            protocol: "redirect",
            feature: "core",
            status: if cfg!(target_os = "linux") {
                ProtocolCapabilityLevel::Supported
            } else {
                ProtocolCapabilityLevel::Unsupported
            },
            compatibility_baseline: "kernel_builtin",
            inbound: ProtocolNetworkCapability::new(
                tcp_state,
                ProtocolCapabilityState::not_applicable(),
            ),
            outbound: ProtocolNetworkCapability::new(
                ProtocolCapabilityState::not_applicable(),
                ProtocolCapabilityState::not_applicable(),
            ),
            transports: &["tcp"],
            mux: ProtocolCapabilityState::not_applicable(),
            limitations: &["linux_only"],
        }
    }
}

pub(crate) struct RedirectOptions {
    listen: Destination,
    listen_addr: Option<SocketAddr>,
    accepted: AcceptedTcpLimits,
    max_bind_attempts: NonZeroUsize,
}

pub(crate) fn redirect_options_in_runtime(
    inbound: &InboundConfig,
    runtime: &RuntimeOptionsConfig,
) -> Result<RedirectOptions, zero_config::ConfigError> {
    if !matches!(inbound.protocol, InboundProtocolConfig::Redirect) {
        return Err(zero_config::ConfigError::InvalidInbound(
            "Redirect factory received another protocol".into(),
        ));
    }
    let defaults = InboundSourceLimits {
        accepted_sockets: NonZeroUsize::new(4096).unwrap(),
        bind_attempts: NonZeroUsize::new(50).unwrap(),
        ..Default::default()
    };
    let limits = crate::adapters::source_budgets::limits(runtime, defaults)
        .validate()
        .map_err(|source| zero_config::ConfigError::InvalidInbound(source.to_string()))?;
    let max_tasks = NonZeroUsize::new(runtime.effective_inbound_max_tasks_per_carrier(1))
        .expect("validated positive inbound task limit");
    let max_resources = runtime.effective_inbound_max_resources_per_carrier(0);
    let (listen, listen_addr) = listen_destination(inbound);
    Ok(RedirectOptions {
        listen,
        listen_addr,
        accepted: AcceptedTcpLimits {
            max_sockets: limits.accepted_sockets,
            max_tasks_per_socket: max_tasks,
            max_resources_per_socket: max_resources,
        },
        max_bind_attempts: limits.bind_attempts,
    })
}

pub(crate) struct RedirectFactory;

impl ComponentFactory for RedirectFactory {
    type Options = RedirectOptions;

    fn describe(&self, options: &RedirectOptions) -> ComponentSpec {
        let static_identity = format!(
            "redirect-inbound:{:?}:{:?}:{}",
            options.listen, options.accepted, options.max_bind_attempts
        )
        .into_bytes()
        .into();
        ComponentSpec {
            owner: ResourceOwner::Component,
            roles: vec![RoleKind::Inbound],
            dependencies: vec![],
            static_identity,
            resources: vec![ResourceDeclaration::TcpListener {
                destination: options.listen.clone(),
                accepted: Some(options.accepted),
                max_bind_attempts: options.max_bind_attempts,
            }],
            task_limit: None,
        }
    }

    fn build(
        &self,
        options: Arc<RedirectOptions>,
        context: BuildContext,
    ) -> Result<ComponentInstance, BuildError> {
        let listen_addr = options.listen_addr;
        let (owner, source) = tcp::source(
            options.listen.clone(),
            context.resources,
            context.cancel,
            move |socket| TransparentTcpConnection {
                facts: InboundConnectionFacts::from_stream(&socket),
                socket,
                listen_addr,
                mode: TcpExtractMode::RedirectOriginalDst,
            },
        );
        Ok(ComponentInstance {
            lifecycle: erase_lifecycle(owner),
            roles: ComponentRoles {
                inbound: Some(erase_inbound(source)),
                ..Default::default()
            },
        })
    }
}

pub(crate) struct TproxyOptions {
    listen: Destination,
    listen_addr: Option<SocketAddr>,
    tcp: bool,
    udp: bool,
    accepted: AcceptedTcpLimits,
    max_bind_attempts: NonZeroUsize,
    #[cfg(feature = "managed-datagram-runtime")]
    peer_limits: zero_platform_tokio::contract::component::DatagramPeerLimits,
    #[cfg(feature = "managed-datagram-runtime")]
    max_pending_sends: NonZeroUsize,
}

pub(crate) fn tproxy_options_in_runtime(
    inbound: &InboundConfig,
    runtime: &RuntimeOptionsConfig,
) -> Result<TproxyOptions, zero_config::ConfigError> {
    let InboundProtocolConfig::Tproxy { network } = &inbound.protocol else {
        return Err(zero_config::ConfigError::InvalidInbound(
            "TPROXY factory received another protocol".into(),
        ));
    };
    let tcp = matches!(network, TransparentNetwork::Both | TransparentNetwork::Tcp);
    let udp = matches!(network, TransparentNetwork::Udp)
        || (matches!(network, TransparentNetwork::Both) && inbound.udp.enabled);
    if !tcp && udp && !cfg!(feature = "datagram-route-runtime") {
        return Err(zero_config::ConfigError::InvalidInbound(
            "standalone TPROXY UDP requires datagram-route-runtime".into(),
        ));
    }
    if udp && !cfg!(feature = "managed-datagram-runtime") {
        return Err(zero_config::ConfigError::InvalidInbound(
            "TPROXY UDP requires managed-datagram-runtime".into(),
        ));
    }
    let defaults = InboundSourceLimits {
        accepted_sockets: NonZeroUsize::new(4096).unwrap(),
        bind_attempts: NonZeroUsize::new(50).unwrap(),
        #[cfg(feature = "managed-datagram-runtime")]
        datagram_peers: NonZeroUsize::new(4096).unwrap(),
        #[cfg(feature = "managed-datagram-runtime")]
        packets_per_peer: NonZeroUsize::new(32).unwrap(),
        #[cfg(feature = "managed-datagram-runtime")]
        pending_sends: NonZeroUsize::new(32).unwrap(),
        ..Default::default()
    };
    let limits = crate::adapters::source_budgets::limits(runtime, defaults)
        .validate()
        .map_err(|source| zero_config::ConfigError::InvalidInbound(source.to_string()))?;
    let max_tasks = NonZeroUsize::new(runtime.effective_inbound_max_tasks_per_carrier(1))
        .expect("validated positive inbound task limit");
    let max_resources = runtime.effective_inbound_max_resources_per_carrier(0);
    let (listen, listen_addr) = listen_destination(inbound);
    Ok(TproxyOptions {
        listen,
        listen_addr,
        tcp,
        udp,
        accepted: AcceptedTcpLimits {
            max_sockets: limits.accepted_sockets,
            max_tasks_per_socket: max_tasks,
            max_resources_per_socket: max_resources,
        },
        max_bind_attempts: limits.bind_attempts,
        #[cfg(feature = "managed-datagram-runtime")]
        peer_limits: zero_platform_tokio::contract::component::DatagramPeerLimits {
            max_tasks_per_peer: max_tasks,
            max_resources_per_peer: max_resources,
            max_peers: limits.datagram_peers,
            packets_per_peer: limits.packets_per_peer,
        },
        #[cfg(feature = "managed-datagram-runtime")]
        max_pending_sends: limits.pending_sends,
    })
}

pub(crate) struct TproxyFactory;

impl ComponentFactory for TproxyFactory {
    type Options = TproxyOptions;

    fn describe(&self, options: &TproxyOptions) -> ComponentSpec {
        let static_identity = format!(
            "tproxy-inbound:{:?}:{}:{}:{:?}:{}",
            options.listen, options.tcp, options.udp, options.accepted, options.max_bind_attempts
        )
        .into_bytes()
        .into();
        let mut resources = Vec::new();
        if options.tcp {
            resources.push(ResourceDeclaration::TransparentTcpListener {
                destination: options.listen.clone(),
                accepted: Some(options.accepted),
                max_bind_attempts: options.max_bind_attempts,
            });
        }
        #[cfg(feature = "managed-datagram-runtime")]
        if options.udp {
            resources.push(ResourceDeclaration::TransparentDatagramListener {
                accepted: Some(options.peer_limits),
                destination: options.listen.clone(),
                max_bind_attempts: options.max_bind_attempts,
                max_pending_sends: options.max_pending_sends,
            });
        }
        ComponentSpec {
            owner: ResourceOwner::Component,
            roles: vec![RoleKind::Inbound],
            dependencies: vec![],
            static_identity,
            resources,
            task_limit: None,
        }
    }

    fn build(
        &self,
        options: Arc<TproxyOptions>,
        context: BuildContext,
    ) -> Result<ComponentInstance, BuildError> {
        let listen_addr = options.listen_addr;
        let tcp_parts = options.tcp.then(|| {
            tcp::source(
                options.listen.clone(),
                context.resources.clone(),
                context.cancel.clone(),
                move |socket| TransparentTcpConnection {
                    facts: InboundConnectionFacts::from_stream(&socket),
                    socket,
                    listen_addr,
                    mode: TcpExtractMode::TproxyLocalAddr,
                },
            )
        });
        #[cfg(feature = "managed-datagram-runtime")]
        if options.udp {
            let (udp_owner, udp_source) =
                zero_platform_tokio::contract::inbound::udp::source_transparent(
                    options.listen.clone(),
                    context.resources,
                    context.cancel,
                    options.peer_limits,
                    std::time::Duration::from_secs(120),
                    move |peer| udp::Connection::new(peer, listen_addr),
                );
            if let Some((tcp_owner, tcp_source)) = tcp_parts {
                return Ok(ComponentInstance {
                    lifecycle: zero_transport::runner::LifecycleChain::new()
                        .push_typed(tcp_owner)
                        .push_typed(udp_owner)
                        .into_boxed(),
                    roles: ComponentRoles {
                        inbound: Some(erase_inbound(udp::PairSource {
                            tcp: tcp_source,
                            udp: udp_source,
                        })),
                        ..Default::default()
                    },
                });
            }
            return Ok(ComponentInstance {
                lifecycle: erase_lifecycle(udp_owner),
                roles: ComponentRoles {
                    inbound: Some(erase_inbound(udp_source)),
                    ..Default::default()
                },
            });
        }
        let (tcp_owner, tcp_source) = tcp_parts.ok_or_else(|| {
            ChannelError::new(Stage::Prepare, Reason::InvalidConfig, Impact::Component)
        })?;
        Ok(ComponentInstance {
            lifecycle: erase_lifecycle(tcp_owner),
            roles: ComponentRoles {
                inbound: Some(erase_inbound(tcp_source)),
                ..Default::default()
            },
        })
    }
}

#[derive(Clone, Copy)]
enum TcpExtractMode {
    RedirectOriginalDst,
    TproxyLocalAddr,
}

struct TransparentTcpConnection {
    socket: TokioSocket,
    facts: InboundConnectionFacts,
    listen_addr: Option<SocketAddr>,
    mode: TcpExtractMode,
}

impl InboundHandshake for TransparentTcpConnection {
    async fn complete(self, context: HandshakeContext) -> Result<AcceptedRequest, ChannelError> {
        let orig_dst = match self.mode {
            TcpExtractMode::RedirectOriginalDst => self.socket.original_dst(),
            TcpExtractMode::TproxyLocalAddr => self.socket.local_addr(),
        }
        .map_err(|error| {
            ChannelError::new(Stage::Handshake, Reason::Io, Impact::Session).with_source(error)
        })?;
        if self.listen_addr.is_some_and(|listen| {
            listen.port() != 0
                && orig_dst.port() == listen.port()
                && (orig_dst.ip() == listen.ip()
                    || (listen.ip().is_unspecified() && orig_dst.ip().is_loopback()))
        }) {
            return Err(
                ChannelError::new(Stage::Handshake, Reason::Protocol, Impact::Session).with_source(
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "transparent proxy target matches inbound listen address",
                    ),
                ),
            );
        }
        let target = socket_addr_to_destination(orig_dst);
        let facts = self
            .facts
            .request(&context, ProtocolType::UNKNOWN, Some(target), None)?;
        Ok(AcceptedRequest::Stream(accept_stream(StreamForwardReply {
            io: self.socket.into(),
            facts,
        })))
    }
}

struct StreamForwardReply {
    io: TcpRelayStream,
    facts: RequestFacts,
}

impl StreamReply for StreamForwardReply {
    type Stream = TcpRelayStream;

    fn facts(&self) -> &RequestFacts {
        &self.facts
    }

    async fn respond(self, outcome: ReplyOutcome) -> Result<Option<Self::Stream>, ChannelError> {
        Ok(matches!(outcome, ReplyOutcome::LocalChannelReady).then_some(self.io))
    }
}

fn listen_destination(inbound: &InboundConfig) -> (Destination, Option<SocketAddr>) {
    match zero_core::address::socket_addr(&inbound.listen.address, inbound.listen.port) {
        Some(address) => (socket_addr_to_destination(address), Some(address)),
        None => (
            Destination::new(
                Address::Domain(inbound.listen.address.clone()),
                inbound.listen.port,
            ),
            None,
        ),
    }
}

pub(super) fn socket_addr_to_destination(addr: SocketAddr) -> Destination {
    let address = match addr.ip() {
        std::net::IpAddr::V4(ip) => Address::Ipv4(ip.octets()),
        std::net::IpAddr::V6(ip) => Address::Ipv6(ip.octets()),
    };
    Destination::new(address, addr.port())
}
