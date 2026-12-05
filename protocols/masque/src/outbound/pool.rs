//! MASQUE `QuicPoolProtocol`, `QuicPoolRoleProtocol`, and `QuicPoolDatagramProtocol`.

use super::datagram;
use super::profile::Profile;
use super::session::{error, MasquePendingSession, MasqueSession};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use zero_core::request::Destination;
use zero_platform_tokio::contract::{
    component::{BuildContext, ComponentFactory, ComponentInstance, ComponentSpec},
    context::{ConnectObserver, OpenContext},
    datagram::{DatagramRequest, DatagramSession},
    dns::DnsGeneration,
    lifecycle::BuildError,
    network::{UpstreamBinding, UpstreamTransport},
    scope::{TaskJoinWitness, TaskRegistrar},
    BoxFuture, ChannelError, Reason, Stage,
};
use zero_platform_tokio::controlled_datagram::metadata_pool::MetadataPoolOrigin;
use zero_transport::quic::owned::{
    OwnedBiStream, OwnedConnection, OwnedEndpointOwner, OwnedZeroRttAccepted,
};
use zero_transport::runner::{
    QuicPool, QuicPoolDatagramProtocol, QuicPoolFactory, QuicPoolGeneration, QuicPoolLimits,
    QuicPoolOptions, QuicPoolProtocol, QuicPoolRoleFactory, QuicPoolRoleOptions,
    QuicPoolRoleProtocol, QuicPooledIo,
};

pub struct MasqueQuicPool;

pub type Pool = QuicPool<MasqueQuicPool>;
pub type PoolOptions = QuicPoolOptions<MasqueQuicPool>;
pub type RoleOptions = QuicPoolRoleOptions<MasqueQuicPool>;
pub(super) type Generation = QuicPoolGeneration<MasqueQuicPool>;

impl QuicPoolProtocol for MasqueQuicPool {
    type Profile = Profile;
    type Pending = MasquePendingSession;
    type Session = MasqueSession;

    const ENDPOINT_OWNER_NAME: &'static str = "masque.authenticated_pool";
    const POOL_DEBUG_NAME: &'static str = "MasqueAuthenticatedPool";
    const DISPLAY_NAME: &'static str = "MASQUE";

    fn profile_endpoint(profile: &Profile) -> &Destination {
        profile.endpoint()
    }

    fn profile_binding(profile: &Profile) -> &UpstreamBinding {
        profile.binding()
    }

    fn profile_identity(profile: &Profile) -> &Arc<[u8]> {
        profile.identity()
    }

    fn profile_server_name(profile: &Profile) -> &str {
        profile.server_name()
    }

    fn profile_port(profile: &Profile) -> u16 {
        profile.port()
    }

    fn profile_ca_cert_path(profile: &Profile) -> Option<PathBuf> {
        profile.ca_cert_path()
    }

    fn profile_zero_rtt(profile: &Profile) -> bool {
        profile.zero_rtt_handshake()
    }

    fn profile_max_idle_timeout(profile: &Profile) -> Duration {
        profile.max_idle_timeout()
    }

    fn build_client_config(
        profile: &Profile,
        ca_pem: Option<&[u8]>,
    ) -> Result<quinn::ClientConfig, ChannelError> {
        crate::quic_config::build_client_config(profile, ca_pem)
    }

    fn prepare_session(
        connection: OwnedConnection,
        _owner: &OwnedEndpointOwner,
        profile: &Profile,
        limits: &QuicPoolLimits,
    ) -> Result<MasquePendingSession, ChannelError> {
        Ok(MasquePendingSession::prepare(
            connection,
            profile,
            limits.udp_sessions,
        ))
    }

    fn prepare_session_with_zero_rtt(
        connection: OwnedConnection,
        zero_rtt: Option<OwnedZeroRttAccepted>,
        _owner: &OwnedEndpointOwner,
        profile: &Profile,
        limits: &QuicPoolLimits,
    ) -> Result<MasquePendingSession, ChannelError> {
        Ok(MasquePendingSession::prepare_with_zero_rtt(
            connection,
            zero_rtt,
            profile,
            limits.udp_sessions,
        ))
    }

    fn authenticate<'a>(
        pending: &'a mut MasquePendingSession,
        profile: &'a Profile,
        tasks: &'a TaskRegistrar,
    ) -> BoxFuture<'a, Result<(), ChannelError>> {
        Box::pin(pending.authenticate(profile, tasks))
    }

    fn finalize_session(
        pending: MasquePendingSession,
        origin: Option<MetadataPoolOrigin>,
        dns_generation: Option<DnsGeneration>,
    ) -> BoxFuture<'static, Result<(Arc<MasqueSession>, Option<TaskJoinWitness>), ChannelError>>
    {
        Box::pin(async move { Ok(pending.finalize(origin, dns_generation)) })
    }

    fn is_session_ready(session: &MasqueSession) -> bool {
        session.is_ready()
    }

    fn request_pending_stop(pending: &MasquePendingSession) {
        pending.request_stop();
    }

    fn stop_pending(pending: &MasquePendingSession) {
        pending.stop();
    }

    fn request_session_stop(session: &MasqueSession) {
        session.request_stop();
    }

    fn stop_session(
        session: &Arc<MasqueSession>,
    ) -> BoxFuture<'static, Result<Option<TaskJoinWitness>, ChannelError>> {
        let session = session.clone();
        Box::pin(async move {
            session.stop();
            Ok(session.driver_witness())
        })
    }
}

impl QuicPoolRoleProtocol for MasqueQuicPool {
    fn session_native_origin(session: &MasqueSession) -> Option<MetadataPoolOrigin> {
        session.native_origin()
    }

    fn open_stream<'a>(
        _session: &'a Arc<MasqueSession>,
        _destination: &'a Destination,
        _observer: Option<Arc<dyn ConnectObserver>>,
        _session_id: Option<zero_core::component::SessionId>,
    ) -> BoxFuture<'a, Result<OwnedBiStream, ChannelError>> {
        Box::pin(async { Err(error(Stage::Prepare, Reason::Unsupported)) })
    }

    fn open_pooled_io<'a>(
        session: &'a Arc<MasqueSession>,
        destination: &'a Destination,
        observer: Option<Arc<dyn ConnectObserver>>,
        session_id: Option<zero_core::component::SessionId>,
    ) -> BoxFuture<'a, Result<QuicPooledIo, ChannelError>> {
        Box::pin(async move {
            let stream = session
                .open_tcp_stream(destination, observer, session_id)
                .await?;
            Ok(QuicPooledIo::Custom(stream))
        })
    }
}

pub struct MasqueQuicDatagram;

impl QuicPoolDatagramProtocol<MasqueQuicPool> for MasqueQuicDatagram {
    type Tx = datagram::Tx;
    type Rx = datagram::Rx;
    type Control = datagram::Control;

    const ENABLED: bool = true;

    fn open_datagram(
        session: Arc<MasqueSession>,
        request: DatagramRequest,
        context: OpenContext,
        generation: Arc<Generation>,
        profile: usize,
    ) -> BoxFuture<'static, Result<DatagramSession<Self::Tx, Self::Rx, Self::Control>, ChannelError>>
    {
        Box::pin(async move {
            let channel = session.open_udp(request.targets.clone()).await?;
            datagram::session(channel, request, context, generation, profile)
        })
    }
}

pub struct PoolFactory;

impl ComponentFactory for PoolFactory {
    type Options = PoolOptions;

    fn describe(&self, options: &PoolOptions) -> ComponentSpec {
        QuicPoolFactory::<MasqueQuicPool>::new().describe(options)
    }

    fn build(
        &self,
        options: Arc<PoolOptions>,
        context: BuildContext,
    ) -> Result<ComponentInstance, BuildError> {
        QuicPoolFactory::<MasqueQuicPool>::new().build(options, context)
    }
}

impl PoolFactory {
    pub fn build_with_upstreams(
        &self,
        options: Arc<PoolOptions>,
        context: BuildContext,
        upstreams: Vec<UpstreamTransport>,
    ) -> Result<ComponentInstance, BuildError> {
        QuicPoolFactory::<MasqueQuicPool>::new().build_with_upstreams(options, context, upstreams)
    }
}

pub struct RoleFactory;

impl ComponentFactory for RoleFactory {
    type Options = RoleOptions;

    fn describe(&self, options: &RoleOptions) -> ComponentSpec {
        QuicPoolRoleFactory::<MasqueQuicPool, MasqueQuicDatagram>::new().describe(options)
    }

    fn build(
        &self,
        options: Arc<RoleOptions>,
        context: BuildContext,
    ) -> Result<ComponentInstance, BuildError> {
        QuicPoolRoleFactory::<MasqueQuicPool, MasqueQuicDatagram>::new().build(options, context)
    }
}
