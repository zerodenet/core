//! TUIC v5 `QuicPoolProtocol`, `QuicPoolRoleProtocol`, and `QuicPoolDatagramProtocol`.

use super::datagram;
use super::profile::Profile;
use super::session::{TuicPendingSession, TuicSession};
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
    BoxFuture, ChannelError,
};
use zero_platform_tokio::controlled_datagram::metadata_pool::MetadataPoolOrigin;
use zero_transport::quic::owned::{
    OwnedBiStream, OwnedConnection, OwnedEndpointOwner, OwnedZeroRttAccepted,
};
use zero_transport::runner::{
    QuicPool, QuicPoolDatagramProtocol, QuicPoolFactory, QuicPoolGeneration, QuicPoolLimits,
    QuicPoolOptions, QuicPoolProtocol, QuicPoolRoleFactory, QuicPoolRoleOptions,
    QuicPoolRoleProtocol,
};

pub struct TuicQuicPool;

pub type Pool = QuicPool<TuicQuicPool>;
pub type PoolOptions = QuicPoolOptions<TuicQuicPool>;
pub type RoleOptions = QuicPoolRoleOptions<TuicQuicPool>;
pub(super) type Generation = QuicPoolGeneration<TuicQuicPool>;

impl QuicPoolProtocol for TuicQuicPool {
    type Profile = Profile;
    type Pending = TuicPendingSession;
    type Session = TuicSession;

    const ENDPOINT_OWNER_NAME: &'static str = "tuic.authenticated_pool";
    const POOL_DEBUG_NAME: &'static str = "TuicAuthenticatedPool";
    const DISPLAY_NAME: &'static str = "TUIC";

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
    ) -> Result<TuicPendingSession, ChannelError> {
        Ok(TuicPendingSession::prepare(
            connection,
            profile,
            limits.udp_sessions,
            limits.udp_pending_bytes,
        ))
    }

    fn prepare_session_with_zero_rtt(
        connection: OwnedConnection,
        zero_rtt: Option<OwnedZeroRttAccepted>,
        _owner: &OwnedEndpointOwner,
        profile: &Profile,
        limits: &QuicPoolLimits,
    ) -> Result<TuicPendingSession, ChannelError> {
        Ok(TuicPendingSession::prepare_with_zero_rtt(
            connection,
            zero_rtt,
            profile,
            limits.udp_sessions,
            limits.udp_pending_bytes,
        ))
    }

    fn authenticate<'a>(
        pending: &'a mut TuicPendingSession,
        profile: &'a Profile,
        tasks: &'a TaskRegistrar,
    ) -> BoxFuture<'a, Result<(), ChannelError>> {
        Box::pin(pending.authenticate(profile, tasks))
    }

    fn finalize_session(
        pending: TuicPendingSession,
        origin: Option<MetadataPoolOrigin>,
        dns_generation: Option<DnsGeneration>,
    ) -> BoxFuture<'static, Result<(Arc<TuicSession>, Option<TaskJoinWitness>), ChannelError>> {
        Box::pin(async move { Ok(pending.finalize(origin, dns_generation)) })
    }

    fn is_session_ready(session: &TuicSession) -> bool {
        session.is_ready()
    }

    fn request_pending_stop(pending: &TuicPendingSession) {
        pending.request_stop();
    }

    fn stop_pending(pending: &TuicPendingSession) {
        pending.stop();
    }

    fn request_session_stop(session: &TuicSession) {
        session.request_stop();
    }

    fn stop_session(
        session: &Arc<TuicSession>,
    ) -> BoxFuture<'static, Result<Option<TaskJoinWitness>, ChannelError>> {
        let session = session.clone();
        Box::pin(async move {
            session.stop();
            Ok(session.driver_witness())
        })
    }
}

impl QuicPoolRoleProtocol for TuicQuicPool {
    fn session_native_origin(session: &TuicSession) -> Option<MetadataPoolOrigin> {
        session.native_origin()
    }

    fn open_stream<'a>(
        session: &'a Arc<TuicSession>,
        destination: &'a Destination,
        observer: Option<Arc<dyn ConnectObserver>>,
        session_id: Option<zero_core::component::SessionId>,
    ) -> BoxFuture<'a, Result<OwnedBiStream, ChannelError>> {
        Box::pin(session.open_stream(destination, observer, session_id))
    }
}

pub struct TuicQuicDatagram;

impl QuicPoolDatagramProtocol<TuicQuicPool> for TuicQuicDatagram {
    type Tx = datagram::Tx;
    type Rx = datagram::Rx;
    type Control = datagram::Control;

    const ENABLED: bool = true;

    fn open_datagram(
        session: Arc<TuicSession>,
        request: DatagramRequest,
        context: OpenContext,
        generation: Arc<Generation>,
        profile: usize,
    ) -> BoxFuture<'static, Result<DatagramSession<Self::Tx, Self::Rx, Self::Control>, ChannelError>>
    {
        Box::pin(async move {
            let channel = session.open_udp()?;
            datagram::session(channel, request, context, generation, profile)
        })
    }
}

pub struct PoolFactory;

impl ComponentFactory for PoolFactory {
    type Options = PoolOptions;

    fn describe(&self, options: &PoolOptions) -> ComponentSpec {
        QuicPoolFactory::<TuicQuicPool>::new().describe(options)
    }

    fn build(
        &self,
        options: Arc<PoolOptions>,
        context: BuildContext,
    ) -> Result<ComponentInstance, BuildError> {
        QuicPoolFactory::<TuicQuicPool>::new().build(options, context)
    }
}

impl PoolFactory {
    pub fn build_with_upstreams(
        &self,
        options: Arc<PoolOptions>,
        context: BuildContext,
        upstreams: Vec<UpstreamTransport>,
    ) -> Result<ComponentInstance, BuildError> {
        QuicPoolFactory::<TuicQuicPool>::new().build_with_upstreams(options, context, upstreams)
    }
}

pub struct RoleFactory;

impl ComponentFactory for RoleFactory {
    type Options = RoleOptions;

    fn describe(&self, options: &RoleOptions) -> ComponentSpec {
        QuicPoolRoleFactory::<TuicQuicPool, TuicQuicDatagram>::new().describe(options)
    }

    fn build(
        &self,
        options: Arc<RoleOptions>,
        context: BuildContext,
    ) -> Result<ComponentInstance, BuildError> {
        QuicPoolRoleFactory::<TuicQuicPool, TuicQuicDatagram>::new().build(options, context)
    }
}
