//! Hosted AnyTLS outbound components built on `PoolFactory` + `PooledRoleFactory`.

use super::pool::{AnytlsDatagramIo, AnytlsSessionPool, PoolFactory, ScopedAnytlsPool};
use crate::auth::{hash_password, AUTH_HASH_LEN};
use crate::padding::{PaddingFactory, SharedPadding};
use crate::pool::PoolTimingPolicy;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::{BuildHasher, Hash, Hasher};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use zero_core::component::{ComponentId, ComponentInstanceId};
use zero_core::request::Destination;
use zero_platform_tokio::contract::component::{
    BuildContext, ComponentFactory, ComponentInstance, ComponentSpec,
};
use zero_platform_tokio::contract::context::OpenContext;
use zero_platform_tokio::contract::datagram::DatagramRequest;
use zero_platform_tokio::contract::lifecycle::BuildError;
use zero_platform_tokio::contract::network::UpstreamBinding;
use zero_traits::DialPolicy;
use zero_transport::pooled_driver::datagram::PooledDatagram;
use zero_transport::pooled_driver::{PoolOptions, PooledStream};
use zero_transport::profile::OwnedClientTlsProfile;
use zero_transport::runner::{
    HandshakeError, PooledBoundLeaf, PooledDatagramProtocol, PooledRoleFactory, PooledRoleOptions,
    PooledRoleProtocol,
};
use zero_transport::RuntimeError;

/// Cold outbound configuration options for preparing an AnyTLS physical pool and role.
#[derive(Clone)]
pub struct OutboundOptions {
    pub tag: String,
    pub endpoint: Destination,
    pub server_name: String,
    password_hash: [u8; AUTH_HASH_LEN],
    pub tls: OwnedClientTlsProfile,
    pub source_dir: Option<PathBuf>,
    pub timing: PoolTimingPolicy,
    pub binding: UpstreamBinding,
    pub carriers: NonZeroUsize,
    pub open_budget: Duration,
    identity: Arc<[u8]>,
}

impl fmt::Debug for OutboundOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnytlsOutboundOptions")
            .field("tag", &self.tag)
            .field("endpoint", &self.endpoint)
            .field("server_name", &self.server_name)
            .field("timing", &self.timing)
            .field("carriers", &self.carriers)
            .finish_non_exhaustive()
    }
}

impl OutboundOptions {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: impl Into<String>,
        endpoint: Destination,
        server_name: impl Into<String>,
        password: &str,
        tls: OwnedClientTlsProfile,
        source_dir: Option<PathBuf>,
        timing: PoolTimingPolicy,
        binding: UpstreamBinding,
        carriers: NonZeroUsize,
        open_budget: Duration,
    ) -> Result<Self, RuntimeError> {
        crate::validation::validate_password(password).map_err(|msg| {
            RuntimeError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, msg))
        })?;
        let tag = tag.into();
        let server_name = server_name.into();
        let password_hash = hash_password(password);
        let identity = compute_outbound_identity(
            &tag,
            &endpoint,
            &server_name,
            &password_hash,
            &tls,
            &timing,
            &binding,
        );
        Ok(Self {
            tag,
            endpoint,
            server_name,
            password_hash,
            tls,
            source_dir,
            timing,
            binding,
            carriers,
            open_budget,
            identity,
        })
    }

    pub fn identity(&self) -> &Arc<[u8]> {
        &self.identity
    }

    pub fn dial(&self) -> &DialPolicy {
        &self.binding.dial
    }

    pub fn prepare(self, session_pool: &AnytlsSessionPool) -> Result<PreparedPool, RuntimeError> {
        PreparedPool::new(self, session_pool, PaddingFactory::default())
    }
}

fn compute_outbound_identity(
    tag: &str,
    endpoint: &Destination,
    server_name: &str,
    password_hash: &[u8; AUTH_HASH_LEN],
    tls: &OwnedClientTlsProfile,
    timing: &PoolTimingPolicy,
    binding: &UpstreamBinding,
) -> Arc<[u8]> {
    static KEYS: OnceLock<[RandomState; 2]> = OnceLock::new();
    let mut out = Vec::with_capacity(16);
    for key in KEYS.get_or_init(|| [RandomState::new(), RandomState::new()]) {
        let mut h = key.build_hasher();
        "anytls-outbound-v1".hash(&mut h);
        tag.hash(&mut h);
        endpoint.hash(&mut h);
        server_name.hash(&mut h);
        password_hash.hash(&mut h);
        tls.server_name.hash(&mut h);
        tls.disable_sni.hash(&mut h);
        tls.ca_cert_path.hash(&mut h);
        tls.insecure.hash(&mut h);
        tls.alpn.hash(&mut h);
        tls.client_fingerprint.hash(&mut h);
        format!("{:?}", tls.options.backend).hash(&mut h);
        format!("{:?}", tls.options.parameters).hash(&mut h);
        tls.options.disable_system_roots.hash(&mut h);
        tls.options.pinned_peer_cert_sha256.hash(&mut h);
        tls.options.verify_peer_names.hash(&mut h);
        tls.options.ech.config_list.hash(&mut h);
        format!("{:?}", tls.options.ech.force_query).hash(&mut h);
        tls.options.ech.prepared_config_list.hash(&mut h);
        timing.hash(&mut h);
        binding.hash(&mut h);
        out.extend_from_slice(&h.finish().to_le_bytes());
    }
    out.into()
}

fn hex_identity(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Prepared AnyTLS physical pool recipe and leaf handle prior to host binding.
pub struct PreparedPool {
    leaf: AnytlsBoundLeaf,
    pool: Arc<PoolOptions>,
}

impl PreparedPool {
    pub fn new(
        options: OutboundOptions,
        session_pool: &AnytlsSessionPool,
        initial_padding: PaddingFactory,
    ) -> Result<Self, RuntimeError> {
        let scope_key: Arc<str> =
            format!("anytls:{}:{}", options.tag, hex_identity(&options.identity)).into();
        let profile_key: Arc<str> = format!("anytls-v2:{}", hex_identity(&options.identity)).into();
        let scoped = session_pool.scoped(
            scope_key,
            options.timing,
            SharedPadding::new(initial_padding),
        );
        let pool = Arc::new(scoped.pool_options(
            profile_key.clone(),
            options.endpoint.clone(),
            options.binding.clone(),
            options.carriers,
            options.open_budget,
        )?);
        let leaf = AnytlsBoundLeaf {
            profile_key,
            server_name: options.server_name,
            password_hash: options.password_hash,
            tls: options.tls,
            source_dir: options.source_dir,
            scoped,
        };
        Ok(Self { leaf, pool })
    }

    pub fn with_carrier_lender(mut self, dependency: ComponentId) -> Self {
        self.pool = Arc::new((*self.pool).clone().with_root_stream_dependency(dependency));
        self
    }

    pub fn with_node_dependency(mut self, dependency: ComponentId) -> Self {
        self.pool = Arc::new((*self.pool).clone().with_node_dependency(dependency));
        self
    }

    pub fn pool_options(&self) -> &Arc<PoolOptions> {
        &self.pool
    }

    /// Binds this prepared leaf to the registered `PoolFactory` component ID.
    pub fn bind(self, pool_owner: ComponentId) -> RoleOptions {
        let mut identity = PoolFactory.describe(&self.pool).static_identity.to_vec();
        identity.extend_from_slice(&pool_owner.0.to_le_bytes());
        RoleOptions {
            prepared: self,
            pool_owner,
            datagram: true,
            identity: identity.into(),
        }
    }
}

/// Options for [`RoleFactory`] implementing [`PooledRoleOptions`].
pub struct RoleOptions {
    prepared: PreparedPool,
    pool_owner: ComponentId,
    datagram: bool,
    identity: Arc<[u8]>,
}

impl RoleOptions {
    pub fn stream_only(mut self) -> Self {
        if self.datagram {
            self.datagram = false;
            let mut identity = self.identity.to_vec();
            identity.push(0);
            self.identity = identity.into();
        }
        self
    }
}

impl PooledRoleOptions for RoleOptions {
    fn pool_owner(&self) -> ComponentId {
        self.pool_owner
    }

    fn dial(&self) -> &DialPolicy {
        &self.prepared.pool.binding().dial
    }

    fn static_identity(&self) -> Arc<[u8]> {
        self.identity.clone()
    }

    fn supports_datagram(&self) -> bool {
        self.datagram
    }
}

#[derive(Clone)]
pub struct AnytlsBoundLeaf {
    profile_key: Arc<str>,
    server_name: String,
    password_hash: [u8; AUTH_HASH_LEN],
    tls: OwnedClientTlsProfile,
    source_dir: Option<PathBuf>,
    scoped: ScopedAnytlsPool,
}

impl AnytlsBoundLeaf {
    pub fn padding(&self) -> Arc<PaddingFactory> {
        self.scoped.padding().load()
    }

    fn bind_instance(&self, expected: ComponentInstanceId) -> Result<Self, RuntimeError> {
        let mut bound = self.clone();
        bound.scoped = bound.scoped.bind_current(expected)?;
        Ok(bound)
    }
}

impl PooledBoundLeaf for AnytlsBoundLeaf {
    fn pool_instance(&self) -> Option<ComponentInstanceId> {
        self.scoped.instance().ok()
    }

    async fn open_stream(
        &self,
        destination: Destination,
        context: &OpenContext,
    ) -> Result<PooledStream, RuntimeError> {
        self.scoped
            .open_stream(
                &self.profile_key,
                &self.server_name,
                self.password_hash,
                &self.tls,
                self.source_dir.as_ref(),
                destination,
                context,
            )
            .await
    }
}

#[derive(Clone, Copy, Default)]
struct AnytlsRoleProtocol;

impl PooledRoleProtocol for AnytlsRoleProtocol {
    type Options = RoleOptions;
    type BoundLeaf = AnytlsBoundLeaf;

    fn bind_leaf(
        &self,
        options: &RoleOptions,
        pool: ComponentInstanceId,
    ) -> Result<AnytlsBoundLeaf, RuntimeError> {
        options.prepared.leaf.bind_instance(pool)
    }
}

impl PooledDatagramProtocol<AnytlsRoleProtocol> for AnytlsRoleProtocol {
    type PacketIo = AnytlsDatagramIo;

    fn max_payload(&self, _options: &RoleOptions) -> usize {
        u16::MAX as usize
    }

    fn validate_request(&self, _request: &DatagramRequest) -> Result<(), HandshakeError> {
        Ok(())
    }

    async fn open_datagram(
        &self,
        leaf: &AnytlsBoundLeaf,
        request: &DatagramRequest,
        context: &OpenContext,
    ) -> Result<PooledDatagram<Self::PacketIo>, RuntimeError> {
        leaf.scoped
            .open_datagram(
                &leaf.profile_key,
                &leaf.server_name,
                leaf.password_hash,
                &leaf.tls,
                leaf.source_dir.as_ref(),
                request,
                context,
            )
            .await
    }
}

/// Hosted outbound component factory exposing both Stream (TCP) and Datagram (UoT v2 UDP) roles.
pub struct RoleFactory;

impl ComponentFactory for RoleFactory {
    type Options = RoleOptions;

    fn describe(&self, options: &RoleOptions) -> ComponentSpec {
        PooledRoleFactory::with_datagram(AnytlsRoleProtocol, AnytlsRoleProtocol).describe(options)
    }

    fn build(
        &self,
        options: Arc<RoleOptions>,
        context: BuildContext,
    ) -> Result<ComponentInstance, BuildError> {
        PooledRoleFactory::with_datagram(AnytlsRoleProtocol, AnytlsRoleProtocol)
            .build(options, context)
    }
}
